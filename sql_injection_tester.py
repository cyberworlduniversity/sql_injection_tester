#!/usr/bin/env python3
"""Conservative SQL injection indicator scanner for explicitly authorized targets.

The scanner uses non-destructive quote-error and boolean-differential probes.
It does not extract data, enumerate databases, modify records, or use time/OOB probes.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import socket
import sys
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from difflib import SequenceMatcher
from typing import Any
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

import requests
from bs4 import BeautifulSoup
from colorama import Fore, init

init(autoreset=True)

VERSION = "2.2.0"
USER_AGENT = f"CWU-SQLi-Tester/{VERSION} (authorized-security-testing)"
TIMEOUT_SECONDS = 10
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_RESPONSE_CHARS = MAX_RESPONSE_BYTES
MAX_URL_LENGTH = 2048
MAX_FORMS = 20
MAX_FIELDS_PER_FORM = 50
MAX_QUERY_PARAMETERS = 20

# Deliberately excludes destructive, stacked-query, UNION extraction, time-delay,
# out-of-band, and data-enumeration payloads.
ERROR_PROBES = ("'", '"')
BOOLEAN_PROBES = (
    ("' AND '1'='1", "' AND '1'='2"),
    ('" AND "1"="1', '" AND "1"="2'),
)
ERROR_SIGNATURES = (
    "you have an error in your sql syntax",
    "warning: mysql",
    "mysql_fetch",
    "mysql_num_rows",
    "mysqli_sql_exception",
    "unclosed quotation mark",
    "quoted string not properly terminated",
    "sqlstate[",
    "ora-",
    "pg_query",
    "postgresql error",
    "sqlite_error",
    "sqliteexception",
    "odbc sql",
    "microsoft ole db provider for sql server",
    "sql command not properly ended",
)


@dataclass
class Finding:
    location: str
    parameter: str
    probe_type: str
    confidence: str
    evidence: str
    baseline_status: int | None
    tested_status: int | None


@dataclass
class ScanReport:
    target: str
    started_at: str
    finished_at: str
    requests_sent: int
    forms_found: int
    parameters_tested: int
    findings: list[dict[str, Any]]
    errors: list[str]
    scanner_version: str = VERSION
    disclaimer: str = "Indicators only; manually validate findings in an authorized environment."


class Scanner:
    def __init__(
        self,
        delay: float = 0.3,
        timeout: float = TIMEOUT_SECONDS,
        verify_tls: bool = True,
        max_requests: int = 250,
        allow_private_targets: bool = False,
        allow_post: bool = False,
    ):
        if delay < 0 or delay > 10:
            raise ValueError("delay must be between 0 and 10 seconds")
        if timeout < 1 or timeout > 60:
            raise ValueError("timeout must be between 1 and 60 seconds")
        if max_requests < 1 or max_requests > 2000:
            raise ValueError("max_requests must be between 1 and 2000")
        self.delay = delay
        self.timeout = timeout
        self.verify_tls = verify_tls
        self.max_requests = max_requests
        self.allow_private_targets = allow_private_targets
        self.allow_post = allow_post
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": USER_AGENT})
        self.requests_sent = 0
        self.errors: list[str] = []
        self.findings: list[Finding] = []
        self.parameters_tested = 0
        self._origin = ""
        self._request_limit_reported = False

    @staticmethod
    def validate_url(url: str, allow_private: bool = False) -> str:
        if not isinstance(url, str) or not url or len(url) > MAX_URL_LENGTH:
            raise ValueError(f"Target URL must be non-empty and no longer than {MAX_URL_LENGTH} characters")
        if any(ch.isspace() for ch in url):
            raise ValueError("URL must not contain whitespace")
        try:
            parts = urlsplit(url)
            port = parts.port
        except ValueError as exc:
            raise ValueError("Target URL contains an invalid host or port") from exc
        if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            raise ValueError("Target must be a valid http:// or https:// URL")
        if parts.username or parts.password:
            raise ValueError("Credentials embedded in URLs are not supported")
        if port is not None and not 1 <= port <= 65535:
            raise ValueError("Target port is outside the valid range")

        if not allow_private:
            try:
                try:
                    addresses = {ipaddress.ip_address(parts.hostname)}
                except ValueError:
                    resolved = socket.getaddrinfo(
                        parts.hostname,
                        port or (443 if parts.scheme.lower() == "https" else 80),
                        type=socket.SOCK_STREAM,
                    )
                    addresses = {ipaddress.ip_address(item[4][0]) for item in resolved}
            except (OSError, ValueError) as exc:
                raise ValueError("Target hostname could not be resolved to a valid IP address") from exc
            if not addresses:
                raise ValueError("Target hostname did not resolve")
            if any(not address.is_global for address in addresses):
                raise ValueError(
                    "Private, loopback, link-local, and reserved targets are blocked. "
                    "Use --allow-private-targets only for an authorized local lab."
                )
        return url

    @staticmethod
    def _origin_parts(url: str):
        parts = urlsplit(url)
        default_port = 443 if parts.scheme.lower() == "https" else 80
        return parts.scheme.lower(), (parts.hostname or "").lower(), parts.port or default_port

    def _same_origin(self, url: str) -> bool:
        try:
            return self._origin_parts(url) == self._origin_parts(self._origin)
        except ValueError:
            return False

    def _request(self, method: str, url: str, **kwargs):
        if self.requests_sent >= self.max_requests:
            if not self._request_limit_reported:
                self.errors.append("Request limit reached; remaining checks were skipped.")
                self._request_limit_reported = True
            return None
        if not self._same_origin(url):
            self.errors.append("Skipped a cross-origin request.")
            return None
        try:
            self.validate_url(url, allow_private=self.allow_private_targets)
        except ValueError as exc:
            self.errors.append(f"Skipped unsafe target: {exc}")
            return None

        if self.requests_sent and self.delay:
            time.sleep(self.delay)
        response = None
        try:
            self.requests_sent += 1
            response = self.session.request(
                method,
                url,
                timeout=(min(5.0, self.timeout), self.timeout),
                allow_redirects=False,
                verify=self.verify_tls,
                stream=True,
                **kwargs,
            )
            if 300 <= response.status_code < 400:
                self.errors.append(f"{method} {url}: redirect was not followed.")
                response.close()
                return None

            # Bound memory use even when a server returns an unexpectedly large page.
            chunks: list[bytes] = []
            total = 0
            for chunk in response.iter_content(chunk_size=65536):
                if not chunk:
                    continue
                remaining = MAX_RESPONSE_BYTES - total
                chunks.append(chunk[:remaining])
                total += min(len(chunk), remaining)
                if total >= MAX_RESPONSE_BYTES:
                    self.errors.append(f"{method} {url}: response body truncated at 2 MiB.")
                    break
            response._content = b"".join(chunks)
            response._content_consumed = True
            response.close()
            return response
        except requests.RequestException as exc:
            if response is not None:
                response.close()
            self.errors.append(f"{method} {url}: {type(exc).__name__}: {exc}")
            return None

    @staticmethod
    def _signature(text: str) -> str | None:
        lower = text.lower()
        return next((sig for sig in ERROR_SIGNATURES if sig in lower), None)

    @staticmethod
    def _similarity(a: str, b: str) -> float:
        return SequenceMatcher(None, a[:200_000], b[:200_000]).ratio()

    def _record_error_probe(self, location: str, parameter: str,
                            baseline, tested, payload: str):
        if tested is None or baseline is None:
            return
        sig = self._signature(tested.text)
        baseline_sig = self._signature(baseline.text)
        if sig and not baseline_sig:
            self.findings.append(Finding(
                location, parameter, "SQL error response", "medium",
                f"SQL error signature appeared only after a quote probe: {sig}",
                baseline.status_code, tested.status_code
            ))

    def _record_boolean_pair(self, location: str, parameter: str,
                             baseline, true_response, false_response):
        if not all((baseline, true_response, false_response)):
            return
        if any(self._signature(r.text) for r in (baseline, true_response, false_response)):
            return
        true_similarity = self._similarity(baseline.text, true_response.text)
        false_similarity = self._similarity(baseline.text, false_response.text)
        pair_difference = self._similarity(true_response.text, false_response.text)
        status_diff = true_response.status_code != false_response.status_code
        if (true_similarity >= 0.90 and false_similarity <= 0.75
                and pair_difference <= 0.80) or (
                    status_diff and true_similarity >= 0.90 and false_similarity <= 0.75
                ):
            self.findings.append(Finding(
                location, parameter, "Boolean response differential", "medium",
                f"True/false probe responses differ (baseline↔true={true_similarity:.2f}, "
                f"baseline↔false={false_similarity:.2f}, true↔false={pair_difference:.2f})",
                baseline.status_code, false_response.status_code
            ))

    @staticmethod
    def _eligible_input(tag) -> bool:
        kind = (tag.get("type") or "text").lower()
        return bool(tag.get("name")) and kind in {
            "text", "search", "email", "password", "number", "url", "tel"
        } and not tag.has_attr("disabled") and not tag.has_attr("readonly")

    def _scan_query_parameters(self, target: str):
        parts = urlsplit(target)
        pairs = parse_qsl(parts.query, keep_blank_values=True)
        if len(pairs) > MAX_QUERY_PARAMETERS:
            self.errors.append(f"Query parameter limit reached; testing first {MAX_QUERY_PARAMETERS}.")
            pairs = pairs[:MAX_QUERY_PARAMETERS]
        if not pairs:
            return
        print(Fore.BLUE + "[*] Testing URL query parameters")
        for index, (name, value) in enumerate(pairs):
            self.parameters_tested += 1
            baseline = self._request("GET", target)
            if baseline is None:
                continue
            for payload in ERROR_PROBES:
                new_pairs = list(pairs)
                new_pairs[index] = (name, value + payload)
                probe_url = urlunsplit((parts.scheme, parts.netloc, parts.path,
                                        urlencode(new_pairs), parts.fragment))
                tested = self._request("GET", probe_url)
                self._record_error_probe("query", name, baseline, tested, payload)
            for true_payload, false_payload in BOOLEAN_PROBES:
                true_pairs, false_pairs = list(pairs), list(pairs)
                true_pairs[index] = (name, value + true_payload)
                false_pairs[index] = (name, value + false_payload)
                true_url = urlunsplit((parts.scheme, parts.netloc, parts.path,
                                       urlencode(true_pairs), parts.fragment))
                false_url = urlunsplit((parts.scheme, parts.netloc, parts.path,
                                        urlencode(false_pairs), parts.fragment))
                tr = self._request("GET", true_url)
                fr = self._request("GET", false_url)
                self._record_boolean_pair("query", name, baseline, tr, fr)

    def _scan_forms(self, target: str):
        page = self._request("GET", target)
        if page is None:
            return 0
        soup = BeautifulSoup(page.text, "html.parser")
        all_forms = soup.find_all("form")
        if len(all_forms) > MAX_FORMS:
            self.errors.append(f"Form limit reached; scanning first {MAX_FORMS} forms.")
        forms = all_forms[:MAX_FORMS]
        print(Fore.BLUE + f"[*] Found {len(forms)} form(s) within scan limit")
        for form_index, form in enumerate(forms, start=1):
            action = urljoin(page.url, form.get("action") or page.url)
            if not self._same_origin(action):
                self.errors.append(f"Form {form_index}: skipped cross-origin action.")
                continue
            method = (form.get("method") or "get").lower()
            if method not in ("get", "post"):
                self.errors.append(f"Form {form_index}: unsupported method {method}.")
                continue
            if method == "post" and not self.allow_post:
                self.errors.append(f"Form {form_index}: POST skipped; pass --allow-post only for a safe test form.")
                continue

            tags = form.find_all(["input", "textarea", "select"])
            if len(tags) > MAX_FIELDS_PER_FORM:
                self.errors.append(f"Form {form_index}: field limit reached; using first {MAX_FIELDS_PER_FORM}.")
            fields = []
            for tag in tags[:MAX_FIELDS_PER_FORM]:
                if not tag.get("name") or tag.has_attr("disabled"):
                    continue
                if tag.name == "input":
                    kind = (tag.get("type") or "text").lower()
                    if kind in ("submit", "button", "reset", "image", "file", "checkbox", "radio"):
                        if kind in ("checkbox", "radio") and tag.has_attr("checked"):
                            fields.append((tag["name"], tag.get("value", "on")))
                        continue
                    if not self._eligible_input(tag):
                        fields.append((tag["name"], tag.get("value", "")))
                    else:
                        fields.append((tag["name"], tag.get("value", ""), True))
                elif tag.name == "textarea":
                    fields.append((tag["name"], tag.text, True))
                else:
                    selected = tag.find("option", selected=True) or tag.find("option")
                    fields.append((tag["name"], selected.get("value", selected.text) if selected else ""))

            testable = [f for f in fields if len(f) == 3 and f[2] is True]
            for field in testable:
                name, original, _ = field
                self.parameters_tested += 1
                base_data = [(f[0], f[1]) for f in fields]
                baseline = self._request(method.upper(), action,
                                         **({"data": base_data} if method == "post" else {"params": base_data}))
                if baseline is None:
                    continue
                for payload in ERROR_PROBES:
                    probe_data = [(k, v + payload if k == name else v) for k, v in base_data]
                    tested = self._request(method.upper(), action,
                                           **({"data": probe_data} if method == "post" else {"params": probe_data}))
                    self._record_error_probe(f"form:{form_index}", name, baseline, tested, payload)
                for true_payload, false_payload in BOOLEAN_PROBES:
                    true_data = [(k, v + true_payload if k == name else v) for k, v in base_data]
                    false_data = [(k, v + false_payload if k == name else v) for k, v in base_data]
                    tr = self._request(method.upper(), action,
                                       **({"data": true_data} if method == "post" else {"params": true_data}))
                    fr = self._request(method.upper(), action,
                                       **({"data": false_data} if method == "post" else {"params": false_data}))
                    self._record_boolean_pair(f"form:{form_index}", name, baseline, tr, fr)
        return len(forms)

    def scan(self, target: str) -> ScanReport:
        target = self.validate_url(target, allow_private=self.allow_private_targets)
        self._origin = target
        started = datetime.now(timezone.utc).isoformat()
        print(Fore.CYAN + f"[*] SQL Injection Tester {VERSION}")
        print(Fore.CYAN + f"[*] Target: {target}")
        print(Fore.YELLOW + "[!] Authorized, non-destructive checks only")
        self._scan_query_parameters(target)
        forms_found = self._scan_forms(target)
        finished = datetime.now(timezone.utc).isoformat()
        unique = {}
        for finding in self.findings:
            key = (finding.location, finding.parameter, finding.probe_type)
            unique[key] = finding
        self.findings = list(unique.values())
        return ScanReport(
            target, started, finished, self.requests_sent, forms_found,
            self.parameters_tested, [asdict(f) for f in self.findings],
            self.errors
        )


def build_parser():
    parser = argparse.ArgumentParser(
        description="Conservative SQL injection indicator scanner for authorized targets."
    )
    parser.add_argument("url", help="Target URL you own or have written permission to test")
    parser.add_argument("--authorized", action="store_true",
                        help="Confirm you own the target or have explicit written permission")
    parser.add_argument("--allow-private-targets", action="store_true",
                        help="Allow private/loopback targets for an authorized local lab only")
    parser.add_argument("--allow-post", action="store_true",
                        help="Allow POST form testing; use only with a safe, dedicated test form")
    parser.add_argument("--delay", type=float, default=0.3,
                        help="Delay between requests in seconds (0-10; default: 0.3)")
    parser.add_argument("--timeout", type=float, default=10,
                        help="Per-request read timeout in seconds (1-60; default: 10)")
    parser.add_argument("--max-requests", type=int, default=250,
                        help="Maximum HTTP requests per scan (1-2000; default: 250)")
    parser.add_argument("--insecure", action="store_true",
                        help="Disable TLS certificate verification (not recommended)")
    parser.add_argument("--output", help="Write full JSON report to this path")
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.authorized:
        parser.error("Refusing to scan without --authorized confirmation")
    try:
        scanner = Scanner(
            delay=args.delay,
            timeout=args.timeout,
            verify_tls=not args.insecure,
            max_requests=args.max_requests,
            allow_private_targets=args.allow_private_targets,
            allow_post=args.allow_post,
        )
        report = scanner.scan(args.url)
    except (ValueError, requests.RequestException) as exc:
        print(Fore.RED + f"[ERROR] {exc}", file=sys.stderr)
        return 2
    if report.findings:
        print(Fore.RED + f"[!] {len(report.findings)} possible SQL injection indicator(s)")
        for finding in report.findings:
            print(Fore.RED + f"  {finding['location']} / {finding['parameter']}: "
                  f"{finding['probe_type']} ({finding['confidence']})")
    else:
        print(Fore.GREEN + "[+] No SQL injection indicators detected by these checks.")
    if report.errors:
        print(Fore.YELLOW + f"[!] {len(report.errors)} request/scan issue(s); see JSON report.")
    print(f"[*] Requests: {report.requests_sent} | Parameters tested: {report.parameters_tested}")
    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as handle:
                json.dump(asdict(report), handle, indent=2, ensure_ascii=False)
            print(Fore.CYAN + f"[*] Report saved: {args.output}")
        except OSError as exc:
            print(Fore.RED + f"[ERROR] Could not write report: {exc}", file=sys.stderr)
            return 2
    return 1 if report.findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
