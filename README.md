# CWU SQL Injection Tester

A Python command-line tool for conservative SQL injection **indicator detection** on web applications you own or are explicitly authorized to assess.

> **Authorization required.** Only scan systems you own or have explicit written permission to test. The scanner requires `--authorized`. You are responsible for obtaining permission and complying with applicable laws and testing rules.

## What it checks

- URL query parameters and same-origin HTML forms.
- SQL error responses that appear only after a quote probe.
- Boolean response differences using paired true/false conditions.
- Request counts, response sizes, form counts, field counts, timeouts, and connection errors.
- JSON reports with timestamps, request counts, findings, and scan errors.

The scanner uses conservative, non-destructive probes. It does **not** perform UNION-based extraction, database enumeration, stacked queries, writes/deletes, time-delay tests, or out-of-band callbacks. A finding is an indicator requiring manual validation, not proof of exploitability. A clean result does not prove an application is secure.

## Safety controls

- Publicly routable targets only by default. Private, loopback, link-local, and reserved IP targets are blocked after hostname resolution.
- Redirects are never followed.
- Cross-origin form actions are skipped.
- POST forms are skipped unless `--allow-post` is explicitly supplied.
- Response bodies are capped at 2 MiB; forms, fields, and query parameters are capped.
- Request count, delay, and timeout values are bounded.
- TLS certificate verification is enabled by default.

The private-target check is a practical safeguard, not a substitute for network isolation or a complete defense against DNS rebinding. Use a dedicated lab and firewall rules for local testing.

## Requirements

- Python 3.10+
- Network access to the authorized target
- Dependencies in `requirements.txt`

## Install

```bash
git clone https://github.com/cyberworlduniversity/sql_injection_tester.git
cd sql_injection_tester
python -m venv .venv
# Linux/macOS
source .venv/bin/activate
# Windows PowerShell
.venv\\Scripts\\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

## Usage

Show available options:

```bash
python sql_injection_tester.py --help
```

Scan a public test endpoint that you are authorized to assess:

```bash
python sql_injection_tester.py "https://your-authorized-test-host.example/search?q=test" --authorized --output report.json
```

For an intentionally vulnerable local lab such as DVWA, explicitly allow private targets:

```bash
python sql_injection_tester.py "http://127.0.0.1/dvwa/" --authorized --allow-private-targets
```

POST form testing is disabled by default because form submissions can change application state. Enable it only for a dedicated, harmless test form:

```bash
python sql_injection_tester.py "https://your-authorized-test-host.example/search" --authorized --allow-post
```

Tune request intensity and save a report:

```bash
python sql_injection_tester.py "https://your-authorized-test-host.example/search?q=test" \
  --authorized --delay 0.5 --timeout 10 --max-requests 150 --output report.json
```

## Options

| Option | Purpose | Default |
|---|---|---|
| `--authorized` | Confirm ownership or written permission; required | Off |
| `--allow-private-targets` | Allow private/loopback targets for an authorized local lab | Off |
| `--allow-post` | Test POST forms; only use with a safe test form | Off |
| `--delay` | Delay between requests (0–10 seconds) | 0.3 |
| `--timeout` | Per-request timeout (1–60 seconds) | 10 |
| `--max-requests` | Upper request limit (1–2000) | 250 |
| `--insecure` | Disable TLS certificate validation; avoid unless necessary | Off |
| `--output` | Save a JSON report | None |

Exit codes: `0` no indicators found, `1` one or more indicators found, `2` invalid input or scan setup error.

## Validation

```bash
python -m compileall -q .
python -m unittest discover -s tests -v
```

GitHub Actions runs compilation and unit tests on pushes and pull requests.

## Limitations

- This is not a replacement for a professional DAST tool or manual security review.
- JavaScript-generated forms, complex multi-step authentication, CSRF workflows, JSON APIs, GraphQL, and application-specific request signing may not be covered.
- Boolean-differential detection uses response-similarity heuristics and can miss vulnerabilities or report false positives.
- POST forms require explicit opt-in; only use that option with a safe, dedicated test endpoint.
- DNS-based target checks cannot replace network-level egress controls and are not a complete defense against DNS rebinding.
- The scanner does not attempt authentication bypass, data extraction, or destructive verification.

## Responsible use

Use a dedicated test environment and test account, keep request limits low, avoid sensitive data, and stop if the application becomes unstable. Follow the target owner's rules of engagement and responsible-disclosure process.

## Author

Cyber World University — [GitHub organization](https://github.com/cyberworlduniversity)
