import unittest
from unittest.mock import Mock, patch

from sql_injection_tester import (
    BOOLEAN_PROBES,
    ERROR_PROBES,
    MAX_FORMS,
    MAX_QUERY_PARAMETERS,
    Scanner,
)


PUBLIC_DNS = [(None, None, None, None, ("93.184.216.34", 0))]
PRIVATE_DNS = [(None, None, None, None, ("10.0.0.5", 0))]


class ScannerUnitTests(unittest.TestCase):
    @patch("sql_injection_tester.socket.getaddrinfo", return_value=PUBLIC_DNS)
    def test_validate_http_url(self, _dns):
        self.assertEqual(
            Scanner.validate_url("https://example.test/a"),
            "https://example.test/a",
        )

    def test_rejects_invalid_scheme(self):
        with self.assertRaises(ValueError):
            Scanner.validate_url("file:///etc/passwd")

    def test_rejects_embedded_credentials(self):
        with self.assertRaises(ValueError):
            Scanner.validate_url("https://user:pass@example.test/")

    def test_rejects_private_ip_by_default(self):
        with self.assertRaisesRegex(ValueError, "Private"):
            Scanner.validate_url("http://127.0.0.1/")

    @patch("sql_injection_tester.socket.getaddrinfo", return_value=PRIVATE_DNS)
    def test_rejects_hostname_resolving_to_private_address(self, _dns):
        with self.assertRaisesRegex(ValueError, "Private"):
            Scanner.validate_url("https://public-looking.example/")

    def test_allows_private_target_only_with_explicit_opt_in(self):
        self.assertEqual(
            Scanner.validate_url("http://127.0.0.1/", allow_private=True),
            "http://127.0.0.1/",
        )

    def test_rejects_oversized_url_and_bad_port(self):
        with self.assertRaises(ValueError):
            Scanner.validate_url("https://example.test/" + "a" * 2100)
        with self.assertRaises(ValueError):
            Scanner.validate_url("https://example.test:bad/")

    def test_same_origin_uses_effective_ports(self):
        scanner = Scanner(delay=0, allow_private_targets=True)
        scanner._origin = "https://example.test/"
        self.assertTrue(scanner._same_origin("https://example.test:443/a"))
        self.assertFalse(scanner._same_origin("http://example.test/a"))
        self.assertFalse(scanner._same_origin("https://other.example/a"))
        self.assertFalse(scanner._same_origin("https://example.test:8443/a"))

    def test_detects_known_sql_error_signature(self):
        self.assertEqual(
            Scanner._signature("SQLSTATE[42000]: syntax error"),
            "sqlstate[",
        )

    def test_ignores_generic_error_text(self):
        self.assertIsNone(Scanner._signature("Internal server error"))

    def test_error_only_reported_when_new(self):
        scanner = Scanner(delay=0)
        baseline, tested = Mock(), Mock()
        baseline.text = "normal page"
        baseline.status_code = 200
        tested.text = "SQLSTATE[42000] syntax error"
        tested.status_code = 500
        scanner._record_error_probe("query", "q", baseline, tested, "'")
        self.assertEqual(len(scanner.findings), 1)

    def test_existing_error_is_not_misreported(self):
        scanner = Scanner(delay=0)
        baseline, tested = Mock(), Mock()
        baseline.text = "SQLSTATE[42000] syntax error"
        baseline.status_code = 500
        tested.text = "SQLSTATE[42000] syntax error"
        tested.status_code = 500
        scanner._record_error_probe("query", "q", baseline, tested, "'")
        self.assertEqual(scanner.findings, [])

    def test_delay_timeout_and_request_limits_are_bounded(self):
        for kwargs in (
            {"delay": -1}, {"delay": 11}, {"timeout": 0},
            {"timeout": 61}, {"max_requests": 0}, {"max_requests": 2001},
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                Scanner(**kwargs)

    def test_redirects_are_not_followed(self):
        scanner = Scanner(delay=0, allow_private_targets=True)
        scanner._origin = "http://127.0.0.1/"
        response = Mock()
        response.status_code = 302
        response.is_redirect = True
        scanner.session.request = Mock(return_value=response)

        result = scanner._request("GET", "http://127.0.0.1/")

        self.assertIsNone(result)
        self.assertFalse(scanner.session.request.call_args.kwargs["allow_redirects"])
        response.close.assert_called_once()

    def test_response_body_is_bounded(self):
        scanner = Scanner(delay=0, allow_private_targets=True)
        scanner._origin = "http://127.0.0.1/"
        response = Mock()
        response.status_code = 200
        response.iter_content.return_value = [b"a" * (2 * 1024 * 1024), b"extra"]
        response.encoding = "utf-8"
        scanner.session.request = Mock(return_value=response)

        result = scanner._request("GET", "http://127.0.0.1/")

        self.assertIsNotNone(result)
        self.assertEqual(len(result.text), 2 * 1024 * 1024)
        self.assertTrue(any("truncated" in item for item in scanner.errors))
        response.close.assert_called_once()

    def test_cross_origin_request_is_never_sent(self):
        scanner = Scanner(delay=0, allow_private_targets=True)
        scanner._origin = "http://127.0.0.1/"
        scanner.session.request = Mock()
        self.assertIsNone(scanner._request("GET", "http://127.0.0.2/"))
        scanner.session.request.assert_not_called()

    def test_post_forms_are_disabled_by_default(self):
        scanner = Scanner(delay=0)
        self.assertFalse(scanner.allow_post)

    def test_probes_are_non_destructive(self):
        all_probes = list(ERROR_PROBES) + [p for pair in BOOLEAN_PROBES for p in pair]
        joined = " ".join(all_probes).lower()
        for forbidden in ("sleep(", "waitfor", "union select", "delete ", "update "):
            self.assertNotIn(forbidden, joined)

    def test_scan_scope_limits_are_positive(self):
        self.assertEqual(MAX_FORMS, 20)
        self.assertEqual(MAX_QUERY_PARAMETERS, 20)


if __name__ == "__main__":
    unittest.main()
