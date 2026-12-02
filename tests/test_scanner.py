import unittest
from unittest.mock import Mock

from sql_injection_tester import Scanner


class ScannerUnitTests(unittest.TestCase):
    def test_validate_http_url(self):
        self.assertEqual(Scanner.validate_url("https://example.test/a"), "https://example.test/a")

    def test_rejects_invalid_scheme(self):
        with self.assertRaises(ValueError):
            Scanner.validate_url("file:///etc/passwd")

    def test_rejects_embedded_credentials(self):
        with self.assertRaises(ValueError):
            Scanner.validate_url("https://user:pass@example.test/")

    def test_detects_known_sql_error_signature(self):
        self.assertEqual(Scanner._signature("SQLSTATE[42000]: syntax error"), "sqlstate[")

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

    def test_delay_validation(self):
        with self.assertRaises(ValueError):
            Scanner(delay=-1)
        with self.assertRaises(ValueError):
            Scanner(delay=11)

    def test_boolean_probe_pair_is_non_destructive(self):
        from sql_injection_tester import BOOLEAN_PROBES, ERROR_PROBES
        all_probes = list(ERROR_PROBES) + [p for pair in BOOLEAN_PROBES for p in pair]
        joined = " ".join(all_probes).lower()
        self.assertNotIn("sleep(", joined)
        self.assertNotIn("waitfor", joined)
        self.assertNotIn("union select", joined)
        self.assertNotIn("delete ", joined)
        self.assertNotIn("update ", joined)


if __name__ == "__main__":
    unittest.main()
