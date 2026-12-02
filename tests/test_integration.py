import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from sql_injection_tester import Scanner


class TestHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def _send(self, body, status=200, content_type="text/html; charset=utf-8"):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path == "/form":
            self._send('<form action="/search" method="get"><input name="q" value="hello"></form>')
            return
        if parts.path == "/post-form":
            self._send('<form action="/submit" method="post"><input name="q" value="hello"></form>')
            return
        if parts.path in ("/search", "/submit"):
            value = parse_qs(parts.query).get("q", [""])[0]
            if "SQLERR" in value or "'" in value or '"' in value:
                self._send("SQLSTATE[42000] syntax error", status=500)
            elif "false-condition" in value:
                self._send("No matching records")
            else:
                self._send("Search results")
            return
        self._send("Not found", status=404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8", errors="replace")
        value = parse_qs(body).get("q", [""])[0]
        if "'" in value or '"' in value:
            self._send("SQLSTATE[42000] syntax error", status=500)
        else:
            self._send("Accepted")


class ScannerIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), TestHandler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def scanner(self, **kwargs):
        options = {"delay": 0, "allow_private_targets": True, "max_requests": 80}
        options.update(kwargs)
        return Scanner(**options)

    def test_scans_query_parameters_and_reports_sql_error(self):
        report = self.scanner().scan(self.base + "/search?q=hello")
        self.assertGreater(report.requests_sent, 1)
        self.assertTrue(any(f["probe_type"] == "SQL error response" for f in report.findings))
        self.assertEqual(report.parameters_tested, 1)

    def test_discovers_and_tests_same_origin_get_form(self):
        report = self.scanner().scan(self.base + "/form")
        self.assertEqual(report.forms_found, 1)
        self.assertTrue(any(f["location"] == "form:1" for f in report.findings))

    def test_post_form_is_skipped_without_opt_in(self):
        report = self.scanner().scan(self.base + "/post-form")
        self.assertEqual(report.forms_found, 1)
        self.assertTrue(any("POST skipped" in error for error in report.errors))
        self.assertFalse(any(f["location"] == "form:1" for f in report.findings))

    def test_post_form_can_be_tested_when_explicitly_enabled(self):
        report = self.scanner(allow_post=True).scan(self.base + "/post-form")
        self.assertEqual(report.forms_found, 1)
        self.assertTrue(any(f["location"] == "form:1" for f in report.findings))

    def test_request_limit_stops_additional_probes(self):
        report = self.scanner(max_requests=2).scan(self.base + "/search?q=hello")
        self.assertLessEqual(report.requests_sent, 2)
        self.assertTrue(any("Request limit reached" in error for error in report.errors))


if __name__ == "__main__":
    unittest.main()
