import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from sitr.server import make_handler


class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.server = ThreadingHTTPServer(
            ("127.0.0.1", 0), make_handler(Path(cls.tmp.name) / "vault.db"))
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.tmp.cleanup()

    def call(self, method, path, body=None, csrf=None):
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}", method=method,
            data=json.dumps(body).encode() if body is not None else None,
            headers={"Content-Type": "application/json",
                     **({"X-Sitr-CSRF": csrf} if csrf else {})})
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read())

    def test_health_and_csrf_gate(self):
        status, health = self.call("GET", "/api/health")
        self.assertEqual(status, 200)
        self.assertTrue(health["ok"])
        status, _ = self.call("POST", "/api/analyze", {"text": "a@b.com"})
        self.assertEqual(status, 403)

    def test_sanitize_vault_restore_flow(self):
        _, session = self.call("GET", "/api/session")
        csrf = session["csrf_token"]
        status, result = self.call("POST", "/api/sanitize", {
            "text": "mail a@b.com", "mode": "pseudonymize",
            "passphrase": "test passphrase", "session_name": "api test"}, csrf)
        self.assertEqual(status, 200)
        self.assertEqual(result["sanitized"], "mail [EMAIL_1]")
        self.assertEqual(result["mappings"], {})  # originals stay in vault
        status, restored = self.call("POST", "/api/restore", {
            "text": result["sanitized"], "session_id": result["session_id"],
            "passphrase": "test passphrase"}, csrf)
        self.assertEqual(status, 200)
        self.assertEqual(restored["restored"], "mail a@b.com")
        status, _ = self.call("POST", "/api/restore", {
            "text": result["sanitized"], "session_id": result["session_id"],
            "passphrase": "wrong"}, csrf)
        self.assertEqual(status, 400)


if __name__ == "__main__":
    unittest.main()
