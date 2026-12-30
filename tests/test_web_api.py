"""
tests/test_web_api.py
Integration tests for the web server API endpoints in app.py.
Uses Python's built-in urllib and runs the server on an ephemeral localhost port.
"""

import base64
import json
import threading
import unittest
from http.server import ThreadingHTTPServer
from urllib import error, request

from app import EncryptionWebHandler


class TestWebAPI(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), EncryptionWebHandler)
        cls.port = cls.server.server_address[1]
        cls.base_url = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def _get(self, path: str):
        with request.urlopen(f"{self.base_url}{path}") as resp:
            return resp.status, resp.read().decode("utf-8")

    def _post_json(self, path: str, payload: dict):
        data = json.dumps(payload).encode("utf-8")
        req = request.Request(
            f"{self.base_url}{path}",
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with request.urlopen(req) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    def test_serves_static_frontend(self) -> None:
        status, html = self._get("/")
        self.assertEqual(status, 200)
        self.assertIn("VaultCrypt", html)

        css_status, css = self._get("/styles.css")
        self.assertEqual(css_status, 200)
        self.assertIn("--accent", css)

        js_status, js = self._get("/app.js")
        self.assertEqual(js_status, 200)
        self.assertIn("/api/encrypt", js)

    def test_health_and_demo_endpoints(self) -> None:
        status, health_text = self._get("/api/health")
        self.assertEqual(status, 200)
        health = json.loads(health_text)
        self.assertTrue(health["ok"])

        demo_status, demo = self._post_json("/api/demo", {})
        self.assertEqual(demo_status, 200)
        self.assertTrue(demo["ok"])
        self.assertTrue(demo["match"])
        self.assertEqual(demo["original_hash"], demo["decrypted_hash"])

    def test_encrypt_decrypt_verify_and_wrong_key(self) -> None:
        # Generate two keys
        s1, key1 = self._post_json("/api/generate-key", {})
        s2, key2 = self._post_json("/api/generate-key", {})
        self.assertEqual(s1, 200)
        self.assertEqual(s2, 200)

        original_bytes = b"Web API round-trip test payload 12345!"
        orig_b64 = base64.b64encode(original_bytes).decode("ascii")

        # Encrypt with key 1
        enc_status, enc = self._post_json(
            "/api/encrypt",
            {
                "file_name": "note.txt",
                "file_b64": orig_b64,
                "key_text": key1["key_text"],
            },
        )
        self.assertEqual(enc_status, 200)
        self.assertTrue(enc["ok"])
        self.assertEqual(enc["encrypted_name"], "note.txt.enc")

        # Wrong key must fail cleanly with 400 INVALID_TOKEN
        bad_status, bad = self._post_json(
            "/api/decrypt",
            {
                "file_name": enc["encrypted_name"],
                "file_b64": enc["encrypted_b64"],
                "key_text": key2["key_text"],
            },
        )
        self.assertEqual(bad_status, 400)
        self.assertFalse(bad["ok"])
        self.assertEqual(bad.get("code"), "INVALID_TOKEN")

        # Decrypt with correct key 1
        dec_status, dec = self._post_json(
            "/api/decrypt",
            {
                "file_name": enc["encrypted_name"],
                "file_b64": enc["encrypted_b64"],
                "key_text": key1["key_text"],
            },
        )
        self.assertEqual(dec_status, 200)
        restored_bytes = base64.b64decode(dec["decrypted_b64"].encode("ascii"))
        self.assertEqual(restored_bytes, original_bytes)

        # Verify original vs decrypted
        ver_status, ver = self._post_json(
            "/api/verify",
            {
                "first_name": "note.txt",
                "first_b64": orig_b64,
                "second_name": dec["decrypted_name"],
                "second_b64": dec["decrypted_b64"],
            },
        )
        self.assertEqual(ver_status, 200)
        self.assertTrue(ver["match"])


if __name__ == "__main__":
    unittest.main()
