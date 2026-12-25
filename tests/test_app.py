import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from shopsleuth import db, investigate
from shopsleuth.fetch import UnsafeURL, normalise, pinned_ip, public_ip
from shopsleuth.web import create_app


class URLTests(unittest.TestCase):
    def test_public_url(self):
        self.assertEqual(normalise("https://Example.co.nz./item#section"), "https://example.co.nz/item")

    def test_protected_destinations(self):
        for url in (
            "file:///tmp/secret", "http://127.1/", "http://[::1]/",
            "http://shop.example:8080/", "https://alice@shop.example/", "https://a.internal.example/",
        ):
            with self.subTest(url=url), self.assertRaises(UnsafeURL):
                normalise(url, ("internal.example",))
        for address in ("127.0.0.1", "192.168.0.1", "::ffff:8.8.8.8", "169.254.169.254", "224.0.0.1"):
            self.assertFalse(public_ip(address))

    @patch("shopsleuth.fetch.socket.getaddrinfo")
    def test_mixed_dns_fails_closed(self, resolve):
        resolve.return_value = [(0, 0, 0, "", ("8.8.8.8", 443)), (0, 0, 0, "", ("10.0.0.9", 443))]
        with self.assertRaises(UnsafeURL):
            pinned_ip("shop.example", 443)


class WebTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = str(Path(temporary.name) / "test.db")
        self.app = create_app({
            "TESTING": True, "DATABASE": self.path, "APP_URL": "https://shop.example",
            "OIDC_ISSUER": "https://auth.example/application/o/shop/", "OIDC_CLIENT_ID": "test",
            "OIDC_CLIENT_SECRET": "test", "SECRET_KEY": "s" * 40, "ALLOWED_GROUPS": ("users",),
        })
        self.client = self.app.test_client()

    def sign_in(self, owner):
        sid = "x" * 43
        with db.connection(self.path) as connection:
            connection.execute(
                "INSERT OR REPLACE INTO sessions VALUES (?, ?, ?)",
                (sid, json.dumps({"owner": owner, "csrf": "test-token"}), int(time.time()) + 100),
            )
        self.client.set_cookie("__Host-shopsleuth", sid, secure=True)

    def test_anonymous_requests_are_denied(self):
        self.assertEqual(self.client.get("/health").status_code, 200)
        self.assertIn(b"Sign in with Authentik", self.client.get("/").data)
        self.assertEqual(self.client.post("/api/jobs").status_code, 401)
        self.assertEqual(self.client.get("/oauth/callback").status_code, 400)

    def test_queue_ownership_and_logout(self):
        self.sign_in("first")
        self.assertEqual(self.client.post("/api/jobs").status_code, 403)
        created = self.client.post(
            "/api/jobs", json={"url": "https://retailer.example/product"},
            headers={"X-CSRF-Token": "test-token"},
        )
        self.assertEqual(created.status_code, 202)
        job_id = created.json["id"]
        self.assertEqual(db.claim(self.path)["id"], job_id)
        db.finish(self.path, job_id, {"recommendation": "Insufficient information"})
        self.assertEqual(self.client.get("/api/jobs/" + job_id).json["status"], "done")
        self.sign_in("second")
        self.assertEqual(self.client.get("/api/jobs/" + job_id).status_code, 404)
        self.assertEqual(self.client.post("/logout", headers={"X-CSRF-Token": "test-token"}).status_code, 204)
        self.assertEqual(self.client.get("/api/jobs/" + job_id).status_code, 401)

    def test_unconfigured_environment_fails_closed(self):
        with self.assertRaises(RuntimeError):
            create_app({"OIDC_CLIENT_SECRET": ""})


class AssessmentTests(unittest.TestCase):
    @patch("shopsleuth.investigate.fetch")
    def test_storefront_claims_do_not_imply_trust(self, fetch):
        fetch.return_value = ("https://merchant.example/", b"<title>Shop</title>")
        with patch.dict("os.environ", {"BRAVE_SEARCH_API_KEY": ""}):
            report = investigate.investigate("https://merchant.example/", ())
        self.assertEqual(report["recommendation"], "Insufficient information")
        self.assertEqual(report["evidence"][0]["id"], "E1")

    @patch("shopsleuth.investigate.fetch", side_effect=ValueError())
    def test_unreachable_site_yields_limited_report(self, fetch):
        with patch.dict("os.environ", {"BRAVE_SEARCH_API_KEY": ""}):
            report = investigate.investigate("https://merchant.example/", ())
        self.assertIn("Retailer website could not be checked.", report["limitations"])
        self.assertEqual(report["evidence"], [])
