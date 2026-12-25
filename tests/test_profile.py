import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.fernet import Fernet
from shopsleuth import db, profile
from shopsleuth.settings import worker_settings
from shopsleuth.web import create_app


class ProfileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = str(Path(self.tmp.name) / "db")
        self.key = Fernet.generate_key().decode()
        self.secret = "s" * 40
        self.app = create_app(dict(TESTING=True, DATABASE=self.path, APP_URL="https://shop.example",
                                   OIDC_ISSUER="https://auth.example/application/o/shop/", OIDC_CLIENT_ID="fixture",
                                   OIDC_CLIENT_SECRET="fixture", SECRET_KEY=self.secret, ALLOWED_GROUPS=("users",),
                                   OIDC_ADMIN_GROUPS=("admins",), SHOPSLEUTH_SETTINGS_KEY=self.key))

    def user(self, owner):
        client = self.app.test_client()
        sid = owner[0] * 43
        with db.connection(self.path) as conn:
            conn.execute("INSERT INTO sessions VALUES (?, ?, ?)", (sid, json.dumps(
                {"owner": owner, "csrf": "fixture-csrf"}), int(time.time()) + 300))
        client.set_cookie("__Host-shopsleuth", sid, secure=True)
        return client

    def test_owner_profile_overrides_and_csrf(self):
        alice, bob = self.user("alice"), self.user("bob")
        credential = "fixture-personal-credential"
        with patch.dict(os.environ, {"SHOPSLEUTH_BRAVE_ENABLED": "1", "BRAVE_SEARCH_API_KEY": "fixture-global-credential"}):
            self.assertEqual(self.app.test_client().get("/profile").status_code, 401)
            self.assertEqual(alice.get("/profile").status_code, 200)
            self.assertIn(b"Profile", alice.get("/").data)
            body = {"revision": 0, "keys": {"brave": credential}}
            self.assertEqual(alice.post("/api/profile", json=body).status_code, 403)
            headers = {"X-CSRF-Token": "fixture-csrf", "X-Confirm-Destructive": "yes"}
            response = alice.post("/api/profile", json=body, headers=headers)
            self.assertEqual(response.status_code, 200)
            self.assertNotIn(credential.encode(), response.data)
            self.assertTrue(response.json["providers"]["brave"]["personal"])
            self.assertFalse(bob.get("/api/profile").json["providers"]["brave"]["personal"])
            self.assertEqual(worker_settings(self.path, self.key, "alice")[1]["BRAVE_SEARCH_API_KEY"], credential)
            self.assertEqual(worker_settings(self.path, self.key, "bob")[1]["BRAVE_SEARCH_API_KEY"], "fixture-global-credential")
            self.assertTrue(worker_settings(self.path, self.key, "alice")[1]["personal_profile"])
            self.assertNotIn("personal_profile", worker_settings(self.path, self.key, "bob")[1])
            with db.connection(self.path) as conn:
                payload = conn.execute("SELECT payload FROM user_profiles").fetchone()[0]
                self.assertNotIn(credential.encode(), payload)
                self.assertIn(credential.encode(), Fernet(self.key).decrypt(payload))
            self.assertEqual(alice.post("/api/profile", json=body, headers=headers).status_code, 409)
            self.assertEqual(alice.post("/api/profile", json={"revision": 1, "keys": {"brave": None}},
                                        headers=headers).status_code, 200)
            self.assertEqual(worker_settings(self.path, self.key, "alice")[1]["BRAVE_SEARCH_API_KEY"], "fixture-global-credential")

    def test_disabled_provider_and_invalid_edits(self):
        alice = self.user("alice")
        headers = {"X-CSRF-Token": "fixture-csrf", "X-Confirm-Destructive": "yes"}
        for keys in ({"endpoint": "fixture-credential"}, {"brave": "short"}, {"brave": {"enabled": True}}):
            self.assertEqual(alice.post("/api/profile", json={"revision": 0, "keys": keys}, headers=headers).status_code, 400)
        self.assertEqual(alice.post("/api/profile", json={"revision": 0, "keys": {"brave": "fixture-credential"}},
                                    headers=headers).status_code, 200)
        with patch.dict(os.environ, {"SHOPSLEUTH_BRAVE_ENABLED": "0"}):
            self.assertNotIn("BRAVE_SEARCH_API_KEY", worker_settings(self.path, self.key, "alice")[1])

    def test_queue_uses_owner_and_updated_profile_invalidates_recent_result(self):
        job = db.enqueue(self.path, "alice", "https://example.com/")
        self.assertEqual(db.claim(self.path)["owner"], "alice")
        db.finish(self.path, job, {"evidence": []})
        self.assertEqual(db.enqueue(self.path, "alice", "https://example.com/"), job)
        profile.save_profile(self.path, self.key, "alice", self.secret, {"revision": 0, "keys": {"brave": "fixture-credential"}})
        self.assertNotEqual(db.enqueue(self.path, "alice", "https://example.com/"), job)

    def test_redact_upstream_credential_echo(self):
        from shopsleuth.worker import redact_credentials
        values = {"BRAVE_SEARCH_API_KEY": "fixture-secret1", "fetch_tools": {
            "firecrawl": {"secret": "fixture-secret2"}}}
        report = {"evidence": [{"text": "fixture-secret1 and fixture-secret2"}]}
        result = redact_credentials(report, values)
        self.assertEqual(result["evidence"][0]["text"], "[redacted] and [redacted]")


    def test_upstream_credential_echo_is_removed_before_ai_synthesis(self):
        from shopsleuth import investigate
        settings = {
            "BRAVE_SEARCH_API_KEY": "fixture-search-credential",
            "fetch_tools": {"firecrawl": {"secret": "fixture-render-credential"}},
        }
        evidence = [{"source": "Retailer website", "url": "https://example.com/",
                     "facts": ["fixture-search-credential and fixture-render-credential"]}]
        with patch.object(investigate, "site", return_value=evidence), \
             patch.object(investigate, "search", return_value=[]), \
             patch.object(investigate, "synthesis", return_value=None) as synthesis:
            result = investigate.investigate("https://example.com/", (), settings=settings)
        outbound = synthesis.call_args.args[0]
        self.assertEqual(outbound[0]["facts"], ["[redacted] and [redacted]"])
        self.assertEqual(result["evidence"][0]["facts"], ["[redacted] and [redacted]"])


    def test_environment_only_provider_echo_removed_before_synthesis(self):
        from shopsleuth import investigate
        evidence = [{"source": "Retailer website", "url": "https://example.com/",
                     "facts": ["fixture-environment-secret"]}]
        with patch.dict("os.environ", {"BRAVE_SEARCH_API_KEY": "fixture-environment-secret"}, clear=True), \
             patch.object(investigate, "site", return_value=evidence), \
             patch.object(investigate, "search", return_value=[]), \
             patch.object(investigate, "synthesis", return_value=None) as synthesis:
            result = investigate.investigate("https://example.com/", (), settings=None)
        self.assertEqual(synthesis.call_args.args[0][0]["facts"], ["[redacted]"])
        self.assertEqual(result["evidence"][0]["facts"], ["[redacted]"])
