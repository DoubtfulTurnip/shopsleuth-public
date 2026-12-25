import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock
from cryptography.fernet import Fernet

from shopsleuth import db
from shopsleuth.web import create_app


class FeedbackTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = str(Path(folder.name) / "test.db")
        self.notify = Mock()
        self.app = create_app({"TESTING": True, "DATABASE": self.path, "APP_URL": "https://shop.example",
                               "OIDC_ISSUER": "https://id.example/application/o/shop/",
                               "OIDC_CLIENT_ID": "test-client", "OIDC_CLIENT_SECRET": "fixture-only",
                               "SECRET_KEY": "x" * 40, "OIDC_ADMIN_GROUPS": ("admins",),
                               "ALLOWED_GROUPS": ("shoppers",), "SHOPSLEUTH_SETTINGS_KEY": Fernet.generate_key().decode(),
                               "FEEDBACK_NOTIFY": self.notify})

    def client(self, subject="a", admin=False):
        client = self.app.test_client()
        sid = subject * 43
        data = {"owner": "owner-" + subject, "csrf": "test-csrf"}
        if admin:
            data.update(admin_group="admins", admin_until=int(time.time()) + 300)
        with db.connection(self.path) as con:
            con.execute("INSERT OR REPLACE INTO sessions VALUES (?, ?, ?)", (sid, json.dumps(data), int(time.time()) + 300))
        client.set_cookie("__Host-shopsleuth", sid, secure=True)
        return client

    def post(self, client, summary="Useful feature", kind="feature", description="Please add a compact view."):
        return client.post("/api/feedback", headers={"X-CSRF-Token": "test-csrf", "X-Confirm-Destructive": "yes"},
                           json={"kind": kind, "summary": summary, "description": description})

    def test_submission_visibility_and_notification(self):
        anonymous = self.app.test_client()
        self.assertEqual(anonymous.get("/feedback").status_code, 401)
        self.assertEqual(self.post(anonymous).status_code, 401)
        owner = self.client()
        other = self.client("b")
        admin = self.client("c", True)
        self.assertEqual(owner.get("/admin/reports").status_code, 403)
        self.assertEqual(self.post(owner).status_code, 201)
        self.notify.assert_called_once_with("feedback_received")
        self.assertIn(b"Useful feature", owner.get("/feedback").data)
        self.assertNotIn(b"Useful feature", other.get("/feedback").data)
        self.assertIn(b"Useful feature", admin.get("/admin/reports").data)
        self.assertNotIn(b"owner-a", admin.get("/admin/reports").data)
        self.assertNotIn(b"Useful feature", admin.get("/admin/reports?filter=bug").data)
        self.assertIn(b"Useful feature", admin.get("/admin/reports?filter=feature").data)

    def test_admin_only_revision_and_resolution(self):
        client, admin = self.client(), self.client("b", True)
        identifier = self.post(client).json["id"]
        path = "/api/admin/reports/" + identifier
        body = {"status": "resolved", "resolution": "Fixed in next release.", "revision": 0}
        headers = {"X-CSRF-Token": "test-csrf", "X-Confirm-Destructive": "yes"}
        self.assertEqual(client.post(path, json=body, headers=headers).status_code, 403)
        self.assertEqual(admin.post(path, json=body).status_code, 403)
        self.assertEqual(admin.post(path, json=body, headers=headers).status_code, 200)
        self.assertIn(b"Fixed in next release.", client.get("/feedback").data)
        self.assertEqual(admin.post(path, json=body, headers=headers).status_code, 409)
        self.assertNotIn(b"Useful feature", admin.get("/admin/reports?filter=open").data)
        self.assertIn(b"Useful feature", admin.get("/admin/reports?filter=resolved").data)

    def test_validation_csrf_escape_and_limits(self):
        client = self.client()
        self.assertEqual(client.post("/api/feedback", json={}).status_code, 403)
        self.assertEqual(self.post(client, description="https://example.org/private?q=secret").status_code, 400)
        self.assertEqual(self.post(client, description="password: fixture").status_code, 400)
        self.assertEqual(self.post(client, description="a" * 2001).status_code, 400)
        self.assertEqual(self.post(client, kind="other").status_code, 400)
        self.assertEqual(self.post(client, summary="<script>alert(1)</script>").status_code, 201)
        html = client.get("/feedback").data
        self.assertNotIn(b"<script>alert(1)</script>", html)
        self.assertIn(b"&lt;script&gt;", html)
        for i in range(4):
            self.assertEqual(self.post(client, summary=f"Feedback {i}").status_code, 201)
        self.assertEqual(self.post(client).status_code, 429)
        self.assertEqual(self.notify.call_count, 5)