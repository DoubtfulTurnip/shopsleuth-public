import json
import tempfile
import time
import unittest
from pathlib import Path
from urllib.parse import urlencode
from unittest.mock import patch

from cryptography.fernet import Fernet
from flask import redirect

from shopsleuth import db
from shopsleuth.web import create_app

ISSUER = "https://id.example/application/o/shop/"
SECRET = "synthetic-fixture-secret"
MOCK_TOKEN = "authlib.integrations.flask_client.apps.FlaskOAuth2App.authorize_access_token"
MOCK_AUTH = "authlib.integrations.flask_client.apps.FlaskOAuth2App.authorize_redirect"
BASE = "/api/admin/identity"


class IdentityTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.path = str(Path(work.name) / "test.db")
        self.config = {"TESTING": True, "DATABASE": self.path,
                       "APP_URL": "https://shop.example", "OIDC_ISSUER": ISSUER,
                       "OIDC_CLIENT_ID": None, "OIDC_CLIENT_SECRET": None,
                       "OIDC_RECOVERY_CLIENT_ID": "original-client", "OIDC_RECOVERY_CLIENT_SECRET": "deployment-fixture-secret",
                       "OIDC_ALLOW_WEB_CLIENT": True,
                       "SECRET_KEY": "x"*40, "ALLOWED_GROUPS": None, "OIDC_ALLOWED_MEMBER_GROUPS": ("shoppers", "family"),
                       "OIDC_ADMIN_GROUPS": ("admins",), "SHOPSLEUTH_SETTINGS_KEY": Fernet.generate_key().decode()}
        self.app = create_app(self.config)
        self.client = self.app.test_client()

    def claim(self, subject, groups, **extra):
        return {"userinfo": {"iss": ISSUER, "sub": subject, "groups": groups, **extra}}

    def login(self, client, subject, groups, **extra):
        client.delete_cookie("__Host-shopsleuth")
        with patch(MOCK_AUTH, return_value=redirect(ISSUER + "authorize")):
            self.assertEqual(client.get("/login").status_code, 302)
        with patch(MOCK_TOKEN, return_value=self.claim(subject, groups, **extra)):
            response = client.get("/oauth/callback")
        if response.status_code != 302:
            return response.status_code, {}
        sid = client.get_cookie("__Host-shopsleuth").value
        with db.connection(self.path) as con:
            data = json.loads(con.execute("SELECT data FROM sessions WHERE id=?", (sid,)).fetchone()[0])
        return response.status_code, {"X-CSRF-Token": data["csrf"], "X-Confirm-Destructive": "yes"}

    def admin(self):
        status, self.headers = self.login(self.client, "s-admin", ["shoppers", "admins"], preferred_username="owner")
        self.assertEqual(status, 302)

    def update(self, action, revision, **kwargs):
        return self.client.post(BASE, json={"action": action, "revision": revision, **kwargs}, headers=self.headers)

    def test_directory_roles_are_last_seen_and_email_and_subject_are_not_exposed(self):
        visitor = self.app.test_client()
        self.assertEqual(visitor.get(BASE+"/users").status_code, 401)
        self.assertEqual(self.login(visitor, "private-user-id", ["family"], preferred_username="shopper",
                                    email="private@example.org")[0], 302)
        self.assertEqual(visitor.get(BASE+"/users").status_code, 403)
        self.admin()
        self.assertEqual(self.client.get("/admin/identity").status_code, 200)
        result = self.client.get(BASE+"/users")
        entries = {row["label"]: row for row in result.json["users"]}
        self.assertEqual(entries["owner"]["role"], "admin")
        self.assertEqual(entries["shopper"]["role"], "member")
        self.assertTrue(entries["shopper"]["last_seen"])
        self.assertNotIn(b"private-user-id", result.data)
        self.assertNotIn(b"private@example.org", result.data)
        self.assertEqual(self.login(visitor, "never-granted", ["other"], name="denied")[0], 403)
        self.assertNotIn(b"denied", self.client.get(BASE+"/users").data)

    def test_group_narrowing_is_bounded_and_does_not_lock_out_admin(self):
        self.admin()
        self.assertEqual(self.update("groups", 0, groups=["something-new"]).status_code, 400)
        self.assertEqual(self.update("groups", 0, groups=["family"]).status_code, 200)
        self.assertEqual(self.login(self.app.test_client(), "s-2", ["shoppers"])[0], 403)
        self.assertEqual(self.login(self.app.test_client(), "s-3", ["family"])[0], 302)
        self.assertEqual(self.login(self.app.test_client(), "s-4", ["shoppers", "admins"])[0], 302)
        self.assertEqual(self.update("groups", 0, groups=None).status_code, 409)
        self.assertEqual(self.update("groups", 1, groups=None).status_code, 200)

    def test_secret_is_write_only_and_activation_requires_same_admin_proof(self):
        self.admin()
        payload = {"action": "stage", "revision": 0, "client_id": "new", "client_secret": SECRET}
        self.assertEqual(self.client.post(BASE, json=payload).status_code, 403)
        result = self.update("stage", 0, client_id="new", client_secret=SECRET)
        self.assertEqual(result.status_code, 200)
        self.assertNotIn(SECRET.encode(), result.data)
        with db.connection(self.path) as con:
            self.assertNotIn(SECRET.encode(), con.execute("SELECT payload FROM identity_config").fetchone()[0])
        self.assertEqual(result.json["current_id"], "original-client")
        self.assertEqual(self.update("activate", 1).status_code, 400)
        self.assertEqual(self.update("stage", 1, client_id="new", client_secret=SECRET,
                                     issuer="https://untrusted.example").status_code, 400)
        def begin():
            def auth(client, callback, **kwargs):
                self.assertEqual(client.client_id, "new")
                self.assertEqual(callback, "https://shop.example/oauth/callback")
                return redirect(ISSUER + "authorize?" + urlencode({"state": kwargs["state"]}))
            with patch(MOCK_AUTH, autospec=True, side_effect=auth):
                response = self.client.post(BASE+"/test", json={}, headers=self.headers)
            self.assertEqual(response.status_code, 200)
            self.assertNotIn(SECRET.encode(), response.data)
            return response.json["url"].split("?")[1]
        query = begin()
        with patch(MOCK_TOKEN, return_value=self.claim("other-admin", ["shoppers", "admins"])):
            self.assertTrue(self.client.get("/oauth/callback?"+query).location.endswith("?trial=failed"))
        self.assertFalse(self.client.get(BASE).json["proof_ready"])
        query = begin()
        with patch(MOCK_TOKEN, return_value=self.claim("s-admin", ["shoppers", "admins"])):
            self.assertTrue(self.client.get("/oauth/callback?"+query).location.endswith("?trial=verified"))
        self.assertEqual(self.client.get(BASE).json["current_id"], "original-client")
        self.assertTrue(self.client.get(BASE).json["proof_ready"])
        self.assertEqual(self.update("activate", 2).json["current_id"], "new")
        with patch(MOCK_AUTH, autospec=True, side_effect=lambda remote, *a, **kw: redirect("/" + remote.client_id)):
            self.assertEqual(self.app.test_client().get("/login").location, "/new")
            recovery = create_app(self.config | {"OIDC_USE_DEPLOYMENT_ONLY": True})
            self.assertEqual(recovery.test_client().get("/login").location, "/original-client")
            with_env = create_app(self.config | {"OIDC_CLIENT_ID": "env-client", "OIDC_CLIENT_SECRET": SECRET})
            self.assertEqual(with_env.test_client().get("/login").location, "/env-client")

    def test_ordinary_env_locks_fields_and_takes_precedence(self):
        self.app = create_app(self.config | {"OIDC_CLIENT_ID": "env-client", "OIDC_CLIENT_SECRET": SECRET,
                                            "ALLOWED_GROUPS": ("shoppers",)})
        self.client = self.app.test_client()
        self.admin()
        result = self.client.get(BASE)
        self.assertEqual(result.json["current_id"], "env-client")
        self.assertEqual(result.json["source"], "env")
        self.assertIn("OIDC_CLIENT_ID and OIDC_CLIENT_SECRET", result.json["client_lock"])
        self.assertIn("OIDC_ALLOWED_GROUPS", result.json["group_lock"])
        self.assertNotIn(SECRET.encode(), result.data)
        self.assertEqual(self.update("stage", 0, client_id="new", client_secret=SECRET).status_code, 400)
        self.assertEqual(self.update("groups", 0, groups=["shoppers"]).status_code, 400)
        self.assertEqual(self.client.post(BASE+"/test", json={}, headers=self.headers).status_code, 400)
        with patch(MOCK_AUTH, autospec=True, side_effect=lambda remote, *a, **kw: redirect("/" + remote.client_id)):
            self.assertEqual(self.app.test_client().get("/login").location, "/env-client")

    def test_requires_atomic_ordinary_client_or_explicit_mode_with_recovery(self):
        with self.assertRaisesRegex(RuntimeError, "Set both OIDC_CLIENT_ID"):
            create_app(self.config | {"OIDC_CLIENT_ID": "partial"})
        with self.assertRaisesRegex(RuntimeError, "Set both OIDC_CLIENT_ID"):
            create_app(self.config | {"OIDC_CLIENT_SECRET": ""})
        with self.assertRaisesRegex(RuntimeError, "OIDC client credentials are required"):
            create_app(self.config | {"OIDC_ALLOW_WEB_CLIENT": False})
        with self.assertRaisesRegex(RuntimeError, "Both OIDC_RECOVERY_CLIENT_ID"):
            create_app(self.config | {"OIDC_RECOVERY_CLIENT_SECRET": None})

    def test_expired_admin_can_read_neither_settings_nor_directory(self):
        self.admin()
        sid = self.client.get_cookie("__Host-shopsleuth").value
        with db.connection(self.path) as con:
            data = json.loads(con.execute("SELECT data FROM sessions WHERE id=?", (sid,)).fetchone()[0])
            data["admin_until"] = 0
            con.execute("UPDATE sessions SET data=? WHERE id=?", (json.dumps(data), sid))
        self.assertEqual(self.client.get(BASE).status_code, 403)
        self.assertEqual(self.client.get(BASE+"/users").status_code, 403)

    def test_runtime_protocol_options_are_staged_even_when_client_is_env_owned(self):
        self.app = create_app(self.config | {"OIDC_CLIENT_ID": "env-client", "OIDC_CLIENT_SECRET": SECRET,
                                            "ALLOWED_GROUPS": ("shoppers",)})
        self.client = self.app.test_client()
        self.admin()
        initial = self.client.get(BASE).json
        self.assertIn("OIDC_CLIENT_ID", initial["client_lock"])
        self.assertEqual(initial["protocol"]["scopes"]["value"], ["openid", "profile"])
        self.assertEqual(initial["protocol"]["prompt"]["source"], "default")
        self.assertEqual(self.update("protocol_stage", 0, changes={"scopes": ["profile"]}).status_code, 400)
        self.assertEqual(self.update("protocol_stage", 0, changes={"prompt": "none"}).status_code, 400)
        result = self.update("protocol_stage", 0, changes={"scopes": ["openid", "profile", "email"], "prompt": "login"})
        self.assertEqual(result.status_code, 200)
        self.assertEqual(result.json["protocol"]["scopes"]["value"], ["openid", "profile"])
        self.assertEqual(result.json["protocol_draft"]["scopes"], ["openid", "profile", "email"])
        self.assertEqual(self.update("protocol_activate", 1).status_code, 400)
        def begin():
            def auth(client, callback, **kwargs):
                self.assertEqual(client.client_id, "env-client")
                self.assertEqual(client.client_kwargs["scope"], "openid profile email")
                self.assertEqual(kwargs["prompt"], "login")
                return redirect(ISSUER + "authorize?" + urlencode({"state": kwargs["state"]}))
            with patch(MOCK_AUTH, autospec=True, side_effect=auth):
                response = self.client.post(BASE+"/test", json={"kind": "protocol"}, headers=self.headers)
            self.assertEqual(response.status_code, 200)
            return response.json["url"].split("?")[1]
        query = begin()
        with patch(MOCK_TOKEN, return_value=self.claim("other-admin", ["shoppers", "admins"])):
            self.assertTrue(self.client.get("/oauth/callback?"+query).location.endswith("?trial=failed"))
        self.assertFalse(self.client.get(BASE).json["protocol_proof_ready"])
        query = begin()
        with patch(MOCK_TOKEN, return_value=self.claim("s-admin", ["shoppers", "admins"])):
            self.assertTrue(self.client.get("/oauth/callback?"+query).location.endswith("?trial=verified"))
        self.assertTrue(self.client.get(BASE).json["protocol_proof_ready"])
        self.assertEqual(self.update("protocol_activate", 2).status_code, 200)
        live = self.client.get(BASE).json
        self.assertEqual(live["protocol"]["scopes"]["source"], "WebUI")
        self.assertEqual(live["protocol"]["prompt"]["value"], "login")
        self.assertEqual(live["current_id"], "env-client")
        self.assertNotIn(SECRET, json.dumps(live))
        def live_auth(client, callback, **kwargs):
            self.assertEqual(client.client_kwargs["scope"], "openid profile email")
            self.assertEqual(kwargs["prompt"], "login")
            return redirect("/verified")
        with patch(MOCK_AUTH, autospec=True, side_effect=live_auth):
            self.assertEqual(self.app.test_client().get("/login").location, "/verified")
        # Deployment settings own their own fields. Removing them restores the verified values.
        original = self.config | {"OIDC_CLIENT_ID": "env-client", "OIDC_CLIENT_SECRET": SECRET,
                                  "ALLOWED_GROUPS": ("shoppers",)}
        self.app = create_app(original | {"OIDC_SCOPE": "openid profile groups", "OIDC_PROMPT": ""})
        self.client = self.app.test_client()
        self.admin()
        protocol = self.client.get(BASE).json["protocol"]
        self.assertEqual(protocol["scopes"]["value"], ["openid", "profile", "groups"])
        self.assertEqual(protocol["prompt"]["value"], "")
        self.app = create_app(original)
        self.client = self.app.test_client()
        self.admin()
        protocol = self.client.get(BASE).json["protocol"]
        self.assertEqual(protocol["scopes"]["value"], ["openid", "profile", "email"])
        self.assertEqual(protocol["prompt"]["value"], "login")
        self.app = create_app(original | {"OIDC_USE_DEPLOYMENT_ONLY": True})
        self.client = self.app.test_client()
        self.admin()
        self.assertEqual(self.client.get(BASE).json["protocol"]["scopes"]["value"], ["openid", "profile"])

    def test_protocol_environment_locks_each_field_including_explicit_default(self):
        self.app = create_app(self.config | {"OIDC_SCOPE": "openid profile groups", "OIDC_PROMPT": ""})
        self.client = self.app.test_client()
        self.admin()
        protocol = self.client.get(BASE).json["protocol"]
        self.assertEqual(protocol["scopes"]["env"], "OIDC_SCOPE")
        self.assertEqual(protocol["prompt"]["env"], "OIDC_PROMPT")
        self.assertEqual(protocol["scopes"]["source"], "env")
        self.assertEqual(protocol["prompt"]["source"], "env")
        self.assertEqual(self.update("protocol_stage", 0, changes={"prompt": "login"}).status_code, 400)
        with self.assertRaisesRegex(RuntimeError, "OIDC_SCOPE"):
            create_app(self.config | {"OIDC_SCOPE": ""})
        with self.assertRaisesRegex(RuntimeError, "OIDC_PROMPT"):
            create_app(self.config | {"OIDC_PROMPT": "none"})


    def test_protocol_draft_invalidated_on_client_rotation(self):
        original = self.config | {"OIDC_CLIENT_ID": "env-client", "OIDC_CLIENT_SECRET": SECRET,
                                  "ALLOWED_GROUPS": ("shoppers",)}
        self.app = create_app(original)
        self.client = self.app.test_client()
        self.admin()
        self.assertEqual(self.update("protocol_stage", 0, changes={"prompt": "login"}).status_code, 200)
        self.app = create_app(original | {"OIDC_CLIENT_SECRET": "rotated-fixture-secret"})
        self.client = self.app.test_client()
        self.admin()
        self.assertIsNone(self.client.get(BASE).json["protocol_draft"])
        self.assertEqual(self.update("protocol_activate", 1).status_code, 400)
        self.assertEqual(self.client.post(BASE+"/test", json={"kind": "protocol"}, headers=self.headers).status_code, 400)


    def test_one_protocol_environment_lock_leaves_other_setting_editable(self):
        self.app = create_app(self.config | {"OIDC_SCOPE": "openid profile groups"})
        self.client = self.app.test_client()
        self.admin()
        denied = self.update("protocol_stage", 0, changes={"scopes": ["openid", "profile"]})
        self.assertEqual(denied.status_code, 400)
        self.assertIn("OIDC_SCOPE", denied.json["error"])
        valid = self.update("protocol_stage", 0, changes={"prompt": "login"})
        self.assertEqual(valid.status_code, 200)
        self.assertEqual(valid.json["protocol_draft"]["scopes"], ["openid", "profile", "groups"])
        self.assertEqual(valid.json["protocol_draft"]["prompt"], "login")
