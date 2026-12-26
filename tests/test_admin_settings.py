import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.fernet import Fernet

from shopsleuth import db
from shopsleuth.web import create_app

ISSUER = "https://auth.example/application/o/shop/"
FIXTURE_TOKEN = "fixture-token-not-an-external-credential"


class AdminSettingsTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.database = str(Path(directory.name) / "test.db")
        self.key = Fernet.generate_key().decode("ascii")
        self.config = dict(TESTING=True, DATABASE=self.database, APP_URL="https://shop.example",
                           OIDC_ISSUER=ISSUER, OIDC_CLIENT_ID="test", OIDC_CLIENT_SECRET="test",
                           SECRET_KEY="s" * 40, ALLOWED_GROUPS=("users",),
                           OIDC_ADMIN_GROUPS=("admins",), SHOPSLEUTH_SETTINGS_KEY=self.key)
        self.app = create_app(self.config)
        self.client = self.app.test_client()

    def login(self, groups):
        sid = "s" * 43
        with db.connection(self.database) as con:
            con.execute("INSERT OR REPLACE INTO sessions VALUES (?, ?, ?)",
                        (sid, json.dumps({"state": 1}), int(time.time()) + 100))
        self.client.set_cookie("__Host-shopsleuth", sid, secure=True)
        target = "authlib.integrations.flask_client.apps.FlaskOAuth2App.authorize_access_token"
        with patch(target, return_value={"userinfo": {"iss": ISSUER, "sub": "user-1", "groups": groups}}):
            response = self.client.get("/oauth/callback")
        if response.status_code != 302:
            return response
        new_sid = response.headers["Set-Cookie"].split("=", 1)[1].split(";", 1)[0]
        self.sid = new_sid
        with db.connection(self.database) as con:
            d = con.execute("SELECT data FROM sessions WHERE id=?", (new_sid,)).fetchone()
        self.csrf = {"X-CSRF-Token": json.loads(d["data"])["csrf"], "X-Confirm-Destructive": "yes"}
        return response

    def read(self):
        return self.client.get("/api/admin/settings")

    def save(self, revision, providers, csrf=True):
        return self.client.post("/api/admin/settings", json={"revision": revision, "providers": providers},
                                headers=self.csrf if csrf else {})

    def test_anonymous_normal_and_admin_only_group_are_denied(self):
        self.assertEqual(self.read().status_code, 401)
        self.assertEqual(self.login(["admins"]).status_code, 403)
        self.assertEqual(self.login(["users"]).status_code, 302)
        self.assertEqual(self.read().status_code, 403)
        self.assertEqual(self.save(0, {}).status_code, 403)
        self.assertNotIn(b"Admin settings", self.client.get("/").data)

    def test_admin_can_edit_but_secret_is_write_only_and_encrypted(self):
        self.assertEqual(self.login(["users", "admins"]).status_code, 302)
        self.assertIn(b"Admin settings", self.client.get("/").data)
        self.assertEqual(self.client.get("/admin/settings").status_code, 200)
        prior = self.read().json
        self.assertFalse(prior["providers"]["brave"]["active"])
        self.assertEqual(self.save(0, {"brave": {"secret": FIXTURE_TOKEN}}, csrf=False).status_code, 403)
        result = self.save(0, {"brave": {"secret": FIXTURE_TOKEN, "enabled": True}})
        self.assertEqual(result.status_code, 200)
        self.assertNotIn(FIXTURE_TOKEN.encode(), result.data)
        self.assertNotIn(FIXTURE_TOKEN.encode(), self.read().data)
        self.assertTrue(self.read().json["providers"]["brave"]["configured"])
        self.assertTrue(self.read().json["providers"]["brave"]["active"])
        with db.connection(self.database) as con:
            data, = con.execute("SELECT payload FROM runtime_settings").fetchone()
        self.assertNotIn(FIXTURE_TOKEN.encode(), data)
        self.assertIn(FIXTURE_TOKEN, Fernet(self.key.encode()).decrypt(data).decode())
        self.assertEqual(self.save(0, {"brave": {"enabled": False}}).status_code, 409)
        self.assertEqual(self.save(1, {"brave": {"enabled": False, "clear_secret": True}}).status_code, 200)
        self.assertFalse(self.read().json["providers"]["brave"]["configured"])

    def test_destructive_actions_require_explicit_confirmation(self):
        self.login(["users", "admins"])
        self.assertEqual(self.save(0, {"brave": {"secret": FIXTURE_TOKEN, "enabled": True}}).status_code, 200)
        headers = {"X-CSRF-Token": self.csrf["X-CSRF-Token"]}
        response = self.client.post("/api/admin/settings", json={
            "revision": 1, "providers": {"brave": {"enabled": False, "clear_secret": True}}
        }, headers=headers)
        self.assertEqual(response.status_code, 400)
        self.assertIn("Confirm", response.json["error"])
        self.assertTrue(self.read().json["providers"]["brave"]["active"])
        self.assertEqual(self.save(1, {"brave": {"enabled": False, "clear_secret": True}}).status_code, 200)
        self.assertFalse(self.read().json["providers"]["brave"]["credential_configured"])

    def test_invalid_field_feedback_identifies_provider_and_preserves_atomic_draft(self):
        self.login(["users", "admins"])
        result = self.save(0, {"openrouter": {"secret": FIXTURE_TOKEN, "input_usd_per_million": "wrong"}})
        self.assertEqual(result.status_code, 400)
        self.assertEqual(result.json["provider"], "openrouter")
        self.assertIn("input_usd_per_million", result.json["fields"])
        self.assertNotIn(FIXTURE_TOKEN.encode(), result.data)
        self.assertEqual(self.read().json["revision"], 0)
        self.assertFalse(self.read().json["providers"]["openrouter"]["credential_configured"])
        result = self.save(0, {"browserless_cloud": {"monthly_limit": 0}})
        self.assertEqual(result.json["provider"], "browserless_cloud")
        self.assertIn("monthly_limit", result.json["fields"])
        result = self.client.post("/api/admin/settings", json={"revision":0,"app":{"max_active_jobs":0}}, headers=self.csrf)
        self.assertEqual(result.status_code, 400)
        self.assertIn("max_active_jobs", result.json["fields"])

    def test_unknown_keys_bad_types_and_unbounded_budget_rejected(self):
        self.login(["users", "admins"])
        self.assertEqual(self.save(0, {"oidc": {"issuer": "https://invalid.example"}}).status_code, 400)
        self.assertEqual(self.save(0, {"brave": {"enabled": "true"}}).status_code, 400)
        self.assertEqual(self.save(0, {"openrouter": {"max_estimated_usd": "0.99"}}).status_code, 400)
        self.assertEqual(self.save(0, {"openrouter": {"input_usd_per_million": "nan"}}).status_code, 400)
        self.assertEqual(self.save(0, {"openrouter": {"model": "invalid model"}}).status_code, 400)
        self.assertEqual(self.save(0, {"openrouter": {"secret": FIXTURE_TOKEN, "enabled": True}}).status_code, 400)
        self.assertEqual(self.read().json["revision"], 0)

    def test_fetch_health_admin_aggregate(self):
        self.login(["users", "admins"])
        db.record_fetch(self.database, "firecrawl", "success")
        db.record_fetch(self.database, "firecrawl", "success")
        db.record_fetch(self.database, "overall", "failed")
        db.record_fetch(self.database, "private-url", "success")
        db.reserve_render(self.database, 20)
        response = self.client.get("/api/admin/fetch-health")
        self.assertEqual(response.status_code, 200)
        self.assertIn(2, response.json["counts"].values())
        self.assertEqual(response.json["cloud_requests"], 1)
        self.assertNotIn("private-url", response.get_data(as_text=True))
        self.client.delete_cookie("__Host-shopsleuth")
        self.assertIn(self.client.get("/api/admin/fetch-health").status_code, (401, 403))

    def test_openrouter_draft_can_save_key_before_pricing_and_explains_missing_fields(self):
        self.login(["users", "admins"])
        with patch.dict("os.environ", {}, clear=True):
            result = self.save(0, {"openrouter": {"secret": FIXTURE_TOKEN, "model": "example/sample", "enabled": True}})
            self.assertEqual(result.status_code, 400)
            self.assertIn("input price", result.json["error"])
            result = self.save(0, {"openrouter": {"secret": FIXTURE_TOKEN, "model": "example/sample"}})
            self.assertEqual(result.status_code, 200)
            info = result.json["providers"]["openrouter"]
            self.assertTrue(info["credential_configured"])
            self.assertFalse(info["configured"])
            self.assertFalse(info["enabled"])
            self.assertNotIn(FIXTURE_TOKEN.encode(), result.data)
            result = self.save(1, {"openrouter": {"input_usd_per_million": "0.1", "output_usd_per_million": "0.3", "max_estimated_usd": "0.02", "enabled": True}})
            self.assertEqual(result.status_code, 200)
            self.assertTrue(result.json["providers"]["openrouter"]["active"])

    def test_ollama_catalog_requires_exact_approved_local_origin(self):
        self.login(["users", "admins"])
        fixture = {"data": [{"id": "qwen3:4b"}, {"id": "bad:cloud"}, {"id": "https://invalid.example"}]}
        with patch.dict("os.environ", {}, clear=True), patch("shopsleuth.sources.provider_json", return_value=fixture) as query:
            route = "/api/admin/direct-models"
            result = self.client.post(route, json={"provider": "ollama"}, headers=self.csrf)
            self.assertEqual(result.status_code, 400)
            query.assert_not_called()
            with patch.dict("os.environ", {"SHOPSLEUTH_OLLAMA_LOCAL_ONLY": "1", "SHOPSLEUTH_OLLAMA_URL": "http://10.1.2.3:11434"}):
                result = self.client.post(route, json={"provider": "ollama"}, headers=self.csrf)
                self.assertEqual(result.status_code, 200)
                self.assertEqual(result.json["models"], ["qwen3:4b"])
                query.assert_called_once_with("http://10.1.2.3:11434/v1/models")

    def test_openrouter_model_catalog_is_bounded_and_filters_ids(self):
        self.login(["users", "admins"])
        route = "/api/admin/openrouter-models"
        fixture = {"data": [{"id": "example/sample"}, {"id": "https://invalid.example"},
                            {"id": "example/sample"}] + [{"id": f"example/model-{i:04}"} for i in range(350)]}
        with patch("shopsleuth.sources._catalog_ids", None), patch("shopsleuth.sources._catalog_at", float("-inf")), patch("shopsleuth.sources._catalog_attempt", float("-inf")), patch("shopsleuth.sources.provider_json", return_value=fixture) as query:
            response = self.client.post(route, json={"refresh": False}, headers=self.csrf)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(len(response.json["models"]), 351)
            self.assertIn("example/model-0349", response.json["models"])
            query.assert_called_once_with("https://openrouter.ai/api/v1/models", maximum=16 * 1024 * 1024, deadline=12)
            self.assertEqual(self.client.post(route, json={"refresh": False}, headers=self.csrf).json, response.json)
            self.assertEqual(self.client.post(route, json={"refresh": True}, headers=self.csrf).json, response.json)
            self.assertEqual(query.call_count, 1)
            self.assertEqual(self.client.post(route, json={"refresh": 1}, headers=self.csrf).status_code, 400)
            self.assertEqual(self.client.post(route, json={"refresh": False, "secret": FIXTURE_TOKEN}, headers=self.csrf).status_code, 400)
            with patch("shopsleuth.sources.time.monotonic", return_value=10**12):
                self.assertEqual(self.client.post(route, json={"refresh": True}, headers=self.csrf).status_code, 200)
                self.assertEqual(query.call_count, 2)


    def test_openrouter_public_price_lookup_does_not_send_key_or_change_settings(self):
        self.login(["users", "admins"])
        route = "/api/admin/openrouter-pricing"
        fixture = {"data": {"id": "example/sample", "pricing": {"prompt": "0.000000123", "completion": "0"}}}
        with patch.dict("os.environ", {"OPENROUTER_API_KEY": FIXTURE_TOKEN}, clear=True), patch("shopsleuth.sources.provider_json", return_value=fixture) as query:
            self.assertEqual(self.client.post(route, json={"model": "https://invalid.example"}, headers=self.csrf).status_code, 400)
            query.assert_not_called()
            result = self.client.post(route, json={"model": "example/sample"}, headers=self.csrf)
            self.assertEqual(result.status_code, 200)
            self.assertEqual(result.json["input_usd_per_million"], "0.123")
            self.assertEqual(result.json["output_usd_per_million"], "0")
            query.assert_called_once_with("https://openrouter.ai/api/v1/model/example/sample")
            self.assertNotIn(FIXTURE_TOKEN.encode(), result.data)
            self.assertEqual(self.read().json["revision"], 0)
            for price in ("-1", "NaN", "Infinity", "0.123456"):
                fixture["data"]["pricing"]["prompt"] = price
                self.assertEqual(self.client.post(route, json={"model": "example/sample"}, headers=self.csrf).status_code, 502)

    def test_cloud_connection_test_requires_admin_confirmation_and_counts_attempts(self):
        route = "/api/admin/browserless-cloud-test"
        self.assertEqual(self.client.post(route, json={"confirmed": True}).status_code, 401)
        self.login(["users", "admins"])
        with patch.dict("os.environ", {}, clear=True), patch("shopsleuth.renderers.cloud_probe", return_value=200) as probe:
            self.assertEqual(self.client.post(route, json={"confirmed": True}, headers=self.csrf).status_code, 400)
            self.assertEqual(self.save(0, {"browserless_cloud": {"endpoint": "https://production-lon.browserless.io", "secret": FIXTURE_TOKEN, "monthly_limit": 1}}).status_code, 200)
            self.assertIn(b'data-cloud-test', self.client.get("/admin/settings").data)
            self.assertEqual(self.client.post(route, json={"confirmed": False}, headers=self.csrf).status_code, 400)
            self.assertEqual(self.client.post(route, json={"confirmed": True, "endpoint": "https://invalid.example"}, headers=self.csrf).status_code, 400)
            self.assertEqual(self.client.post(route, json={"confirmed": True}).status_code, 403)
            probe.assert_not_called()
            response = self.client.post(route, json={"confirmed": True}, headers=self.csrf)
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json["message"], "Browserless Cloud is connected. A sample page loaded successfully. This used one monthly request.")
            self.assertNotIn(FIXTURE_TOKEN.encode(), response.data)
            probe.assert_called_once_with("https://production-lon.browserless.io", FIXTURE_TOKEN)
            self.assertFalse(self.read().json["providers"]["browserless_cloud"]["enabled"])
            self.assertEqual(db.fetch_health(self.database)["cloud_requests"], 1)
            self.assertEqual(self.client.post(route, json={"confirmed": True}, headers=self.csrf).status_code, 429)
            probe.assert_called_once()

    def test_cloud_region_can_change_without_replacing_token_or_enabling(self):
        self.login(["users", "admins"])
        with patch.dict("os.environ", {}, clear=True):
            original = self.save(0, {"browserless_cloud": {"secret": FIXTURE_TOKEN, "monthly_limit": 4}})
            self.assertEqual(original.status_code, 200)
            for revision, region in enumerate(("https://production-lon.browserless.io", "https://production-ams.browserless.io"), 1):
                changed = self.save(revision, {"browserless_cloud": {"endpoint": region}})
                self.assertEqual(changed.status_code, 200)
                row = changed.json["providers"]["browserless_cloud"]
                self.assertEqual(row["endpoint"], region)
                self.assertEqual(row["field_sources"]["endpoint"], "admin")
                self.assertEqual(row["monthly_limit"], 4)
                self.assertTrue(row["credential_configured"])
                self.assertFalse(row["enabled"])
                with patch("shopsleuth.renderers.cloud_probe", return_value=200) as probe:
                    response = self.client.post("/api/admin/browserless-cloud-test", json={"confirmed": True}, headers=self.csrf)
                    self.assertEqual(response.status_code, 200)
                    self.assertNotIn(FIXTURE_TOKEN.encode(), response.data)
                    probe.assert_called_once_with(region, FIXTURE_TOKEN)
            with patch.dict("os.environ", {"SHOPSLEUTH_BROWSERLESS_CLOUD_URL": "https://production-sfo.browserless.io"}):
                row = self.read().json["providers"]["browserless_cloud"]
                self.assertEqual(row["locked"]["endpoint"], "SHOPSLEUTH_BROWSERLESS_CLOUD_URL")
                self.assertEqual(row["endpoint"], "https://production-sfo.browserless.io")
                self.assertEqual(self.save(3, {"browserless_cloud": {"endpoint": "https://production-lon.browserless.io"}}).status_code, 400)
            for field in ("mode", "proxy", "proxy_country"):
                self.assertEqual(self.save(3, {"browserless_cloud": {field: "not-allowed"}}).status_code, 400)

    def test_cloud_test_respects_deployment_disabled_cap_even_without_usage(self):
        self.login(["users", "admins"])
        with patch.dict("os.environ", {"SHOPSLEUTH_BROWSERLESS_CLOUD_TOKEN": FIXTURE_TOKEN}, clear=True):
            for value in ("0", "", "invalid"):
                with patch.dict("os.environ", {"SHOPSLEUTH_BROWSERLESS_CLOUD_MONTHLY_LIMIT": value}), \
                     patch("shopsleuth.renderers.cloud_probe", return_value=200) as probe:
                    r = self.client.post("/api/admin/browserless-cloud-test", json={"confirmed": True}, headers=self.csrf)
                    self.assertEqual(r.status_code, 429)
                    self.assertEqual(db.fetch_health(self.database)["cloud_requests"], 0)
                    probe.assert_not_called()

    def test_cloud_connection_rejection_is_redacted_and_still_reserved(self):
        self.login(["users", "admins"])
        with patch.dict("os.environ", {"SHOPSLEUTH_BROWSERLESS_CLOUD_TOKEN": FIXTURE_TOKEN}, clear=True), \
             patch("shopsleuth.renderers.cloud_probe", return_value=401) as probe:
            response = self.client.post("/api/admin/browserless-cloud-test", json={"confirmed": True}, headers=self.csrf)
            self.assertEqual(response.status_code, 502)
            self.assertNotIn(FIXTURE_TOKEN.encode(), response.data)
            self.assertIn("token", response.json["error"])
            self.assertEqual(db.fetch_health(self.database)["cloud_requests"], 1)
            probe.assert_called_once_with("https://production-sfo.browserless.io", FIXTURE_TOKEN)

    def test_renderer_url_requires_approved_origin(self):
        self.login(["users", "admins"])
        with patch.dict("os.environ", {"SHOPSLEUTH_ISOLATED_RENDERERS": "1",
                                       "SHOPSLEUTH_FIRECRAWL_ALLOWED_URLS": "http://10.9.8.7:3000"}, clear=True):
            self.assertEqual(self.save(0, {"firecrawl":{"endpoint":"http://10.9.8.7:3000/"}}).status_code, 200)
            self.assertEqual(self.read().json["providers"]["firecrawl"]["endpoint"], "http://10.9.8.7:3000")
            with patch("shopsleuth.renderers.probe", return_value=200) as probe:
                csrf = self.client.get("/admin/settings").get_data(as_text=True).split('name="csrf-token" content="')[1].split('"')[0]
                self.assertEqual(self.client.post("/api/admin/renderer-probe",json={"provider":"firecrawl"}).status_code, 403)
                resp = self.client.post("/api/admin/renderer-probe",json={"provider":"firecrawl"}, headers={"X-CSRF-Token":csrf})
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(resp.json["message"], "Firecrawl is connected. Page fetching has not been tested.")
                self.assertEqual(resp.json["http_status"], 200)
                probe.assert_called_once_with("firecrawl", "http://10.9.8.7:3000")
            with patch("shopsleuth.renderers.probe", return_value=503):
                resp = self.client.post("/api/admin/renderer-probe", json={"provider":"firecrawl"}, headers={"X-CSRF-Token":csrf})
                self.assertEqual(resp.status_code, 502)
                self.assertEqual(resp.json["error"], "Firecrawl responded but is not ready. Check the service and try again.")
                self.assertEqual(resp.json["http_status"], 503)
            self.assertEqual(self.save(1, {"firecrawl":{"endpoint":"http://10.9.8.8:3000"}}).status_code, 400)
            with patch.dict("os.environ", {"SHOPSLEUTH_FIRECRAWL_URL": ""}):
                self.assertEqual(self.save(1, {"firecrawl":{"endpoint":"http://10.9.8.7:3000"}}).status_code, 400)

    def test_renderer_draft_is_editable_but_cannot_connect(self):
        self.login(["users", "admins"])
        with patch.dict("os.environ", {}, clear=True):
            self.assertEqual(self.save(0, {"firecrawl":{"endpoint":"http://10.9.8.7:3000"}}).status_code, 200)
            data = self.read().json["providers"]["firecrawl"]
            self.assertEqual(data["endpoint_draft"], "http://10.9.8.7:3000")
            self.assertEqual(data["endpoint"], "")
            self.assertFalse(data["active"])
            self.assertEqual(self.save(1, {"firecrawl":{"enabled":True}}).status_code, 400)
            with patch("shopsleuth.renderers.probe") as probe:
                csrf = self.client.get("/admin/settings").get_data(as_text=True).split('name="csrf-token" content="')[1].split('"')[0]
                self.client.post("/api/admin/renderer-probe", json={"provider":"firecrawl"},headers={"X-CSRF-Token":csrf})
                probe.assert_not_called()

    def test_probe_only_saved_origin_does_not_enable_rendering(self):
        self.login(["users", "admins"])
        endpoint = "http://10.9.8.7:3000"
        with patch.dict("os.environ", {"SHOPSLEUTH_FIRECRAWL_PROBE_ALLOWED_URLS": endpoint}, clear=True):
            self.assertEqual(self.save(0, {"firecrawl": {"endpoint": endpoint}}).status_code, 200)
            provider = self.read().json["providers"]["firecrawl"]
            self.assertEqual(provider["probe_endpoint"], endpoint)
            self.assertTrue(provider["probe_only"])
            self.assertEqual(provider["endpoint"], "")
            self.assertFalse(provider["active"])
            self.assertEqual(self.save(1, {"firecrawl": {"enabled": True}}).status_code, 400)
            csrf = self.client.get("/admin/settings").get_data(as_text=True).split('name="csrf-token" content="')[1].split('"')[0]
            with patch("shopsleuth.renderers.probe", return_value=200) as probe:
                response = self.client.post("/api/admin/renderer-probe", json={"provider":"firecrawl"}, headers={"X-CSRF-Token":csrf})
                self.assertEqual(response.status_code, 200)
                self.assertTrue(response.json["probe_only"])
                self.assertIn("Page fetching is disabled until network isolation is confirmed.", response.json["message"])
                probe.assert_called_once_with("firecrawl", endpoint)
            with patch("shopsleuth.renderers.probe", return_value=200) as probe:
                response = self.client.post("/api/admin/renderer-probe", json={"provider":"firecrawl", "endpoint":endpoint}, headers={"X-CSRF-Token":csrf})
                self.assertEqual(response.status_code, 200)
                probe.assert_called_once_with("firecrawl", endpoint)
                self.assertEqual(self.client.post("/api/admin/renderer-probe", json={"provider":"firecrawl", "endpoint":"http://10.9.8.8:3000"}, headers={"X-CSRF-Token":csrf}).status_code, 400)
                probe.assert_called_once()
            with patch("shopsleuth.renderers.probe", return_value=None):
                response = self.client.post("/api/admin/renderer-probe", json={"provider":"firecrawl"}, headers={"X-CSRF-Token":csrf})
                self.assertEqual(response.status_code, 502)
            with patch.dict("os.environ", {"SHOPSLEUTH_FIRECRAWL_URL": ""}):
                with patch("shopsleuth.renderers.probe") as probe:
                    self.assertEqual(self.client.post("/api/admin/renderer-probe", json={"provider":"firecrawl"}, headers={"X-CSRF-Token":csrf}).status_code, 400)
                    probe.assert_not_called()

    def test_renderer_probe_uses_saved_credential_only_for_its_exact_origin(self):
        self.login(["users", "admins"])
        one = "http://10.9.8.7:3000"
        two = "http://10.9.8.8:3000"
        with patch.dict("os.environ", {"SHOPSLEUTH_BROWSERLESS_PROBE_ALLOWED_URLS": one + "," + two}, clear=True):
            self.assertEqual(self.save(0, {"browserless":{"endpoint":one,"secret":FIXTURE_TOKEN}}).status_code, 200)
            csrf=self.client.get("/admin/settings").get_data(as_text=True).split('name="csrf-token" content="')[1].split('"')[0]
            headers={"X-CSRF-Token":csrf}
            with patch("shopsleuth.renderers.probe",return_value=200) as probe:
                r=self.client.post("/api/admin/renderer-probe",json={"provider":"browserless"},headers=headers)
                self.assertEqual(r.status_code,200)
                self.assertNotIn(FIXTURE_TOKEN,r.get_data(as_text=True))
                self.assertIn("Browserless is connected. Page fetching has not been tested.", r.json["message"])
                probe.assert_called_once_with("browserless",one,FIXTURE_TOKEN)
            with patch("shopsleuth.renderers.probe",return_value=401) as probe:
                r=self.client.post("/api/admin/renderer-probe",json={"provider":"browserless","endpoint":two},headers=headers)
                self.assertEqual(r.status_code,200)
                self.assertIn("Browserless responded, but a token is required.", r.json["message"])
                probe.assert_called_once_with("browserless",two)
            with patch("shopsleuth.renderers.probe",return_value=401) as probe:
                r=self.client.post("/api/admin/renderer-probe",json={"provider":"browserless"},headers=headers)
                self.assertEqual(r.status_code,502)
                self.assertNotIn(FIXTURE_TOKEN,r.get_data(as_text=True))
                self.assertEqual(r.json["error"], "Browserless rejected the saved token. Check the token and try again.")
            with patch("shopsleuth.renderers.probe", return_value=500):
                r = self.client.post("/api/admin/renderer-probe", json={"provider":"browserless"}, headers=headers)
                self.assertEqual(r.status_code, 502)
                self.assertEqual(r.json["error"], "Browserless responded but is not ready. Check the service and try again.")

    def test_ordinary_group_cannot_be_bootstrapped_as_admin(self):
        with self.assertRaises(RuntimeError):
            create_app(self.config | {"OIDC_ADMIN_GROUPS": ("users",)})

    def test_admin_elevation_expires_and_missing_key_fails_closed(self):
        self.login(["users", "admins"])
        with db.connection(self.database) as con:
            data = json.loads(con.execute("SELECT data FROM sessions WHERE id=?", (self.sid,)).fetchone()["data"])
            data["admin_until"] = 1
            con.execute("UPDATE sessions SET data=? WHERE id=?", (json.dumps(data), self.sid))
        self.assertEqual(self.read().status_code, 403)
        self.app = create_app(self.config | {"SHOPSLEUTH_SETTINGS_KEY": ""})
        self.client = self.app.test_client()
        self.login(["users", "admins"])
        self.assertFalse(self.read().json["editable"])
        self.assertEqual(self.save(0, {"brave": {"secret": FIXTURE_TOKEN}}).status_code, 503)

    def test_worker_reloads_saved_settings_and_never_uses_inactive_secrets(self):
        from shopsleuth.settings import worker_settings
        self.login(["users", "admins"])
        with patch.dict("os.environ", {"BRAVE_SEARCH_API_KEY": FIXTURE_TOKEN}, clear=False):
            self.assertEqual(worker_settings(self.database, self.key), (0, {}))
            self.assertEqual(self.save(0, {"brave": {"enabled": True}}).status_code, 200)
            self.assertEqual(worker_settings(self.database, self.key), (1, {"BRAVE_SEARCH_API_KEY": FIXTURE_TOKEN}))
            self.assertEqual(self.save(1, {"brave": {"enabled": False, "clear_secret": True}}).status_code, 400)
            self.assertEqual(self.save(1, {"brave": {"enabled": False}}).status_code, 200)
            self.assertEqual(worker_settings(self.database, self.key), (2, {}))
        self.assertEqual(self.save(2, {"brave": {"enabled": True}}).status_code, 400)
        revision, active = worker_settings(self.database, Fernet.generate_key().decode())
        self.assertIsNone(revision)
        self.assertEqual(active, {})



    def test_actual_worker_passes_fresh_snapshot_and_does_not_reuse_old_report(self):
        from shopsleuth import worker
        self.login(["users", "admins"])
        url = "https://shop.example/product"
        report = {"evidence": [{"source": "fixture"}]}
        with patch.object(worker.Config, "DATABASE", self.database), \
             patch.object(worker.Config, "SHOPSLEUTH_SETTINGS_KEY", self.key), \
             patch.object(worker, "investigate", return_value=report) as investigate:
            first = db.enqueue(self.database, "requester-one", url)
            with patch.object(worker, "claim", side_effect=[db.claim(self.database), StopIteration]):
                with self.assertRaises(StopIteration):
                    worker.run()
            self.assertEqual(investigate.call_args.kwargs["settings"], {})
            self.assertEqual(db.get_job(self.database, "requester-one", first)["status"], "done")
            self.assertEqual(self.save(0, {"brave": {"enabled": True, "secret": FIXTURE_TOKEN}}).status_code, 200)
            second = db.enqueue(self.database, "requester-two", url)
            with patch.object(worker, "claim", side_effect=[db.claim(self.database), StopIteration]):
                with self.assertRaises(StopIteration):
                    worker.run()
            self.assertEqual(investigate.call_count, 2)
            self.assertEqual(investigate.call_args.kwargs["settings"], {"BRAVE_SEARCH_API_KEY": FIXTURE_TOKEN})
            self.assertEqual(db.get_job(self.database, "requester-two", second)["status"], "done")

    def test_environment_change_invalidates_same_owner_completed_job(self):
        from shopsleuth import worker
        self.login(["users", "admins"])
        url = "https://shop.example/product"
        report = {"evidence": [{"source": "fixture"}]}
        with patch.dict("os.environ", {}, clear=True), \
             patch.object(worker.Config, "DATABASE", self.database), \
             patch.object(worker.Config, "SHOPSLEUTH_SETTINGS_KEY", self.key), \
             patch.object(worker.Config, "BLOCKED_SUFFIXES", self.app.config["BLOCKED_SUFFIXES"]), \
             patch.object(worker, "investigate", return_value=report) as investigate:
            first = self.client.post("/api/jobs", json={"url": url}, headers=self.csrf).json["id"]
            with patch.object(worker, "claim", side_effect=[db.claim(self.database), StopIteration]):
                with self.assertRaises(StopIteration):
                    worker.run()
            self.assertEqual(self.client.post("/api/jobs", json={"url": url}, headers=self.csrf).json["id"], first)
            with patch.dict("os.environ", {"SHOPSLEUTH_BRAVE_ENABLED": "1", "BRAVE_SEARCH_API_KEY": FIXTURE_TOKEN}):
                self.assertEqual(self.read().json["revision"], 0)
                second = self.client.post("/api/jobs", json={"url": url}, headers=self.csrf).json["id"]
                self.assertNotEqual(first, second)
                with patch.object(worker, "claim", side_effect=[db.claim(self.database), StopIteration]):
                    with self.assertRaises(StopIteration):
                        worker.run()
                self.assertEqual(investigate.call_args.kwargs["settings"], {"BRAVE_SEARCH_API_KEY": FIXTURE_TOKEN})
                self.assertEqual(self.client.post("/api/jobs", json={"url": url}, headers=self.csrf).json["id"], second)

    def test_credentialed_search_never_reuses_cross_owner_results(self):
        from shopsleuth import worker
        url = "https://shop.example/product"
        report = {"evidence": [{"source": "fixture"}]}
        with patch.dict("os.environ", {"SHOPSLEUTH_BRAVE_ENABLED": "1", "BRAVE_SEARCH_API_KEY": FIXTURE_TOKEN}, clear=True), \
             patch.object(worker.Config, "DATABASE", self.database), \
             patch.object(worker.Config, "SHOPSLEUTH_SETTINGS_KEY", self.key), \
             patch.object(worker, "investigate", return_value=report) as investigate:
            db.enqueue(self.database, "owner-one", url)
            with patch.object(worker, "claim", side_effect=[db.claim(self.database), StopIteration]):
                with self.assertRaises(StopIteration):
                    worker.run()
            self.assertEqual(investigate.call_count, 1)
            db.enqueue(self.database, "owner-two", url)
            with patch.object(worker, "claim", side_effect=[db.claim(self.database), StopIteration]):
                with self.assertRaises(StopIteration):
                    worker.run()
            self.assertEqual(investigate.call_count, 2)
            with patch.dict("os.environ", {"BRAVE_SEARCH_API_KEY": "different-fixture-key"}):
                db.enqueue(self.database, "owner-three", url)
                with patch.object(worker, "claim", side_effect=[db.claim(self.database), StopIteration]):
                    with self.assertRaises(StopIteration):
                        worker.run()
                self.assertEqual(investigate.call_count, 3)
                self.assertEqual(investigate.call_args.kwargs["settings"], {"BRAVE_SEARCH_API_KEY": "different-fixture-key"})
            with db.connection(self.database) as con:
                self.assertEqual(con.execute("SELECT count(*) FROM research_cache").fetchone()[0], 0)
                stored = repr([tuple(row) for row in con.execute("SELECT * FROM evidence_cache")]) + repr([tuple(row) for row in con.execute("SELECT * FROM job_evidence_scope")])
            self.assertNotIn(FIXTURE_TOKEN, stored)
            self.assertNotIn("different-fixture-key", stored)

    def test_evidence_scope_includes_renderer_order_network_policy_and_personal_owner(self):
        from shopsleuth.settings import evidence_scope
        layers = {"firecrawl": {"endpoint": "http://10.9.8.7:3000", "secret": FIXTURE_TOKEN},
                  "browserless": {"endpoint": "http://10.9.8.8:3000", "secret": "fixture-browser-key"}}
        active = {"fetch_tools": layers}
        scope = evidence_scope(self.key, 0, active, (), "first")
        self.assertEqual(scope, evidence_scope(self.key, 0, active, (), "second"))
        self.assertNotEqual(scope, evidence_scope(self.key, 0, {"fetch_tools": dict(reversed(list(layers.items())))}, (), "first"))
        self.assertNotEqual(scope, evidence_scope(self.key, 0, active, ("internal.example",), "first"))
        self.assertNotEqual(scope, evidence_scope(self.key, 1, active, (), "first"))
        self.assertNotEqual(scope, evidence_scope(Fernet.generate_key().decode(), 0, active, (), "first"))
        personal = active | {"personal_profile": True}
        self.assertNotEqual(evidence_scope(self.key, 0, personal, (), "first"),
                            evidence_scope(self.key, 0, personal, (), "second"))
        self.assertEqual(len(scope), 64)
        self.assertNotIn(FIXTURE_TOKEN, scope)
        self.assertIsNone(evidence_scope("", None, {}, (), "first"))

    def test_previous_version_scope_less_report_cannot_be_reused_by_web_api(self):
        self.login(["users", "admins"])
        owner = json.dumps([ISSUER, "user-1"])
        url = "https://shop.example/legacy"
        first = db.enqueue(self.database, owner, url)
        db.claim(self.database)
        db.finish(self.database, first, {"evidence": ["legacy"]})
        second = self.client.post("/api/jobs", json={"url": url}, headers=self.csrf)
        self.assertEqual(second.status_code, 202)
        self.assertNotEqual(second.json["id"], first)
        self.assertEqual(db.get_job(self.database, owner, first)["status"], "done")

    def test_explicit_empty_snapshot_prevents_optional_network_calls(self):
        from shopsleuth import sources
        with patch.dict("os.environ", {name: FIXTURE_TOKEN for name in (
            "BRAVE_SEARCH_API_KEY", "WEB_RISK_API_KEY", "OPENROUTER_API_KEY",
        )}), patch.object(sources, "provider_json") as network:
            self.assertEqual(sources.threat("https://shop.example/", settings={}), [])
            self.assertEqual(sources.search_links("products", (), settings={}), [])
            self.assertIsNone(sources.synthesis([{"id": "E1", "facts": ["fixture"]}], settings={}))
            network.assert_not_called()


    def test_local_search_toggle_uses_only_fixed_bootstrap_endpoint_and_precedes_brave(self):
        from shopsleuth.settings import worker_settings
        self.login(["users", "admins"])
        fixed = "http://192.168.1.20:8080"
        with patch.dict("os.environ", {
            "SHOPSLEUTH_SEARXNG_URL": fixed,
        }, clear=True):
            result = self.read()
            self.assertEqual(result.json["providers"]["searxng"]["endpoint"], fixed)
            self.assertEqual(result.json["providers"]["searxng"]["field_sources"]["endpoint"], "env")
            self.assertTrue(result.json["providers"]["searxng"]["configured"])
            self.assertFalse(result.json["providers"]["searxng"]["active"])
            self.assertEqual(self.save(0, {"searxng": {"url": "https://invalid.example"}}).status_code, 400)
            self.assertEqual(self.save(0, {
                "brave": {"secret": FIXTURE_TOKEN, "enabled": True}, "searxng": {"enabled": True},
            }).status_code, 200)
            self.assertTrue(self.read().json["providers"]["searxng"]["active"])
            self.assertFalse(self.read().json["providers"]["brave"]["active"])
            self.assertEqual(worker_settings(self.database, self.key), (1, {
                "SHOPSLEUTH_SEARXNG_URL": fixed, "SHOPSLEUTH_SEARXNG_ENABLED": "1",
            }))
            self.assertEqual(self.save(1, {"searxng": {"enabled": False}}).status_code, 200)
            self.assertEqual(worker_settings(self.database, self.key), (2, {
                "BRAVE_SEARCH_API_KEY": FIXTURE_TOKEN,
            }))

    def test_local_search_bootstrap_is_explicit_and_does_not_accept_credentials(self):
        from shopsleuth.settings import worker_settings
        self.login(["users", "admins"])
        with patch.dict("os.environ", {
            "SHOPSLEUTH_SEARXNG_URL": "http://192.168.1.20:8080", "SHOPSLEUTH_SEARXNG_ENABLED": "1",
        }, clear=False):
            self.assertTrue(self.read().json["providers"]["searxng"]["active"])
            self.assertEqual(worker_settings(self.database, self.key)[1]["SHOPSLEUTH_SEARXNG_ENABLED"], "1")
        with patch.dict("os.environ", {
            "SHOPSLEUTH_SEARXNG_URL": "http://name:unexpected@search.example", "SHOPSLEUTH_SEARXNG_ENABLED": "1",
        }, clear=False):
            self.assertFalse(self.read().json["providers"]["searxng"]["configured"])
            self.assertEqual(worker_settings(self.database, self.key), (0, {}))
            self.assertEqual(self.save(0, {"searxng": {"enabled": True}}).status_code, 400)


    def test_renderer_settings_expose_provenance_not_secrets(self):
        from shopsleuth.settings import worker_settings
        self.login(["users", "admins"])
        route = self.client.get("/admin/settings")
        self.assertIn(b"Retailer fetch tools", route.data)
        env = {"SHOPSLEUTH_BROWSERLESS_CLOUD_TOKEN": FIXTURE_TOKEN,
               "SHOPSLEUTH_BROWSERLESS_CLOUD_MONTHLY_LIMIT": "31",
               "SHOPSLEUTH_BROWSERLESS_CLOUD_URL": "https://production-lon.browserless.io",
               "OPENROUTER_MODEL": "example/sample"}
        with patch.dict("os.environ", env, clear=True):
            result = self.read()
            provider = result.json["providers"]["browserless_cloud"]
            self.assertFalse(provider["enabled"])
            self.assertTrue(provider["credential_configured"])
            self.assertNotIn(FIXTURE_TOKEN.encode(), result.data)
            self.assertEqual(provider["field_sources"]["secret"], "env")
            self.assertEqual(provider["field_sources"]["endpoint"], "env")
            self.assertEqual(provider["monthly_limit"], 31)
            self.assertEqual(result.json["providers"]["openrouter"]["field_sources"]["model"], "env")
            self.assertEqual(self.save(0, {"browserless_cloud": {"endpoint": "https://unapproved.example"}}).status_code, 400)
            self.assertEqual(self.save(0, {"browserless_cloud": {"monthly_limit": 0}}).status_code, 400)
            self.assertEqual(self.save(0, {"firecrawl": {"enabled": True}}).status_code, 400)
            self.assertEqual(self.save(0, {"browserless_cloud": {"priority": 10, "monthly_limit": 20,
                              "enabled": True}}, csrf=False).status_code, 403)
            self.assertEqual(self.save(0, {"browserless_cloud": {"monthly_limit": 20}}).status_code, 400)
            result = self.save(0, {"browserless_cloud": {"priority": 10, "enabled": True}})
            self.assertEqual(result.status_code, 200)
            provider = result.json["providers"]["browserless_cloud"]
            self.assertEqual(provider["monthly_limit"], 31)
            self.assertEqual(provider["field_sources"]["monthly_limit"], "env")
            self.assertEqual(worker_settings(self.database, self.key)[1]["fetch_tools"]["browserless_cloud"],
                             {"endpoint": env["SHOPSLEUTH_BROWSERLESS_CLOUD_URL"], "secret": FIXTURE_TOKEN, "monthly_limit": 31})
            self.assertEqual(self.save(1, {"browserless_cloud": {"clear_secret": True}}).status_code, 400)
            self.assertEqual(self.save(1, {"browserless_cloud": {"enabled": False}}).status_code, 200)
            self.assertEqual(worker_settings(self.database, self.key), (2, {}))

    def test_fixed_isolated_renderer_endpoint_and_priority(self):
        from shopsleuth.settings import worker_settings
        self.login(["users", "admins"])
        fixed = "http://10.0.0.23:3002"
        with patch.dict("os.environ", {"SHOPSLEUTH_FIRECRAWL_URL": fixed,
                                       "SHOPSLEUTH_BROWSERLESS_CLOUD_TOKEN": FIXTURE_TOKEN}, clear=True):
            self.assertEqual(self.save(0, {"firecrawl": {"enabled": True}}).status_code, 400)
            with patch.dict("os.environ", {"SHOPSLEUTH_ISOLATED_RENDERERS":"1"}):
                result = self.save(0, {"firecrawl": {"enabled": True, "priority": 40},
                                      "browserless_cloud": {"enabled": True}})
                self.assertEqual(result.status_code, 200)
                provider = result.json["providers"]["firecrawl"]
                self.assertEqual(provider["endpoint"], fixed)
                self.assertEqual(provider["field_sources"]["endpoint"], "env")
                self.assertEqual(self.save(1, {"firecrawl": {"endpoint": fixed}}).status_code, 400)
                active = worker_settings(self.database, self.key)[1]["fetch_tools"]
                self.assertEqual(list(active), ["browserless_cloud", "firecrawl"])
                self.assertEqual(active["firecrawl"]["endpoint"], fixed)
                self.assertEqual(active["firecrawl"]["api_version"], "v2")
                self.assertEqual(self.save(1, {"firecrawl": {"api_version": "v1"}}).status_code, 200)
                self.assertEqual(worker_settings(self.database, self.key)[1]["fetch_tools"]["firecrawl"]["api_version"], "v1")
                self.assertEqual(self.save(2, {"firecrawl": {"api_version": "v3"}}).status_code, 400)
                with patch.dict("os.environ", {"SHOPSLEUTH_FIRECRAWL_API_VERSION": "v2"}):
                    current = self.read().json["providers"]["firecrawl"]
                    self.assertEqual(current["api_version"], "v2")
                    self.assertEqual(current["locked"]["api_version"], "SHOPSLEUTH_FIRECRAWL_API_VERSION")
                    self.assertEqual(self.save(2, {"firecrawl": {"api_version": "v1"}}).status_code, 400)

    def test_login_label_is_text_only_and_auth_destination_stays_fixed(self):
        import html
        from bs4 import BeautifulSoup
        visitor = self.app.test_client()
        public = lambda: BeautifulSoup(visitor.get("/").data.decode(), "html.parser")
        sign_in = lambda page: page.find("a", href="/login")
        self.assertEqual(sign_in(public()).get_text(strip=True), "Sign in with Authentik")
        self.login(["users", "admins"])
        label = "Continue <b> & verify"
        self.assertEqual(self.write_app(0, {"login_button_text": label}, csrf=False).status_code, 403)
        for invalid in ("", "a" * 49, "bad\ncontrol", 12):
            self.assertEqual(self.write_app(0, {"login_button_text": invalid}).status_code, 400)
        self.assertEqual(self.write_app(0, {"login_button_text": label}).status_code, 200)
        page = public()
        link = sign_in(page)
        self.assertEqual(link.get_text(strip=True), label)
        self.assertFalse(link.find("b"))
        self.assertIn(html.escape(label), str(link))
        self.assertEqual(self.read().json["app"]["login_button_text"], {"value": label, "source": "admin"})
        self.assertEqual(self.write_app(1, {"login_button_text": None}).status_code, 200)
        self.assertEqual(sign_in(public()).get_text(strip=True), "Sign in with Authentik")

    def write_app(self, revision, app, csrf=True):
        return self.client.post("/api/admin/settings", json={"revision": revision, "app": app},
                                headers=self.csrf if csrf else {})

    def test_runtime_policy_provenance_bounded_edit_and_reset(self):
        self.login(["users", "admins"])
        with patch.dict("os.environ", {"SHOPSLEUTH_RETAILER_READ_SECONDS": "5",
                                       "SHOPSLEUTH_MAX_ACTIVE_JOBS": "999"}):
            app = self.read().json["app"]
            self.assertEqual(app["retailer_read_seconds"]["value"], 5)
            self.assertEqual(app["retailer_read_seconds"]["env"], "SHOPSLEUTH_RETAILER_READ_SECONDS")
            self.assertEqual(app["max_active_jobs"]["value"], 25)
            self.assertTrue(app["max_active_jobs"]["invalid"])
            self.assertEqual(self.write_app(0, {"retailer_read_seconds": 6}, csrf=False).status_code, 403)
            for invalid in ({"retailer_read_seconds": True}, {"retailer_read_seconds": 0},
                            {"max_active_jobs": 51}, {"jobs_per_hour": 99}, {"database": "/tmp/other"}):
                self.assertEqual(self.write_app(0, invalid).status_code, 400)
            self.assertEqual(self.write_app(0, {"retailer_read_seconds": 6}).status_code, 400)
        self.assertEqual(self.write_app(0, {"retailer_read_seconds": 6}).status_code, 200)
        self.assertEqual(self.read().json["app"]["retailer_read_seconds"], {"value": 6, "source": "admin"})
        self.assertEqual(self.write_app(0, {"retailer_read_seconds": None}).status_code, 409)
        self.assertEqual(self.write_app(1, {"retailer_read_seconds": None}).status_code, 200)

    def test_saved_queue_limit_is_enforced_by_live_job_route(self):
        self.login(["users", "admins"])
        first = "https://merchant.example/product/one"
        second = "https://merchant.example/product/two"
        self.assertEqual(self.write_app(0, {"max_active_jobs": 1, "jobs_per_hour": 1}).status_code, 200)
        submit = lambda url: self.client.post("/api/jobs", json={"url": url}, headers=self.csrf)
        self.assertEqual(submit(first).status_code, 202)
        self.assertEqual(submit(second).status_code, 429)
        job = db.claim(self.database)
        db.finish(self.database, job["id"], {"evidence": []})
        self.assertEqual(submit(second).status_code, 429)
        self.assertEqual(self.write_app(1, {"jobs_per_hour": 2}).status_code, 200)
        self.assertEqual(submit(second).status_code, 202)

    def test_admin_health_is_private_and_reports_a_real_checkin(self):
        route = "/api/admin/health"
        self.assertEqual(self.client.get(route).status_code, 401)
        self.login(["users"])
        self.assertEqual(self.client.get(route).status_code, 403)
        self.login(["users", "admins"])
        db.enqueue(self.database, "health-fixture-owner", "https://merchant.example/product")
        self.assertEqual(self.client.get(route).json["worker"]["status"], "not_seen")
        db.worker_checkin(self.database, "f" * 40)
        with patch.dict("os.environ", {"SHOPSLEUTH_RELEASE": "a" * 40}):
            response = self.client.get(route)
            self.assertEqual(response.json["web_release"], "a" * 40)
            self.assertEqual(response.json["worker"]["release"], "f" * 40)
            self.assertEqual(response.json["worker"]["status"], "recent")
            self.assertEqual(response.json["queue"], {"queued": 1, "running": 0})
            self.assertNotIn(b"health-fixture-owner", response.data)
            self.assertNotIn(b"merchant.example", response.data)
            self.assertNotIn(self.database.encode(), response.data)
        with db.connection(self.database) as connection:
            connection.execute("UPDATE worker_checkins SET checked_at=checked_at-400")
        self.assertEqual(self.client.get(route).json["worker"]["status"], "stale")

    def test_worker_snapshot_propagates_non_default_timeout(self):
        from shopsleuth.settings import worker_settings
        self.login(["users", "admins"])
        self.assertEqual(self.write_app(0, {"retailer_read_seconds": 8}).status_code, 200)
        self.assertEqual(worker_settings(self.database, self.key)[1]["retailer_read_seconds"], 8)

    def test_settings_save_allows_same_owner_recheck_without_removing_history(self):
        self.login(["users", "admins"])
        url = "https://shop.example/recheck"
        owner = "unchanged-signed-in-owner"
        first = db.enqueue(self.database, owner, url)
        db.claim(self.database)
        db.finish(self.database, first, {"evidence": []})
        self.assertEqual(db.enqueue(self.database, owner, url), first)
        self.assertEqual(self.save(0, {"brave": {"enabled": True, "secret": FIXTURE_TOKEN}}).status_code, 200)
        second = db.enqueue(self.database, owner, url)
        self.assertNotEqual(second, first)
        self.assertEqual(db.enqueue(self.database, owner, url), second)
        self.assertEqual(db.get_job(self.database, owner, first)["status"], "done")


if __name__ == "__main__":
    unittest.main()
