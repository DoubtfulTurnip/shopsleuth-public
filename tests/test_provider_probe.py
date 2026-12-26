import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.fernet import Fernet
from shopsleuth import db, provider_probe, settings

KEY = "fixture-global-api-key"

class ProviderProbeTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = str(Path(temp.name) / "db.sqlite3")
        self.key = Fernet.generate_key().decode()
        db.initialise(self.path)
        env = patch.dict(os.environ, {}, clear=True)
        env.start()
        self.addCleanup(env.stop)

    def save(self, name, fields):
        return settings.save_settings(self.path, self.key, {"revision":settings.read_settings(self.path, self.key)["revision"], "providers": {name:fields}})

    @patch("shopsleuth.provider_probe.provider_json")
    def test_authenticated_metadata_only(self, request):
        for name, endpoint in {"openrouter":"https://openrouter.ai/api/v1/key", "openai":"https://api.openai.com/v1/models", "groq":"https://api.groq.com/openai/v1/models"}.items():
            self.save(name, {"secret":KEY})
            request.return_value = {"data": {"label":KEY}} if name == "openrouter" else {"data":[{"id":KEY}]}
            result = provider_probe.probe(self.path, self.key, name)
            self.assertEqual(request.call_args.args, (endpoint,))
            self.assertEqual(request.call_args.kwargs["headers"], {"Authorization":"Bearer " + KEY})
            self.assertNotIn("body", request.call_args.kwargs)
            self.assertNotIn(KEY, result)
            self.assertIn("is connected", result)
            self.assertIn("No AI analysis was run.", result)

    @patch("shopsleuth.provider_probe.provider_json")
    def test_fixed_quota_queries_and_header_auth(self, request):
        self.save("web_risk", {"secret":KEY})
        request.return_value = {}
        provider_probe.probe(self.path, self.key, "web_risk")
        self.assertEqual(request.call_args.kwargs["headers"], {"x-goog-api-key":KEY})
        self.assertEqual(request.call_args.kwargs["params"]["uri"], "https://example.com/")
        self.assertNotIn(KEY, str(request.call_args.kwargs["params"]))
        self.save("brave", {"secret":KEY})
        request.return_value = {"type":"search","web":{"results":[]}}
        provider_probe.probe(self.path, self.key, "brave")
        self.assertEqual(request.call_args.kwargs["params"]["q"], provider_probe.FIXTURE_QUERY)
        self.assertEqual(request.call_args.kwargs["headers"], {"X-Subscription-Token":KEY})

    @patch("shopsleuth.urlscan.provider_json")
    def test_urlscan_uses_saved_key_only_for_fixed_passive_probe(self, request):
        self.assertFalse(settings.read_settings(self.path,self.key)["providers"]["urlscan"]["active"])
        self.save("urlscan",{"secret":KEY,"enabled":True})
        snapshot=settings.worker_settings(self.path,self.key)[1]
        self.assertEqual(snapshot["URLSCAN_API_KEY"],KEY)
        public=settings.read_settings(self.path,self.key)["providers"]["urlscan"]
        self.assertTrue(public["active"])
        self.assertNotIn(KEY,str(public))
        request.return_value={"results":[]}
        self.assertIn("No website was scanned",provider_probe.probe(self.path,self.key,"urlscan"))
        self.assertIn("page.domain.keyword:example.com",request.call_args.kwargs["params"]["q"])
        self.assertEqual(request.call_args.kwargs["headers"],{"API-Key":KEY})
        with patch.dict(os.environ,{"URLSCAN_API_KEY":""}):
            self.assertFalse(settings.read_settings(self.path,self.key)["providers"]["urlscan"]["active"])

    @patch("shopsleuth.urlscan.provider_json")
    def test_urlscan_rejection_is_actionable_and_redacted(self, request):
        from shopsleuth.sources import ProviderHTTPError
        self.save("urlscan", {"secret": KEY})
        for status, expected, error in (
            (400, "copied the API key", provider_probe.ProbeConfiguration),
            (401, "permissions", provider_probe.ProbeConfiguration),
            (403, "permissions", provider_probe.ProbeConfiguration),
            (429, "request limit", provider_probe.ProbeUnavailable),
            (503, "temporarily unavailable", provider_probe.ProbeUnavailable),
        ):
            with self.subTest(status=status):
                request.side_effect = ProviderHTTPError(status)
                with self.assertRaisesRegex(error, expected) as caught:
                    provider_probe.probe(self.path, self.key, "urlscan")
                self.assertNotIn(KEY, str(caught.exception))
                self.assertNotIn("body", request.call_args.kwargs)

    @patch("shopsleuth.threat_feeds.download")
    def test_shared_feeds_default_off_admin_key_only_and_current_probe(self, download):
        from shopsleuth import profile
        from test_threat_feeds import PHISH, MALWARE
        for name,env,data in (("phishtank","PHISHTANK_APP_KEY",PHISH),("urlhaus","URLHAUS_AUTH_KEY",MALWARE)):
            self.assertFalse(settings.read_settings(self.path,self.key)["providers"][name]["active"])
            self.save(name,{"secret":KEY,"enabled":True})
            self.assertEqual(settings.worker_settings(self.path,self.key)[1][env],KEY)
            state=settings.read_settings(self.path,self.key)["providers"][name]
            self.assertTrue(state["active"])
            self.assertNotIn(KEY,str(state))
            self.assertNotIn(name,profile.read_profile(self.path,self.key,"fixture","session-key")["providers"])
            with self.assertRaises(settings.InvalidSettings):
                profile.save_profile(self.path,self.key,"fixture","session-key",{"revision":0,"keys":{name:KEY}})
            from shopsleuth import threat_feeds
            download.return_value=threat_feeds.parse(name,data)
            message=provider_probe.probe(self.path,self.key,name)
            self.assertIn("no website was scanned",message)
            download.assert_called_with(name,KEY,preview=True)
            self.assertEqual(threat_feeds.snapshot(self.path,self.key,name,KEY)[0],b"".join(sorted(download.return_value)))
            with patch.dict(os.environ,{env:""}):
                self.assertFalse(settings.read_settings(self.path,self.key)["providers"][name]["active"])
            self.save(name,{"enabled":False})
            with db.connection(self.path) as con:
                self.assertIsNone(con.execute("SELECT 1 FROM threat_feed_cache WHERE provider=?",(name,)).fetchone())

    @patch("shopsleuth.provider_probe.provider_json")
    def test_missing_or_env_blank_key_never_requests(self, request):
        with self.assertRaises(provider_probe.ProbeConfiguration):
            provider_probe.probe(self.path, self.key, "openai")
        self.save("openai", {"secret":KEY})
        with patch.dict(os.environ, {"OPENAI_API_KEY":""}):
            with self.assertRaises(provider_probe.ProbeConfiguration):
                provider_probe.probe(self.path, self.key, "openai")
        request.assert_not_called()

    @patch("shopsleuth.provider_probe.provider_json")
    def test_local_rejects_unapproved_origin(self, request):
        with patch.dict(os.environ, {"SHOPSLEUTH_OLLAMA_URL":"http://127.0.0.1:11434"}):
            with self.assertRaises(provider_probe.ProbeConfiguration):
                provider_probe.probe(self.path, self.key, "ollama")
        request.assert_not_called()

    @patch("shopsleuth.domain_context.dns", return_value=[{}])
    @patch("shopsleuth.domain_context.rdap", return_value=[{}])
    def test_keyless_checks_fixed_domain(self, rdap, dns):
        for name in ("dns_context", "rdap_context"):
            self.assertIn("is connected", provider_probe.probe(self.path, self.key, name))
        dns.assert_called_once_with("example.com")
        rdap.assert_called_once_with("example.com")

    def test_route_auth_csrf_confirmation_and_redacted_failures(self):
        import json
        import time
        from shopsleuth.web import create_app
        app = create_app({"TESTING": True, "DATABASE": self.path,
            "SECRET_KEY": "session-fixture-key-"*4, "SHOPSLEUTH_SETTINGS_KEY": self.key,
            "APP_URL":"https://app.example", "OIDC_ISSUER":"https://auth.example/test/",
            "OIDC_CLIENT_ID":"fixture", "OIDC_CLIENT_SECRET":"fixture",
            "ALLOWED_GROUPS":("users",), "OIDC_ADMIN_GROUPS":("admins",)})
        client = app.test_client()
        route = "/api/admin/provider-test"
        headers = {"X-CSRF-Token":"fixture-csrf"}
        self.assertEqual(client.post(route, json={"provider":"brave"}).status_code,401)
        def sign_in(admin):
            data = {"owner":"fixture","csrf":"fixture-csrf"}
            if admin: data.update(admin_group="admins",admin_until=int(time.time())+300)
            with db.connection(self.path) as con:
                con.execute("INSERT OR REPLACE INTO sessions VALUES (?,?,?)", ("v"*43,json.dumps(data),int(time.time())+300))
            client.set_cookie("__Host-shopsleuth", "v"*43, secure=True)
        with patch("shopsleuth.provider_probe.probe", return_value="Connection passed") as probe:
            sign_in(False)
            self.assertEqual(client.post(route, json={"provider":"brave","confirmed":True},headers=headers).status_code,403)
            sign_in(True)
            self.assertEqual(client.post(route,json={"provider":"brave","confirmed":True}).status_code,403)
            self.assertEqual(client.post(route,json={"provider":"brave"},headers=headers).status_code,400)
            self.assertEqual(client.post(route,json={"provider":"brave","confirmed":True,"url":"http://bad.example"},headers=headers).status_code,400)
            probe.assert_not_called()
            self.assertEqual(client.post(route,json={"provider":"brave","confirmed":True},headers=headers).status_code,200)
            probe.assert_called_once_with(self.path,self.key,"brave")
            probe.side_effect = provider_probe.ProbeConfiguration("urlscan.io rejected the test request.")
            failed = client.post(route, json={"provider":"urlscan","confirmed":True}, headers=headers)
            self.assertEqual(failed.status_code, 400)
            self.assertIn("rejected the test request", failed.json["error"])
            probe.side_effect = provider_probe.ProbeUnavailable("urlscan.io has reached its request limit.", 429)
            limited = client.post(route, json={"provider":"urlscan","confirmed":True}, headers=headers)
            self.assertEqual(limited.status_code, 429)
            self.assertIn("request limit", limited.json["error"])
            probe.side_effect = ValueError(KEY)
            failed = client.post(route,json={"provider":"openai"},headers=headers)
            self.assertEqual(failed.status_code,502)
            self.assertNotIn(KEY.encode(), failed.data)

    @patch("shopsleuth.provider_probe.provider_json")
    def test_local_success_exact_deployment_endpoints(self, request):
        with patch.dict(os.environ, {"SHOPSLEUTH_SEARXNG_URL":"http://192.168.10.10:8080/search"}):
            request.return_value = {"results":[]}
            self.assertEqual("SearXNG is connected. A test search worked.",provider_probe.probe(self.path,self.key,"searxng"))
            self.assertEqual(request.call_args.args,("http://192.168.10.10:8080/search",))
            self.assertEqual(request.call_args.kwargs["params"]["q"],provider_probe.FIXTURE_QUERY)
        with patch.dict(os.environ, {"SHOPSLEUTH_OLLAMA_LOCAL_ONLY":"1","SHOPSLEUTH_OLLAMA_URL":"http://192.168.10.20:11434","SHOPSLEUTH_OLLAMA_MODEL":"fixture:latest"}):
            request.return_value = {"data":[{"id":"fixture:latest"}]}
            self.assertEqual("Ollama is connected. Your selected model is listed. No AI analysis was run.",provider_probe.probe(self.path,self.key,"ollama"))
            request.return_value = {"data": []}
            self.assertEqual("Ollama is connected, but your selected model was not found. Choose another model. No AI analysis was run.",provider_probe.probe(self.path,self.key,"ollama"))
            request.assert_called_with("http://192.168.10.20:11434/v1/models", deadline=5)
            self.assertEqual(request.call_args.args,("http://192.168.10.20:11434/v1/models",))
