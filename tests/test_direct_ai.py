"""Direct cloud AI integrations, using only synthetic provider responses."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.fernet import Fernet
from shopsleuth import db, profile, settings, sources
from shopsleuth.confirmation import required
from shopsleuth.redaction import redact_credentials

FIXTURE = "fixture-direct-key"
PERSONAL = "fixture-personal-key"
EVIDENCE = [{"id": "E1", "facts": ["The page is titled Shop. https://example.com/path?fixture=1"]}]
ANSWER = {"summary": "The page is titled Shop.", "evidence_ids": ["E1"]}
MODELS = {"openai": "gpt-4.1-mini", "groq": "llama-3.3-70b-versatile"}
ENDPOINTS = {"openai": "https://api.openai.com/v1/chat/completions",
             "groq": "https://api.groq.com/openai/v1/chat/completions"}


def config(name):
    return {"enabled": True, "secret": FIXTURE, "model": MODELS[name],
            "input_usd_per_million": "0.5", "output_usd_per_million": "1",
            "max_estimated_usd": "0.01"}


def active(name):
    prefix = name.upper()
    return {f"{prefix}_API_KEY": FIXTURE, f"{prefix}_MODEL": MODELS[name],
            f"{prefix}_INPUT_USD_PER_MILLION": "0.5", f"{prefix}_OUTPUT_USD_PER_MILLION": "1",
            f"{prefix}_MAX_ESTIMATED_USD": "0.01"}


class DirectAITests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = str(Path(directory.name) / "app.db")
        db.initialise(self.path)
        self.key = Fernet.generate_key().decode()
        env = patch.dict(os.environ, {}, clear=True)
        env.start()
        self.addCleanup(env.stop)

    def update(self, revision, name, changes):
        return settings.save_settings(self.path, self.key, {"revision": revision, "providers": {name: changes}})

    def test_configurable_provider_single_selection_and_personal_key(self):
        for revision, name in enumerate(("openai", "groq")):
            with self.subTest(name=name):
                self.assertFalse(settings.read_settings(self.path, self.key)["providers"][name]["enabled"])
                view = self.update(revision, name, config(name))
                self.assertTrue(view["providers"][name]["active"])
                self.assertNotIn(FIXTURE, json.dumps(view))
                self.assertEqual(settings.worker_settings(self.path, self.key)[1], active(name))
                profile.save_profile(self.path, self.key, "alice", "session-secret", {
                    "revision": revision, "keys": {name: PERSONAL}})
                mine = settings.worker_settings(self.path, self.key, owner="alice")[1]
                self.assertEqual(mine[f"{name.upper()}_API_KEY"], PERSONAL)
                self.assertTrue(mine["personal_profile"])
                self.assertEqual(settings.worker_settings(self.path, self.key, owner="bob")[1], active(name))
                view_profile = profile.read_profile(self.path, self.key, "alice", "session-secret")
                self.assertTrue(view_profile["providers"][name]["personal"])
                self.assertNotIn(PERSONAL, json.dumps(view_profile))
        self.assertFalse(view["providers"]["openai"]["enabled"])

    def test_environment_lock_and_conflict_fail_closed(self):
        with patch.dict(os.environ, {"SHOPSLEUTH_OPENAI_ENABLED": "1", **active("openai")}):
            view = settings.read_settings(self.path, self.key)
            self.assertTrue(view["providers"]["openai"]["active"])
            self.assertEqual(view["providers"]["openai"]["locked"]["model"], "OPENAI_MODEL")
            with self.assertRaises(settings.InvalidSettings):
                self.update(0, "openai", {"model": "new-model"})
            with self.assertRaises(settings.InvalidSettings):
                self.update(0, "groq", config("groq"))
            with patch.dict(os.environ, {"SHOPSLEUTH_GROQ_ENABLED": "1", **active("groq")}):
                self.assertEqual(settings.worker_settings(self.path, self.key)[1], {})
        with patch.dict(os.environ, {"OPENAI_API_KEY": FIXTURE}):
            self.assertEqual(settings.worker_settings(self.path, self.key)[1], {})

    def test_invalid_models_pricing_and_endpoint_rejected(self):
        for name in MODELS:
            for invalid in ({"model": "../path"}, {"input_usd_per_million": "NaN"},
                            {"max_estimated_usd": "2"}, {"endpoint": "https://unapproved.example"}):
                with self.subTest(name=name, invalid=invalid), self.assertRaises(settings.InvalidSettings):
                    self.update(0, name, config(name) | invalid)
            self.assertTrue(required("admin_settings", {"providers": {name: {"enabled": True}}}))

    def test_known_automatic_search_systems_are_not_configurable(self):
        for name, model in (("openai", "gpt-4o-search-preview"), ("groq", "groq/compound")):
            with self.subTest(name=name):
                with self.assertRaises(settings.InvalidSettings):
                    self.update(settings.read_settings(self.path, self.key)["revision"], name, config(name) | {"model": model})
                with patch.object(sources, "provider_json") as call:
                    self.assertIsNone(sources.synthesis(EVIDENCE, settings=active(name) | {f"{name.upper()}_MODEL": model}))
                    call.assert_not_called()

    def test_synthesis_fixed_endpoints_and_bounded_tokens(self):
        response = {"choices": [{"finish_reason": "stop", "message": {"content": json.dumps(ANSWER)}}]}
        for name in MODELS:
            with self.subTest(name=name), patch.object(sources, "provider_json", return_value=response) as call:
                self.assertEqual(sources.synthesis(EVIDENCE, settings=active(name)), ANSWER)
                self.assertEqual(call.call_args.args[0], ENDPOINTS[name])
                kwargs = call.call_args.kwargs
                self.assertEqual(kwargs["headers"]["Authorization"], "Bearer " + FIXTURE)
                self.assertEqual(kwargs["body"]["max_completion_tokens"], 160)
                self.assertNotIn("max_tokens", kwargs["body"])
                self.assertNotIn("fixture=1", str(kwargs["body"]))
                self.assertEqual(kwargs["body"]["response_format"], {"type": "json_object"})

    def test_invalid_budget_conflicting_snapshot_and_no_fallback(self):
        with patch.object(sources, "provider_json", side_effect=ValueError) as call:
            for name in MODELS:
                prefix = name.upper()
                for invalid in ({f"{prefix}_MODEL": ""}, {f"{prefix}_MAX_ESTIMATED_USD": "0.03"},
                                {f"{prefix}_INPUT_USD_PER_MILLION": "0.0", f"{prefix}_OUTPUT_USD_PER_MILLION": "9999"}):
                    self.assertIsNone(sources.synthesis(EVIDENCE, settings=active(name) | invalid))
            self.assertIsNone(sources.synthesis(EVIDENCE, settings=active("openai") | active("groq")))
            call.assert_not_called()
            with self.assertRaises(ValueError):
                sources.synthesis(EVIDENCE, settings=active("groq"))
            call.assert_called_once()

    def test_direct_credential_redaction(self):
        for name in MODELS:
            self.assertEqual(redact_credentials(FIXTURE, active(name)), "[redacted]")


    def test_model_catalog_only_returns_filtered_safe_ids(self):
        for name, endpoint in (("openai", "https://api.openai.com/v1/models"),
                               ("groq", "https://api.groq.com/openai/v1/models")):
            result = {"data": [{"id": MODELS[name]}, {"id": "whisper-large"},
                               {"id": "gpt-4o-realtime-preview"}, {"id": "gpt-4o-image"},
                               {"id": FIXTURE}, {"id": "../etc"}, {"id": 42}]}
            with patch.object(sources, "provider_json", return_value=result) as call:
                self.assertEqual(sources.direct_model_catalog(name, FIXTURE), [MODELS[name]])
                self.assertEqual(call.call_args.args[0], endpoint)
                self.assertEqual(call.call_args.kwargs["headers"], {"Authorization": "Bearer " + FIXTURE})
                self.assertNotIn("body", call.call_args.kwargs)

    def test_model_catalog_route_admin_csrf_and_saved_key_only(self):
        import time
        from shopsleuth.web import create_app
        app = create_app({"TESTING": True, "DATABASE": self.path,
                         "SECRET_KEY": "session-key-" * 4, "SHOPSLEUTH_SETTINGS_KEY": self.key,
                         "APP_URL": "https://app.example", "OIDC_ISSUER": "https://auth.example/test/",
                         "OIDC_CLIENT_ID": "fixture", "OIDC_CLIENT_SECRET": "fixture",
                         "ALLOWED_GROUPS": ("users",), "OIDC_ADMIN_GROUPS": ("admins",)})
        self.update(0, "openai", config("openai"))
        client = app.test_client()
        route = "/api/admin/direct-models"
        self.assertEqual(client.post(route, json={"provider": "openai"}).status_code, 401)
        def sign_in(admin):
            values = {"owner": "alice", "csrf": "fixture-csrf"}
            if admin:
                values.update(admin_group="admins", admin_until=int(time.time())+300)
            with db.connection(self.path) as con:
                con.execute("INSERT OR REPLACE INTO sessions VALUES (?,?,?)", ("x"*43, json.dumps(values), int(time.time())+300))
            client.set_cookie("__Host-shopsleuth", "x"*43, secure=True)
        headers = {"X-CSRF-Token": "fixture-csrf"}
        with patch.object(sources, "direct_model_catalog", return_value=[MODELS["openai"]]) as call:
            sign_in(False)
            self.assertEqual(client.post(route, json={"provider": "openai"}, headers=headers).status_code, 403)
            sign_in(True)
            self.assertEqual(client.post(route, json={"provider": "openai"}).status_code, 403)
            self.assertEqual(client.post(route, json={"provider": "openai", "endpoint": "https://bad.example"}, headers=headers).status_code, 400)
            call.assert_not_called()
            result = client.post(route, json={"provider": "openai"}, headers=headers)
            self.assertEqual(result.status_code, 200)
            self.assertEqual(result.json, {"models": [MODELS["openai"]]})
            call.assert_called_once_with("openai", FIXTURE)
            self.assertEqual(client.post(route, json={"provider": "openai", "refresh": False}, headers=headers).json, result.json)
            self.assertEqual(call.call_count, 1)

    def test_direct_sync_is_scoped_to_provider_and_credential(self):
        from collections import OrderedDict
        with patch.object(sources, "_direct_cache", OrderedDict()), patch.object(sources, "direct_model_catalog",
                side_effect=[["gpt-alpha"], ["gpt-beta"], ["groq-alpha"]]) as call:
            self.assertEqual(sources.synced_direct_models("openai", "fixture-one"), ["gpt-alpha"])
            self.assertEqual(sources.synced_direct_models("openai", "fixture-one", True), ["gpt-alpha"])
            self.assertEqual(sources.synced_direct_models("openai", "fixture-two"), ["gpt-beta"])
            self.assertEqual(sources.synced_direct_models("groq", "fixture-one"), ["groq-alpha"])
            self.assertEqual(call.call_count, 3)
            self.assertNotIn("fixture-one", repr(sources._direct_cache))
            self.assertNotIn("fixture-two", repr(sources._direct_cache))

