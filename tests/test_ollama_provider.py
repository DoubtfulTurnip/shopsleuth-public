"""Exercise settings, private routing, synthesis, and provider switching."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from cryptography.fernet import Fernet

from shopsleuth import db, settings, sources

ENDPOINT = "http://192.168.1.70:11434"
MODEL = "qwen3:4b"
EVIDENCE = [{"id": "E1", "facts": ["A public result. https://example.org/private?token=hidden"], "url": "https://example.com/private?token=secret"}]


class OllamaProviderTests(unittest.TestCase):
    def setUp(self):
        scan = patch.dict("os.environ", {"SHOPSLEUTH_OLLAMA_LOCAL_ONLY": "1"})
        scan.start()
        self.addCleanup(scan.stop)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = str(Path(folder.name) / "test.db")
        self.key = Fernet.generate_key()
        db.initialise(self.path)

    def update(self, revision, name, **changes):
        return settings.save_settings(self.path, self.key, {"revision": revision, "providers": {name: changes}})

    def test_needs_local_only_deployment_confirmation(self):
        with patch.dict("os.environ", {"SHOPSLEUTH_OLLAMA_LOCAL_ONLY": "0", "SHOPSLEUTH_OLLAMA_URL": ENDPOINT}):
            with self.assertRaises(settings.InvalidSettings):
                self.update(0, "ollama", enabled=True, model=MODEL)

    def test_fixed_endpoint_is_required_and_its_source_reported(self):
        with patch.dict("os.environ", {"SHOPSLEUTH_OLLAMA_URL": ""}):
            with self.assertRaises(settings.InvalidSettings):
                self.update(0, "ollama", enabled=True, model=MODEL)
        with patch.dict("os.environ", {"SHOPSLEUTH_OLLAMA_URL": ENDPOINT}):
            for changes in ({"endpoint": ENDPOINT}, {"model": "qwen3:4b-cloud"}, {"model": "qwen3-cloud"}):
                with self.assertRaises(settings.InvalidSettings):
                    self.update(0, "ollama", **changes)
            view = self.update(0, "ollama", enabled=True, model=MODEL)
            self.assertTrue(view["providers"]["ollama"]["active"])
            self.assertEqual(view["providers"]["ollama"]["locked"]["endpoint"], "SHOPSLEUTH_OLLAMA_URL")
            self.assertEqual(settings.worker_settings(self.path, self.key)[1]["ollama"]["endpoint"], ENDPOINT)

    def test_enabling_a_provider_switches_without_losing_other_configuration(self):
        with patch.dict("os.environ", {"SHOPSLEUTH_OLLAMA_URL": ENDPOINT}):
            self.update(0, "openrouter", enabled=True, secret="fixture-key", model="vendor/model",
                        input_usd_per_million="1", output_usd_per_million="2", max_estimated_usd="0.01")
            view = self.update(1, "ollama", enabled=True, model=MODEL)
            self.assertFalse(view["providers"]["openrouter"]["enabled"])
            active = settings.worker_settings(self.path, self.key)[1]
            self.assertIn("ollama", active)
            self.assertNotIn("OPENROUTER_API_KEY", active)
            view = self.update(2, "openrouter", enabled=True)
            self.assertFalse(view["providers"]["ollama"]["enabled"])
            self.assertEqual(view["providers"]["ollama"]["model"], MODEL)
            self.assertNotIn("ollama", settings.worker_settings(self.path, self.key)[1])

    def test_ollama_receives_only_bounded_evidence_no_fallback_or_proxy(self):
        response = MagicMock(status_code=200, headers={"Content-Type": "application/json"})
        expected = {"summary": "A public result was found.", "evidence_ids": ["E1"]}
        response.iter_content.return_value = [json.dumps({"message": {"content": json.dumps(expected)}}).encode()]
        session = MagicMock()
        session.post.return_value.__enter__.return_value = response
        with patch.dict("os.environ", {"SHOPSLEUTH_OLLAMA_URL": ENDPOINT}), \
                patch("requests.Session") as factory, patch.object(sources, "provider_json") as cloud:
            factory.return_value.__enter__.return_value = session
            active = {"ollama": {"endpoint": ENDPOINT, "model": MODEL}, "OPENROUTER_API_KEY": "legacy"}
            self.assertEqual(sources.synthesis(EVIDENCE, settings=active), expected)
            self.assertFalse(session.trust_env)
            args, kwargs = session.post.call_args
            self.assertEqual(args, (ENDPOINT + "/api/chat",))
            self.assertFalse(kwargs["allow_redirects"])
            self.assertNotIn("private?token", str(kwargs))
            self.assertIn("[link omitted]", str(kwargs))
            self.assertNotIn("legacy", str(kwargs))
            response.status_code = 302
            with self.assertRaises(ValueError):
                sources.synthesis(EVIDENCE, settings=active)
            cloud.assert_not_called()

    def test_both_providers_cannot_be_enabled_in_one_request(self):
        with self.assertRaises(settings.InvalidSettings):
            settings.save_settings(self.path, self.key, {
                "revision": 0, "providers": {"openrouter": {"enabled": True}, "ollama": {"enabled": True}},
            })

    def test_runtime_endpoint_change_fails_closed(self):
        with patch.dict("os.environ", {"SHOPSLEUTH_OLLAMA_URL": "http://127.0.0.1:11434"}), \
                patch("requests.Session") as factory:
            self.assertIsNone(sources.synthesis(EVIDENCE, settings={"ollama": {"endpoint": ENDPOINT, "model": MODEL}}))
            factory.assert_not_called()
