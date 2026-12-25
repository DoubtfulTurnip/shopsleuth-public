import json
import os
import tempfile
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from cryptography.fernet import Fernet

from shopsleuth import db, settings


class SettingsOwnershipTests(TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = str(Path(tmp.name) / "owner.db")
        self.key = Fernet.generate_key()
        db.initialise(self.path)
        clean = patch.dict(os.environ, {}, clear=True)
        clean.start()
        self.addCleanup(clean.stop)

    def save(self, revision, area, values):
        return settings.save_settings(self.path, self.key, {"revision": revision, area: values})

    def test_env_value_owns_field_and_saved_value_returns_when_removed(self):
        self.save(0, "app", {"max_active_jobs": 10, "login_button_text": "Go to the app"})
        with patch.dict(os.environ, {"SHOPSLEUTH_MAX_ACTIVE_JOBS": "30", "SHOPSLEUTH_LOGIN_BUTTON_TEXT": "Sign in"}):
            app = settings.read_settings(self.path, self.key)["app"]
            self.assertEqual(app["max_active_jobs"]["value"], 30)
            self.assertEqual(app["max_active_jobs"]["env"], "SHOPSLEUTH_MAX_ACTIVE_JOBS")
            self.assertEqual(settings.app_policy(self.path, self.key)["login_button_text"], "Sign in")
            with self.assertRaisesRegex(settings.InvalidSettings, "SHOPSLEUTH_MAX_ACTIVE_JOBS"):
                self.save(1, "app", {"max_active_jobs": None})
        self.assertEqual(settings.app_policy(self.path, self.key)["max_active_jobs"], 10)
        self.assertEqual(settings.app_policy(self.path, self.key)["login_button_text"], "Go to the app")

    def test_blank_deployment_key_locks_and_does_not_expose_or_reuse_old_value(self):
        token = "browser-demo-stored-secret"
        self.save(0, "providers", {"brave": {"enabled": True, "secret": token}})
        for env, active in [("", False), ("deployment-credential", True)]:
            with patch.dict(os.environ, {"BRAVE_SEARCH_API_KEY": env}):
                view = settings.read_settings(self.path, self.key)
                record = view["providers"]["brave"]
                self.assertEqual(record["locked"]["secret"], "BRAVE_SEARCH_API_KEY")
                self.assertEqual(record["active"], active)
                self.assertNotIn(token, json.dumps(view))
                self.assertNotIn("deployment-credential", json.dumps(view))
                with self.assertRaisesRegex(settings.InvalidSettings, "BRAVE_SEARCH_API_KEY"):
                    self.save(1, "providers", {"brave": {"clear_secret": True}})
                worker = settings.worker_settings(self.path, self.key)[1]
                self.assertEqual(worker.get("BRAVE_SEARCH_API_KEY"), env or None)
        self.assertEqual(settings.worker_settings(self.path, self.key)[1].get("BRAVE_SEARCH_API_KEY"), token)

    def test_env_switches_work_without_saved_settings_and_cannot_be_overridden(self):
        with patch.dict(os.environ, {"SHOPSLEUTH_BRAVE_ENABLED": "true", "BRAVE_SEARCH_API_KEY": "env-brave-test-key"}):
            record = settings.read_settings(self.path, self.key)["providers"]["brave"]
            self.assertEqual(record["locked"]["enabled"], "SHOPSLEUTH_BRAVE_ENABLED")
            self.assertTrue(record["active"])
            self.assertEqual(settings.worker_settings(self.path, self.key)[1]["BRAVE_SEARCH_API_KEY"], "env-brave-test-key")
            with self.assertRaisesRegex(settings.InvalidSettings, "SHOPSLEUTH_BRAVE_ENABLED"):
                self.save(0, "providers", {"brave": {"enabled": False}})

    def test_ai_conflicting_environment_switches_fail_closed(self):
        with patch.dict(os.environ, {"SHOPSLEUTH_OPENROUTER_ENABLED": "1", "SHOPSLEUTH_OLLAMA_ENABLED": "1"}):
            view = settings.read_settings(self.path, self.key)
            self.assertTrue(view["providers"]["openrouter"]["conflict"])
            self.assertTrue(view["providers"]["ollama"]["conflict"])
            self.assertFalse(view["providers"]["openrouter"]["active"])
            self.assertNotIn("ollama", settings.worker_settings(self.path, self.key)[1])

    def test_environment_cloud_limit_and_priority_win_even_when_invalid(self):
        self.save(0, "providers", {"browserless_cloud": {"monthly_limit": 25, "priority": 14, "secret": "fixture-cloud-key"}})
        with patch.dict(os.environ, {"SHOPSLEUTH_BROWSERLESS_CLOUD_MONTHLY_LIMIT": "", "SHOPSLEUTH_BROWSERLESS_CLOUD_PRIORITY": "7"}):
            record = settings.read_settings(self.path, self.key)["providers"]["browserless_cloud"]
            self.assertEqual(record["monthly_limit"], 0)
            self.assertEqual(record["priority"], 7)
            self.assertEqual(record["locked"]["monthly_limit"], "SHOPSLEUTH_BROWSERLESS_CLOUD_MONTHLY_LIMIT")
            with self.assertRaisesRegex(settings.InvalidSettings, "SHOPSLEUTH_BROWSERLESS_CLOUD_PRIORITY"):
                self.save(1, "providers", {"browserless_cloud": {"priority": 8}})


    def test_web_endpoint_choices_are_revalidated_in_worker_snapshot(self):
        approved = "http://192.168.1.70:8080"
        with patch.dict(os.environ, {"SHOPSLEUTH_SEARXNG_ALLOWED_URLS": approved}):
            view = settings.read_settings(self.path, self.key)
            self.assertEqual(view["providers"]["searxng"]["endpoint_choices"], [approved])
            with self.assertRaises(settings.InvalidSettings):
                self.save(0, "providers", {"searxng": {"endpoint": "http://192.168.1.71:8080"}})
            self.save(0, "providers", {"searxng": {"endpoint": approved, "enabled": True}})
            self.assertEqual(settings.worker_settings(self.path, self.key)[1]["SHOPSLEUTH_SEARXNG_URL"], approved)
        self.assertNotIn("SHOPSLEUTH_SEARXNG_URL", settings.worker_settings(self.path, self.key)[1])
