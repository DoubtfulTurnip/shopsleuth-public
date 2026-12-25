import unittest

from shopsleuth.confirmation import required


class ConfirmationTests(unittest.TestCase):
    def test_disruptive_mutations_require_explicit_confirmation(self):
        for endpoint, body in (
            ("admin_settings", {"providers": {"brave": {"clear_secret": True}}}),
            ("admin_settings", {"providers": {"firecrawl": {"enabled": False}}}),
            ("admin_settings", {"providers": {"ollama": {"enabled": True}}}),
            ("admin_settings", {"providers": {"firecrawl": {"endpoint": ""}}}),
            ("admin_settings", {"app": {"login_button_text": None}}),
            ("notification_settings", {"changes": {"clear_secret": True}}),
            ("notification_settings", {"changes": {"enabled": False}}),
            ("notification_settings", {"changes": {"endpoint": ""}}),
            ("notification_test", {"channel": "gotify"}),
            ("profile_settings", {"keys": {"brave": None}}),
            ("profile_statistics", {"enabled": False}),
            ("admin_identity_settings", {"action": "discard"}),
            ("admin_identity_settings", {"action": "activate"}),
            ("admin_identity_settings", {"action": "groups"}),
            ("feedback_resolve", {"status": "closed"}),
            ("feedback_resolve", {"status": "resolved"}),
        ):
            with self.subTest(endpoint=endpoint, body=body):
                self.assertTrue(required(endpoint, body))

    def test_safe_mutations_and_invalid_payloads_keep_normal_validation(self):
        for endpoint, body in (
            ("admin_settings", {"providers": {"firecrawl": {"endpoint": "http://10.0.0.1:3002"}}}),
            ("admin_settings", {"providers": []}),
            ("notification_settings", {"changes": None}),
            ("profile_settings", {"keys": {"brave": "synthetic-key"}}),
            ("profile_statistics", {"enabled": True}),
            ("admin_identity_settings", {"action": "stage"}),
            ("feedback_resolve", {"status": "open"}),
            ("create_job", {"url": "https://example.test"}),
        ):
            with self.subTest(endpoint=endpoint, body=body):
                self.assertFalse(required(endpoint, body))
        self.assertFalse(required("admin_settings", []))
