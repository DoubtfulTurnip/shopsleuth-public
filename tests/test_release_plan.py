import unittest

from scripts.release_plan import plan


class ReleasePlanTests(unittest.TestCase):
    def test_build_requires_a_runtime_input(self):
        self.assertIsNone(plan({}, ["docs/help.md", "compose.yml", "tests/test_apps.py"], []))
        self.assertEqual(plan({}, ["shopsleuth/web.py"], []), "v0.1.0")

    def test_bumps_sort_numerically_and_allow_explicit_bump(self):
        tags = ["v0.2.9", "v0.2.10", "v1.0.0-rc.1"]
        self.assertEqual(plan({}, ["Dockerfile"], tags), "v0.2.11")
        self.assertEqual(plan({"body": "Version bump: minor"}, ["requirements.txt"], tags), "v0.3.0")
        self.assertEqual(plan({"body": "Version bump: major"}, ["requirements.txt"], tags), "v1.0.0")

    def test_bot_and_explicit_skip_do_not_release(self):
        self.assertIsNone(plan({"user": {"type": "Bot"}}, ["requirements.txt"], []))
        self.assertIsNone(plan({"title": "maintenance [skip release]"}, ["Dockerfile"], []))
