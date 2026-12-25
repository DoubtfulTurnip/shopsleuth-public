import json
import tempfile
import time
import unittest
from unittest.mock import patch
from pathlib import Path

from shopsleuth import community, db
from shopsleuth.web import create_app


class CommunityTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = str(Path(tmp.name) / "test.db")
        self.secret = "context-test-key-" * 3
        self.app = create_app({
            "TESTING": True, "DATABASE": self.path, "SECRET_KEY": self.secret,
            "APP_URL": "https://shop.example", "OIDC_ISSUER": "https://auth.example/shop/",
            "OIDC_CLIENT_ID": "test", "OIDC_CLIENT_SECRET": "test", "ALLOWED_GROUPS": ("users",),
        })
        self.client = self.app.test_client()
        self.headers = {"X-CSRF-Token": "test", "X-Confirm-Destructive": "yes"}

    def sign_in(self, owner):
        sid = "x" * 43
        with db.connection(self.path) as connection:
            connection.execute("INSERT OR REPLACE INTO sessions VALUES (?, ?, ?)",
                               (sid, json.dumps({"owner": owner, "csrf": "test"}), int(time.time()) + 300))
        self.client.set_cookie("__Host-shopsleuth", sid, secure=True)

    def add(self, owner, idx, *, classified=False, **metadata):
        url = f"https://shop.example/item-{idx}"
        context = community.prepare(self.secret, owner, url, metadata)
        jid = db.enqueue(self.path, owner, url, context=context,
                         community_candidate=community.candidate_allowed(url, metadata))
        self.assertEqual(db.claim(self.path)["id"], jid)
        db.finish(self.path, jid, {"evidence": ["fixture"]}, community_eligible=classified)
        yesterday = int(time.time()) - 86400
        with db.connection(self.path) as connection:
            connection.execute("UPDATE jobs SET created=?,started=?,finished=? WHERE id=?",
                               (yesterday, yesterday, yesterday, jid))
        return jid

    def test_profile_default_opt_out_and_past_contributions(self):
        self.sign_in("a")
        self.assertEqual(self.client.get("/api/profile/statistics").json, {"enabled": True})
        self.assertEqual(self.client.post("/api/profile/statistics", json={"enabled": False}).status_code, 403)
        self.assertEqual(self.client.post("/api/profile/statistics", json={"enabled": False},
                                         headers={"X-CSRF-Token": "test"}).status_code, 400)
        self.assertTrue(self.client.get("/api/profile/statistics").json["enabled"])
        past = self.add("a", 1, classified=True)
        pending = db.enqueue(self.path, "a", "https://shop.example/pending", community_candidate=True)
        self.assertEqual(db.claim(self.path)["id"], pending)
        self.assertEqual(self.client.post("/api/profile/statistics", json={"enabled": False},
                                         headers=self.headers).json, {"enabled": False})
        # Opt-in does not resurrect previous work or a still-running check.
        self.client.post("/api/profile/statistics", json={"enabled": True}, headers=self.headers)
        db.finish(self.path, pending, {"evidence": ["fixture"]}, community_eligible=True)
        self.client.post("/api/profile/statistics", json={"enabled": False}, headers=self.headers)
        disabled = self.add("a", 2, classified=True)
        self.client.post("/api/profile/statistics", json={"enabled": True}, headers=self.headers)
        with db.connection(self.path) as connection:
            for jid in (past, pending, disabled):
                self.assertIsNone(connection.execute("SELECT eligible FROM community_eligibility WHERE job_id=?",
                                                     (jid,)).fetchone())

    def test_anonymous_aggregate_no_small_cohorts_or_sensitive_checks(self):
        for idx in range(4):
            self.add(f"person{idx}", idx, classified=True)
        for idx in range(10):
            self.add(f"private{idx}", idx, classified=True, category="sensitive")
            self.add(f"unknown{idx}", idx, category="ordinary")
            self.add(f"notes{idx}", idx, classified=True, notes="private text")
        self.assertEqual(community.summary(self.path), {"available": False})
        self.add("fifth", 9, classified=True)
        self.assertEqual(community.summary(self.path),
                         {"available": True, "checks": 5, "contributors": 5})
        community.set_sharing(self.path, "fifth", False)
        self.assertEqual(community.summary(self.path), {"available": False})

    def test_legacy_client_categories_cannot_grant_eligibility(self):
        self.sign_in("a")
        url = "https://shop.example/item"
        response = self.client.post("/api/jobs", json={"url": url, "category": "ordinary"}, headers=self.headers)
        jid = response.json["id"]
        self.assertEqual(db.claim(self.path)["id"], jid)
        db.finish(self.path, jid, {"evidence": ["fixture"]})
        with db.connection(self.path) as connection:
            self.assertIsNone(connection.execute("SELECT eligible FROM community_eligibility WHERE job_id=?",
                                                 (jid,)).fetchone())
        response = self.client.post("/api/jobs", json={"url": url, "category": "sensitive"}, headers=self.headers)
        private = response.json["id"]
        self.assertNotEqual(private, jid)
        self.assertEqual(db.claim(self.path)["id"], private)
        db.finish(self.path, private, {"evidence": ["fixture"]}, community_eligible=True)
        with db.connection(self.path) as connection:
            self.assertIsNone(connection.execute("SELECT eligible FROM community_eligibility WHERE job_id=?",
                                                 (private,)).fetchone())

    def test_legacy_eligible_rows_are_not_counted_after_upgrade(self):
        yesterday = int(time.time()) - 86400
        for idx in range(5):
            jid = self.add(f"legacy-{idx}", idx, source="instagram")
            with db.connection(self.path) as connection:
                connection.execute("UPDATE job_context SET eligible=1 WHERE job_id=?", (jid,))
                connection.execute("UPDATE jobs SET created=?, finished=? WHERE id=?", (yesterday, yesterday, jid))
        # The new additive table is never backfilled from old user selections.
        db.initialise(self.path)
        self.assertEqual(community.summary(self.path), {"available": False})

    def test_caps_rounding_and_completed_utc_window_unchanged(self):
        for idx in range(6):
            self.add(f"owner-{idx}", idx, classified=True)
        for idx in range(9):
            self.add("owner-0", idx+20, classified=True)
        self.assertEqual(community.summary(self.path), {"available": True, "checks": 10, "contributors": 5})

    def test_notes_query_fragment_and_invalid_fields_excluded(self):
        for url, metadata in (
            ("https://shop.example/regular?tracking=x", {}),
            ("https://shop.example/regular", {"url": "https://shop.example/regular#private"}),
            ("https://shop.example/regular", {"notes": "private"}),
            ("https://shop.example/regular", {"category": "sensitive"}),
        ):
            self.assertFalse(community.candidate_allowed(url, metadata))
        self.sign_in("a")
        for metadata in ({"source": "bad"}, {"category": "untrusted"}, {"notes": "x"*601},
                         {"notes": 123}):
            r = self.client.post("/api/jobs", json={"url": "https://shop.example/", **metadata}, headers=self.headers)
            self.assertEqual(r.status_code, 400)

    def test_context_encrypted_owner_only_and_dedup(self):
        self.sign_in("a")
        data = {"url": "https://shop.example/", "source": "instagram", "notes": "<private>"}
        created = self.client.post("/api/jobs", json=data, headers=self.headers)
        self.assertEqual(created.status_code, 202)
        jid = created.json["id"]
        dup = self.client.post("/api/jobs", json=data, headers=self.headers)
        self.assertEqual(dup.json["id"], jid)
        changed = self.client.post("/api/jobs", json={**data, "notes": "another"}, headers=self.headers)
        self.assertNotEqual(changed.json["id"], jid)
        r = self.client.get("/api/jobs/" + jid)
        self.assertEqual(r.json["context"], {"source": "Instagram", "notes": "<private>"})
        with db.connection(self.path) as connection:
            value = connection.execute("SELECT payload,eligible FROM job_context WHERE job_id=?", (jid,)).fetchone()
            self.assertNotIn(b"<private>", value["payload"])
            self.assertEqual(value["eligible"], 0)
            self.assertNotIn("category", community.decode(self.secret, value["payload"]))
        self.sign_in("b")
        self.assertEqual(self.client.get("/api/jobs/" + jid).status_code, 404)
        self.assertNotIn(b"<private>", self.client.get("/").data)
