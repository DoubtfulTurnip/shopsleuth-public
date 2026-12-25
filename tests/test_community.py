import json
import tempfile
import time
import unittest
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

    def add(self, owner, idx, **metadata):
        url = f"https://shop.example/item-{idx}"
        context = community.prepare(self.secret, owner, url, metadata)
        jid = db.enqueue(self.path, owner, url, context=context)
        yesterday = int(time.time()) - 86400
        with db.connection(self.path) as connection:
            connection.execute("UPDATE jobs SET created=?,started=?,finished=?,status='done' WHERE id=?",
                               (yesterday, yesterday, yesterday, jid))
        return jid

    def test_profile_default_opt_out_and_past_contributions(self):
        self.sign_in("a")
        self.assertEqual(self.client.get("/api/profile/statistics").json, {"enabled": True})
        self.assertEqual(self.client.post("/api/profile/statistics", json={"enabled": False}).status_code, 403)
        self.assertEqual(self.client.post("/api/profile/statistics", json={"enabled": False},
                                         headers={"X-CSRF-Token": "test"}).status_code, 400)
        self.assertTrue(self.client.get("/api/profile/statistics").json["enabled"])
        past = self.add("a", 1, category="ordinary")
        self.assertEqual(self.client.post("/api/profile/statistics", json={"enabled": False},
                                         headers=self.headers).json, {"enabled": False})
        disabled = self.add("a", 2, category="ordinary")
        self.client.post("/api/profile/statistics", json={"enabled": True}, headers=self.headers)
        with db.connection(self.path) as connection:
            for jid in (past, disabled):
                self.assertEqual(connection.execute("SELECT eligible FROM job_context WHERE job_id=?",
                                                    (jid,)).fetchone()["eligible"], 0)

    def test_anonymous_aggregate_no_small_cohorts_or_sensitive_checks(self):
        for idx in range(4):
            self.add(f"person{idx}", idx, category="ordinary")
        for idx in range(10):
            self.add(f"private{idx}", idx, category="sensitive")
            self.add(f"unknown{idx}", idx, source="instagram")
            self.add(f"notes{idx}", idx, category="ordinary", notes="private text")
        self.assertEqual(community.summary(self.path), {"available": False})
        self.add("fifth", 9, category="ordinary")
        self.assertEqual(community.summary(self.path),
                         {"available": True, "checks": 5, "contributors": 5})
        community.set_sharing(self.path, "fifth", False)
        self.assertEqual(community.summary(self.path), {"available": False})

    def test_sensitive_url_query_and_invalid_fields(self):
        for url in ("https://adult.example/item", "https://shop.example/sex-toy",
                    "https://shop.example/regular?tracking=x"):
            value = community.prepare(self.secret, "a", url, {"category": "ordinary"})
            self.assertEqual(value[2], 0)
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
        self.sign_in("b")
        self.assertEqual(self.client.get("/api/jobs/" + jid).status_code, 404)
        self.assertNotIn(b"<private>", self.client.get("/").data)
