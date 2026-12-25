import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.fernet import Fernet
from shopsleuth import db, shares, worker, investigate, community
from shopsleuth.web import create_app

from test_classification import URL, html


class ShareTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = str(Path(tmp.name) / "db")
        self.secret = "a" * 40
        self.key = Fernet.generate_key().decode()
        self.app = create_app(dict(TESTING=True, DATABASE=self.path, APP_URL="https://shop.example",
                                   OIDC_ISSUER="https://auth.example/application/o/shop/", OIDC_CLIENT_ID="fixture",
                                   OIDC_CLIENT_SECRET="fixture", SECRET_KEY=self.secret, ALLOWED_GROUPS=("users",),
                                   OIDC_ADMIN_GROUPS=("admins",), SHOPSLEUTH_SETTINGS_KEY=self.key))
        self.alice = self.user("alice")
        self.bob = self.user("bob")
        self.guest = self.app.test_client()
        self.headers = {"X-CSRF-Token":"fixture-csrf", "X-Confirm-Destructive":"yes"}

    def user(self, owner):
        client = self.app.test_client()
        sid = owner[0] * 43
        with db.connection(self.path) as conn:
            conn.execute("INSERT INTO sessions VALUES (?, ?, ?)", (sid, json.dumps(
                {"owner": owner, "csrf": "fixture-csrf"}), int(time.time()) + 300))
        client.set_cookie("__Host-shopsleuth", sid, secure=True)
        return client

    def run_job(self, job_id):
        with patch.object(worker.Config, "DATABASE", self.path), \
             patch.object(worker.Config, "SHOPSLEUTH_SETTINGS_KEY", self.key), \
             patch.object(worker.Config, "BLOCKED_SUFFIXES", ()), \
             patch.object(investigate, "fetch", return_value=(URL, html())), \
             patch.object(investigate, "threat", return_value=[]), \
             patch.object(investigate, "search", return_value=[{"source":"Search reference","url":"https://another.example/q?private=secret", "facts":["PRIVATE-TEXT"]}]), \
             patch.object(investigate, "synthesis", return_value={"summary":"PRIVATE-AI","evidence_ids":[]}), \
             patch.object(worker, "claim", side_effect=[db.claim(self.path), StopIteration]):
            with self.assertRaises(StopIteration):
                worker.run()

    def share(self, job):
        return self.alice.post("/api/history/" + job + "/share", json={"confirmed": True}, headers=self.headers)

    def resolve(self, token):
        return self.guest.post("/api/shared/report",json={"token": token})

    def test_isolation_and_rotation(self):
        community.set_sharing(self.path, "alice", False)
        job = self.alice.post("/api/jobs",json={"url":URL},headers=self.headers).json["id"]
        self.run_job(job)
        self.assertEqual(self.guest.get("/history").status_code,401)
        self.assertEqual(self.guest.get("/api/history").status_code,401)
        self.assertEqual(self.guest.get("/api/jobs/" + job).status_code,401)
        self.assertEqual(self.guest.post("/api/jobs",json={"url":URL}).status_code,401)
        self.assertEqual(self.bob.get("/api/history").json["jobs"],[])
        self.assertEqual(self.bob.post("/api/history/" + job + "/share",json={"confirmed": True},headers=self.headers).status_code,404)
        self.assertEqual(self.alice.post("/api/history/" + job + "/share",json={"confirmed": True}).status_code,403)
        self.assertEqual(self.alice.post("/api/history/" + job + "/share",json={},headers=self.headers).status_code,400)
        self.assertEqual(self.alice.get("/api/history").json["jobs"][0]["preview"]["price"],"NZD 499.00")
        response = self.share(job)
        self.assertEqual(response.status_code,201)
        active = response.json
        initial = active["link_fragment"]
        with db.connection(self.path) as conn:
            stored = str(tuple(conn.execute("SELECT * FROM public_shares").fetchone()))
            self.assertNotIn(initial,stored)
            self.assertNotIn("PRIVATE-AI",stored)
        guest = self.resolve(initial)
        self.assertEqual(guest.status_code,200)
        self.assertEqual(guest.headers["Cache-Control"],"no-store")
        self.assertIn("noindex",guest.headers["X-Robots-Tag"])
        self.assertEqual(guest.json,active["preview"])
        for private in ("alice",URL,"PRIVATE-TEXT","PRIVATE-AI","Example Coffee Machine","another.example"):
            self.assertNotIn(private,guest.data.decode())
        with patch.object(shares.time,"time",return_value=active["rotates_at"]):
            self.assertEqual(self.resolve(initial).status_code,404)
            latest = shares.history(self.path,"alice",self.secret,1)["shares"][0]
            self.assertNotEqual(latest["link_fragment"],initial)
            self.assertEqual(self.resolve(latest["link_fragment"]).status_code,200)
            self.assertEqual(shares.resolve(self.path,self.secret,initial),None)
        self.assertEqual(self.bob.post("/api/shares/"+active["id"]+"/revoke",json={"confirmed":True},headers=self.headers).status_code,404)
        self.assertEqual(self.alice.post("/api/shares/"+active["id"]+"/revoke",json={},headers=self.headers).status_code,400)
        self.assertEqual(self.alice.post("/api/shares/"+active["id"]+"/revoke",json={"confirmed":True},headers=self.headers).status_code,204)
        self.assertEqual(self.resolve(initial).status_code,404)
        self.assertEqual(self.resolve(latest["link_fragment"]).status_code,404)
        self.assertIn("noindex",self.guest.get("/shared").headers["X-Robots-Tag"])

    def test_private_and_legacy_share_denied(self):
        for body in ({"url":URL,"notes":"private note"}, {"url":URL+"?session=private"}, {"url":URL+"#private"}, {"url":URL,"category":"sensitive"}):
            job = self.alice.post("/api/jobs",json=body,headers=self.headers).json["id"]
            db.claim(self.path)
            db.finish(self.path,job,{"evidence":[]})
            self.assertEqual(self.share(job).status_code,404)
        old = db.enqueue(self.path,"alice","https://other.example/p/unknown")
        db.claim(self.path)
        db.finish(self.path,old,{"evidence":[]})
        self.assertEqual(self.share(old).status_code,404)

    def test_invalid_page_and_unknown_token(self):
        self.assertEqual(self.alice.get("/api/history?page=-1").status_code,400)
        self.assertEqual(self.alice.get("/api/history?page=0000").status_code,400)
        self.assertEqual(self.resolve("invalid").status_code,404)
