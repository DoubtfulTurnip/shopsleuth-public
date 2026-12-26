import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from shopsleuth import db, investigate, sources
from shopsleuth.fetch import UnsafeURL, fetch
from shopsleuth.web import create_app

ISSUER = "https://auth.example/application/o/shop/"


class CallbackTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = str(Path(temporary.name) / "test.db")
        self.app = create_app({
            "TESTING": True, "DATABASE": self.path, "APP_URL": "https://shop.example",
            "OIDC_ISSUER": ISSUER, "OIDC_CLIENT_ID": "test", "OIDC_CLIENT_SECRET": "test",
            "SECRET_KEY": "s" * 40, "ALLOWED_GROUPS": ("users",),
        })
        self.client = self.app.test_client()
        self.sid = "p" * 43

    def start_login(self):
        with db.connection(self.path) as connection:
            connection.execute(
                "INSERT OR REPLACE INTO sessions VALUES (?, ?, ?)",
                (self.sid, json.dumps({"state": 1}), int(time.time()) + 100),
            )
        self.client.set_cookie("__Host-shopsleuth", self.sid, secure=True)

    def callback(self, userinfo):
        self.start_login()
        target = "authlib.integrations.flask_client.apps.FlaskOAuth2App.authorize_access_token"
        with patch(target, return_value={"userinfo": userinfo}):
            return self.client.get("/oauth/callback")

    def stored(self, sid):
        with db.connection(self.path) as connection:
            return connection.execute("SELECT data FROM sessions WHERE id=?", (sid,)).fetchone()

    def test_allowed_group_signs_in_with_a_fresh_session(self):
        response = self.callback({"iss": ISSUER, "sub": "user-1", "groups": ["users"]})
        self.assertEqual(response.status_code, 302)
        self.assertIsNone(self.stored(self.sid))
        cookie = response.headers["Set-Cookie"]
        self.assertIn("Secure", cookie)
        self.assertIn("HttpOnly", cookie)
        new_sid = cookie.split("=", 1)[1].split(";", 1)[0]
        self.assertNotEqual(new_sid, self.sid)
        data = json.loads(self.stored(new_sid)["data"])
        self.assertEqual(json.loads(data["owner"]), [ISSUER, "user-1"])

    def test_callback_cannot_be_replayed(self):
        self.assertEqual(self.callback({"iss": ISSUER, "sub": "u", "groups": ["users"]}).status_code, 302)
        self.client.set_cookie("__Host-shopsleuth", self.sid, secure=True)
        self.assertEqual(self.client.get("/oauth/callback").status_code, 400)

    def test_missing_group_is_denied(self):
        for groups in ([], ["other"], "users", None):
            with self.subTest(groups=groups):
                self.assertEqual(self.callback({"iss": ISSUER, "sub": "u", "groups": groups}).status_code, 403)

    def test_wrong_issuer_or_subject_is_rejected(self):
        for identity in ({"iss": "https://evil.example/", "sub": "u", "groups": ["users"]},
                         {"iss": ISSUER, "sub": "", "groups": ["users"]},
                         {"iss": ISSUER, "groups": ["users"]}):
            with self.subTest(identity=identity):
                self.assertEqual(self.callback(identity).status_code, 400)


class QueueTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = str(Path(temporary.name) / "test.db")
        db.initialise(self.path)

    def test_duplicate_submissions_share_a_job(self):
        first = db.enqueue(self.path, "a", "https://shop.example/")
        self.assertEqual(db.enqueue(self.path, "a", "https://shop.example/"), first)
        self.assertNotEqual(db.enqueue(self.path, "b", "https://shop.example/"), first)

    def test_per_owner_hourly_limit(self):
        for index in range(10):
            db.enqueue(self.path, "a", f"https://shop{index}.example/")
        with self.assertRaises(db.QueueFull):
            db.enqueue(self.path, "a", "https://another.example/")
        db.enqueue(self.path, "b", "https://another.example/")

    def test_stale_running_job_is_failed_and_old_jobs_expire(self):
        stale = db.enqueue(self.path, "a", "https://shop.example/")
        old = db.enqueue(self.path, "a", "https://old.example/")
        now = int(time.time())
        with db.connection(self.path) as connection:
            connection.execute("UPDATE jobs SET status='running', started=? WHERE id=?", (now - 400, stale))
            connection.execute("UPDATE jobs SET created=? WHERE id=?", (now - 8 * 86400, old))
        self.assertIsNone(db.claim(self.path))
        self.assertEqual(db.get_job(self.path, "a", stale)["status"], "failed")
        self.assertIsNone(db.get_job(self.path, "a", old))

    def test_finish_without_result_marks_failure(self):
        job_id = db.enqueue(self.path, "a", "https://shop.example/")
        self.assertEqual(db.claim(self.path)["id"], job_id)
        db.finish(self.path, job_id, None)
        self.assertEqual(db.get_job(self.path, "a", job_id), {"status": "failed", "report": None})


def reply(status=200, headers=None, body=b""):
    response = MagicMock(status=status, headers=headers or {})
    from io import BytesIO
    stream = BytesIO(body)
    response.read1.side_effect = lambda amount, **kw: stream.read(amount)
    return response


class FetchTests(unittest.TestCase):
    def run_fetch(self, *replies, url="https://shop.example/"):
        pool = MagicMock()
        pool.request.side_effect = replies
        with patch("shopsleuth.fetch.pinned_ip", return_value="93.184.216.34"), \
                patch("shopsleuth.fetch.urllib3.HTTPSConnectionPool", return_value=pool), \
                patch("shopsleuth.fetch.urllib3.HTTPConnectionPool", return_value=pool):
            return fetch(url, ())

    def test_returns_final_url_and_body(self):
        html = {"Content-Type": "text/html; charset=utf-8"}
        url, data = self.run_fetch(
            reply(302, {"Location": "/product"}), reply(200, html, b"<title>x</title>")
        )
        self.assertEqual((url, data), ("https://shop.example/product", b"<title>x</title>"))

    def test_redirect_to_protected_host_is_refused(self):
        for location in ("http://localhost/", "http://192.168.1.1/", "file:///etc/passwd"):
            with self.subTest(location=location), self.assertRaises(UnsafeURL):
                self.run_fetch(reply(302, {"Location": location}))

    def test_redirect_loop_is_bounded(self):
        with self.assertRaisesRegex(ValueError, "redirect limit"):
            self.run_fetch(*[reply(302, {"Location": "/again"})] * 5)

    def test_slow_streaming_body_respects_elapsed_deadline(self):
        response = reply(200, {"Content-Type": "text/html"}, b"<title>slow</title>")
        elapsed = [0.0]
        def drip(*args, **kwargs):
            elapsed[0] += 3
            return b"x"
        response.read1.side_effect = drip
        with patch("time.monotonic", side_effect=lambda: elapsed[0]):
            with self.assertRaisesRegex(ValueError, "time limit"):
                self.run_fetch(response)
        response.close.assert_called_once()

    def test_unsupported_responses_are_refused(self):
        cases = (
            reply(200, {"Content-Type": "application/pdf"}),
            reply(404, {"Content-Type": "text/html"}),
            reply(200, {"Content-Type": "text/html", "Content-Encoding": "gzip"}),
            reply(200, {"Content-Type": "text/html"}, b"x" * (1024 * 1024 + 1)),
        )
        for case in cases:
            with self.subTest(status=case.status, headers=case.headers), self.assertRaises(ValueError):
                self.run_fetch(case)


class SourceTests(unittest.TestCase):
    def test_provider_response_is_bounded_and_does_not_use_environment_proxy(self):
        response = MagicMock(status_code=200, headers={"Content-Type": "application/json"})
        response.__enter__.return_value = response
        response.json.return_value = {"ok": True}
        response.raw.read1.side_effect = [b"x" * (1024 * 1024 + 1)]
        with patch.object(sources.requests, "Session") as factory, \
             patch.object(sources.requests, "request", return_value=response):
            session = factory.return_value.__enter__.return_value
            session.request.return_value = response
            with self.assertRaisesRegex(ValueError, "retrieval limits"):
                sources.provider_json("https://provider.example/")
            self.assertFalse(session.trust_env)
            self.assertFalse(session.request.call_args.kwargs["allow_redirects"])
            self.assertTrue(session.request.call_args.kwargs["stream"])

    def test_provider_http_error_retains_only_status(self):
        response = MagicMock(status_code=400)
        response.__enter__.return_value = response
        response.raw.read1.side_effect = AssertionError("Error body must not be read")
        with patch.object(sources.requests, "Session") as factory:
            factory.return_value.__enter__.return_value.request.return_value = response
            with self.assertRaises(sources.ProviderHTTPError) as caught:
                sources.provider_json("https://provider.example/", headers={"API-Key": "fixture-secret"})
        self.assertEqual(caught.exception.status, 400)
        self.assertNotIn("fixture-secret", str(caught.exception))
        response.raw.read1.assert_not_called()

    def test_provider_json_parses_bounded_stream(self):
        response = MagicMock(status_code=200, headers={"Content-Type": "application/json"})
        response.__enter__.return_value = response
        response.raw.read1.side_effect = [b'{"ok"', b':true}', b""]
        response.json.return_value = {"ok": False}
        with patch.object(sources.requests, "Session") as factory, \
             patch.object(sources.requests, "request", return_value=response):
            session = factory.return_value.__enter__.return_value
            session.request.return_value = response
            self.assertEqual(sources.provider_json("https://provider.example/"), {"ok": True})

    def test_provider_body_read_checks_elapsed_deadline(self):
        response = MagicMock(status_code=200, headers={"Content-Type": "application/json"})
        response.__enter__.return_value = response
        response.iter_content.return_value = [b'{"ok":true}']
        elapsed = [0.0]
        def drip(*args, **kwargs):
            elapsed[0] += 3
            return b"x"
        response.raw.read1.side_effect = drip
        with patch.object(sources.requests, "Session") as factory, patch("time.monotonic", side_effect=lambda: elapsed[0]):
            factory.return_value.__enter__.return_value.request.return_value = response
            with self.assertRaisesRegex(ValueError, "retrieval limits"):
                sources.provider_json("https://provider.example/", deadline=2)

    def test_threat_match_is_reported(self):
        with patch.dict("os.environ", {"WEB_RISK_API_KEY": "k"}), \
                patch.object(sources, "provider_json", return_value={"threat": {"threatTypes": ["MALWARE", "X"]}}):
            result = sources.threat("https://bad.example/")
        self.assertEqual(result[0]["signals"], ["verified_threat"])
        self.assertIn("malware", result[0]["facts"][0])

    def test_threat_is_skipped_without_key_or_with_query(self):
        with patch.dict("os.environ", {"WEB_RISK_API_KEY": ""}):
            self.assertEqual(sources.threat("https://shop.example/"), [])
        with patch.dict("os.environ", {"WEB_RISK_API_KEY": "k"}):
            self.assertEqual(sources.threat("https://shop.example/?token=secret"), [])

    def test_search_drops_protected_and_query_links(self):
        data = {"web": {"results": [
            {"url": "https://review.example/shop", "title": "Reviews"},
            {"url": "http://192.168.1.1/", "title": "Internal"},
            {"url": "https://review.example/?a=1", "title": "Tracked"},
            {"title": "No url"},
        ]}}
        with patch.dict("os.environ", {"BRAVE_SEARCH_API_KEY": "k"}), \
                patch.object(sources, "provider_json", return_value=data):
            links = sources.search_links("shop", ())
        self.assertEqual(links, [("https://review.example/shop", "Reviews")])

    ENV = {
        "OPENROUTER_API_KEY": "k", "OPENROUTER_MODEL": "m", "OPENROUTER_INPUT_USD_PER_MILLION": "1",
        "OPENROUTER_OUTPUT_USD_PER_MILLION": "2", "OPENROUTER_MAX_ESTIMATED_USD": "0.01",
    }
    EVIDENCE = [{"id": "E1", "facts": ["Page title: Shop"]}]

    def answer(self, content):
        return {"choices": [{"message": {"content": json.dumps(content)}}]}

    def test_synthesis_accepts_only_grounded_short_text(self):
        good = {"summary": "The page is titled Shop.", "evidence_ids": ["E1"]}
        bad = (
            {"summary": "Fine.", "evidence_ids": ["E9"]},
            {"summary": "Fine.", "evidence_ids": []},
            {"summary": "See https://evil.example", "evidence_ids": ["E1"]},
            {"summary": "x" * 261, "evidence_ids": ["E1"]},
        )
        with patch.dict("os.environ", self.ENV):
            with patch.object(sources, "provider_json", return_value=self.answer(good)):
                self.assertEqual(sources.synthesis(self.EVIDENCE), good)
            for content in bad:
                with self.subTest(content=content), patch.object(
                    sources, "provider_json", return_value=self.answer(content)
                ):
                    self.assertIsNone(sources.synthesis(self.EVIDENCE))

    def test_synthesis_requires_pricing_and_a_small_budget(self):
        with patch.object(sources, "provider_json") as provider:
            for override in ({"OPENROUTER_MAX_ESTIMATED_USD": ""}, {"OPENROUTER_MAX_ESTIMATED_USD": "5"},
                             {"OPENROUTER_INPUT_USD_PER_MILLION": "-1"}, {"OPENROUTER_MODEL": ""}):
                with self.subTest(override=override), patch.dict("os.environ", {**self.ENV, **override}):
                    self.assertIsNone(sources.synthesis(self.EVIDENCE))
            with patch.dict("os.environ", {}, clear=True):
                self.assertIsNone(sources.synthesis(self.EVIDENCE))
            provider.assert_not_called()


class ThreatMatchTests(unittest.TestCase):
    @patch("shopsleuth.investigate.fetch")
    def test_threat_match_avoids_the_site_and_recommends_avoiding(self, fetch):
        match = [{"source": "Google Web Risk", "url": "https://cloud.google.com/web-risk",
                  "facts": ["matched"], "signals": ["verified_threat"]}]
        with patch.dict("os.environ", {"BRAVE_SEARCH_API_KEY": ""}), \
                patch.object(investigate, "threat", return_value=match):
            report = investigate.investigate("https://bad.example/", ())
        fetch.assert_not_called()
        self.assertEqual((report["recommendation"], report["confidence"]), ("Avoid", "High"))
        self.assertIn("The retailer site was not opened because of a threat match.", report["limitations"])

    @patch("shopsleuth.investigate.fetch")
    def test_threat_provider_failure_is_disclosed(self, fetch):
        fetch.return_value = ("https://merchant.example/", b"<title>Shop</title>")
        with patch.dict("os.environ", {"BRAVE_SEARCH_API_KEY": ""}), \
                patch.object(investigate, "threat", side_effect=ValueError()):
            report = investigate.investigate("https://merchant.example/", ())
        self.assertIn("The threat intelligence provider is unavailable.", report["limitations"])
        self.assertEqual(report["recommendation"], "Insufficient information")

    @patch("shopsleuth.investigate.fetch")
    def test_product_data_is_extracted_defensively(self, fetch):
        page = (
            b'<title>Shop</title><script type="application/ld+json">'
            b'{"@graph":[{"@type":"Product","name":"Kettle","offers":{"price":"49.90","priceCurrency":"NZD"}},'
            b'{"@type":"Product","name":"Bad","offers":{"price":"<b>","priceCurrency":"NZD"}}]}</script>'
            b'<script type="application/ld+json">{not json</script>'
        )
        fetch.return_value = ("https://merchant.example/", page)
        with patch.dict("os.environ", {"BRAVE_SEARCH_API_KEY": ""}):
            report = investigate.investigate("https://merchant.example/", ())
        facts = " ".join(report["evidence"][0]["facts"])
        self.assertIn("Kettle · NZD 49.90", facts)
        self.assertIn("Bad", facts)
        self.assertNotIn("<b>", facts)


if __name__ == "__main__":
    unittest.main()
