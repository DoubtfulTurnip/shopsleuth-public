"""Feed-only reputation checks: no submitted URL goes to the feed providers."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from shopsleuth import db, threat_feeds

PHISH=b"phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target\n1,https://bad.example/p?q=abc,https://feed.example/detail,2026-12-20T00:00:00Z,yes,2026-12-20T00:00:00Z,yes,Example\n2,https://offline.example/,https://feed.example/detail,2026-12-20T00:00:00Z,yes,2026-12-20T00:00:00Z,no,Example\n"
MALWARE=b"# URLhaus example\n# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n1,2026-12-20,https://bad.example/p,online,2026-12-20,malware_download,,https://feed.example/detail,example\n2,2026-12-20,https://offline.example/,offline,2026-12-20,malware_download,,https://feed.example/detail,example\n"

class ThreatFeedTests(unittest.TestCase):
    def test_parser_only_matches_exact_online_verified_urls(self):
        for name,data,path in (("phishtank",PHISH,"/p?q=abc"),("urlhaus",MALWARE,"/p")):
            hashes=threat_feeds.parse(name,data)
            self.assertIn(threat_feeds.indicator("https://bad.example"+path),hashes)
            self.assertNotIn(threat_feeds.indicator("https://bad.example/"),hashes)
            self.assertNotIn(threat_feeds.indicator("https://offline.example/"),hashes)
            self.assertNotIn(b"bad.example",b"".join(hashes))

    def test_bad_or_empty_feed_is_unavailable_not_clear(self):
        for raw in (b"<html>403</html>",b"foo,bar\na,b\n",b"phish_id,url,verified,online\n"):
            with self.assertRaises(threat_feeds.FeedUnavailable):
                threat_feeds.parse("phishtank",raw)

    def test_cache_reuse_exact_match_and_no_raw_ioc_or_key_stored(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=str(Path(tmp)/"db.sqlite")
            db.initialise(path)
            with patch.object(threat_feeds,"download",return_value=threat_feeds.parse("phishtank",PHISH)) as download:
                match=threat_feeds.lookup(path,"storage-secret","phishtank","feed-fixture-key","https://bad.example/p?q=abc",now=100)
                self.assertIn("verified_threat",match["signals"])
                clear=threat_feeds.lookup(path,"storage-secret","phishtank","feed-fixture-key","https://bad.example/other",now=200)
                self.assertNotIn("verified_threat",clear["signals"])
                self.assertEqual(download.call_count,1)
                self.assertEqual(download.call_args.args,("phishtank","feed-fixture-key"))
            with db.connection(path) as con:
                raw=str([tuple(r) for r in con.execute("SELECT * FROM threat_feed_cache")])
            self.assertNotIn("feed-fixture-key",raw)
            self.assertNotIn("bad.example",raw)
            with patch.object(threat_feeds,"download",side_effect=threat_feeds.FeedUnavailable()):
                with self.assertRaises(threat_feeds.FeedUnavailable):
                    threat_feeds.lookup(path,"storage-secret","phishtank","feed-fixture-key","https://bad.example/p?q=abc",now=3700)



    def test_feed_matches_prevent_opening_submitted_link(self):
        from shopsleuth import investigate
        def lookup(name,url):
            return {"source":threat_feeds.LABELS[name],"url":"https://example.com/",
                    "signals":["verified_threat"],"facts":["Exact match"]}
        with patch.object(investigate,"fetch") as fetch, patch.object(investigate,"threat") as external:
            report=investigate.investigate("https://bad.example/p",(),settings={"PHISHTANK_APP_KEY":"feed-fixture-key","WEB_RISK_API_KEY":"other-test-key"},feed_lookup=lookup)
        fetch.assert_not_called()
        external.assert_not_called()
        self.assertEqual(report["recommendation"],"Avoid")
        self.assertTrue(report["shopping"]["coverage"]["threat_check"])
        self.assertEqual(report["shopping"]["website"]["safety"],"Known threat reported")

    def test_download_is_fixed_https_no_submitted_url_and_credential_error_hidden(self):
        import gzip
        from unittest.mock import MagicMock
        session=MagicMock()
        response=MagicMock(status_code=200,headers={})
        response.iter_content.return_value=[gzip.compress(PHISH)]
        session.__enter__.return_value=session
        session.get.return_value.__enter__.return_value=response
        with patch.object(threat_feeds.requests,"Session",return_value=session):
            self.assertEqual(threat_feeds.download("phishtank","feed-fixture-key"),threat_feeds.parse("phishtank",PHISH))
            self.assertEqual(session.get.call_args.args,("https://data.dev.phishtank.com/data/feed-fixture-key/online-valid.csv.gz",))
            self.assertFalse(session.trust_env)
            self.assertFalse(session.get.call_args.kwargs["allow_redirects"])
            self.assertNotIn("bad.example",str(session.get.call_args))
            response.status_code=403
            with self.assertRaises(threat_feeds.FeedUnavailable) as exc:
                threat_feeds.download("phishtank","feed-fixture-key")
            self.assertNotIn("feed-fixture-key",str(exc.exception))
