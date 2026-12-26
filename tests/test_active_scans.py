"""Active scanning is opt-in, private where required, bounded and never a safety guarantee."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, Mock
from cryptography.fernet import Fernet
from shopsleuth import active_scans as scans, db, investigate, settings
from test_research_report import URL, PRODUCT, html

ID="12345678-1234-4234-8234-123456789abc"
KEY="fixture-not-a-real-provider-key"
QUOTA={"limits":{"private":{period:{"limit":3,"remaining":3,"used":0} for period in ("day","hour","minute")}}}

class ActiveScanTests(unittest.TestCase):
    def test_private_submission_and_result_never_return_raw_details(self):
        replies=[QUOTA,{"visibility":"private","url":URL,"uuid":ID},None,
                 {"task":{"visibility":"private","url":URL,"uuid":ID},"page":{"url":URL},
                  "verdicts":{"overall":{"malicious":True}},"screenshot":f"secret/{ID}"}]
        with patch.object(scans,"provider_json",side_effect=replies) as api, patch.object(scans.time,"sleep"):
            result=scans.run_scan("urlscan_private",KEY,URL)
        self.assertEqual(api.call_args_list[1].kwargs["body"],{"url":URL,"visibility":"private"})
        self.assertEqual(result["signals"],["active_scan_concern"])
        self.assertNotIn(ID,str(result))
        self.assertNotIn(URL,str(result))
        self.assertNotIn(KEY,str(result))

    def test_no_private_quota_no_submission(self):
        with patch.object(scans,"provider_json",return_value={"limits":{"private":{"day":{"limit":0}}}}) as api:
            with self.assertRaises(ValueError):
                scans.run_scan("urlscan_private",KEY,URL)
            self.assertEqual(api.call_count,1)

    def test_public_response_never_poll_or_retry(self):
        with patch.object(scans,"provider_json",side_effect=[QUOTA,{"visibility":"public","url":URL,"uuid":ID}]) as api:
            with self.assertRaises(ValueError):
                scans.run_scan("urlscan_private",KEY,URL)
            self.assertEqual(api.call_count,2)

    def test_checkphish_exact_status_clear_neutral(self):
        with patch.object(scans,"provider_json",side_effect=[{"jobID":ID},
            {"status":"DONE","job_id":ID,"url":URL,"disposition":"clean","metadata":KEY}]) as api, patch.object(scans.time,"sleep"):
            result=scans.run_scan("checkphish",KEY,URL)
            self.assertEqual(api.call_args_list[0].kwargs["body"],{"apiKey":KEY,"urlInfo":{"url":URL},"scanType":"quick"})
            self.assertEqual(api.call_args_list[1].kwargs["body"],{"apiKey":KEY,"jobID":ID})
            self.assertIn("does not establish",result["facts"][0])
            self.assertNotIn(KEY,str(result))
        for url in (URL+"?token=secret",URL+"#private",URL.replace("https:","http:"),"https://shop.example/account/invoice"):
            with patch.object(scans,"provider_json") as api:
                with self.assertRaises(ValueError):
                    scans.run_scan("checkphish",KEY,url)
                api.assert_not_called()

    def test_nonmatching_scan_result_rejected(self):
        with patch.object(scans,"provider_json",side_effect=[{"jobID":ID},
            {"status":"DONE","job_id":ID,"url":"https://different.example/","disposition":"phish"}]), patch.object(scans.time,"sleep"):
            with self.assertRaises(ValueError):
                scans.run_scan("checkphish",KEY,URL)

    def test_only_consented_direct_confirmed_ordinary_products_scanned(self):
        lookup=Mock(return_value=scans.evidence("checkphish",True))
        with patch.object(investigate,"fetch",return_value=(URL,html(PRODUCT))), patch.object(investigate,"threat",return_value=[]), patch.object(investigate.research,"collect",return_value=([],[],[],[],[])), patch.object(investigate,"synthesis",return_value=None):
            report=investigate.investigate(URL,(),settings={},active_scans=("checkphish",),scan_lookup=lookup)
            lookup.assert_called_once_with("checkphish",URL)
            self.assertEqual(report["recommendation"],"Caution")
            self.assertEqual(report["shopping"]["website"]["safety"],"Possible security concern reported")
            self.assertIsNone(report["shopping"]["website"]["score"])
            lookup.reset_mock()
            investigate.investigate(URL,(),settings={},scan_lookup=lookup)
            lookup.assert_not_called()
        with patch.object(investigate,"fetch",return_value=(URL,html({**PRODUCT,"category":"Adult products"}))), patch.object(investigate,"threat",return_value=[]), patch.object(investigate.research,"collect",return_value=([],[],[],[],[])), patch.object(investigate,"synthesis",return_value=None):
            investigate.investigate(URL,(),settings={},active_scans=("checkphish",),scan_lookup=lookup)
            lookup.assert_not_called()

    def test_global_limit_consent_dedup_and_encrypted_settings(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=str(Path(tmp)/"db.sqlite")
            db.initialise(path)
            self.assertTrue(db.reserve_active_scan(path,"checkphish",1))
            self.assertFalse(db.reserve_active_scan(path,"checkphish",1))
            self.assertTrue(db.reserve_active_scan(path,"urlscan_private",1))
            first=db.enqueue(path,"owner",URL)
            second=db.enqueue(path,"owner",URL,active_scans=["checkphish"])
            self.assertNotEqual(first,second)
            self.assertEqual(second,db.enqueue(path,"owner",URL,active_scans=["checkphish"]))
            self.assertEqual("[]",db.claim(path)["active_scans"])
            self.assertEqual('["checkphish"]',db.claim(path)["active_scans"])
            key=Fernet.generate_key().decode()
            result=settings.save_settings(path,key,{"revision":0,"providers":{"checkphish":{"secret":KEY,"daily_limit":2,"enabled":True}}})
            self.assertNotIn(KEY,str(result))
            self.assertEqual(result["providers"]["checkphish"]["daily_limit"],2)
            self.assertEqual(settings.worker_settings(path,key)[1]["active_scan_limits"],{"checkphish":2})
            with patch.dict("os.environ",{"SHOPSLEUTH_CHECKPHISH_DAILY_LIMIT":"1"}):
                self.assertEqual(settings.worker_settings(path,key)[1]["active_scan_limits"],{"checkphish":1})
                with self.assertRaises(settings.InvalidSettings):
                    settings.save_settings(path,key,{"revision":1,"providers":{"checkphish":{"daily_limit":2}}})

    def test_job_route_requires_fresh_opt_in_and_rejects_private_inputs(self):
        import json
        import time
        from shopsleuth.web import create_app
        with tempfile.TemporaryDirectory() as tmp:
            path=str(Path(tmp)/"db.sqlite")
            key=Fernet.generate_key().decode()
            app=create_app({"TESTING":True,"DATABASE":path,"SECRET_KEY":"test-only-"*5,
                            "SHOPSLEUTH_SETTINGS_KEY":key,"APP_URL":"https://shop.example",
                            "OIDC_ISSUER":"https://identity.example/","OIDC_CLIENT_ID":"fixture",
                            "OIDC_CLIENT_SECRET":"fixture","ALLOWED_GROUPS":("users",),"OIDC_ADMIN_GROUPS":("admins",)})
            sid="s"*43
            with db.connection(path) as con:
                con.execute("INSERT INTO sessions VALUES (?,?,?)",(sid,json.dumps({"owner":"fixture","csrf":"fixture-csrf"}),int(time.time())+100))
            client=app.test_client()
            client.set_cookie("__Host-shopsleuth",sid,secure=True)
            headers={"X-CSRF-Token":"fixture-csrf"}
            payload={"url":URL,"active_scans":["checkphish"]}
            self.assertEqual(client.post("/api/jobs",json=payload,headers=headers).status_code,400)
            settings.save_settings(path,key,{"revision":0,"providers":{"checkphish":{"secret":KEY,"enabled":True}}})
            self.assertIn(b"Optional security scans",client.get("/").data)
            for bad in ({**payload,"url":URL+"?secret=test"},{**payload,"notes":"personal notes"},{**payload,"category":"sensitive"},
                        {**payload,"active_scans":["unknown"]},{**payload,"url":URL+"#private"}):
                self.assertEqual(client.post("/api/jobs",json=bad,headers=headers).status_code,400)
            opted=client.post("/api/jobs",json=payload,headers=headers)
            plain=client.post("/api/jobs",json={"url":URL},headers=headers)
            self.assertEqual(opted.status_code,202)
            self.assertEqual(plain.status_code,202)
            self.assertNotEqual(opted.json["id"],plain.json["id"])
            with db.connection(path) as con:
                self.assertEqual(con.execute("SELECT providers FROM job_active_scans WHERE job_id=?",(opted.json["id"],)).fetchone()[0],'["checkphish"]')
                self.assertIsNone(con.execute("SELECT 1 FROM share_candidates WHERE job_id=?",(opted.json["id"],)).fetchone())
