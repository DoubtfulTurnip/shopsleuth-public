import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.fernet import Fernet

from shopsleuth import db, notifications
from shopsleuth.web import create_app


class NotificationTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = str(Path(directory.name) / "test.db")
        self.key = Fernet.generate_key().decode()
        environment = patch.dict(os.environ, {
            "SHOPSLEUTH_GOTIFY_ALLOWED_URLS": "http://192.168.100.20:80",
            "SHOPSLEUTH_APPRISE_ALLOWED_URLS": "https://notify.example.test",
            "SHOPSLEUTH_SMTP_ALLOWED_HOST_PORTS": "mail.example.test:587",
        }, clear=True)
        environment.start()
        self.addCleanup(environment.stop)
        self.app = create_app({
            "TESTING": True, "DATABASE": self.path, "APP_URL": "https://shop.example.test",
            "OIDC_ISSUER": "https://id.example.test/", "OIDC_CLIENT_ID": "fixture",
            "OIDC_CLIENT_SECRET": "fixture-secret", "ALLOWED_GROUPS": ("users",),
            "OIDC_ADMIN_GROUPS": ("admins",), "SECRET_KEY": "s" * 40,
            "SHOPSLEUTH_SETTINGS_KEY": self.key,
        })
        self.client = self.app.test_client()
        self.base = "/api/admin/notifications"
        self.headers = {"X-CSRF-Token": "test-csrf", "X-Confirm-Destructive": "yes"}

    def log_in(self, admin=True):
        sid = "t" * 43
        session = {"owner": "fixture", "csrf": "test-csrf"}
        if admin:
            session.update(admin_group="admins", admin_until=int(time.time()) + 120)
        with db.connection(self.path) as con:
            con.execute("INSERT OR REPLACE INTO sessions VALUES (?,?,?)",
                        (sid,json.dumps(session),int(time.time())+200))
        self.client.set_cookie("__Host-shopsleuth",sid,secure=True)

    def update(self, channel, changes, revision=0, headers=None):
        return self.client.post(self.base, json={"revision":revision,"channel":channel,"changes":changes},
                                headers=self.headers if headers is None else headers)

    def test_admin_and_csrf(self):
        self.assertEqual(self.client.get(self.base).status_code,401)
        self.log_in(False)
        self.assertEqual(self.client.get(self.base).status_code,403)
        self.log_in()
        self.assertEqual(self.client.get("/admin/notifications").status_code,200)
        self.assertEqual(self.update("gotify", {"enabled":False}, headers={}).status_code,403)

    def test_encrypted_and_redacted_with_env_lock(self):
        self.log_in()
        response=self.update("gotify",{"enabled":True,"endpoint":"http://192.168.100.20:80","secret":"synthetic-token"})
        self.assertEqual(response.status_code,200,response.data)
        self.assertNotIn(b"synthetic-token",response.data)
        with db.connection(self.path) as con:
            self.assertNotIn(b"synthetic-token",con.execute("SELECT payload FROM notification_settings").fetchone()[0])
        with patch.dict(os.environ,{"SHOPSLEUTH_GOTIFY_TOKEN":""}):
            row=self.client.get(self.base).json["channels"]["gotify"]
            self.assertFalse(row["active"])
            self.assertEqual(row["locks"]["secret"],"SHOPSLEUTH_GOTIFY_TOKEN")
            self.assertEqual(self.update("gotify",{"secret":"new-token"},1).status_code,400)
        self.assertTrue(self.client.get(self.base).json["channels"]["gotify"]["active"])

    def test_destination_and_header_validation(self):
        self.log_in()
        self.assertEqual(self.update("gotify",{"endpoint":"http://192.168.100.21:80"}).status_code,400)
        self.assertEqual(self.update("gotify",{"endpoint":"http://127.0.0.1:80"}).status_code,400)
        self.assertEqual(self.update("apprise",{"secret":"../config"}).status_code,400)
        self.assertEqual(self.update("smtp",{"recipient":"admin@example.test\r\nBcc: outsider@example.test"}).status_code,400)
        self.assertEqual(self.update([],{"enabled":False}).status_code,400)

    def test_draft_destination_remains_unusable(self):
        self.log_in()
        with patch.dict(os.environ, {}, clear=True):
            r=self.update("gotify", {"enabled":False, "endpoint":"https://notify.example.test", "secret":"fixture-token"})
            self.assertEqual(r.status_code,200)
            data=r.json["channels"]["gotify"]
            self.assertEqual(data["endpoint_draft"],"https://notify.example.test")
            self.assertEqual(data["endpoint"],"")
            self.assertFalse(data["active"])
            self.assertEqual(self.update("gotify",{"enabled":True},1).status_code,400)
            with patch("shopsleuth.notifications._send") as send:
                self.assertEqual(self.client.post(self.base+"/test",json={"channel":"gotify"},headers=self.headers).status_code,400)
                send.assert_not_called()

    def test_explicit_test_and_automatic_dedupe(self):
        self.log_in()
        response=self.update("gotify",{"enabled":False,"endpoint":"http://192.168.100.20:80","secret":"synthetic-token"})
        self.assertEqual(response.status_code,200)
        with patch("shopsleuth.notifications._send") as send:
            notifications.enqueue(self.path,"feedback_received")
            notifications.drain(self.path,self.key)
            send.assert_not_called()
            self.assertEqual(self.client.post(self.base+"/test",json={"channel":"gotify"},headers=self.headers).status_code,200)
            self.assertEqual(self.client.post(self.base+"/test",json={"channel":"gotify"},headers=self.headers).status_code,429)
            self.assertEqual(send.call_count,1)
            self.assertEqual(self.update("gotify",{"enabled":True},1).status_code,200)
            notifications.enqueue(self.path,"feedback_received")
            notifications.enqueue(self.path,"feedback_received")
            notifications.drain(self.path,self.key)
            notifications.enqueue(self.path,"feedback_received")
            notifications.drain(self.path,self.key)
            self.assertEqual(send.call_count,2)
            self.assertEqual(send.call_args.args[2],"feedback_received")

    def test_email_has_plain_html_and_fixed_recipients(self):
        cfg={"sender":"from@example.test","recipient":"to@example.test"}
        msg=notifications.email_message(cfg,"Test","<unsafe>")
        self.assertEqual(msg["To"],cfg["recipient"])
        self.assertIn("<unsafe>",msg.get_body(("plain",)).get_content())
        self.assertIn("&lt;unsafe&gt;",msg.get_body(("html",)).get_content())



    def test_transport_tls_and_no_redirect(self):
        cfg={"endpoint":"http://192.168.100.20:80","secret":"synthetic-token"}
        with patch("shopsleuth.notifications.requests.Session") as factory:
            session=factory.return_value
            session.post.return_value.__enter__.return_value.status_code=302
            with self.assertRaises(RuntimeError):
                notifications._send("gotify",cfg,"test")
            self.assertFalse(session.post.call_args.kwargs["allow_redirects"])
            self.assertFalse(session.trust_env)
        smtp={"endpoint":"mail.example.test:587","secret":"synthetic-password",
              "username":"fixture","recipient":"to@example.test","sender":"from@example.test"}
        with patch("shopsleuth.notifications.smtplib.SMTP") as factory:
            client=factory.return_value
            notifications._send("smtp",smtp,"test")
            names=[call[0] for call in client.method_calls]
            self.assertLess(names.index("starttls"),names.index("login"))
            self.assertLess(names.index("login"),names.index("send_message"))
