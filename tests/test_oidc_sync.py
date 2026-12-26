import base64
import json
import time
import unittest
from unittest.mock import MagicMock, patch
from flask import redirect
import test_identity_admin as fixture
from test_identity_admin import MOCK_AUTH, MOCK_TOKEN, ISSUER, BASE
from shopsleuth import db, identity_http, identity_media

# A valid small PNG fixture (synthetic, no personal imagery).
PNG = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+a0TQAAAAASUVORK5CYII="

class RefreshTests(unittest.TestCase):
    setUp = fixture.IdentityTests.setUp
    claim = fixture.IdentityTests.claim
    login = fixture.IdentityTests.login
    admin = fixture.IdentityTests.admin
    update = fixture.IdentityTests.update
    def begin(self, destination="admin"):
        def authorize(client, callback, **kwargs):
            self.assertEqual(callback, "https://shop.example/oauth/callback")
            self.assertNotIn("prompt", kwargs)
            self.state = kwargs["state"]
            return redirect(ISSUER+"authorize")
        with patch(MOCK_AUTH, autospec=True, side_effect=authorize):
            response=self.client.get("/account/refresh?return="+destination)
        self.assertEqual(response.status_code,302)
        return self.state

    def callback(self, state, subject, groups, **extra):
        with patch(MOCK_TOKEN, return_value=self.claim(subject, groups, **extra)):
            return self.client.get("/oauth/callback?state="+state)

    def expire(self):
        sid=self.client.get_cookie("__Host-shopsleuth").value
        with db.connection(self.path) as con:
            data=json.loads(con.execute("SELECT data FROM sessions WHERE id=?", (sid,)).fetchone()[0])
            data["admin_until"]=0
            con.execute("UPDATE sessions SET data=? WHERE id=?", (json.dumps(data),sid))

    def test_admin_renewal_without_logout_preserves_owner(self):
        self.admin()
        self.expire()
        self.assertIn(b"Admin settings",self.client.get("/").data)
        self.assertEqual(self.client.get("/admin/settings").location,"/account/refresh?return=admin")
        denied=self.client.get(BASE)
        self.assertEqual(denied.status_code,403)
        self.assertEqual(denied.json["refresh_url"],"/account/refresh?return=identity")
        state=self.begin()
        self.assertEqual(self.callback(state,"s-admin",["shoppers","admins"]).location,"/admin/settings")
        self.assertEqual(self.client.get(BASE).status_code,200)

    def test_sync_revokes_removed_admin_group(self):
        self.admin()
        state=self.begin("identity")
        self.assertEqual(self.callback(state,"s-admin",["shoppers"]).location,"/profile?sync=changed")
        self.assertEqual(self.client.get(BASE).status_code,403)
        self.assertEqual(self.client.get("/profile").status_code,200)

    def test_sync_cannot_switch_subject_or_accept_unexpected_state(self):
        self.admin()
        self.expire()
        state=self.begin()
        self.assertEqual(self.callback(state,"other",["shoppers","admins"]).status_code,400)
        self.assertEqual(self.client.get(BASE).status_code,403)
        state=self.begin()
        self.assertEqual(self.callback("wrong","s-admin",["shoppers","admins"]).status_code,400)
        self.assertEqual(self.client.get(BASE).status_code,403)

    def test_sync_removes_session_if_no_longer_member(self):
        self.admin()
        state=self.begin()
        self.assertEqual(self.callback(state,"s-admin",["other"]).status_code,403)
        self.assertEqual(self.client.get("/api/profile").status_code,401)

    def test_sync_promotes_member_using_verified_group(self):
        status, self.headers=self.login(self.client,"member",["shoppers"])
        self.assertEqual(status,302)
        self.assertEqual(self.client.get(BASE).status_code,403)
        state=self.begin("profile")
        self.assertEqual(self.callback(state,"member",["shoppers","admins","unrelated-private"]).location,"/profile?sync=ok")
        self.assertEqual(self.client.get(BASE).status_code,200)
        directory=self.client.get(BASE+"/users").json["users"]
        self.assertEqual(directory[0]["groups"],["admins","shoppers"])
        self.assertNotIn("unrelated-private",json.dumps(directory))

    def test_refresh_preserves_absolute_expiry_and_cannot_revive_revoked_session(self):
        self.admin()
        sid=self.client.get_cookie("__Host-shopsleuth").value
        with db.connection(self.path) as con:
            expiry=con.execute("SELECT expires FROM sessions WHERE id=?", (sid,)).fetchone()[0]
        state=self.begin()
        self.callback(state,"s-admin",["shoppers","admins"])
        self.assertEqual(self.client.get_cookie("__Host-shopsleuth").value,sid)
        with db.connection(self.path) as con:
            self.assertEqual(con.execute("SELECT expires FROM sessions WHERE id=?", (sid,)).fetchone()[0],expiry)
        state=self.begin()
        def logout_concurrently():
            with db.connection(self.path) as con:
                con.execute("DELETE FROM sessions WHERE id=?", (sid,))
            return self.claim("s-admin",["shoppers","admins"])
        with patch(MOCK_TOKEN,side_effect=logout_concurrently):
            self.client.get("/oauth/callback?state="+state)
        self.assertEqual(self.client.get(BASE).status_code,401)

    def test_fixed_refresh_destination(self):
        self.admin()
        self.assertEqual(self.client.get("/account/refresh?return=https://evil.example").status_code,400)

    def test_icon_requires_admin_csrf_confirmation_and_env_is_authoritative(self):
        self.admin()
        self.assertEqual(self.client.post("/api/admin/login-icon",json={"image":PNG}).status_code,403)
        self.assertEqual(self.client.post("/api/admin/login-icon",json={"image":PNG},headers=self.headers).status_code,200)
        without_confirmation={"X-CSRF-Token":self.headers["X-CSRF-Token"]}
        self.assertEqual(self.client.post("/api/admin/login-icon",json={"image":None},headers=without_confirmation).status_code,400)
        with patch.dict("os.environ",{identity_media.ICON_ENV:"missing-image.png"}):
            self.assertEqual(self.client.get("/api/admin/login-icon").json["env"],identity_media.ICON_ENV)
            self.assertEqual(self.client.post("/api/admin/login-icon",json={"image":PNG},headers=self.headers).status_code,400)
            self.assertEqual(self.app.test_client().get("/login-icon").status_code,404)
        self.assertEqual(self.client.post("/api/admin/login-icon",json={"image":None},headers=self.headers).status_code,200)
        self.assertEqual(self.app.test_client().get("/login-icon").status_code,404)

    def test_avatar_and_icon_are_local_raster_images(self):
        self.admin()
        self.assertEqual(self.client.get("/api/account/avatar").status_code,404)
        state=self.begin("profile")
        self.callback(state,"s-admin",["shoppers","admins"],picture="data:image/png;base64,"+PNG)
        avatar=self.client.get("/api/account/avatar")
        self.assertEqual(avatar.status_code,200)
        self.assertEqual(avatar.content_type,"image/png")
        self.assertEqual(self.app.test_client().get("/api/account/avatar").status_code,401)
        saved=self.client.post("/api/admin/login-icon",json={"image":PNG},headers=self.headers)
        self.assertEqual(saved.status_code,200)
        resource=self.app.test_client().get("/login-icon")
        self.assertEqual(resource.status_code,200)
        self.assertEqual(resource.content_type,"image/png")
        self.assertIn(b"/login-icon",self.app.test_client().get("/").data)
        self.assertEqual(self.client.post("/api/admin/login-icon",json={"image":base64.b64encode(b"<svg/>").decode()},headers=self.headers).status_code,400)


class ClaimTests(unittest.TestCase):
    def token(self, **claims):
        return {"userinfo":{"iss":ISSUER,"sub":"owner",**claims},"access_token":"synthetic"}

    def client(self, response, endpoint=ISSUER+"userinfo"):
        client=MagicMock()
        client.load_server_metadata.return_value={"userinfo_endpoint":endpoint}
        client.get.return_value.__enter__.return_value.status_code=200
        client.get.return_value.__enter__.return_value.iter_content.return_value=[json.dumps(response).encode()]
        return client

    def test_userinfo_only_same_origin_and_same_subject(self):
        for endpoint, subj, expected in [
            (ISSUER+"userinfo","owner",["shoppers"]),
            (ISSUER+"userinfo","another",None),
            ("https://other.example/userinfo","owner",None),
        ]:
            with self.subTest(endpoint=endpoint,subject=subj):
                client=self.client({"sub":subj,"groups":["shoppers"]},endpoint)
                claim=identity_http.account_claim(client,self.token(),ISSUER)
                self.assertEqual(claim.get("groups"),expected)
                if endpoint.startswith(ISSUER):
                    self.assertFalse(client.get.call_args.kwargs["allow_redirects"])
                else:
                    client.get.assert_not_called()

    def test_signed_claims_cannot_be_overridden(self):
        client=self.client({"sub":"owner","groups":["admins"],"picture":"other"})
        claim=identity_http.account_claim(client,self.token(groups=["shoppers"]),ISSUER)
        self.assertEqual(claim["groups"],["shoppers"])

    def test_avatar_never_contacts_external_location_or_accepts_svg(self):
        with patch("shopsleuth.identity_media.requests.Session") as client:
            for picture in ("https://tracker.example/avatar.png","https://id.example/avatar.png?token=private",
                            "data:image/svg+xml;base64,PHN2Zy8+","https://127.0.0.1/avatar.png"):
                self.assertIsNone(identity_media.avatar({"picture":picture},ISSUER))
            client.assert_not_called()
