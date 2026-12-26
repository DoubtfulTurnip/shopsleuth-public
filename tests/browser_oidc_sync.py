"""Real Chromium fixture for same-session OIDC refresh, group sync and local images."""
import base64
import json
import sys
import tempfile
import threading
import time
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlencode

from cryptography.fernet import Fernet
from flask import redirect
from playwright.sync_api import expect, sync_playwright
from werkzeug.serving import make_server

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from shopsleuth.db import connection
from shopsleuth.web import create_app
from test_oidc_sync import PNG, ISSUER, MOCK_AUTH, MOCK_TOKEN

SID = "r" * 43
OWNER = json.dumps([ISSUER, "synthetic-admin"])
CSRF = "fixture-csrf"
GROUPS = ["shoppers", "admins"]


def exercise(browser, base, database, width):
    GROUPS[:] = ["shoppers", "admins"]
    with connection(database) as db:
        db.execute("INSERT OR REPLACE INTO sessions VALUES (?, ?, ?)",
                   (SID, json.dumps({"owner": OWNER, "csrf": CSRF, "admin_group": "admins", "admin_until": 0}), int(time.time())+600))
        db.execute("DELETE FROM login_icon")
    context = browser.new_context(ignore_https_errors=True, viewport={"width": width, "height": 844})
    context.add_cookies([{"name":"__Host-shopsleuth","value":SID,"url":base,"secure":True}])
    page=context.new_page()
    page.goto(base)
    page.get_by_role("link",name="Admin settings",exact=True).click()
    expect(page.get_by_role("heading",name="Admin settings",exact=True)).to_be_visible()
    assert context.cookies()[0]["value"] == SID
    page.goto(base+"/admin/identity")
    expect(page.get_by_role("heading",name="Login button icon")).to_be_visible()
    expect(page.locator("#login-icon-form")).to_be_visible()
    page.locator("#login-icon-file").set_input_files({"name":"synthetic.png","mimeType":"image/png","buffer":base64.b64decode(PNG)})
    page.get_by_role("button",name="Save icon",exact=True).click()
    expect(page.locator("#login-icon-status")).to_have_text("Icon saved.")
    expect(page.locator("#login-icon-preview")).to_be_visible()
    page.goto(base+"/profile")
    expect(page.get_by_role("img",name="Your profile picture")).to_be_visible()
    GROUPS[:] = ["shoppers"]
    page.get_by_role("link",name="Refresh account from sign-in provider").click()
    expect(page.get_by_role("status").filter(has_text="Account and group membership refreshed.")).to_be_visible()
    assert page.request.get(base+"/api/admin/settings").status == 403
    assert page.evaluate("document.documentElement.scrollWidth === window.innerWidth")
    context.close()
    visitor=browser.new_context(ignore_https_errors=True,viewport={"width":width,"height":844})
    page=visitor.new_page()
    page.goto(base)
    expect(page.locator(".login-icon")).to_be_visible()
    assert page.locator(".login-icon").evaluate("image => image.naturalWidth > 0")
    assert page.request.get(base+"/api/account/avatar").status == 401
    visitor.close()


if __name__=="__main__":
    with tempfile.TemporaryDirectory() as tmp:
        database=str(Path(tmp)/"fixture.db")
        app=create_app({"TESTING":True,"DATABASE":database,"APP_URL":"https://shop.example","OIDC_ISSUER":ISSUER,
                        "OIDC_CLIENT_ID":"test","OIDC_CLIENT_SECRET":"fixture","SECRET_KEY":"x"*40,
                        "OIDC_ADMIN_GROUPS":("admins",),"ALLOWED_GROUPS":("shoppers",),
                        "SHOPSLEUTH_SETTINGS_KEY":Fernet.generate_key().decode()})
        server=make_server("127.0.0.1",0,app,ssl_context="adhoc")
        threading.Thread(target=server.serve_forever,daemon=True).start()
        def authorise(client, callback, **kwargs):
            return redirect("/oauth/callback?"+urlencode({"state":kwargs["state"]}))
        def token():
            return {"userinfo":{"iss":ISSUER,"sub":"synthetic-admin","groups":GROUPS.copy(),"picture":"data:image/png;base64,"+PNG}}
        try:
            with patch(MOCK_AUTH,autospec=True,side_effect=authorise),patch(MOCK_TOKEN,side_effect=token),sync_playwright() as p:
                browser=p.chromium.launch(channel="msedge")
                for width in (390,1440):
                    exercise(browser,f"https://127.0.0.1:{server.server_port}",database,width)
                print("OIDC refresh and avatar/branding browser checks passed at 390px and 1440px.")
                browser.close()
        finally:
            server.shutdown()
