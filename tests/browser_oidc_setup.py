"""Real Chromium verification of the guided OIDC save/test/apply flow."""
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
from test_identity_admin import ISSUER, MOCK_AUTH, MOCK_TOKEN

SID="u"*43


def exercise(browser, base, database, width):
    owner=json.dumps([ISSUER,"synthetic-admin"])
    with connection(database) as db:
        db.execute("DELETE FROM identity_config")
        db.execute("INSERT OR REPLACE INTO sessions VALUES (?, ?, ?)", (SID,json.dumps({
            "owner":owner,"csrf":"fixture","admin_group":"admins","admin_until":int(time.time())+600
        }),int(time.time())+600))
    context=browser.new_context(ignore_https_errors=True, viewport={"width":width,"height":844})
    context.add_cookies([{"name":"__Host-shopsleuth","value":SID,"url":base,"secure":True}])
    page=context.new_page()
    page.goto(base+"/admin/identity")
    expect(page.get_by_role("heading",name="Provider configuration")).to_be_visible()
    expect(page.locator("#oidc-advanced")).not_to_have_attribute("open","")
    page.get_by_label("Client ID",exact=True).fill("new-fixture")
    page.get_by_label("Client secret",exact=True).fill("synthetic-fixture-secret")
    page.get_by_role("button",name="Save client changes").click()
    expect(page.get_by_role("button",name="Test sign-in",exact=True)).to_be_visible()
    expect(page.locator("#oidc-activate")).to_be_hidden()
    expect(page.locator("#oidc-active")).to_contain_text("recovery-fixture")
    page.get_by_role("button",name="Test sign-in",exact=True).click()
    expect(page.get_by_role("button",name="Apply verified changes")).to_be_visible()
    expect(page.locator("#oidc-test")).to_be_hidden()
    expect(page.locator("#oidc-active")).to_contain_text("recovery-fixture")
    page.get_by_role("button",name="Apply verified changes").click()
    page.get_by_role("dialog").get_by_role("button",name="Activate client").click()
    expect(page.locator("#oidc-active")).to_contain_text("new-fixture")
    expect(page.locator("#oidc-workflow")).to_be_hidden()
    page.get_by_text("Advanced sign-in options",exact=True).click()
    page.locator("#oidc-scope-email").check()
    page.get_by_role("button",name="Save sign-in options").click()
    expect(page.get_by_role("button",name="Test sign-in options")).to_be_visible()
    expect(page.locator("#oidc-protocol-activate")).to_be_hidden()
    page.get_by_role("button",name="Test sign-in options").click()
    expect(page.get_by_role("button",name="Apply verified options")).to_be_visible()
    page.get_by_role("button",name="Apply verified options").click()
    page.get_by_role("dialog").get_by_role("button",name="Activate protocol").click()
    expect(page.locator("#oidc-scope-source")).to_contain_text("Live: openid profile email")
    expect(page.locator("#oidc-protocol-workflow")).to_be_hidden()
    assert page.evaluate("document.documentElement.scrollWidth === window.innerWidth")
    context.close()
    print(f"Guided OIDC save, verify, apply and advanced scopes passed at {width}px.")


if __name__=="__main__":
    with tempfile.TemporaryDirectory() as tmp:
        database=str(Path(tmp)/"fixture.db")
        app=create_app({"TESTING":True,"DATABASE":database,"APP_URL":"https://shop.example","OIDC_ISSUER":ISSUER,
                        "OIDC_CLIENT_ID":None,"OIDC_CLIENT_SECRET":None,"OIDC_ALLOW_WEB_CLIENT":True,
                        "OIDC_RECOVERY_CLIENT_ID":"recovery-fixture","OIDC_RECOVERY_CLIENT_SECRET":"fixture-secret",
                        "SECRET_KEY":"x"*40,"OIDC_ADMIN_GROUPS":("admins",),"ALLOWED_GROUPS":None,
                        "OIDC_ALLOWED_MEMBER_GROUPS":("shoppers",),"SHOPSLEUTH_SETTINGS_KEY":Fernet.generate_key().decode()})
        server=make_server("127.0.0.1",0,app,ssl_context="adhoc")
        threading.Thread(target=server.serve_forever,daemon=True).start()
        def authorise(client, callback, **kwargs):
            return redirect("/oauth/callback?"+urlencode({"state":kwargs["state"]}))
        try:
            with patch(MOCK_AUTH,autospec=True,side_effect=authorise),patch(MOCK_TOKEN,return_value={"userinfo":{
                "iss":ISSUER,"sub":"synthetic-admin","groups":["shoppers","admins"]}}),sync_playwright() as p:
                browser=p.chromium.launch(channel="msedge")
                for width in (390,1440):
                    exercise(browser,f"https://127.0.0.1:{server.server_port}",database,width)
                browser.close()
        finally:
            server.shutdown()
