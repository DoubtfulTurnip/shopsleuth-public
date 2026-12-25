"""Local browser fixture for all nine Search and analysis connection tests."""
import json
import sys
import tempfile
import threading
import time
from pathlib import Path
from unittest.mock import patch
from cryptography.fernet import Fernet
from playwright.sync_api import expect, sync_playwright
from werkzeug.serving import make_server

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from shopsleuth.db import connection
from shopsleuth.web import create_app
from shopsleuth.provider_probe import PROVIDERS, QUOTA

SID = "u" * 43
CSRF = "fixture-csrf"


def exercise(browser, base, width):
    context = browser.new_context(ignore_https_errors=True, viewport={"width": width, "height":900})
    context.add_cookies([{"name":"__Host-shopsleuth", "value":SID,"url":base,"secure":True,"httpOnly":True,"sameSite":"Lax"}])
    page = context.new_page()
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.goto(base + "/admin/settings#search-tools")
    for name in PROVIDERS:
        card = page.locator(f"details:has(form[data-provider='{name}'])")
        card.locator("summary").click()
        button = card.get_by_role("button",name="Test connection")
        expect(button).to_be_visible()
        if name in QUOTA:
            button.click()
            expect(page.get_by_role("dialog")).to_contain_text("quota")
            page.get_by_role("button",name="Cancel",exact=True).click()
            expect(card.locator("[data-provider-probe-status]")).to_contain_text("Tests saved configuration")
        button.click()
        if name in QUOTA:
            page.get_by_role("button",name="Run test").click()
        expect(card.locator("[data-provider-probe-status]")).to_have_text("Connection passed (fixture).")
        card.locator("summary").click()
    assert not errors, errors
    assert page.evaluate("document.documentElement.scrollWidth === window.innerWidth")
    context.close()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        database = str(Path(temp) / "app.db")
        app = create_app({"TESTING":True,"DATABASE":database,"SECRET_KEY":"fixture-"*8,
                          "SHOPSLEUTH_SETTINGS_KEY":Fernet.generate_key().decode(),
                          "APP_URL":"https://app.example","OIDC_ISSUER":"https://auth.example/",
                          "OIDC_CLIENT_ID":"fixture","OIDC_CLIENT_SECRET":"fixture",
                          "ALLOWED_GROUPS":("users",),"OIDC_ADMIN_GROUPS":("admins",)})
        with connection(database) as db:
            data = json.dumps({"owner":"fixture","csrf":CSRF,"admin_group":"admins","admin_until":int(time.time())+300})
            db.execute("INSERT INTO sessions VALUES (?,?,?)",(SID,data,int(time.time())+300))
        server = make_server("127.0.0.1", 0, app, ssl_context="adhoc")
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with sync_playwright() as p, patch("shopsleuth.sources.openrouter_models",return_value=[]), patch("shopsleuth.provider_probe.probe",return_value="Connection passed (fixture).") as probe:
                browser = p.chromium.launch(channel="msedge")
                for width in (390,1440):
                    exercise(browser,f"https://127.0.0.1:{server.server_port}",width)
                assert probe.call_count == len(PROVIDERS)*2, probe.call_count
                print("All nine provider-test browser controls verified at 390px and 1440px.")
        finally:
            server.shutdown()
