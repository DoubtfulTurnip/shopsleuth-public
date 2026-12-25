"""Optional Chromium fixture for direct AI settings. No provider calls."""
import json
import os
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

SID = "u" * 43
CSRF = "synthetic-browser-token"
KEY = "fixture-catalog-key"
MODELS = {"openai": "gpt-4.1-mini", "groq": "llama-3.3-70b-versatile"}


def exercise(browser, base, width, name):
    context = browser.new_context(ignore_https_errors=True, viewport={"width": width, "height": 900})
    context.add_cookies([{"name": "__Host-shopsleuth", "value": SID, "url": base,
                          "secure": True, "httpOnly": True, "sameSite": "Lax"}])
    page = context.new_page()
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.goto(base + "/admin/settings#search-tools")
    card = page.locator(f"details:has(form[data-provider='{name}'])")
    card.locator("summary").click()
    expect(card.get_by_label("Available models")).to_be_disabled()
    card.locator('input[name="secret"]').fill(KEY)
    card.locator('button[type="submit"]').click()
    expect(card.locator(".provider-save-status")).to_have_text("Settings saved.")
    expect(card.get_by_role("button", name="Refresh model list")).to_be_visible()
    expect(card.get_by_label("Available models")).to_be_enabled()
    card.get_by_label("Available models").select_option(MODELS[name])
    expect(card.locator('input[name="model"]')).to_have_value(MODELS[name])
    card.locator('input[name="input_usd_per_million"]').fill("0.5")
    card.locator('input[name="output_usd_per_million"]').fill("1")
    card.locator('input[name="max_estimated_usd"]').fill("0.01")
    card.get_by_label("Enable this provider").check()
    card.locator('button[type="submit"]').click()
    page.get_by_role("button", name="Switch provider").click()
    expect(card.locator(".provider-save-status")).to_have_text("Settings saved.")
    expect(card.locator(".provider-state")).to_contain_text("Active")
    assert page.evaluate("document.documentElement.scrollWidth === window.innerWidth")
    page.goto(base + "/profile")
    expect(page.get_by_role("heading", name="OpenAI (direct)")).to_be_visible()
    expect(page.get_by_role("heading", name="Groq (direct)")).to_be_visible()
    assert not errors, errors
    context.close()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, {}, clear=False):
        database = str(Path(temp) / "db.sqlite3")
        app = create_app({"TESTING": True, "DATABASE": database, "SECRET_KEY": "key-" * 12,
                          "SHOPSLEUTH_SETTINGS_KEY": Fernet.generate_key().decode(),
                          "APP_URL": "https://app.example", "OIDC_ISSUER": "https://auth.example/",
                          "OIDC_CLIENT_ID": "fixture", "OIDC_CLIENT_SECRET": "fixture",
                          "ALLOWED_GROUPS": ("users",), "OIDC_ADMIN_GROUPS": ("admins",)})
        with connection(database) as db:
            payload = json.dumps({"owner": "fixture", "csrf": CSRF, "admin_group": "admins",
                                  "admin_until": int(time.time()) + 300})
            db.execute("INSERT INTO sessions VALUES (?, ?, ?)", (SID, payload, int(time.time()) + 300))
        server = make_server("127.0.0.1", 0, app, ssl_context="adhoc")
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with sync_playwright() as p, patch("shopsleuth.sources.direct_model_catalog", side_effect=lambda name, key: [MODELS[name]]) as catalog:
                browser = p.chromium.launch(channel="msedge")
                exercise(browser, f"https://127.0.0.1:{server.server_port}", 390, "openai")
                exercise(browser, f"https://127.0.0.1:{server.server_port}", 1440, "groq")
                assert catalog.call_count == 2
                assert all(call.args[1] == KEY for call in catalog.call_args_list)
                print("Direct AI settings browser fixture passed at 390px and 1440px.")
        finally:
            server.shutdown()
