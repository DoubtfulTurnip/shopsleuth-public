"""Chromium verifies each rendered tab title, charset and common favicon."""
import sys
import tempfile
import threading
from pathlib import Path

from playwright.sync_api import expect, sync_playwright
from werkzeug.serving import make_server

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from test_page_titles import ADMIN_TITLES, PUBLIC_TITLES, SID, fixture


def check(browser, base, routes, width, signed_in):
    context = browser.new_context(ignore_https_errors=True, viewport={"width": width, "height": 844})
    if signed_in:
        context.add_cookies([{"name": "__Host-shopsleuth", "value": SID, "url": base, "secure": True}])
    page = context.new_page()
    for route, title in routes.items():
        response = page.goto(base + route)
        assert response.status == 200, route
        assert response.headers["content-type"] == "text/html; charset=utf-8", route
        expect(page).to_have_title(title)
        assert page.evaluate("document.characterSet") == "UTF-8", route
        expect(page.locator('link[rel="icon"]')).to_have_attribute("href", "/static/mark.svg")
    assert page.request.get(base+"/static/mark.svg").status == 200
    context.close()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        server = make_server("127.0.0.1", 0, fixture(str(Path(tmp)/"titles.db")), ssl_context="adhoc")
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with sync_playwright() as playwright:
                browser = playwright.chromium.launch(channel="msedge")
                for width in (390, 1440):
                    base = f"https://127.0.0.1:{server.server_port}"
                    check(browser, base, ADMIN_TITLES, width, True)
                    check(browser, base, PUBLIC_TITLES, width, False)
                    print(f"All page titles, UTF-8 decoding and favicon verified at {width}px.")
                browser.close()
        finally:
            server.shutdown()
