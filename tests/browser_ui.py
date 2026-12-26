"""Optional Chromium smoke test: pip install playwright; python tests/browser_ui.py."""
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
from shopsleuth.db import connection, worker_checkin
from shopsleuth.identity import observe
from shopsleuth.web import create_app

SID = "s" * 43
CSRF = "ui-test-token"
MEMBER_SID = "m" * 43
URL = "https://shop.example.com/products/desk-lamp"
REPORT = {"recommendation": "Insufficient information", "confidence": "Moderate",
          "summary": "Published reviews give some insight, but do not guarantee safe shopping.", "ai_explanation": None,
          "evidence": [{"source": "Independent search reference",
                       "url": "https://example.com/" + "long-content" * 18,
                       "facts": ["Search result only. Stock unverified."], "id": "E1",
                       "checked": "2026-12-21T00:00:00Z"}],
          "limitations": ["The retailer rate limited this request (HTTP 429)."]}

# Synthetic report through the same signed-in submission/polling entry point.
REPORT["shopping"]={
    "website":{"score":80,"label":"Mostly positive","confidence":"Moderate","sources":2,
               "detail":"Published ratings, not a safety guarantee.","safety":"No known threat reported by the source checked"},
    "product":{"score":None,"label":"Not rated","confidence":"Low","sources":0,
               "detail":"Not enough independent reviews.","listing":{"name":"Example desk lamp","currency":"NZD","price":"69.99","stock":"InStock"}},
    "offers":[{"url":"https://alternative.example/desk-lamp","retailer":"alternative.example","currency":"NZD","price":"49.99","saving":"20.00","note":"Listed item price only. Verify shipping."}],
    "possible_matches":[{"url":"https://maker.example/desk-lamp","retailer":"maker.example","reason":"Model identifier only; not verified identical."}],
    "reviews":[{"kind":"website","url":"https://reviews.example/shop","source_host":"reviews.example","rating":4.0,"count":100},{"kind":"website","url":"https://feedback.example/shop","source_host":"feedback.example","rating":4.0,"count":75}],
    "region":"NZ","region_name":"New Zealand",
    "listings":[{"url":"https://alternative.example/desk-lamp","retailer":"alternative.example","region":"local","seller_country":"New Zealand",
                 "currency":"NZD","price":"49.99","listed_saving":"20.00","stock":"InStock","delivery_listed":True,"note":"Listed item price only. Verify shipping."},
                {"url":"https://world.example/desk-lamp","retailer":"world.example","region":"worldwide","seller_country":"United States",
                 "currency":"USD","price":"29.99","listed_saving":None,"stock":"InStock","delivery_listed":False,"note":"Listed item price only."}],
    "coverage":{"website_read":True,"product_identified":True,"threat_check":True,"reputation_sources":2,"product_review_sources":0},
    "advice":"Check the actual seller and returns before paying."
}



def reveal_admin_menu(page):
    menu = page.locator(".admin-menu")
    if not menu.evaluate("(el) => el.open"):
        menu.locator("summary").click()
    expect(menu.locator("nav")).to_be_visible()


def exercise(browser, base, width, height, output, database):
    context = browser.new_context(ignore_https_errors=True, viewport={"width": width, "height": height})
    page = context.new_page()
    failures = []
    page.on("pageerror", lambda error: failures.append(str(error)))
    page.goto(base)
    expect(page.get_by_role("link", name="Sign in with Authentik")).to_be_visible()
    expect(page.get_by_role("link", name="Feedback", exact=True)).to_have_count(0)
    if width >= 912:
        expect(page.locator(".landing-editorial")).to_be_visible()
        assert page.locator(".landing-editorial").evaluate("img => img.complete && img.naturalWidth > 0")
    else:
        expect(page.locator(".landing-editorial")).to_be_hidden()
    assert page.evaluate("document.documentElement.scrollWidth === window.innerWidth")
    def contrast():
        ratios = page.evaluate("""() => {
            const styles = getComputedStyle(document.documentElement);
            const rgb = name => styles.getPropertyValue(name).trim().slice(1).match(/../g).map(v => parseInt(v, 16) / 255);
            const lum = name => rgb(name).map(v => v <= .04045 ? v/12.92 : ((v + .055)/1.055)**2.4)
                .reduce((sum, v, i) => sum + v * [.2126,.7152,.0722][i],0);
            const pairs = [['--ink','--canvas'],['--muted','--canvas'],['--ink','--surface'],
              ['--muted','--surface'],['--muted','--panel'],['--muted','--field'],['--link','--panel'],
              ['--action-ink','--action'],['--action-ink','--action-hover'],['--failure-dot','--failure'],
              ['--field-border','--field',3],['--focus','--canvas',3],['--focus','--surface',3]];
            return pairs.map(([a,b,min]) => [a,b,(Math.max(lum(a),lum(b))+.05)/(Math.min(lum(a),lum(b))+.05),min || 4.5]);
        }""")
        assert all(ratio >= minimum for _, _, ratio, minimum in ratios), ratios
    contrast()
    if output:
        page.screenshot(path=str(output / f"signedout-{width}.png"), full_page=True, animations="disabled")
    def scheme():
        return page.evaluate("getComputedStyle(document.documentElement).colorScheme")
    def open_appearance():
        picker = page.locator("#appearance-picker")
        if picker.get_attribute("open") is None:
            picker.locator("summary").click()
        return picker

    def set_mode(mode):
        open_appearance().get_by_label("Colour mode").select_option(mode)

    def set_accent(accent):
        open_appearance().get_by_label("Colour palette").select_option(accent)

    def accent_value():
        return page.evaluate("getComputedStyle(document.documentElement).getPropertyValue('--action').trim()")

    assert scheme() == "dark", "Dark mode must be the default"
    # Motion preferences must remove animation and transition durations.
    page.emulate_media(reduced_motion="reduce")
    assert page.locator(".checker").evaluate("el => getComputedStyle(el).animationDuration === '0s'")
    assert page.get_by_role("link", name="Sign in with Authentik").evaluate("el => getComputedStyle(el).transitionDuration === '0s'")
    page.emulate_media(reduced_motion="no-preference")
    accent_values = {"dark": set(), "light": set()}
    canvas_values = {"dark": set(), "light": set()}
    for mode in ("dark", "light"):
        set_mode(mode)
        assert scheme() == mode
        for accent in ("sage", "blue", "amber", "evergreen", "plum"):
            set_accent(accent)
            accent_values[mode].add(accent_value())
            canvas_values[mode].add(page.evaluate("getComputedStyle(document.documentElement).getPropertyValue('--canvas').trim()"))
            if output:
                page.screenshot(path=str(output / f"palette-{accent}-{mode}-{width}.png"), full_page=True, animations="disabled")
            contrast()
            assert page.evaluate("document.documentElement.scrollWidth === window.innerWidth")
    assert all(len(values) == 5 for values in accent_values.values())
    assert all(len(values) == 5 for values in canvas_values.values())
    page.reload()
    expect(open_appearance().get_by_label("Colour palette")).to_have_value("plum")
    expect(open_appearance().get_by_label("Colour mode")).to_have_value("light")
    page.keyboard.press("Escape")
    expect(page.locator("#appearance-picker")).not_to_have_attribute("open", "")
    expect(page.locator("#appearance-picker summary")).to_be_focused()
    set_accent("sage")
    set_mode("dark")
    page.keyboard.press("Escape")

    set_mode("light")
    assert scheme() == "light"
    contrast()
    page.reload()
    assert scheme() == "light"
    set_mode("dark")
    assert scheme() == "dark"
    expect(page.get_by_role("textbox", name="Website or product URL")).to_have_count(0)
    assert page.request.get(base + "/api/admin/settings").status == 401
    context.add_cookies([{"name": "__Host-shopsleuth", "value": SID, "url": base, "secure": True}])
    page.reload()
    field = page.get_by_role("textbox", name="Website or product URL")
    action = page.get_by_role("button", name="Check this link")
    expect(field).to_be_visible()
    expect(action).to_be_visible()
    feedback = page.get_by_role("link", name="Feedback", exact=True)
    expect(feedback).to_be_visible()
    assert feedback.bounding_box()["height"] >= 44
    assert feedback.bounding_box()["width"] >= 44
    expect(feedback).to_have_attribute("href", "/feedback")
    assert feedback.bounding_box()["y"] + feedback.bounding_box()["height"] <= field.bounding_box()["y"]
    if output:
        page.screenshot(path=str(output / f"home-{width}.png"), full_page=True, animations="disabled")
    field_rect, action_rect = field.bounding_box(), action.bounding_box()
    if width < 700:
        assert action_rect["y"] > field_rect["y"]
        assert abs(action_rect["width"] - field_rect["width"]) <= 1
    else:
        assert abs(action_rect["y"] - field_rect["y"]) <= 1
    assert action_rect["height"] >= 44 and field_rect["height"] >= 44
    field.fill(URL)
    region=page.get_by_label("Shopping country")
    expect(region).to_have_value("AUTO")
    region.select_option("NZ")
    posted = []
    def post_job(route):
        posted.append(route.request.post_data_json)
        assert route.request.headers.get("x-csrf-token") == CSRF
        route.fulfill(status=202, json={"id": "local-preview"})
    page.route("**/api/jobs", post_job)
    states = iter([{"status": "queued"}, {"status": "running"}, {"status": "done", "report": REPORT}])
    page.route("**/api/jobs/local-preview", lambda route: route.fulfill(json=next(states)))
    action.click()
    expect(page.get_by_role("status")).to_contain_text("Queued")
    expect(page.get_by_role("status")).to_contain_text("shop.example.com")
    expect(action).to_be_disabled()
    expect(field).not_to_be_editable()
    if output:
        page.screenshot(path=str(output / f"progress-{width}.png"))
    expect(page.get_by_role("status")).to_contain_text("Checking sources")
    expect(page.get_by_role("status")).to_contain_text("Report ready")
    expect(page.get_by_role("link", name="View report")).to_have_attribute("href", "#headline")
    expect(page.get_by_role("heading",name="Check before you buy")).to_be_visible()
    expect(page.get_by_role("heading",name="Shop reputation")).to_be_visible()
    expect(page.get_by_text("80/100",exact=True)).to_be_visible()
    expect(page.get_by_text("Not rated",exact=True)).to_be_visible()
    expect(page.get_by_role("heading",name="Price comparison")).to_be_visible()
    expect(page.get_by_text("Matching product · NZD 49.99")).to_be_visible()
    expect(page.get_by_text("Listed item price lower by NZD 20.00 (not including shipping)")).to_be_visible()
    expect(page.get_by_text("Matching product · USD 29.99")).to_be_visible()
    expect(page.get_by_role("heading",name="In New Zealand")).to_be_visible()
    expect(page.get_by_role("heading",name="Other countries")).to_be_visible()
    expect(page.get_by_role("heading",name="Seller country not confirmed")).to_be_visible()
    expect(page.get_by_role("link",name="alternative.example")).to_have_attribute("href","https://alternative.example/desk-lamp")
    expect(page.get_by_text("Possible similar or shared-model product",exact=True)).to_be_visible()
    expect(page.get_by_role("button",name="Check again with fresh sources")).to_be_visible()
    if output and width == 1440:
        page.locator("#report").screenshot(path=str(output / "research-summary.png"), animations="disabled")
    expect(page.get_by_text("The retailer rate limited this request (HTTP 429).", exact=False).first).to_be_hidden()
    page.get_by_text("See all sources and checks",exact=True).click()
    expect(page.get_by_text("The retailer rate limited this request (HTTP 429).", exact=False).first).to_be_visible()
    expect(page.get_by_text("The shop is limiting requests. This does not tell us whether it is safe.")).to_be_visible()
    assert page.locator("#report").bounding_box()["y"] < page.locator(".community-stats").bounding_box()["y"]
    page.get_by_role("link", name="View report").click()
    expect(page.locator("#headline")).to_be_focused()
    expect(action).to_be_enabled()
    assert posted == [{"url": URL, "region":"NZ"}]
    assert page.evaluate("document.documentElement.scrollWidth === window.innerWidth")
    if output:
        page.screenshot(path=str(output / f"report-{width}.png"), full_page=True)
    region.select_option("AUTO")
    page.unroute("**/api/jobs", post_job)
    page.unroute("**/api/jobs/local-preview")
    def post_auto(route):
        assert route.request.post_data_json == {"url": URL, "region":"AUTO"}
        route.fulfill(status=202, json={"id": "local-auto"})
    page.route("**/api/jobs", post_auto)
    auto_report = {**REPORT, "shopping": {**REPORT["shopping"], "region_source":"currency_domain"}}
    page.route("**/api/jobs/local-auto", lambda route: route.fulfill(json={"status": "done", "report": auto_report}))
    action.click()
    expect(page.get_by_text("Shopping country estimated from the listed currency and website: New Zealand.")).to_be_visible()
    region.select_option("WORLD")
    page.unroute("**/api/jobs", post_auto)
    def post_worldwide(route):
        assert route.request.post_data_json == {"url": URL, "region":"WORLD"}
        route.fulfill(status=401)
    page.route("**/api/jobs", post_worldwide)
    action.click()
    expect(page.get_by_role("status")).to_contain_text("Your session expired")
    expect(field).to_have_value(URL)
    expect(action).to_be_enabled()
    # New account, feedback and statistics routes use the real session and SQLite fixtures.
    expect(page.get_by_role("heading", name="Community statistics")).to_be_visible()
    optional = page.get_by_text("Optional details", exact=True)
    source_group = page.get_by_role("group", name="Where did you see it?")
    expect(page.get_by_role("group", name="Is the item sensitive?")).to_have_count(0)
    expect(source_group).to_be_hidden()
    optional.click()
    unspecified_source = source_group.get_by_role("radio", name="Not specified", exact=True)
    expect(unspecified_source).to_be_checked()
    instagram = source_group.get_by_role("radio", name="Instagram")
    assert instagram.locator("..").bounding_box()["height"] >= 44
    instagram.locator("..").click()
    expect(instagram).to_be_checked()
    instagram.press("ArrowRight")
    expect(source_group.get_by_role("radio", name="Facebook")).to_be_checked()
    instagram.locator("..").click()
    notes = page.get_by_label("Your notes (optional)")
    notes.fill("Synthetic notes")
    optional.click()
    optional.click()
    expect(instagram).to_be_checked()
    expect(notes).to_have_value("Synthetic notes")
    set_mode("light")
    assert scheme() == "light"
    expect(instagram).to_be_checked()
    assert page.evaluate("document.documentElement.scrollWidth === window.innerWidth")
    set_mode("dark")
    assert scheme() == "dark"
    page.unroute("**/api/jobs")
    selected = []
    def optional_submission(route):
        selected.append(route.request.post_data_json)
        route.fulfill(status=401)
    page.route("**/api/jobs", optional_submission)
    action.click()
    expect(page.get_by_role("status")).to_contain_text("Your session expired")
    assert selected == [{"url": URL, "region": "WORLD", "source": "instagram", "notes": "Synthetic notes"}]
    unspecified_source.locator("..").click()
    notes.fill("")
    action.click()
    expect(page.get_by_role("status")).to_contain_text("Your session expired")
    assert selected[-1] == {"url": URL, "region": "WORLD"}
    assert page.evaluate("document.documentElement.scrollWidth === window.innerWidth")
    if output:
        page.screenshot(path=str(output / f"optional-{width}.png"), full_page=True)
    page.get_by_role("link", name="Profile").click()
    expect(page.get_by_role("heading", name="Your profile")).to_be_visible()
    preference = page.get_by_role("checkbox", name="Include my activity in community statistics")
    expect(preference).to_be_checked()
    preference.uncheck()
    page.get_by_role("button", name="Save preference").click()
    dialog = page.get_by_role("dialog")
    expect(dialog).to_be_visible()
    expect(dialog.get_by_role("button", name="Cancel")).to_be_focused()
    dialog.get_by_role("button", name="Cancel").click()
    expect(preference).to_be_checked()
    preference.uncheck()
    page.get_by_role("button", name="Save preference").click()
    dialog.get_by_role("button", name="Remove contributions").click()
    expect(page.locator("#statistics-status")).to_have_text("Preference saved.")
    page.reload()
    expect(preference).not_to_be_checked()
    preference.check()
    page.get_by_role("button", name="Save preference").click()
    expect(page.locator("#statistics-status")).to_have_text("Preference saved.")
    expect(page.get_by_role("heading", name="Your API keys")).to_be_visible()
    expect(page.get_by_role("heading", name="Brave Search")).to_be_visible()
    assert page.evaluate("document.documentElement.scrollWidth === window.innerWidth")
    page.get_by_role("link", name="Feedback", exact=True).click()
    expect(page.get_by_role("heading", name="Feedback", exact=True)).to_be_visible()
    if output:
        page.screenshot(path=str(output / f"feedback-{width}.png"), full_page=True, animations="disabled")
    page.get_by_label("Short title").fill("Synthetic feedback " + str(width))
    page.get_by_label("What happened, or what would help?").fill("Fixture only.")
    page.get_by_role("button", name="Send feedback").click()
    expect(page.get_by_role("heading", name="Synthetic feedback " + str(width))).to_be_visible()
    page.goto(base + "/admin/reports")
    expect(page.locator('.admin-section-nav [aria-current="page"]')).to_have_text("Feedback reports")
    item = page.locator("article").filter(has_text="Synthetic feedback " + str(width))
    item.get_by_label("Status", exact=True).select_option("resolved")
    item.get_by_label("Resolution (visible to reporter)").fill("Resolved in fixture.")
    item.get_by_role("button", name="Save resolution").click()
    dialog.get_by_role("button", name="Save resolution").click()
    expect(item.locator(".feedback-badge").filter(has_text="Resolved")).to_be_visible()
    assert page.evaluate("document.documentElement.scrollWidth === window.innerWidth")
    page.goto(base + "/admin/notifications")
    expect(page.locator('.admin-section-nav [aria-current="page"]')).to_have_text("Notifications")
    panel = page.locator('form[data-channel="smtp"]')
    expect(panel.get_by_label("SMTP host and port")).to_be_enabled()
    expect(panel.locator('[data-source="endpoint"] .source-badge')).to_be_visible()
    panel.get_by_label("SMTP host and port").fill("mail.example.test:" + ("587" if width < 700 else "465"))
    panel.get_by_role("button", name="Save settings").click()
    expect(page.locator("#notification-status")).to_have_text("Settings saved.")
    expect(panel.locator('[data-source="endpoint"] .source-badge')).to_have_text("Admin saved")
    expect(panel.get_by_role("button", name="Send test notification")).to_be_disabled()
    assert page.evaluate("document.documentElement.scrollWidth === window.innerWidth")
    page.goto(base + "/admin/settings")
    expect(page.get_by_role("heading", name="Admin settings", exact=True)).to_be_visible()
    expect(page.get_by_role("link", name="Feedback", exact=True)).to_be_visible()
    settings_nav = page.locator(".admin-section-nav")
    appearance = settings_nav.locator('[data-section-link="appearance-title"]')
    fetch_tools = settings_nav.locator('[data-section-link="retailer-tools"]')
    deployment = settings_nav.locator('[data-section-link="deployment-title"]')
    menu = page.locator(".admin-menu")
    if width < 832:
        expect(menu.locator("summary")).to_be_visible()
        expect(menu).not_to_have_attribute("open", "")
        menu.locator("summary").focus()
        page.keyboard.press("Enter")
        expect(menu).to_have_attribute("open", "")
        page.keyboard.press("Escape")
        expect(menu).not_to_have_attribute("open", "")
        expect(menu.locator("summary")).to_be_focused()
    else:
        expect(menu).to_have_attribute("open", "")
        assert settings_nav.bounding_box()["x"] < page.locator(".admin-content").bounding_box()["x"]
    reveal_admin_menu(page)
    expect(appearance).to_have_attribute("aria-current", "location")
    expect(page.locator("#retailer-tools")).to_be_hidden()
    fetch_tools.focus()
    fetch_tools.press("Enter")
    expect(page.locator("#retailer-tools")).to_be_focused()
    expect(fetch_tools).to_have_attribute("aria-current", "location")
    expect(menu.locator("[data-admin-current]")).to_have_text("Retailer fetch tools")
    if width < 832:
        expect(menu).not_to_have_attribute("open", "")
    expect(page.locator("#appearance-title")).to_be_hidden()
    firecrawl = page.locator("details:has(form[data-provider='firecrawl'])")
    expect(firecrawl.get_by_label("Service URL")).to_be_enabled()
    endpoint = "http://10.10.10.30:" + ("3000" if width < 700 else "3002")
    firecrawl.get_by_label("Service URL").fill(endpoint)
    firecrawl.get_by_role("checkbox", name="Enable this provider").check()
    firecrawl.get_by_role("button", name="Save URL only").click()
    expect(firecrawl.get_by_text("Saved draft:", exact=False)).to_be_visible()
    expect(firecrawl.get_by_role("checkbox", name="Enable this provider")).not_to_be_checked()
    expect(firecrawl.get_by_label("Service URL")).to_have_value(endpoint)
    expect(firecrawl.locator(".provider-save-status")).to_have_text("Settings saved.")
    expect(firecrawl.locator("#ownership-firecrawl-endpoint .source-badge")).to_have_text("Admin saved")
    data = page.request.get(base + "/api/admin/settings").json()
    assert data["providers"]["firecrawl"]["endpoint_draft"] == endpoint
    browserless = page.locator("details:has(form[data-provider='browserless'])")
    other_endpoint = "http://10.10.10.31:" + ("3000" if width < 700 else "3002")
    browserless.get_by_label("Service URL").fill(other_endpoint)
    page.get_by_role("button", name="Save fetch tier settings").click()
    expect(page.locator("#all-fetch-status")).to_have_text("Fetch tier settings saved.")
    assert page.request.get(base + "/api/admin/settings").json()["providers"]["browserless"]["endpoint_draft"] == other_endpoint
    firecrawl.get_by_label("Service URL").fill("https://example.invalid")
    firecrawl.get_by_role("button", name="Save Firecrawl").click()
    expect(firecrawl.locator(".provider-save-status")).to_contain_text("No changes were saved")
    expect(firecrawl.get_by_label("Service URL")).to_have_attribute("aria-invalid","true")
    expect(firecrawl.locator(".field-error")).to_contain_text("deployment-approved")
    expect(firecrawl.get_by_label("Service URL")).to_have_value("https://example.invalid")
    firecrawl.get_by_label("Service URL").fill(endpoint)
    page.reload()
    expect(firecrawl.get_by_label("Service URL")).to_have_value(endpoint)
    reveal_admin_menu(page)
    page.get_by_role("link", name="Fetch diagnostics").click()
    expect(page.locator("#fetch-health")).to_be_visible()
    reveal_admin_menu(page)
    page.get_by_role("link", name="Retailer fetch tools").click()
    expect(page.get_by_role("button", name="Save tier order")).to_be_visible()
    page.get_by_role("button", name="Move Firecrawl down").click()
    page.get_by_role("button", name="Save tier order").click()
    expect(page.locator("#tier-status")).to_have_text("Tier order saved.")
    expect(page.locator("#tier-list li").first).to_contain_text("Browserless (self-hosted)")
    expect(page.locator("#tier-list li").first.locator(".source-badge")).to_have_text("Admin saved")
    page.get_by_role("button", name="Move Firecrawl up").click()
    page.get_by_role("button", name="Save tier order").click()
    expect(page.locator("#tier-list li").first).to_contain_text("Firecrawl")
    expect(page).to_have_url(base + "/admin/settings#retailer-tools")
    cloud = page.locator("details").filter(has_text="Browserless Cloud")
    expect(cloud.get_by_role("button", name="Save Browserless Cloud")).to_be_enabled()
    expect(cloud.locator(".provider-status")).to_contain_text("Add an account token before testing.")
    expect(cloud.get_by_role("button", name="Test saved connection")).to_be_disabled()
    # A fixture deployment token is never passed to the external network.
    with patch.dict(os.environ, {"SHOPSLEUTH_BROWSERLESS_CLOUD_TOKEN": "fixture-only"}), \
         patch("shopsleuth.renderers.cloud_probe", return_value=200) as probe:
        page.reload()
        test = cloud.get_by_role("button", name="Test saved connection")
        expect(test).to_be_enabled()
        expect(cloud.locator("#cloud-usage")).to_contain_text("ShopSleuth attempts")
        region = cloud.get_by_label("Browserless Cloud region")
        expect(region).to_be_enabled()
        target_region = "https://production-lon.browserless.io" if width < 700 else "https://production-sfo.browserless.io"
        target_name = "London (UK)" if width < 700 else "San Francisco (US West)"
        region.select_option(target_region)
        cloud.get_by_role("button", name="Save region only").click()
        expect(cloud.locator(".provider-save-status")).to_have_text("Region saved. You can test this connection now.")
        expect(region).to_have_value(target_region)
        expect(cloud.locator(".provider-status")).to_contain_text(f"Saved region: {target_name}.")
        test.click()
        expect(page.get_by_role("dialog")).to_contain_text("may consume Browserless account units")
        page.get_by_role("dialog").get_by_role("button", name="Cancel").click()
        probe.assert_not_called()
        test.click()
        page.get_by_role("dialog").get_by_role("button", name="Run test").click()
        expect(cloud.locator("[data-cloud-test-status]")).to_contain_text("A sample page loaded successfully")
        probe.assert_called_once_with(target_region, "fixture-only")
        with patch.dict(os.environ, {"SHOPSLEUTH_BROWSERLESS_CLOUD_URL": "https://production-ams.browserless.io"}):
            page.reload()
            expect(region).to_be_disabled()
            expect(region).to_have_value("https://production-ams.browserless.io")
            expect(cloud.get_by_role("button", name="Save region only")).to_be_disabled()
            expect(cloud.locator("#ownership-browserless_cloud-endpoint")).to_contain_text("SHOPSLEUTH_BROWSERLESS_CLOUD_URL")
    # Preserve the preceding navigation-history assertions after reloads.
    page.reload()
    reveal_admin_menu(page)
    deployment.click()
    expect(deployment).to_have_attribute("aria-current", "location")
    page.go_back()
    expect(fetch_tools).to_have_attribute("aria-current", "location")
    page.go_forward()
    expect(deployment).to_have_attribute("aria-current", "location")
    # Simulate a fresh heartbeat from the fixture worker just before health
    # checks. The earlier browser exercises may outlast the stale threshold.
    worker_checkin(database, "b" * 40)
    page.reload()
    expect(deployment).to_have_attribute("aria-current", "location")
    health = page.locator("#health-details")
    expect(health).to_contain_text("Recently checked in")
    expect(health).to_contain_text("Reachable")
    reveal_admin_menu(page)
    settings_nav.get_by_role("link", name="Search & AI").click()
    ollama = page.locator("details").filter(has_text="Ollama (local)")
    ollama.locator("summary").click()
    expect(ollama.get_by_role("textbox", name="Installed model")).to_be_enabled()
    ollama.get_by_role("textbox", name="Installed model").fill("qwen3:4b")
    ollama.get_by_role("checkbox", name="Enable this provider").check()
    ollama.get_by_role("button", name="Save Ollama (local)").click()
    dialog.get_by_role("button", name="Switch provider").click()
    expect(page.locator("#settings-status")).to_contain_text("Configure a fixed private Ollama endpoint")
    openrouter = page.locator("details:has(form[data-provider='openrouter'])")
    catalog = [f"example/model-{i:04}" for i in range(350)] + ["example/sample"]
    page.route("**/api/admin/openrouter-models", lambda route: route.fulfill(json={"models": catalog}))
    openrouter.locator("summary").click()
    model = openrouter.get_by_label("Available models")
    expect(model.locator("option")).to_have_count(352)
    search = openrouter.get_by_label("Filter models")
    search.fill("0349")
    expect(model.locator("option[value='example/model-0349']")).to_have_count(1)
    search.fill("zz-no-match")
    expect(model.locator("option[value='example/model-0349']")).to_have_count(0)
    search.fill("")
    expect(model.locator("option[value='example/model-0349']")).to_have_count(1)
    if width < 700:
        credential = openrouter.get_by_label("Replace credential")
        credential.fill("synthetic-ui-key")
        price = openrouter.get_by_label("Input price", exact=False)
        price.fill("wrong")
        price.blur()
        expect(price).to_have_attribute("aria-invalid","true")
        expect(openrouter.locator(".field-error")).to_be_visible()
        openrouter.get_by_role("button", name="Save configuration only").click()
        expect(openrouter.locator(".provider-save-status")).to_contain_text("Correct the highlighted")
        expect(credential).to_have_value("synthetic-ui-key")
        price.fill("")
        expect(price).not_to_have_attribute("aria-invalid","true")
        openrouter.get_by_role("checkbox", name="Enable this provider").check()
        openrouter.get_by_role("button", name="Save OpenRouter").click()
        expect(openrouter.locator(".provider-save-status")).to_contain_text("Required before enabling")
        expect(price).to_have_attribute("aria-invalid","true")
        openrouter.get_by_role("button", name="Save configuration only").click()
        expect(openrouter.locator(".provider-status")).to_contain_text("Credential: set")
        expect(openrouter.get_by_role("checkbox", name="Enable this provider")).not_to_be_checked()
        with patch("shopsleuth.sources.provider_json", return_value={"data": {"id": "example/sample", "pricing": {"prompt": "0.0000001", "completion": "0.0000003"}}}) as lookup:
            search.fill("sample")
            expect(openrouter.get_by_label("Available models").locator("option[value='example/sample']")).to_have_count(1)
            openrouter.get_by_label("Available models").select_option("example/sample")
            expect(model).to_have_value("example/sample")
            expect(openrouter.get_by_label("Input price", exact=False)).to_have_value("0.1")
            expect(openrouter.get_by_label("Output price", exact=False)).to_have_value("0.3")
            lookup.assert_called_once_with("https://openrouter.ai/api/v1/model/example/sample")
        openrouter.get_by_role("checkbox", name="Enable this provider").check()
        openrouter.get_by_role("button", name="Save OpenRouter").click()
        dialog.get_by_role("button", name="Switch provider").click()
        expect(openrouter.locator(".provider-state")).to_have_text("Active")
        openrouter.get_by_role("button", name="Remove credential and disable provider").click()
        dialog.get_by_role("button", name="Remove and disable").click()
        expect(openrouter.locator(".provider-state")).to_have_text("Off")
    snapshot = page.request.get(base + "/api/admin/settings").json()
    assert page.request.post(base + "/api/admin/settings", headers={"X-CSRF-Token": CSRF},
        data={"revision": snapshot["revision"], "providers": {"openai": {"secret": "fixture-direct-key"}}}).ok
    direct = page.locator("details:has(form[data-provider='openai'])")
    page.route("**/api/admin/direct-models", lambda route: route.fulfill(json={"models":["gpt-example", "gpt-another"]}))
    page.reload()
    reveal_admin_menu(page)
    page.get_by_role("link", name="Search & AI").click()
    direct.locator("summary").click()
    expect(direct.get_by_label("Available models").locator("option[value='gpt-example']")).to_have_count(1)
    expect(direct.get_by_label("Model", exact=True)).not_to_be_editable()
    direct.get_by_label("Available models").select_option("gpt-example")
    expect(direct.get_by_label("Model", exact=True)).to_have_value("gpt-example")
    expect(direct.get_by_label("Input price", exact=False)).to_have_value("")
    direct.get_by_role("button", name="Remove credential and disable provider").click()
    dialog.get_by_role("button", name="Remove and disable").click()
    expect(direct.locator(".provider-status")).to_contain_text("Credential: not set")
    brave = page.locator("details:has(form[data-provider='brave'])")
    brave.locator("summary").click()
    brave.get_by_label("Replace credential").fill("synthetic-ui-key")
    brave.get_by_role("checkbox", name="Enable this provider").check()
    brave.get_by_role("button", name="Save Brave Search").click()
    expect(brave.get_by_role("button", name="Disable provider", exact=True)).to_be_enabled()
    remove = brave.get_by_role("button", name="Remove credential and disable provider")
    remove.click()
    dialog.get_by_role("button", name="Cancel").click()
    expect(remove).to_be_enabled()
    expect(brave.get_by_text("Credential: set", exact=False)).to_be_visible()
    remove.click()
    dialog.get_by_role("button", name="Remove and disable").click()
    expect(brave.get_by_text("Credential: not set", exact=False)).to_be_visible()
    expect(remove).to_be_disabled()
    reveal_admin_menu(page)
    appearance.click()
    label = page.get_by_role("textbox", name="Login button text")
    expect(label).to_have_value("Sign in with Authentik")
    label.fill("Continue to ShopSleuth")
    page.get_by_role("button", name="Save appearance").click()
    expect(page.locator("#appearance-status")).to_contain_text("Saved")
    anonymous = browser.new_context(viewport={"width": width, "height": height}, ignore_https_errors=True)
    landing = anonymous.new_page()
    landing.goto(base)
    expect(landing.get_by_role("link", name="Continue to ShopSleuth")).to_have_attribute("href", "/login")
    anonymous.close()
    page.get_by_role("button", name="Restore default label").click()
    dialog.get_by_role("button", name="Restore default", exact=True).click()
    expect(label).to_have_value("Sign in with Authentik")
    reveal_admin_menu(page)
    deployment.click()
    queue_limit = page.get_by_role("spinbutton", name="Maximum queued and running jobs")
    expect(queue_limit).to_have_value("25")
    queue_limit.fill("20")
    page.get_by_role("button", name="Save app limits").click()
    expect(page.locator("#app-settings-status")).to_contain_text("App limits saved")
    expect(page.locator("#max-active-origin .source-badge")).to_have_text("Admin saved")
    page.get_by_role("button", name="Use deployment defaults").click()
    dialog.get_by_role("button", name="Restore defaults").click()
    expect(queue_limit).to_have_value("25")
    expect(page.locator("#max-active-origin .source-badge")).to_have_text("Built-in default")
    page.get_by_role("button", name="Refresh health").click()
    expect(health).to_contain_text("Recently checked in")
    assert page.evaluate("document.documentElement.scrollWidth === window.innerWidth")
    assert not failures, failures
    if output:
        page.screenshot(path=str(output / f"admin-{width}.png"), full_page=True)
    reveal_admin_menu(page)
    page.get_by_role("link", name="Users and sign-in").click()
    expect(page.locator('.admin-section-nav [aria-current="page"]')).to_have_text("Users and sign-in")
    expect(page.get_by_role("heading", name="ShopSleuth users")).to_be_visible()
    expect(page.locator("#identity-users")).to_contain_text("Test Shopper")
    expect(page.locator("#identity-users")).to_contain_text("Member")
    expect(page.locator("#oidc-issuer")).to_have_value("https://auth.example/application/o/shop/")
    expect(page.locator("#oidc-issuer")).to_be_disabled()
    expect(page.locator("#oidc-callback")).to_be_disabled()
    expect(page.get_by_role("button", name="Copy callback URL")).to_be_visible()
    context.grant_permissions(["clipboard-read","clipboard-write"])
    page.get_by_role("button", name="Copy callback URL").click()
    expect(page.locator("#oidc-copy-status")).to_have_text("Callback URL copied.")
    with patch("shopsleuth.identity_http.discovery_check", return_value="Provider discovery is connected. Sign-in has not been tested."):
        page.get_by_role("button",name="Test connection",exact=True).click()
        expect(page.locator("#oidc-discovery-status")).to_contain_text("Sign-in has not been tested")
    expect(page.locator("#oidc-admin-groups")).to_be_disabled()
    expect(page.locator("#oidc-advanced")).not_to_have_attribute("open", "")
    expect(page.get_by_role("textbox", name="Client ID", exact=True)).to_be_enabled()
    expect(page.locator("#oidc-active")).to_contain_text("fixture")
    page.get_by_role("textbox", name="Client ID").fill("draft-fixture")
    page.get_by_label("Client secret", exact=True).fill("synthetic-ui-secret")
    page.get_by_role("button", name="Save client changes").click()
    expect(page.locator("#oidc-draft")).to_contain_text("draft-fixture")
    expect(page.locator("#oidc-activate")).to_be_hidden(); expect(page.get_by_role("button", name="Test sign-in", exact=True)).to_be_visible()
    expect(page.get_by_label("Client secret", exact=True)).to_have_value("")
    expect(page.locator("#oidc-active")).to_contain_text("fixture")
    page.get_by_role("button", name="Discard draft").click()
    dialog.get_by_role("button", name="Discard draft").click()
    expect(page.locator("#oidc-draft")).not_to_contain_text("draft-fixture")
    page.get_by_text("Advanced sign-in options", exact=True).click()
    expect(page.locator("#oidc-scope-source")).to_contain_text("OIDC_SCOPE")
    page.locator("#oidc-scope-email").check()
    page.locator("#oidc-prompt").select_option("login")
    page.get_by_role("button", name="Save sign-in options").click()
    expect(page.locator("#oidc-protocol-draft")).to_contain_text("openid profile email")
    expect(page.locator("#oidc-scope-source")).to_contain_text("Live: openid profile (default)")
    expect(page.locator("#oidc-protocol-activate")).to_be_hidden(); expect(page.get_by_role("button", name="Test sign-in options")).to_be_visible()
    page.get_by_role("button", name="Discard options draft").click()
    dialog.get_by_role("button", name="Discard protocol", exact=True).click()
    expect(page.locator("#oidc-protocol-draft")).to_have_text("No protocol draft.")
    if output:
        page.screenshot(path=str(output / f"identity-{width}.png"), full_page=True)
    with patch.dict(app.config, {"OIDC_CLIENT_ID": "env-client", "OIDC_CLIENT_SECRET": "synthetic-env-secret",
                                 "OIDC_SCOPE": "openid profile groups", "OIDC_PROMPT": "",
                                 "ALLOWED_GROUPS": ("users",)}):
        page.reload()
        expect(page.locator("#oidc-client-id")).to_have_value("env-client")
        expect(page.locator("#oidc-client-id")).to_be_disabled()
        expect(page.locator("#oidc-secret")).to_be_disabled()
        expect(page.locator("#oidc-secret")).to_have_value("")
        expect(page.locator("#oidc-client-source")).to_contain_text("OIDC_CLIENT_ID")
        expect(page.locator("#oidc-secret-source")).to_contain_text("OIDC_CLIENT_SECRET")
        page.get_by_text("Advanced sign-in options", exact=True).click()
        expect(page.locator("#oidc-scope-groups")).to_be_checked()
        expect(page.locator("#oidc-scope-groups")).to_be_disabled()
        expect(page.locator("#oidc-scope-source")).to_contain_text("OIDC_SCOPE")
        expect(page.locator("#oidc-prompt")).to_be_disabled()
        expect(page.locator("#oidc-prompt-source")).to_contain_text("OIDC_PROMPT")
        expect(page.locator("#identity-group-options input").first).to_be_disabled()
        expect(page.locator("#oidc-groups-source")).to_contain_text("OIDC_ALLOWED_GROUPS")
        assert "synthetic-env-secret" not in page.content()
        page.get_by_text("Discovery and recovery (deployment settings)", exact=True).click()
        expect(page.locator("#oidc-discovery")).to_be_disabled()
        expect(page.locator("#oidc-recovery")).to_have_value("fixture")
        assert page.evaluate("document.documentElement.scrollWidth === window.innerWidth")
        if output:
            page.screenshot(path=str(output / f"identity-env-{width}.png"), full_page=True)

    assert page.evaluate("document.documentElement.scrollWidth === window.innerWidth")
    assert not failures, failures
    with patch.dict(os.environ, {"SHOPSLEUTH_MAX_ACTIVE_JOBS": "29",
                                "SHOPSLEUTH_LOGIN_BUTTON_TEXT": "Environment sign-in",
                                "BRAVE_SEARCH_API_KEY": "",
                                "SHOPSLEUTH_SEARXNG_ALLOWED_URLS": "http://10.10.10.12:8080"}):
        page.goto(base + "/admin/settings#deployment-title")
        expect(page.get_by_role("spinbutton", name="Maximum queued and running jobs")).to_have_value("29")
        expect(page.get_by_role("spinbutton", name="Maximum queued and running jobs")).to_be_disabled()
        expect(page.locator("#max-active-origin")).to_contain_text("SHOPSLEUTH_MAX_ACTIVE_JOBS")
        expect(page.locator("#max-active-origin .source-badge")).to_have_text("Environment · locked")
        expect(page.get_by_role("spinbutton", name="New jobs per user per hour")).to_be_enabled()
        reveal_admin_menu(page)
        page.get_by_role("link", name="Appearance").click()
        expect(page.get_by_role("textbox", name="Login button text")).to_be_disabled()
        expect(page.locator("#login-label-source")).to_contain_text("SHOPSLEUTH_LOGIN_BUTTON_TEXT")
        reveal_admin_menu(page)
        page.get_by_role("link", name="Search & AI").click()
        brave = page.locator("details:has(form[data-provider='brave'])")
        brave.locator("summary").click()
        expect(brave.get_by_label("Replace credential")).to_be_disabled()
        expect(brave.locator("#ownership-brave-secret")).to_contain_text("Configured by BRAVE_SEARCH_API_KEY")
        expect(brave.locator("#ownership-brave-secret .source-badge")).to_have_text("Environment · locked")
        expect(brave.get_by_label("Replace credential")).to_have_value("")
        expect(brave.get_by_label("Replace credential")).to_have_attribute("aria-describedby", "ownership-brave-secret")
        local = page.locator("details").filter(has_text="Local search")
        local.locator("summary").click()
        expect(local.get_by_label("Approved endpoint")).to_be_enabled()
        expect(local.locator('option[value="http://10.10.10.12:8080"]')).to_have_count(1)
    assert not failures, failures
    context.close()
    print(f"Passed investigation and admin UI at {width} × {height}")


def member_preview(browser, base, output):
    context = browser.new_context(ignore_https_errors=True, viewport={"width": 1440, "height": 900})
    context.add_cookies([{"name": "__Host-shopsleuth", "value": MEMBER_SID, "url": base, "secure": True}])
    page = context.new_page()
    page.goto(base)
    expect(page.get_by_role("link", name="Feedback", exact=True)).to_be_visible()
    expect(page.get_by_role("link", name="Admin settings", exact=True)).to_have_count(0)
    assert page.request.get(base + "/api/admin/settings").status == 403
    report = {
        "recommendation": "Insufficient information", "confidence": "Low",
        "summary": "The retailer supplied product details, but independent verification is incomplete.",
        "ai_explanation": None,
        "evidence": [
            {"source": "Retailer website", "url": URL, "facts": [
                "Retailer-supplied product information: Desk lamp · NZD 49.00 · in stock",
                "Listed prices and availability were not verified at checkout."
            ], "id": "E1", "checked": "2026-12-21T00:00:00Z"},
            {"source": "Search reference", "url": "https://example.com/reviews/desk-lamp",
             "facts": ["Search result only. The underlying claim has not been verified."],
             "id": "E2", "checked": "2026-12-21T00:00:00Z"},
        ],
        "limitations": [
            "Independent business registration and verified alternative listings are not yet connected.",
            "Threat intelligence was not checked for this URL."
        ]
    }
    page.locator("#url").fill(URL)
    page.route("**/api/jobs", lambda route: route.fulfill(status=202, json={"id": "synthetic-preview"}))
    page.route("**/api/jobs/synthetic-preview", lambda route: route.fulfill(json={"status": "done", "report": report}))
    page.get_by_role("button", name="Check this link").click()
    expect(page.get_by_text("Report ready")).to_be_visible()
    if output:
        page.screenshot(path=str(output / "readme-preview.png"), full_page=True, animations="disabled")
    for width in (320, 768, 1024):
        page.set_viewport_size({"width": width, "height": 844})
        assert page.evaluate("document.documentElement.scrollWidth === window.innerWidth"), width
        expect(page.get_by_role("link", name="Feedback", exact=True)).to_be_visible()
        assert page.get_by_role("button", name="Check this link").bounding_box()["height"] >= 44
    page.get_by_role("link", name="Feedback", exact=True).click()
    expect(page.get_by_role("heading", name="Send feedback")).to_be_visible()
    expect(page.get_by_role("link", name="Admin reports")).to_have_count(0)
    context.close()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        database = str(Path(temp) / "preview.db")
        os.environ["SHOPSLEUTH_BROWSERLESS_CLOUD_TOKEN"] = ""
        os.environ["SHOPSLEUTH_OLLAMA_LOCAL_ONLY"] = "0"
        app = create_app({"TESTING": True, "DATABASE": database, "APP_URL": "https://app.example",
                          "OIDC_ISSUER": "https://auth.example/application/o/shop/",
                          "OIDC_CLIENT_ID": None, "OIDC_CLIENT_SECRET": None,
                          "OIDC_RECOVERY_CLIENT_ID": "fixture", "OIDC_RECOVERY_CLIENT_SECRET": "fixture",
                          "OIDC_ALLOW_WEB_CLIENT": True,
                          "SECRET_KEY": "s" * 40, "ALLOWED_GROUPS": None, "OIDC_ALLOWED_MEMBER_GROUPS": ("users",),
                          "OIDC_ADMIN_GROUPS": ("admins",),
                          "SHOPSLEUTH_SETTINGS_KEY": Fernet.generate_key().decode()})
        with connection(database) as db:
            payload = json.dumps({"owner": "fixture-user", "csrf": CSRF,
                                  "admin_group": "admins", "admin_until": int(time.time()) + 300})
            db.execute("INSERT INTO sessions VALUES (?, ?, ?)", (SID, payload, int(time.time()) + 300))
            db.execute("INSERT INTO sessions VALUES (?, ?, ?)",
                       (MEMBER_SID, json.dumps({"owner": "fixture-member", "csrf": CSRF}), int(time.time()) + 300))
        worker_checkin(database, "b" * 40)
        observe(database, "fixture-shopper", {"name": "Test Shopper"}, False, "s" * 40)
        server = make_server("127.0.0.1", 0, app, ssl_context="adhoc")
        threading.Thread(target=server.serve_forever, daemon=True).start()
        output = Path(os.environ["SHOP_UI_SCREENSHOTS"]) if os.getenv("SHOP_UI_SCREENSHOTS") else None
        if output:
            output.mkdir(parents=True, exist_ok=True)
        try:
            with sync_playwright() as p:
                browser = p.chromium.launch(channel="msedge")
                for viewport in [(390, 844), (1440, 900)]:
                    exercise(browser, f"https://127.0.0.1:{server.server_port}", *viewport, output, database)
                member_preview(browser, f"https://127.0.0.1:{server.server_port}", output)
        finally:
            server.shutdown()
