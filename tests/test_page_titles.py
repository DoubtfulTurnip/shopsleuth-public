"""Browser-facing routes have correctly encoded, consistent tab titles."""
import json
import re
import tempfile
import time
import unittest
from pathlib import Path

from cryptography.fernet import Fernet

from shopsleuth.db import connection
from shopsleuth.web import create_app

SID = "t" * 43
ADMIN_TITLES = {
    "/": "Link checker | ShopSleuth",
    "/admin/settings": "Admin settings | ShopSleuth",
    "/admin/identity": "Users and sign-in | ShopSleuth",
    "/admin/notifications": "Notifications | ShopSleuth",
    "/admin/reports": "Feedback reports | ShopSleuth",
    "/profile": "Your profile | ShopSleuth",
    "/history": "Investigation history | ShopSleuth",
    "/feedback": "Feedback | ShopSleuth",
    "/shared": "Shared report | ShopSleuth",
}
PUBLIC_TITLES = {"/": ADMIN_TITLES["/"], "/shared": ADMIN_TITLES["/shared"]}


def fixture(path):
    app = create_app({
        "TESTING": True, "DATABASE": path, "APP_URL": "https://shop.example",
        "OIDC_ISSUER": "https://id.example/application/o/shop/",
        "OIDC_CLIENT_ID": "fixture", "OIDC_CLIENT_SECRET": "fixture", "SECRET_KEY": "s" * 40,
        "ALLOWED_GROUPS": ("members",), "OIDC_ADMIN_GROUPS": ("admins",),
        "SHOPSLEUTH_SETTINGS_KEY": Fernet.generate_key().decode(),
    })
    with connection(path) as db:
        data = {"owner": "synthetic-user", "csrf": "fixture", "admin_group": "admins",
                "admin_until": int(time.time())+600}
        db.execute("INSERT INTO sessions VALUES (?, ?, ?)", (SID, json.dumps(data), int(time.time())+600))
    return app


class TitleTests(unittest.TestCase):
    def test_all_html_titles_and_charset(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = fixture(str(Path(tmp) / "titles.db"))
            visitor = app.test_client()
            admin = app.test_client()
            admin.set_cookie("__Host-shopsleuth", SID, secure=True)
            for client, routes in ((visitor, PUBLIC_TITLES), (admin, ADMIN_TITLES)):
                for route, expected in routes.items():
                    with self.subTest(route=route):
                        response = client.get(route)
                        self.assertEqual(response.status_code, 200)
                        self.assertEqual(response.content_type, "text/html; charset=utf-8")
                        html = response.data.decode("utf-8", errors="strict")
                        title = re.search(r"<title>(.*?)</title>", html).group(1)
                        self.assertEqual(title, expected)
                        self.assertIn('<meta charset="utf-8">', html)
                        self.assertIn('rel="icon"', html)
                        self.assertIn('/static/mark.svg', html)

    def test_text_assets_are_utf8_without_known_mojibake(self):
        root = Path(__file__).resolve().parents[1] / "shopsleuth"
        for path in root.rglob("*"):
            if path.suffix not in {".html", ".js", ".css", ".svg", ".py"}:
                continue
            text = path.read_text(encoding="utf-8", errors="strict")
            with self.subTest(path=path):
                bad = re.search(r"[\u00c2\u00c3][\u0080-\u00bf]|\ufffd|\u00e2[\u0080-\u00bf\u20ac\u2122\u0160\u017d]|[\u0080-\u009f]", text)
                self.assertIsNone(bad, f"{path}: unexpected encoding sequence {ascii(bad.group()) if bad else ''}")
