"""Owner-controlled, rotating links to intentionally limited report snapshots."""
import base64
import hashlib
import hmac
import json
import re
import secrets
import time
from urllib.parse import urlsplit

from .classification import ORDINARY
from .db import connection

PERIOD = 7 * 86400
PAGE_SIZE = 20


def projection(url, report):
    """Only called after fresh positive local classification; no free text leaves."""
    if not isinstance(report, dict) or report.get("recommendation") != "Insufficient information":
        return None
    if urlsplit(url).scheme != "https" or urlsplit(url).query or urlsplit(url).fragment:
        return None
    items = report.get("evidence", [])
    if not isinstance(items, list) or any(not isinstance(i, dict) for i in items):
        return None
    direct = [i for i in items if i.get("source") == "Retailer website" and i.get("url") == url]
    if len(direct) != 1:
        return None
    if any("verified_threat" in i.get("signals", []) for i in items):
        return None
    facts = direct[0].get("facts", [])
    prefix = "Retailer-supplied product information: "
    product = [f[len(prefix):] for f in facts if isinstance(f, str) and f.startswith(prefix)]
    if len(product) != 1:
        return None
    fields = product[0].split(" \u00b7 ")
    name = fields[0]
    categories = [category for category, pattern in ORDINARY.items()
                  if re.search(r"\b(?:" + pattern + r")\b", name, re.I)]
    if not categories:
        return None
    # The category comes exclusively from the built-in vocabulary; exact
    # price and stock fields are allowed, no product name/GTIN/MPN/URL.
    price = next((field for field in fields[1:] if re.fullmatch(r"[A-Z]{3} [0-9]{1,9}(?:[.][0-9]{1,4})?", field)), None)
    availability = next((field for field in fields[1:] if field in {
        "in stock", "out of stock", "pre-order", "back order", "sold out",
        "limited availability", "availability varies by offer"}), None)
    return {"category": categories[0].capitalize(), "price": price, "availability": availability,
            "recommendation": "Insufficient information", "confidence": "Low",
            "independent_references": min(20, sum(i.get("source") == "Search reference" for i in items)),
            "limitations": [
                "A retailer supplied product information over a direct HTTPS connection.",
                "Prices and availability were not verified at checkout.",
                "The checks cannot independently establish whether the retailer is reliable.",
                "Private details, links, identifiers, AI explanations and unverified reference text are excluded."
            ]}


def _token(secret, identifier, created, now):
    epoch = max(0, (now - created) // PERIOD)
    mac = hmac.digest(secret.encode(), f"shopsleuth:guest-share:v1:{identifier}:{epoch}".encode(), hashlib.sha256)
    return identifier + "." + base64.urlsafe_b64encode(mac).decode().rstrip("=")


def _view(row, secret, now):
    created = row["created"]
    return {"id": row["id"], "job_id": row["job_id"], "created": created,
            "rotates_at": created + ((max(0, now - created) // PERIOD) + 1) * PERIOD,
            "link_fragment": _token(secret, row["id"], created, now),
            "preview": json.loads(row["projection"])}


def history(path, owner, secret, page):
    now = int(time.time())
    with connection(path) as db:
        jobs = db.execute(
            "SELECT j.id,j.url,j.status,j.created,j.finished,c.projection AS preview "
            "FROM jobs j LEFT JOIN share_candidates c ON c.job_id=j.id "
            "WHERE j.owner=? AND j.created>=? ORDER BY j.created DESC,j.id DESC LIMIT ? OFFSET ?",
            (owner, now - PERIOD, PAGE_SIZE + 1, (page - 1) * PAGE_SIZE)).fetchall()
        shares = db.execute(
            "SELECT id,job_id,created,projection FROM public_shares WHERE owner=? "
            "ORDER BY created DESC,id DESC LIMIT ? OFFSET ?", (owner, PAGE_SIZE + 1, (page - 1) * PAGE_SIZE)).fetchall()
    result = []
    for row in jobs[:PAGE_SIZE]:
        value = dict(row)
        value["preview"] = json.loads(value["preview"]) if value["preview"] and value["status"] == "done" else None
        result.append(value)
    return {"jobs": result, "shares": [_view(row, secret, now) for row in shares[:PAGE_SIZE]],
            "page": page, "more": len(jobs) > PAGE_SIZE or len(shares) > PAGE_SIZE}


def create(path, owner, secret, job_id):
    now = int(time.time())
    with connection(path) as db:
        db.execute("BEGIN IMMEDIATE")
        existing = db.execute("SELECT * FROM public_shares WHERE owner=? AND job_id=?", (owner, job_id)).fetchone()
        if existing:
            return _view(existing, secret, now)
        row = db.execute("SELECT c.projection FROM share_candidates c JOIN jobs j ON j.id=c.job_id "
                         "WHERE j.id=? AND j.owner=? AND j.status='done' AND j.created>=?",
                         (job_id, owner, now - PERIOD)).fetchone()
        if not row or not row["projection"]:
            return None
        # Prevent indefinite unbounded public snapshot creation per account.
        if db.execute("SELECT count(*) FROM public_shares WHERE owner=?", (owner,)).fetchone()[0] >= 100:
            raise ValueError("You have 100 active shares. Revoke one before creating another.")
        identifier = secrets.token_urlsafe(24)
        db.execute("INSERT INTO public_shares(id,job_id,owner,created,projection) VALUES (?,?,?,?,?)",
                   (identifier, job_id, owner, now, row["projection"]))
        return _view(db.execute("SELECT * FROM public_shares WHERE id=?", (identifier,)).fetchone(), secret, now)


def revoke(path, owner, identifier):
    with connection(path) as db:
        return db.execute("DELETE FROM public_shares WHERE owner=? AND id=?", (owner, identifier)).rowcount == 1


def resolve(path, secret, token):
    if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9_-]{32}\.[A-Za-z0-9_-]{43}", token):
        return None
    with connection(path) as db:
        row = db.execute("SELECT * FROM public_shares WHERE id=?", (token.split(".")[0],)).fetchone()
    now = int(time.time())
    if not row or not hmac.compare_digest(token, _token(secret, row["id"], row["created"], now)):
        return None
    return json.loads(row["projection"])
