"""Private check context and coarse anonymous community statistics."""
import base64
import hashlib
import hmac
import json
import re
import time
from calendar import timegm
from datetime import datetime, timezone
from urllib.parse import unquote, urlsplit

from cryptography.fernet import Fernet, InvalidToken

from .db import connection


SOURCES = {
    "": "Not specified", "instagram": "Instagram", "facebook": "Facebook",
    "tiktok": "TikTok", "youtube": "YouTube", "pinterest": "Pinterest",
    "reddit": "Reddit", "search": "Search engine", "friend": "Friend or family",
    "store": "In a shop", "other": "Other",
}
CATEGORIES = {"", "ordinary", "sensitive"}
# Supplement explicit classification; never infer that an unknown check is safe.
SENSITIVE = re.compile(
    r"adult|porn|erotic|sex[-_ /]?toy|fetish|nsfw|gambl|casino|"
    r"prescription|medical|medication|fertility|pregnan|abortion|"
    r"religio|politic|weapon|firearm|cannabis|drug[-_ /]?test", re.I
)


def sharing_enabled(path, owner):
    with connection(path) as db:
        row = db.execute("SELECT enabled FROM community_preferences WHERE owner=?", (owner,)).fetchone()
        return row is None or bool(row["enabled"])


def set_sharing(path, owner, enabled):
    if type(enabled) is not bool:
        raise ValueError("Choose whether to include anonymous statistics.")
    with connection(path) as db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("INSERT INTO community_preferences(owner, enabled) VALUES (?, ?) "
                   "ON CONFLICT(owner) DO UPDATE SET enabled=excluded.enabled", (owner, int(enabled)))
        if not enabled:
            # Opting out also withdraws retained contributions, even after later opting back in.
            db.execute("UPDATE job_context SET eligible=0 WHERE job_id IN "
                       "(SELECT id FROM jobs WHERE owner=?)", (owner,))


def _key(secret, purpose):
    return hmac.digest(secret.encode(), ("shopsleuth-context:" + purpose).encode(), hashlib.sha256)


def prepare(secret, owner, url, body):
    source, category, notes = (body.get(k, "") for k in ("source", "category", "notes"))
    if (not isinstance(source, str) or source not in SOURCES or not isinstance(category, str)
            or category not in CATEGORIES or not isinstance(notes, str) or len(notes) > 600
            or any(ord(ch) < 32 and ch not in "\t\n\r" for ch in notes)):
        raise ValueError("Choose a listed source and category, with notes up to 600 characters.")
    notes = notes.strip()
    if not (source or category or notes):
        return None
    data = json.dumps({"source": source, "category": category, "notes": notes}, ensure_ascii=False,
                      separators=(",", ":")).encode()
    # Sensitive, unclassified, query-bearing and free-text checks never contribute.
    # The declared non-sensitive classification is required, and obvious sensitive URLs are suppressed.
    eligible = category == "ordinary" and not notes and not urlsplit(url).query and not SENSITIVE.search(unquote(url))
    fingerprint = hmac.new(_key(secret, "fingerprint"), owner.encode() + b"\0" + data, hashlib.sha256).hexdigest()
    payload = Fernet(base64.urlsafe_b64encode(_key(secret, "encryption"))).encrypt(data)
    return fingerprint, payload, int(eligible)


def decode(secret, payload):
    if not payload:
        return None
    try:
        return json.loads(Fernet(base64.urlsafe_b64encode(_key(secret, "encryption"))).decrypt(payload))
    except (ValueError, InvalidToken):
        return None


def summary(path, now=None):
    """No per-user rows or per-product breakdowns leave this function.

    Use six complete UTC days (the queue retains seven days), suppress small
    cohorts, cap each contributor and round down to five. No source, category,
    URL, or note is included in the returned object.
    """
    now = int(time.time()) if now is None else now
    today = datetime.fromtimestamp(now, timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    end = timegm(today.utctimetuple())
    with connection(path) as db:
        row = db.execute("""
            SELECT COUNT(*) AS contributors, SUM(MIN(n, 5)) AS completed FROM (
                SELECT jobs.owner, COUNT(*) AS n FROM jobs
                JOIN job_context ON job_context.job_id=jobs.id
                LEFT JOIN community_preferences ON community_preferences.owner=jobs.owner
                WHERE job_context.eligible=1 AND COALESCE(community_preferences.enabled,1)=1
                    AND jobs.status='done' AND jobs.created>=? AND jobs.finished<?
                    AND jobs.finished IS NOT NULL GROUP BY jobs.owner
            )
        """, (end - 6 * 86400, end)).fetchone()
    if row["contributors"] < 5:
        return {"available": False}
    return {"available": True, "checks": row["completed"] // 5 * 5,
            "contributors": row["contributors"] // 5 * 5}
