"""Owner-scoped encrypted provider credential overrides."""
import hmac
import json
import re
import time

from .db import connection
from .settings import (KEYS, SHARED_ONLY, InvalidSettings, RevisionConflict, SettingsUnavailable,
                       cipher, load, is_enabled, secret_for)
from cryptography.fernet import InvalidToken


def load_overrides(db, box, owner):
    row = db.execute("SELECT revision, payload FROM user_profiles WHERE owner=?", (owner,)).fetchone()
    if row is None:
        return 0, {}
    try:
        data = json.loads(box.decrypt(row["payload"]))
        if data["owner"] != owner or not isinstance(data["keys"], dict):
            raise ValueError()
        return row["revision"], data["keys"]
    except (InvalidToken, ValueError, UnicodeError, TypeError, KeyError):
        raise SettingsUnavailable from None


def view(db, box, owner, app_secret):
    revision, keys = load_overrides(db, box, owner)
    _, settings = load(db, box)
    identity = db.execute("SELECT label, role FROM identity_directory WHERE owner=?",
                          (hmac.digest(app_secret.encode(), owner.encode(), "sha256").hex(),)).fetchone()
    return {"revision": revision, "identity": dict(identity) if identity else {},
            "providers": {name: {"personal": bool(keys.get(name)),
                                 "global_configured": bool(secret_for(name, settings.get(name, {}))),
                                 "enabled": is_enabled(name, settings.get(name, {}))}
                          for name in KEYS if name not in SHARED_ONLY}}


def read_profile(path, key, owner, app_secret):
    with connection(path) as db:
        return view(db, cipher(key), owner, app_secret)


def save_profile(path, key, owner, app_secret, document):
    if (not isinstance(document, dict) or set(document) != {"revision", "keys"}
            or type(document["revision"]) is not int
            or not isinstance(document["keys"], dict) or not document["keys"]
            or not set(document["keys"]) <= (set(KEYS) - set(SHARED_ONLY))):
        raise InvalidSettings("Submit a revision and valid provider credential changes.")
    for name, value in document["keys"].items():
        if value is not None and (not isinstance(value, str) or not re.fullmatch(r"[!-~]{8,512}", value)):
            raise InvalidSettings("Enter a valid provider credential without whitespace (8–512 characters).", field="secret", provider=name)
    box = cipher(key)
    with connection(path) as db:
        db.execute("BEGIN IMMEDIATE")
        revision, keys = load_overrides(db, box, owner)
        if revision != document["revision"]:
            raise RevisionConflict
        for name, value in document["keys"].items():
            if value is None:
                keys.pop(name, None)
            else:
                keys[name] = value
        payload = box.encrypt(json.dumps({"owner": owner, "keys": keys}, separators=(",", ":")).encode())
        db.execute("INSERT INTO user_profiles(owner, revision, payload, updated_at) VALUES (?, ?, ?, ?) "
                   "ON CONFLICT(owner) DO UPDATE SET revision=excluded.revision, payload=excluded.payload, "
                   "updated_at=excluded.updated_at", (owner, revision + 1, payload, time.time()))
        return view(db, box, owner, app_secret)
