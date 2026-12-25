"""Opt-in, bounded operational notifications. No customer data enters transport payloads."""
import ipaddress
import json
import logging
import os
import re
import smtplib
import ssl
import time
from email.message import EmailMessage
from html import escape
from urllib.parse import quote, urlsplit

import requests

from .db import connection
from .settings import InvalidSettings, RevisionConflict, SettingsUnavailable, cipher

FIELDS = {
    "gotify": {"enabled": False, "endpoint": "", "secret": ""},
    "apprise": {"enabled": False, "endpoint": "", "secret": ""},
    "smtp": {"enabled": False, "endpoint": "", "username": "", "secret": "", "sender": "", "recipient": ""},
}
EVENTS = {
    "investigation_failed": ("Investigation failed", "An investigation could not complete. Review the service and fetch diagnostics."),
    "no_evidence": ("No evidence collected", "An investigation returned no evidence. Review provider availability and fetch diagnostics."),
    "feedback_received": ("New user feedback", "A user submitted feedback. Open the administrator reports panel to review it."),
    "test": ("Notification test", "This is a test of your saved ShopSleuth notification settings."),
}
SECRET_FIELDS = {"secret"}
EMAIL = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}", re.ASCII)
HOST = re.compile(r"[a-zA-Z0-9](?:[a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?", re.ASCII)
TOKEN = re.compile(r"[!-~]{1,512}", re.ASCII)
SCHEMA = """
CREATE TABLE IF NOT EXISTS notification_settings (
 id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL, payload BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS notification_events (event TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS notification_attempts (
 channel TEXT NOT NULL, event TEXT NOT NULL, attempted INTEGER NOT NULL,
 outcome TEXT NOT NULL, PRIMARY KEY(channel,event)
);
"""


def initialise(path):
    with connection(path) as db:
        db.executescript(SCHEMA)


def env_key(channel, field):
    suffix = {"secret": "TOKEN" if channel == "gotify" else ("KEY" if channel == "apprise" else "PASSWORD"),
              "endpoint": "HOST_PORT" if channel == "smtp" else "URL"}.get(field, field.upper())
    return f"SHOPSLEUTH_{channel.upper()}_{suffix}"


def canonical(channel, value):
    if not isinstance(value, str) or len(value) > 300:
        return ""
    if channel == "smtp":
        host, sep, port = value.rpartition(":")
        if not sep or not HOST.fullmatch(host) or not port.isascii() or not port.isdigit() or len(port) > 5:
            return ""
        return f"{host.lower()}:{int(port)}" if 1 <= int(port) <= 65535 else ""
    try:
        u = urlsplit(value)
        port = u.port
    except ValueError:
        return ""
    if (u.scheme not in ("https", "http") or u.username is not None or u.password is not None
            or u.path not in ("", "/") or u.query or u.fragment or not u.hostname
            or not HOST.fullmatch(u.hostname)):
        return ""
    if u.scheme == "http":
        try:
            ip = ipaddress.IPv4Address(u.hostname)
        except ValueError:
            return ""
        if not any(ip in ipaddress.ip_network(r) for r in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
            return ""
    return f"{u.scheme}://{u.hostname.lower()}" + (f":{port}" if port is not None else "")


def origins(channel):
    key = f"SHOPSLEUTH_{channel.upper()}_ALLOWED_" + ("HOST_PORTS" if channel == "smtp" else "URLS")
    return tuple(dict.fromkeys(v for raw in os.getenv(key, "").split(",")[:64]
                               if (v := canonical(channel, raw.strip()))))


def value_for(channel, field, stored):
    env = env_key(channel, field)
    if env in os.environ:
        value = os.environ[env]
        if field == "enabled":
            return value.lower() in ("1", "yes", "true", "on")
        if field == "endpoint":
            return canonical(channel, value)
        return value if valid(channel, field, value) else ""
    value = stored.get(field, FIELDS[channel][field])
    if field == "endpoint":
        return value if value in origins(channel) else ""
    return value if valid(channel, field, value) else FIELDS[channel][field]


def valid(channel, field, value):
    if field == "enabled":
        return type(value) is bool
    if not isinstance(value, str):
        return False
    if not value:
        return True
    if field in ("sender", "recipient"):
        return len(value) <= 254 and bool(EMAIL.fullmatch(value))
    if field == "secret":
        if channel == "apprise":
            return bool(re.fullmatch(r"[A-Za-z0-9_-]{1,128}", value))
        if channel == "smtp":
            return len(value) <= 512 and all(32 <= ord(c) < 127 for c in value)
        return bool(TOKEN.fullmatch(value))
    if field == "username":
        return len(value) <= 254 and all(32 < ord(c) < 127 for c in value)
    return field == "endpoint" and value == canonical(channel, value)


def resolved(channel, cfg):
    return {field: value_for(channel, field, cfg) for field in FIELDS[channel]}


def ready(channel, cfg):
    return bool(cfg["endpoint"] and (
        cfg["sender"] and cfg["recipient"] and (not cfg["username"] or cfg["secret"])
        if channel == "smtp" else cfg["secret"]))


def _load(db, box):
    row = db.execute("SELECT revision,payload FROM notification_settings WHERE id=1").fetchone()
    if not row:
        return 0, {}
    try:
        saved = json.loads(box.decrypt(row["payload"]))
        if not isinstance(saved, dict):
            raise ValueError
    except Exception:
        raise SettingsUnavailable from None
    return row["revision"], saved


def _view(db, revision, saved):
    channels = {}
    for channel, fields in FIELDS.items():
        stored = saved.get(channel, {})
        cfg = resolved(channel, stored)
        is_ready = ready(channel, cfg)
        record = {field: val for field, val in cfg.items() if field not in SECRET_FIELDS}
        staged = stored.get("endpoint", "") if env_key(channel, "endpoint") not in os.environ and not cfg["endpoint"] else ""
        record.update(endpoint_draft=canonical(channel, staged), configured=is_ready, credential_configured=bool(cfg["secret"]),
                      active=bool(cfg["enabled"] and is_ready),
                      locks={field: env_key(channel, field) for field in fields if env_key(channel, field) in os.environ},
                      sources={field: "env" if env_key(channel, field) in os.environ else
                               ("admin" if field in stored else "default") for field in fields},
                      endpoint_choices=origins(channel) if env_key(channel, "endpoint") not in os.environ else ())
        attempt = db.execute("SELECT event,attempted,outcome FROM notification_attempts WHERE channel=? "
                             "ORDER BY attempted DESC LIMIT 1", (channel,)).fetchone()
        record["last_attempt"] = dict(attempt) if attempt else None
        channels[channel] = record
    return {"revision": revision, "channels": channels}


def read(path, key):
    with connection(path) as db:
        return _view(db, *_load(db, cipher(key)))


def save(path, key, document):
    if not isinstance(document, dict) or set(document) != {"revision", "channel", "changes"}:
        raise InvalidSettings("Submit a revision, channel and changes.")
    channel, changes, expected = document["channel"], document["changes"], document["revision"]
    if not isinstance(channel, str) or channel not in FIELDS or type(expected) is not int or not isinstance(changes, dict) or not changes:
        raise InvalidSettings("Invalid notification settings.")
    if not set(changes) <= (set(FIELDS[channel]) | {"clear_secret"}):
        raise InvalidSettings("Unknown notification setting.")
    box = cipher(key)
    with connection(path) as db:
        db.execute("BEGIN IMMEDIATE")
        revision, saved = _load(db, box)
        if expected != revision:
            raise RevisionConflict
        candidate = dict(saved.get(channel, {}))
        for field, value in changes.items():
            target = "secret" if field == "clear_secret" else field
            owner = env_key(channel, target)
            if owner in os.environ:
                raise InvalidSettings(f"{owner} is set by deployment. Remove it first and redeploy.", field=target, provider=channel)
            if field == "clear_secret":
                if type(value) is not bool or (value and "secret" in changes):
                    raise InvalidSettings("Choose either replace or remove credential.", field="secret", provider=channel)
                if value:
                    candidate["secret"] = ""
                continue
            if not valid(channel, field, value):
                raise InvalidSettings(f"Invalid {field.replace('_', ' ')}.", field=field, provider=channel)
            if field == "endpoint" and value and origins(channel) and value not in origins(channel):
                raise InvalidSettings("Choose a deployment-approved destination.", field="endpoint", provider=channel)
            candidate[field] = value
        effective = resolved(channel, candidate)
        if effective["enabled"] and not ready(channel, effective):
            required = ["endpoint"]
            if channel == "smtp":
                required += ["sender", "recipient"] + (["secret"] if effective["username"] else [])
            else:
                required += ["secret"]
            raise InvalidSettings("Configure all required fields before enabling this channel.",
                                  fields={f: "Required before enabling alerts." for f in required if not effective[f]}, provider=channel)
        saved[channel] = candidate
        ciphertext = box.encrypt(json.dumps(saved, separators=(",", ":")).encode())
        db.execute("INSERT INTO notification_settings VALUES (1, ?, ?) ON CONFLICT(id) "
                   "DO UPDATE SET revision=excluded.revision,payload=excluded.payload", (revision + 1, ciphertext))
        return _view(db, revision + 1, saved)


def _reserve(path, channel, event):
    now = int(time.time())
    interval = 60 if event == "test" else 1800
    with connection(path) as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT attempted FROM notification_attempts WHERE channel=? AND event=?",
                         (channel, event)).fetchone()
        if row and now - row["attempted"] < interval:
            return False
        db.execute("INSERT INTO notification_attempts VALUES (?,?,?,'pending') ON CONFLICT(channel,event) "
                   "DO UPDATE SET attempted=excluded.attempted,outcome=excluded.outcome", (channel,event,now))
        return True


def _finish(path, channel, event, outcome):
    with connection(path) as db:
        db.execute("UPDATE notification_attempts SET outcome=? WHERE channel=? AND event=?",
                   (outcome, channel, event))


def email_message(cfg, title, body):
    msg = EmailMessage()
    msg["Subject"] = "ShopSleuth | " + title
    msg["From"] = cfg["sender"]
    msg["To"] = cfg["recipient"]
    msg.set_content(f"ShopSleuth\n{title}\n\n{body}\n\nAutomated operational notice. No customer details are included.")
    msg.add_alternative(
        f'<html><body style="margin:0;background:#eef2f4;font-family:Arial,sans-serif;color:#182b39;">'
        '<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr><td align="center" style="padding:24px 12px;">'
        '<div style="max-width:560px;text-align:left;background:#ffffff;border-radius:12px;overflow:hidden;">'
        '<div style="background:#172635;color:#a9efd4;padding:24px;font-size:22px;font-weight:bold;">ShopSleuth</div>'
        f'<div style="padding:24px"><p style="margin:0;color:#41685d;font-size:12px;font-weight:bold">OPERATIONAL NOTICE</p>'
        f'<h1 style="font-size:24px">{escape(title)}</h1><p style="font-size:16px;line-height:1.5">{escape(body)}</p>'
        '<p style="border-top:1px solid #dce4e8;padding-top:16px;color:#50616d;font-size:13px">'
        'Automated service notice. No customer details are included.</p></div></div></td></tr></table></body></html>',
        subtype="html")
    return msg


def _send(channel, cfg, event):
    title, body = EVENTS[event]
    if channel == "smtp":
        host, port = cfg["endpoint"].rsplit(":", 1)
        port = int(port)
        context = ssl.create_default_context()
        client = (smtplib.SMTP_SSL(host, port, timeout=5, context=context) if port == 465
                  else smtplib.SMTP(host, port, timeout=5))
        with client:
            if port != 465:
                client.ehlo()
                client.starttls(context=context)
                client.ehlo()
            if cfg["username"]:
                client.login(cfg["username"], cfg["secret"])
            client.send_message(email_message(cfg, title, body), from_addr=cfg["sender"], to_addrs=[cfg["recipient"]])
        return
    session = requests.Session()
    session.trust_env = False
    try:
        if channel == "gotify":
            url = cfg["endpoint"] + "/message"
            headers = {"X-Gotify-Key": cfg["secret"]}
            payload = {"title": "ShopSleuth | " + title, "message": body, "priority": 5}
        else:
            # Apprise stateful API uses an existing administrator-configured key, not arbitrary service URLs.
            url = cfg["endpoint"] + "/notify/" + quote(cfg["secret"], safe="")
            headers = {}
            payload = {"title": "ShopSleuth | " + title, "body": body, "type": "info", "format": "text"}
        with session.post(url, headers=headers, json=payload, timeout=(3, 5), allow_redirects=False, stream=True) as response:
            if not 200 <= response.status_code < 300:
                raise RuntimeError("Notification delivery failed.")
    finally:
        session.close()


def notify(path, key, event, channel=None):
    """Send one fixed operational event, at most once per channel/event/30 min (test: 60 sec)."""
    if event not in EVENTS or (event == "test" and channel not in FIELDS):
        return {}
    results = {}
    try:
        with connection(path) as db:
            _, saved = _load(db, cipher(key))
        for name in ((channel,) if channel else FIELDS):
            cfg = resolved(name, saved.get(name, {}))
            if not ready(name, cfg) or (event != "test" and not cfg["enabled"]):
                results[name] = "not_configured"
                continue
            if not _reserve(path, name, event):
                results[name] = "rate_limited"
                continue
            try:
                _send(name, cfg, event)
                outcome = "sent"
            except Exception:
                outcome = "failed"
                logging.warning("Operational notification failed (%s)", name)
            _finish(path, name, event, outcome)
            results[name] = outcome
    except Exception:
        logging.warning("Operational notification storage unavailable")
    return results



def enqueue(path, event):
    """Coalesce operational events without storing customer information."""
    if event not in EVENTS or event == "test":
        return
    try:
        with connection(path) as db:
            db.execute("INSERT OR IGNORE INTO notification_events VALUES (?)", (event,))
    except Exception:
        logging.warning("Operational notification queue unavailable")


def drain(path, key):
    """Deliver bounded pending events outside the web request."""
    try:
        with connection(path) as db:
            db.execute("BEGIN IMMEDIATE")
            pending = [row["event"] for row in db.execute("SELECT event FROM notification_events LIMIT 3")]
            for event in pending:
                db.execute("DELETE FROM notification_events WHERE event=?", (event,))
        for event in pending:
            notify(path, key, event)
    except Exception:
        logging.warning("Operational notification queue unavailable")
