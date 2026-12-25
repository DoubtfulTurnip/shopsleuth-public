"""Run investigations separately from the web process."""
import json
import logging
import sqlite3
import time
from urllib.parse import urlsplit

from .config import Config
from .policy import release
from .db import claim, connection, finish, initialise, reserve_render, worker_checkin, record_fetch
from .investigate import investigate
from .settings import KEYS, worker_settings
from . import notifications


def redact_credentials(report, settings):
    """Do not retain provider credentials even if upstream returns them."""
    values = {settings.get(env) for env in KEYS.values()}
    values.update(cfg.get("secret") for cfg in settings.get("fetch_tools", {}).values())
    secrets = sorted((value for value in values if value), key=len, reverse=True)

    def redact(value):
        if isinstance(value, str):
            for credential in secrets:
                value = value.replace(credential, "[redacted]")
            return value
        if isinstance(value, list):
            return [redact(item) for item in value]
        if isinstance(value, dict):
            return {key: redact(item) for key, item in value.items()}
        return value

    return redact(report)


def run():
    path = Config.DATABASE
    initialise(path)
    notifications.initialise(path)
    last_checkin = None
    version = release()
    while True:
        try:
            now = time.monotonic()
            if last_checkin is None or now - last_checkin >= 10:
                worker_checkin(path, version)
                last_checkin = now
                notifications.drain(path, Config.SHOPSLEUTH_SETTINGS_KEY)
            job = claim(path)
        except sqlite3.Error:
            logging.error("Queue unavailable")
            time.sleep(5)
            continue
        if job is None:
            time.sleep(1)
            continue
        try:
            url = job["url"]
            # Query strings can contain credentials and can change the listing.
            revision, settings = worker_settings(path, Config.SHOPSLEUTH_SETTINGS_KEY, owner=job['owner'])
            cacheable = revision is not None and not settings.pop('personal_profile', False) and not urlsplit(url).query
            cache_key = f"settings:{revision}:{url}"
            now = int(time.time())
            with connection(path) as db:
                cached = db.execute(
                    "SELECT result FROM evidence_cache WHERE url=? AND expires>?", (cache_key, now)
                ).fetchone() if cacheable else None
            community_eligible = False
            if cached:
                report = json.loads(cached["result"])
            else:
                def tally(tier, outcome):
                    try:
                        record_fetch(path, tier, outcome)
                    except sqlite3.Error:
                        logging.warning("Fetch diagnostics unavailable")
                options = {"settings": settings, "record_fetch": tally}
                if job["community_candidate"]:
                    def classify(value):
                        nonlocal community_eligible
                        community_eligible = value is True
                    options["classify"] = classify
                if settings.get("fetch_tools"):
                    options["reserve"] = lambda limit: reserve_render(path, limit)
                report = redact_credentials(investigate(url, Config.BLOCKED_SUFFIXES, **options), settings)
            if cacheable and not cached and report["evidence"]:
                with connection(path) as db:
                    db.execute(
                        "INSERT OR REPLACE INTO evidence_cache VALUES (?, ?, ?)",
                        (cache_key, json.dumps(report), now + 900),
                    )
            # Require actual retailer evidence in the finished report as well
            # as the in-memory classification; no search-only or cached result.
            community_eligible = community_eligible and any(
                item.get("source") == "Retailer website" and item.get("url") == url
                for item in report["evidence"] if isinstance(item, dict)
            )
            finish(path, job["id"], report, community_eligible=community_eligible)
            if not report["evidence"]:
                notifications.enqueue(path, "no_evidence")
        except Exception:
            logging.error("Investigation failed")
            finish(path, job["id"], None)
            notifications.enqueue(path, "investigation_failed")


if __name__ == "__main__":
    run()
