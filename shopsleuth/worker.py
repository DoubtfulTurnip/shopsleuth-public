"""Run investigations separately from the web process."""
import logging
import json
import sqlite3
import time
from urllib.parse import urlsplit

from .config import Config
from .policy import release
from .db import claim, finish, initialise, reserve_render, reserve_active_scan, worker_checkin, record_fetch
from .investigate import investigate
from .settings import worker_settings, evidence_scope, SHARED_ONLY, KEYS
from .redaction import redact_credentials
from . import notifications, shares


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
            scope = evidence_scope(Config.SHOPSLEUTH_SETTINGS_KEY, revision, settings, Config.BLOCKED_SUFFIXES, job["owner"])
            # Research reuse is public-only, isolated from owner credentials.
            # Community opt-out / private context also bypass shared research.
            cacheable = scope is not None and not settings.pop("personal_profile", False) and job["community_candidate"] and not job["refresh_research"] and not urlsplit(url).query
            community_eligible = False
            def tally(tier, outcome):
                try:
                    record_fetch(path, tier, outcome)
                except sqlite3.Error:
                    logging.warning("Fetch diagnostics unavailable")
            options = {"settings": settings, "record_fetch": tally, "region": job["region"]}
            if cacheable:
                from .research_cache import ResearchCache, source_scope
                public_scope=source_scope(settings,Config.BLOCKED_SUFFIXES)
                if public_scope:
                    options["research_cache"] = ResearchCache(path, Config.SHOPSLEUTH_SETTINGS_KEY, public_scope, job["id"])
            if job["community_candidate"] or job["share_candidate"]:
                def classify(value):
                    nonlocal community_eligible
                    community_eligible = value is True
                options["classify"] = classify
            if any(settings.get(KEYS[name]) for name in SHARED_ONLY):
                from .threat_feeds import lookup
                options["feed_lookup"] = lambda name, target: lookup(
                    path, Config.SHOPSLEUTH_SETTINGS_KEY, name, settings[KEYS[name]], target)
            consent=json.loads(job["active_scans"])
            if consent:
                from .active_scans import run_scan
                def scan_lookup(name,target):
                    limit=settings.get("active_scan_limits",{}).get(name)
                    if not limit or not settings.get(KEYS[name]) or not reserve_active_scan(path,name,limit):
                        raise ValueError("Scan allowance unavailable")
                    return run_scan(name,settings[KEYS[name]],target)
                options.update(active_scans=consent,scan_lookup=scan_lookup)
            if settings.get("fetch_tools"):
                options["reserve"] = lambda limit: reserve_render(path, limit)
            report = redact_credentials(investigate(url, Config.BLOCKED_SUFFIXES, **options), settings)
            # Require actual retailer evidence in the finished report as well
            # as the in-memory classification; no search-only or cached result.
            community_eligible = community_eligible and any(
                item.get("source") == "Retailer website" and item.get("url") == url
                for item in report["evidence"] if isinstance(item, dict)
            )
            projection = shares.projection(url, report) if community_eligible and job["share_candidate"] else None
            finish(path, job["id"], report, community_eligible=community_eligible, evidence_scope=scope,
                   share_projection=projection)
            if not report["evidence"]:
                notifications.enqueue(path, "no_evidence")
        except Exception:
            logging.error("Investigation failed")
            finish(path, job["id"], None)
            notifications.enqueue(path, "investigation_failed")


if __name__ == "__main__":
    run()
