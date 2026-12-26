"""SQLite persistence and the investigation queue."""
import json
import secrets
import sqlite3
import time
from datetime import datetime, timezone

from .policy import DEFAULTS
from .regions import REGIONS, DEFAULT_REGION
from contextlib import contextmanager

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY, data TEXT NOT NULL, expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS jobs (
    id TEXT PRIMARY KEY, owner TEXT NOT NULL, url TEXT NOT NULL,
    status TEXT NOT NULL, created INTEGER NOT NULL,
    started INTEGER, finished INTEGER, result TEXT
);
CREATE INDEX IF NOT EXISTS jobs_owner ON jobs(owner, created);
CREATE INDEX IF NOT EXISTS jobs_queue ON jobs(status, created);
CREATE TABLE IF NOT EXISTS evidence_cache (
    url TEXT PRIMARY KEY, result TEXT NOT NULL, expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS job_region (job_id TEXT PRIMARY KEY, region TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS research_refresh (job_id TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS job_active_scans (job_id TEXT PRIMARY KEY, providers TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS active_scan_usage (provider TEXT NOT NULL, day TEXT NOT NULL, count INTEGER NOT NULL, last_started INTEGER NOT NULL, PRIMARY KEY(provider,day));
CREATE TABLE IF NOT EXISTS threat_feed_cache (
    provider TEXT PRIMARY KEY, scope TEXT NOT NULL, attempted INTEGER NOT NULL,
    checked INTEGER, payload BLOB
);
CREATE TABLE IF NOT EXISTS research_cache (
    cache_key TEXT PRIMARY KEY, result TEXT NOT NULL, expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS runtime_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1), revision INTEGER NOT NULL, payload BLOB NOT NULL,
    updated_at REAL NOT NULL
);
-- Additive scope of completed reports; legacy reports have no scope.
CREATE TABLE IF NOT EXISTS job_evidence_scope (
    job_id TEXT PRIMARY KEY, scope TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS cloud_render_usage (
    month TEXT PRIMARY KEY, requests INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS fetch_outcomes (
    day TEXT NOT NULL, tier TEXT NOT NULL, outcome TEXT NOT NULL, total INTEGER NOT NULL,
    PRIMARY KEY (day,tier,outcome)
);
CREATE TABLE IF NOT EXISTS worker_checkins (
    id INTEGER PRIMARY KEY CHECK (id = 1), checked_at INTEGER NOT NULL, release TEXT
);
CREATE TABLE IF NOT EXISTS identity_directory (
    owner TEXT PRIMARY KEY, reference TEXT NOT NULL, label TEXT NOT NULL, role TEXT NOT NULL, last_seen INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS identity_seen ON identity_directory(last_seen, reference);
CREATE TABLE IF NOT EXISTS identity_directory_groups (
    owner TEXT PRIMARY KEY, groups TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS login_icon (
    id INTEGER PRIMARY KEY CHECK (id = 1), image BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS identity_config (
    id INTEGER PRIMARY KEY CHECK (id = 1), revision INTEGER NOT NULL, payload BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS job_context (
    job_id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, payload BLOB NOT NULL,
    eligible INTEGER NOT NULL CHECK (eligible IN (0, 1))
);
-- Additive table, separate from legacy classifications. No historical data is
-- backfilled: only automatically evaluated, explicitly eligible jobs can count.
CREATE TABLE IF NOT EXISTS community_eligibility (
    job_id TEXT PRIMARY KEY, eligible INTEGER NOT NULL CHECK (eligible IN (0, 1))
);
CREATE TABLE IF NOT EXISTS community_preferences (
    owner TEXT PRIMARY KEY, enabled INTEGER NOT NULL CHECK (enabled IN (0, 1))
);
CREATE TABLE IF NOT EXISTS user_profiles (
    owner TEXT PRIMARY KEY, revision INTEGER NOT NULL, payload BLOB NOT NULL, updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS share_candidates (
    job_id TEXT PRIMARY KEY, projection TEXT
);
CREATE TABLE IF NOT EXISTS public_shares (
    id TEXT PRIMARY KEY, job_id TEXT NOT NULL, owner TEXT NOT NULL,
    created INTEGER NOT NULL, projection TEXT NOT NULL, UNIQUE(owner, job_id)
);
CREATE INDEX IF NOT EXISTS public_shares_owner ON public_shares(owner,created);
PRAGMA user_version = 1;
"""


class QueueFull(ValueError):
    pass


@contextmanager
def connection(path):
    db = sqlite3.connect(path, timeout=10)
    db.row_factory = sqlite3.Row
    try:
        with db:
            yield db
    finally:
        db.close()


def initialise(path):
    with connection(path) as db:
        if db.execute("PRAGMA user_version").fetchone()[0] > 1:
            raise RuntimeError("Database schema is newer than this version")
        db.execute("PRAGMA journal_mode=WAL")
        db.executescript(SCHEMA)


def reserve_render(path, maximum):
    """Reserve a Cloud attempt before the network call, including failed attempts."""
    if type(maximum) is not int or maximum <= 0:
        return False
    month = datetime.now(timezone.utc).strftime("%Y-%m")
    with connection(path) as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT requests FROM cloud_render_usage WHERE month=?", (month,)).fetchone()
        if row is not None and row["requests"] >= maximum:
            return False
        db.execute("INSERT INTO cloud_render_usage VALUES (?, 1) ON CONFLICT(month) "
                   "DO UPDATE SET requests=requests+1", (month,))
        return True


def reserve_active_scan(path, provider, maximum):
    if provider not in ("checkphish","urlscan_private") or type(maximum) is not int or not 1 <= maximum <= 25:
        return False
    day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    now = int(time.time())
    with connection(path) as db:
        db.execute("BEGIN IMMEDIATE")
        recent=db.execute("SELECT MAX(last_started) FROM active_scan_usage WHERE provider=?",(provider,)).fetchone()[0]
        # Serialize scan starts across workers and admin example tests, including UTC midnight.
        if recent is not None and now-recent < 30:
            return False
        row=db.execute("SELECT count FROM active_scan_usage WHERE provider=? AND day=?",(provider,day)).fetchone()
        if row and row["count"] >= maximum:
            return False
        db.execute("INSERT INTO active_scan_usage VALUES (?,?,1,?) ON CONFLICT(provider,day) DO UPDATE SET count=count+1,last_started=excluded.last_started",(provider,day,now))
        return True


def worker_checkin(path, release):
    with connection(path) as db:
        db.execute("INSERT INTO worker_checkins VALUES (1, ?, ?) ON CONFLICT(id) "
                   "DO UPDATE SET checked_at=excluded.checked_at, release=excluded.release",
                   (int(time.time()), release))


def deployment_health(path):
    now = int(time.time())
    with connection(path) as db:
        worker = db.execute("SELECT checked_at, release FROM worker_checkins WHERE id=1").fetchone()
        counts = {"queued": 0, "running": 0}
        counts.update({row["status"]: row["total"] for row in db.execute(
            "SELECT status, count(*) AS total FROM jobs WHERE status IN ('queued','running') GROUP BY status"
        )})
    if worker is None:
        status, checked, version = "not_seen", None, None
    else:
        checked, version = worker["checked_at"], worker["release"]
        age = max(0, now - checked)
        status = "recent" if age <= 30 else ("busy_unconfirmed" if counts["running"] and age <= 300 else "stale")
    return {"storage": "ready", "queue": counts, "worker": {
        "status": status, "checked_at": checked, "release": version}}


def enqueue(path, owner, url, *, max_active_jobs=DEFAULTS["max_active_jobs"],
            jobs_per_hour=DEFAULTS["jobs_per_hour"], context=None, community_candidate=False, evidence_scope="", share_candidate=False, refresh=False, region=DEFAULT_REGION, active_scans=()):
    if not isinstance(active_scans,(list,tuple)) or any(not isinstance(n,str) or n not in ("checkphish","urlscan_private") for n in active_scans):
        raise ValueError("Choose listed scan providers.")
    consent=json.dumps(sorted(set(active_scans)))
    if region not in REGIONS:
        raise ValueError("Choose a listed shopping country.")
    now = int(time.time())
    with connection(path) as db:
        db.execute("BEGIN IMMEDIATE")
        duplicate = db.execute(
            "SELECT jobs.id FROM jobs LEFT JOIN job_context ON job_context.job_id=jobs.id LEFT JOIN job_evidence_scope ON job_evidence_scope.job_id=jobs.id LEFT JOIN job_region ON job_region.job_id=jobs.id LEFT JOIN job_active_scans ON job_active_scans.job_id=jobs.id WHERE owner=? AND url=? AND COALESCE(job_active_scans.providers,'[]')=? AND COALESCE(job_region.region,'WORLD')=? AND COALESCE(job_context.fingerprint, '')=? AND (? OR NOT EXISTS (SELECT 1 FROM share_candidates c WHERE c.job_id=jobs.id)) AND (status IN ('queued','running') "
            "OR (?=0 AND status='done' AND finished>? AND COALESCE(job_evidence_scope.scope, '')=? AND COALESCE(started, created) >= "
            "MAX(COALESCE((SELECT updated_at FROM runtime_settings WHERE id=1), 0), "
            "COALESCE((SELECT updated_at FROM user_profiles WHERE owner=jobs.owner), 0)))) "
            "ORDER BY created DESC LIMIT 1",
            (owner, url, consent, region, context[0] if context else "", int(share_candidate), int(refresh), now - 900, evidence_scope),
        ).fetchone()
        if duplicate:
            return duplicate["id"]
        active = db.execute(
            "SELECT count(*) FROM jobs WHERE status IN ('queued','running')"
        ).fetchone()[0]
        recent = db.execute(
            "SELECT count(*) FROM jobs WHERE owner=? AND created>?", (owner, now - 3600)
        ).fetchone()[0]
        if active >= max_active_jobs or recent >= jobs_per_hour:
            raise QueueFull
        job_id = secrets.token_urlsafe(18)
        db.execute(
            "INSERT INTO jobs (id, owner, url, status, created) VALUES (?, ?, ?, 'queued', ?)",
            (job_id, owner, url, now),
        )
        db.execute("INSERT INTO job_region VALUES (?,?)", (job_id,region))
        if active_scans:
            db.execute("INSERT INTO job_active_scans VALUES (?,?)",(job_id,consent))
        if refresh:
            db.execute("INSERT INTO research_refresh VALUES (?)", (job_id,))
        if context:
            fingerprint, payload, _legacy_eligible = context
            # Existing column retained for rollback compatibility only.
            db.execute("INSERT INTO job_context VALUES (?,?,?,0)", (job_id, fingerprint, payload))
        if share_candidate:
            db.execute("INSERT INTO share_candidates VALUES (?,NULL)", (job_id,))
        if community_candidate:
            preference = db.execute("SELECT enabled FROM community_preferences WHERE owner=?", (owner,)).fetchone()
            if preference is None or preference["enabled"]:
                db.execute("INSERT INTO community_eligibility VALUES (?,0)", (job_id,))
        return job_id


def claim(path):
    now = int(time.time())
    with connection(path) as db:
        db.execute("BEGIN IMMEDIATE")
        db.execute(
            "UPDATE jobs SET status='failed', finished=? WHERE status='running' AND started<?",
            (now, now - 300),
        )
        db.execute("DELETE FROM jobs WHERE created < ?", (now - 7 * 86400,))
        db.execute("DELETE FROM job_evidence_scope WHERE NOT EXISTS (SELECT 1 FROM jobs WHERE jobs.id=job_evidence_scope.job_id)")
        db.execute("DELETE FROM job_context WHERE NOT EXISTS (SELECT 1 FROM jobs WHERE jobs.id=job_context.job_id)")
        db.execute("DELETE FROM community_eligibility WHERE NOT EXISTS (SELECT 1 FROM jobs WHERE jobs.id=community_eligibility.job_id)")
        db.execute("DELETE FROM share_candidates WHERE NOT EXISTS (SELECT 1 FROM jobs WHERE jobs.id=share_candidates.job_id)")
        db.execute("DELETE FROM job_region WHERE NOT EXISTS (SELECT 1 FROM jobs WHERE jobs.id=job_region.job_id)")
        db.execute("DELETE FROM job_active_scans WHERE NOT EXISTS (SELECT 1 FROM jobs WHERE jobs.id=job_active_scans.job_id)")
        db.execute("DELETE FROM active_scan_usage WHERE day < date('now','-7 days')")
        db.execute("DELETE FROM research_refresh WHERE NOT EXISTS (SELECT 1 FROM jobs WHERE jobs.id=research_refresh.job_id)")
        db.execute("DELETE FROM sessions WHERE expires < ?", (now,))
        db.execute("DELETE FROM evidence_cache WHERE expires < ?", (now,))
        db.execute("DELETE FROM research_cache WHERE expires <= ?", (now,))
        job = db.execute(
            "SELECT id, url, owner, COALESCE((SELECT providers FROM job_active_scans WHERE job_id=jobs.id),'[]') AS active_scans, COALESCE((SELECT region FROM job_region WHERE job_id=jobs.id),'WORLD') AS region, EXISTS(SELECT 1 FROM research_refresh r WHERE r.job_id=jobs.id) AS refresh_research, EXISTS(SELECT 1 FROM community_eligibility c WHERE c.job_id=jobs.id) "
            "AS community_candidate, EXISTS(SELECT 1 FROM share_candidates c WHERE c.job_id=jobs.id) AS share_candidate FROM jobs WHERE status='queued' ORDER BY created LIMIT 1"
        ).fetchone()
        if job:
            db.execute("UPDATE jobs SET status='running', started=? WHERE id=?", (now, job["id"]))
        return job


def finish(path, job_id, result, *, community_eligible=False, evidence_scope=None, share_projection=None):
    with connection(path) as db:
        updated = db.execute(
            "UPDATE jobs SET status=?, result=?, finished=? WHERE id=? AND status='running'",
            ("done" if result else "failed", json.dumps(result) if result else None, int(time.time()), job_id),
        )
        if updated.rowcount:
            if share_projection and result:
                db.execute("UPDATE share_candidates SET projection=? WHERE job_id=?",
                           (json.dumps(share_projection), job_id))
            else:
                db.execute("DELETE FROM share_candidates WHERE job_id=?", (job_id,))
            if result and evidence_scope is not None:
                db.execute("INSERT OR REPLACE INTO job_evidence_scope VALUES (?, ?)", (job_id, evidence_scope))
            if result and community_eligible is True:
                # Never recreate a candidate deleted by opt-out.
                db.execute("UPDATE community_eligibility SET eligible=1 WHERE job_id=?", (job_id,))
            else:
                db.execute("DELETE FROM community_eligibility WHERE job_id=?", (job_id,))


def get_job(path, owner, job_id):
    with connection(path) as db:
        row = db.execute(
            "SELECT status, result FROM jobs WHERE owner=? AND id=?", (owner, job_id)
        ).fetchone()
    if row:
        return {"status": row["status"], "report": json.loads(row["result"]) if row["result"] else None}


FETCH_TIERS = ("direct", "firecrawl", "browserless", "browserless_cloud", "overall")
FETCH_OUTCOMES = ("success", "unavailable", "refused", "no_product", "failed", "unsafe")


def record_fetch(path, tier, outcome):
    """Store only a bounded aggregate, never a URL, owner or error string."""
    if tier not in FETCH_TIERS or outcome not in FETCH_OUTCOMES:
        return
    now = datetime.now(timezone.utc)
    day = now.strftime("%Y-%m-%d")
    cutoff = datetime.fromtimestamp(now.timestamp() - 7 * 86400, timezone.utc).strftime("%Y-%m-%d")
    with connection(path) as db:
        db.execute("DELETE FROM fetch_outcomes WHERE day<=?", (cutoff,))
        db.execute("INSERT INTO fetch_outcomes VALUES (?,?,?,1) "
                   "ON CONFLICT(day,tier,outcome) DO UPDATE SET total=total+1", (day,tier,outcome))


def fetch_health(path):
    now = datetime.now(timezone.utc)
    cutoff = datetime.fromtimestamp(now.timestamp() - 7 * 86400, timezone.utc).strftime("%Y-%m-%d")
    with connection(path) as db:
        row = db.execute("SELECT requests FROM cloud_render_usage WHERE month=?", (now.strftime("%Y-%m"),)).fetchone()
        counts = {f"{r['tier'].replace('_', ' ').capitalize()} · {r['outcome'].replace('_', ' ')}": r["n"]
                  for r in db.execute("SELECT tier,outcome,sum(total) AS n FROM fetch_outcomes "
                                      "WHERE day>? GROUP BY tier,outcome ORDER BY tier,outcome", (cutoff,))
                  if r["tier"] in FETCH_TIERS and r["outcome"] in FETCH_OUTCOMES}
        return {"counts": counts, "cloud_requests": row["requests"] if row else 0}
