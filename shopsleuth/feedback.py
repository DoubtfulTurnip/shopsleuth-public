"""Authenticated feedback; do not send user-authored content to notification channels."""
import hmac
import re
import secrets
import time
from datetime import datetime, timezone

from flask import abort, jsonify, render_template, request, session

from .db import connection

KINDS = ("bug", "feature")
STATES = ("open", "in progress", "resolved", "closed")
PAGE_SIZE = 30
SCHEMA = """
CREATE TABLE IF NOT EXISTS feedback_reports (
    id TEXT PRIMARY KEY, owner TEXT NOT NULL, kind TEXT NOT NULL,
    summary TEXT NOT NULL, description TEXT NOT NULL,
    status TEXT NOT NULL, resolution TEXT NOT NULL DEFAULT '',
    created INTEGER NOT NULL, revision INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS feedback_owner_time ON feedback_reports(owner, created);
CREATE INDEX IF NOT EXISTS feedback_created ON feedback_reports(created);
"""


class Invalid(ValueError):
    pass


class LimitReached(ValueError):
    pass


def owner_key(app):
    return hmac.digest(app.config["SECRET_KEY"].encode(), session["owner"].encode(), "sha256").hex()


def plain(value, maximum, *, required=False, multiline=False):
    if not isinstance(value, str):
        raise Invalid("Enter text in the feedback fields.")
    value = value.strip()
    if len(value) > maximum or (required and not value):
        raise Invalid("Check the field lengths.")
    if any(ord(c) < 32 and not (multiline and c in "\n\r\t") for c in value):
        raise Invalid("Use plain text only.")
    if re.search(r"(?i)(?:[a-z][a-z0-9+.-]*://|www\.|[\w.+-]+@[\w.-]+\.[a-z]{2,}|\b(?:api[_ -]?key|token|password|secret)\s*[:=])", value):
        raise Invalid("Remove URLs, email addresses and credentials from feedback.")
    return value


def submit(database, owner, body):
    if not isinstance(body, dict) or set(body) != {"kind", "summary", "description"}:
        raise Invalid("Enter a feedback type, summary and description.")
    kind = body["kind"]
    if kind not in KINDS:
        raise Invalid("Choose bug or feature.")
    summary = plain(body["summary"], 120, required=True)
    description = plain(body["description"], 2000, required=True, multiline=True)
    now = int(time.time())
    identifier = secrets.token_urlsafe(18)
    with connection(database) as db:
        db.execute("BEGIN IMMEDIATE")
        recent = db.execute("SELECT count(*) FROM feedback_reports WHERE owner=? AND created>?",
                            (owner, now - 3600)).fetchone()[0]
        total = db.execute("SELECT count(*) FROM feedback_reports WHERE owner=?", (owner,)).fetchone()[0]
        overall = db.execute("SELECT count(*) FROM feedback_reports").fetchone()[0]
        if recent >= 5 or total >= 500 or overall >= 10000:
            raise LimitReached
        db.execute("INSERT INTO feedback_reports (id, owner, kind, summary, description, status, created) "
                   "VALUES (?, ?, ?, ?, ?, 'open', ?)", (identifier, owner, kind, summary, description, now))
    return identifier


def listing(database, owner, filter_by, order, page):
    where, args = [], []
    if owner is not None:
        where.append("r.owner=?")
        args.append(owner)
    if filter_by in KINDS:
        where.append("r.kind=?")
        args.append(filter_by)
    elif filter_by in STATES:
        where.append("r.status=?")
        args.append(filter_by)
    direction = "ASC" if order == "oldest" else "DESC"
    with connection(database) as db:
        result = db.execute(
            "SELECT r.id,r.kind,r.summary,r.description,r.status,r.resolution,r.created,r.revision,"
            "COALESCE(d.label, 'Member') AS label FROM feedback_reports r "
            "LEFT JOIN identity_directory d ON d.owner=r.owner WHERE " + (" AND ".join(where) or "1=1")
            + f" ORDER BY r.created {direction}, r.id {direction} LIMIT ? OFFSET ?",
            (*args, PAGE_SIZE + 1, (page - 1) * PAGE_SIZE)).fetchall()
    rows = [dict(row) for row in result[:PAGE_SIZE]]
    for row in rows:
        row["date"] = datetime.fromtimestamp(row.pop("created"), timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        if owner is not None:
            row.pop("label")
    return rows, len(result) > PAGE_SIZE


def resolve(database, identifier, body):
    if not isinstance(body, dict) or set(body) != {"status", "resolution", "revision"}:
        raise Invalid("Invalid feedback update.")
    status, revision = body["status"], body["revision"]
    if status not in STATES or type(revision) is not int or revision < 0:
        raise Invalid("Invalid report status or revision.")
    resolution = plain(body["resolution"], 800, multiline=True)
    with connection(database) as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT revision FROM feedback_reports WHERE id=?", (identifier,)).fetchone()
        if row is None:
            return 404
        if row["revision"] != revision:
            return 409
        db.execute("UPDATE feedback_reports SET status=?, resolution=?, revision=revision+1 WHERE id=?",
                   (status, resolution, identifier))
    return 200


def register(app, database, has_admin_access):
    with connection(database) as db:
        db.executescript(SCHEMA)

    def page(admin=False):
        filter_by = request.args.get("filter", "all")
        order = request.args.get("order", "newest")
        number = request.args.get("page", default=1, type=int)
        if filter_by not in ("all", *KINDS, *STATES) or order not in ("newest", "oldest") or not 1 <= number <= 334:
            abort(400)
        rows, more = listing(database, None if admin else owner_key(app), filter_by, order, number)
        return render_template("feedback.html", admin=admin, csrf=session["csrf"], reports=rows,
                               states=STATES, filters=("all", *KINDS, *STATES), selected=filter_by,
                               order=order, page=number, more=more, is_admin=has_admin_access())

    @app.get("/feedback")
    def feedback_page():
        return page()

    @app.get("/admin/reports")
    def feedback_admin():
        if not has_admin_access():
            abort(403)
        return page(True)

    @app.post("/api/feedback")
    def feedback_create():
        request.max_content_length = 18000
        if request.content_length is not None and request.content_length > 18000:
            abort(413)
        try:
            identifier = submit(database, owner_key(app), request.get_json(silent=True))
        except Invalid as error:
            return jsonify(error=str(error)), 400
        except LimitReached:
            return jsonify(error="Feedback limit reached. Try again later."), 429
        notify = app.config.get("FEEDBACK_NOTIFY")
        if callable(notify):
            try:
                notify("feedback_received")
            except Exception:
                app.logger.warning("Feedback notification unavailable")
        return jsonify(id=identifier), 201

    @app.post("/api/admin/reports/<identifier>")
    def feedback_resolve(identifier):
        if not has_admin_access():
            abort(403)
        request.max_content_length = 8000
        if request.content_length is not None and request.content_length > 8000:
            abort(413)
        try:
            status = resolve(database, identifier, request.get_json(silent=True))
        except Invalid as error:
            return jsonify(error=str(error)), 400
        if status != 200:
            return jsonify(error="Report changed or no longer exists. Refresh before saving."), status
        return jsonify(saved=True)