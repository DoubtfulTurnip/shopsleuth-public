"""Administrator-only notification settings; shared app CSRF middleware applies."""
from flask import abort, jsonify, render_template, request, session

from . import notifications
from .settings import InvalidSettings, RevisionConflict, SettingsUnavailable


def register(app, database, has_admin_access):
    notifications.initialise(database)

    @app.get("/admin/notifications")
    def admin_notifications():
        if not has_admin_access():
            abort(403)
        return render_template("admin_notifications.html", csrf=session["csrf"])

    @app.route("/api/admin/notifications", methods=["GET", "POST"])
    def notification_settings():
        if not has_admin_access():
            abort(403)
        key = app.config["SHOPSLEUTH_SETTINGS_KEY"]
        try:
            if request.method == "GET":
                return jsonify(notifications.read(database, key))
            return jsonify(notifications.save(database, key, request.get_json(silent=True)))
        except InvalidSettings as error:
            return jsonify(error=str(error)), 400
        except RevisionConflict:
            return jsonify(error="Settings changed. Reload before saving again."), 409
        except SettingsUnavailable:
            return jsonify(error="Encrypted settings storage is unavailable."), 503

    @app.post("/api/admin/notifications/test")
    def notification_test():
        if not has_admin_access():
            abort(403)
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or set(data) != {"channel"} or not isinstance(data["channel"], str) or data["channel"] not in notifications.FIELDS:
            return jsonify(error="Choose a notification channel."), 400
        result = notifications.notify(database, app.config["SHOPSLEUTH_SETTINGS_KEY"], "test", data["channel"])
        outcome = result.get(data["channel"], "failed")
        return jsonify(outcome=outcome), {"sent": 200, "rate_limited": 429,
                                         "not_configured": 400, "failed": 502}[outcome]
