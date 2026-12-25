"""Private identity controls and a same-issuer OIDC trial flow."""
import json
import secrets
import sqlite3
import time

from authlib.integrations.flask_client.apps import FlaskOAuth2App
from authlib.integrations.flask_client.integration import FlaskIntegration
from flask import abort, jsonify, redirect, render_template, request, session

from . import identity
from .config import Config
from .settings import InvalidSettings, RevisionConflict, SettingsUnavailable

CLIENT_KWARGS = {"scope": "openid profile", "code_challenge_method": "S256", "timeout": 8}


def auth_client(config, name, credentials):
    return FlaskOAuth2App(FlaskIntegration(name), name=name,
                          client_id=credentials["client_id"], client_secret=credentials["client_secret"],
                          client_kwargs=CLIENT_KWARGS,
                          server_metadata_url=config["OIDC_ISSUER"] + ".well-known/openid-configuration")


def verify_callback(app, path, has_admin_access):
    trial = session.pop("oidc_trial", None)
    if trial is None or not has_admin_access():
        return redirect("/admin/identity?trial=failed")
    session.needs_save = True
    try:
        if not secrets.compare_digest(trial["state"], request.args.get("state", "")) or trial["expires"] < time.time():
            raise ValueError("Unexpected proof callback")
        draft = identity.available(path, app.config).get("candidate")
        if not draft or draft["id"] != trial["draft"]:
            raise RevisionConflict
        token = auth_client(app.config, "oidc_trial", draft).authorize_access_token()
        claim = token["userinfo"]
        issuer = app.config["OIDC_ISSUER"]
        groups = claim.get("groups")
        if (claim.get("iss") != issuer
                or json.dumps([issuer, claim.get("sub")]) != session["owner"]
                or not isinstance(groups, list)
                or not any(g in groups for g in Config.member_groups(app.config))
                or not any(g in groups for g in app.config["OIDC_ADMIN_GROUPS"])):
            raise ValueError("Unexpected administrator proof identity")
        identity.prove(path, app.config, draft["id"], session["owner"])
        return redirect("/admin/identity?trial=verified")
    except Exception:
        app.logger.warning("OIDC draft verification rejected")
        return redirect("/admin/identity?trial=failed")


def register(app, path, has_admin_access):
    @app.get("/admin/identity")
    def admin_identity():
        if not has_admin_access():
            abort(403)
        return render_template("admin_identity.html", csrf=session["csrf"])

    @app.route("/api/admin/identity", methods=["GET", "POST"])
    def admin_identity_settings():
        if not has_admin_access():
            abort(403)
        try:
            if request.method == "POST":
                identity.update(path, app.config, request.get_json(silent=True), session["owner"])
            return jsonify(identity.view(path, app.config, session["owner"]))
        except InvalidSettings as err:
            return jsonify(error=str(err)), 400
        except RevisionConflict:
            return jsonify(error="Identity settings changed. Reload and try again."), 409
        except (SettingsUnavailable, sqlite3.Error):
            return jsonify(error="Encrypted identity settings are unavailable."), 503

    @app.get("/api/admin/identity/users")
    def admin_identity_users():
        if not has_admin_access():
            abort(403)
        page = request.args.get("page", 1, type=int)
        if not 1 <= page <= 1000:
            abort(400)
        try:
            return jsonify(identity.directory(path, page))
        except sqlite3.Error:
            return jsonify(error="The local user directory is unavailable."), 503

    @app.post("/api/admin/identity/test")
    def test_identity_settings():
        if not has_admin_access():
            abort(403)
        if lock := identity.editability(app.config)[0]:
            return jsonify(error=lock), 400
        try:
            draft = identity.available(path, app.config).get("candidate")
            if not draft:
                return jsonify(error="Save an OIDC draft first."), 400
            state = secrets.token_urlsafe(32)
            session["oidc_trial"] = {"draft": draft["id"], "state": state, "expires": int(time.time()) + 600}
            session.needs_save = True
            response = auth_client(app.config, "oidc_trial", draft).authorize_redirect(
                app.config["APP_URL"] + "/oauth/callback", state=state, prompt="login")
            return jsonify(url=response.headers["Location"])
        except Exception:
            session.pop("oidc_trial", None)
            app.logger.warning("OIDC draft verification unavailable")
            return jsonify(error="The trusted provider could not start the test."), 503
