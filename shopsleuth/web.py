"""ShopSleuth web entry point."""
import json
import hashlib
import secrets
import sqlite3
import time
from pathlib import Path

from authlib.integrations.flask_client import OAuth
from flask import Flask, Response, abort, jsonify, redirect, render_template, request, session
from flask.sessions import SessionInterface, SessionMixin

from . import shares, community, feedback, identity as identity_store, identity_http, identity_media, notifications, notifications_http, profile
from .config import Config
from .confirmation import required as confirmation_required
from .policy import LOGIN_DEFAULT, LOGIN_FIELD, release, semantic_version
from .db import QueueFull, connection, deployment_health, enqueue, get_job, initialise
from .fetch import UnsafeURL, normalise
from .regions import REGIONS, DEFAULT_REGION
from .settings import InvalidSettings, RevisionConflict, SettingsUnavailable, app_policy, read_settings, save_settings, worker_settings, evidence_scope


ADMIN_AGE = 20 * 60


class StoredSession(dict, SessionMixin):
    def __init__(self, sid, data=None, expires=None):
        super().__init__(data or {})
        self.sid = sid
        self.expires = expires


class DatabaseSessions(SessionInterface):
    def open_session(self, app, incoming):
        sid = incoming.cookies.get(self.get_cookie_name(app), "")
        if len(sid) == 43:
            with connection(app.config["DATABASE"]) as db:
                row = db.execute(
                    "SELECT data, expires FROM sessions WHERE id=? AND expires>?", (sid, int(time.time()))
                ).fetchone()
            if row:
                return StoredSession(sid, json.loads(row["data"]), row["expires"])
        return StoredSession(secrets.token_urlsafe(32))

    def save_session(self, app, data, response):
        cookie = self.get_cookie_name(app)
        # GET requests such as status polling must neither extend nor recreate a session.
        if not getattr(data, "needs_save", False):
            return
        if not data:
            response.delete_cookie(cookie, secure=True, httponly=True, samesite="Lax")
            return
        now = int(time.time())
        age = (8 * 3600) if data.get("owner") else 600
        # An in-session identity refresh must not extend the original login lifetime.
        if data.expires is not None:
            age = max(0, min(age, data.expires - now))
        with connection(app.config["DATABASE"]) as db:
            if data.expires is not None:
                # Do not resurrect a session revoked by a concurrent sign-out.
                updated = db.execute("UPDATE sessions SET data=? WHERE id=? AND expires>?",
                                     (json.dumps(data), data.sid, now))
                if updated.rowcount != 1:
                    response.delete_cookie(cookie, secure=True, httponly=True, samesite="Lax")
                    return
            else:
                db.execute("INSERT INTO sessions VALUES (?, ?, ?)", (data.sid, json.dumps(data), now + age))
        response.set_cookie(cookie, data.sid, max_age=age, secure=True, httponly=True, samesite="Lax")


def revoke(database):
    with connection(database) as db:
        cursor = db.execute("DELETE FROM sessions WHERE id=? AND expires>?", (session.sid, int(time.time())))
        return cursor.rowcount == 1


def create_app(settings=None):
    app = Flask(__name__)
    app.config.from_object(Config)
    if settings:
        app.config.update(settings)
    Config.require_auth(app.config)
    database = app.config["DATABASE"]
    Path(database).parent.mkdir(parents=True, exist_ok=True)
    initialise(database)
    app.session_interface = DatabaseSessions()
    issuer = app.config["OIDC_ISSUER"]
    oauth = OAuth(app)
    bootstrap = Config.deployment_client(app.config)
    authentik = oauth.register(
        "authentik", **bootstrap,
        server_metadata_url=issuer + ".well-known/openid-configuration",
        client_kwargs={"scope": " ".join(Config.protocol_defaults(app.config)["scopes"]), "code_challenge_method": "S256", "timeout": 8},
    )

    def known_admin():
        return bool(session.get("owner") and session.get("admin_group") in app.config["OIDC_ADMIN_GROUPS"])

    def has_admin_access():
        return known_admin() and session.get("admin_until", 0) > int(time.time())

    def refresh_target():
        if request.path.startswith(("/admin/identity", "/api/admin/identity")):
            return "identity"
        return "admin"


    identity_http.register(app, database, has_admin_access)
    notifications_http.register(app, database, has_admin_access)
    app.config.setdefault("FEEDBACK_NOTIFY", lambda event: notifications.enqueue(database, event))
    feedback.register(app, database, has_admin_access)

    def current_identity():
        state = identity_store.available(database, app.config)
        active = state.get("active")
        options = identity_store.protocol_values(app.config, state)
        binding = active["id"] if active else "deployment"
        if options != {"scopes": list(Config.REQUIRED_SCOPES), "prompt": ""}:
            binding += ":" + hashlib.sha256(json.dumps(options, sort_keys=True).encode()).hexdigest()
        client = authentik
        if active or options != Config.protocol_defaults(app.config):
            client = identity_http.auth_client(app.config, "authentik", identity_store.credentials(app.config, state), options)
        return state, client, binding, options


    @app.before_request
    def require_session():
        if request.endpoint in {"index", "login", "callback", "health", "static", "shared_page", "shared_report", "login_icon"}:
            return None
        if not session.get("owner"):
            return jsonify(error="Sign in to continue."), 401
        if request.method == "POST":
            token = request.headers.get("X-CSRF-Token", "")
            expected = session.get("csrf")
            if not expected or not secrets.compare_digest(token.encode(), expected.encode()):
                abort(403)
            # Keep authorization responses unchanged; only require the marker
            # for a route the authenticated user may actually invoke.
            confirmation_endpoints = {
                "admin_settings", "notification_settings", "notification_test", "profile_settings",
                "profile_statistics", "admin_identity_settings", "feedback_resolve",
            }
            if request.endpoint in confirmation_endpoints and (
                    not request.path.startswith("/api/admin/") or has_admin_access()):
                if confirmation_required(request.endpoint, request.get_json(silent=True)):
                    if request.headers.get("X-Confirm-Destructive") != "yes":
                        return jsonify(error="Confirm this action before continuing."), 400
        # Renew expired administrator claims through the existing provider session,
        # never grant privileges on the basis of an old group alone. API writes
        # fail closed and must be retried explicitly after refresh.
        if known_admin() and not has_admin_access():
            if request.path.startswith("/api/admin/"):
                return jsonify(error="Administrator access needs refreshing.", refresh_url="/account/refresh?return=" + refresh_target()), 403
            if request.method == "GET" and request.path.startswith("/admin/"):
                return redirect("/account/refresh?return=" + refresh_target())
        return None

    @app.after_request
    def response_headers(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
            "img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.get("/")
    def index():
        signed_in = bool(session.get("owner"))
        login_button_text = LOGIN_DEFAULT
        if not signed_in:
            try:
                login_button_text = app_policy(database, app.config["SHOPSLEUTH_SETTINGS_KEY"])[LOGIN_FIELD]
            except sqlite3.Error:
                pass  # Keep the sign-in link usable if optional appearance storage is unavailable.
        from .active_scans import LABELS, eligible
        active_scan_options = {}
        if signed_in:
            try:
                _, snapshot = worker_settings(database, app.config["SHOPSLEUTH_SETTINGS_KEY"], owner=session["owner"])
                active_scan_options = {name:LABELS[name] for name in snapshot.get("active_scan_limits",{})}
            except sqlite3.Error:
                pass
        stats = {"available": False}
        if signed_in:
            try:
                stats = community.summary(database)
            except sqlite3.Error:
                pass
        return render_template("index.html", signed_in=signed_in, login_button_text=login_button_text,
                               is_admin=known_admin(), csrf=session.get("csrf", ""),
                               avatar_available=bool(session.get("avatar")), login_icon_available=login_icon_available(),
                               sources=community.SOURCES, stats=stats, regions=REGIONS, default_region=DEFAULT_REGION, active_scan_options=active_scan_options)

    @app.get("/profile")
    def profile_page():
        return render_template("profile.html", csrf=session["csrf"], avatar_available=bool(session.get("avatar")), sync=request.args.get("sync"))

    @app.route("/api/profile", methods=["GET", "POST"])
    def profile_settings():
        key = app.config["SHOPSLEUTH_SETTINGS_KEY"]
        owner = session["owner"]
        secret = app.config["SECRET_KEY"]
        try:
            if request.method == "GET":
                return jsonify(profile.read_profile(database, key, owner, secret))
            return jsonify(profile.save_profile(database, key, owner, secret, request.get_json(silent=True)))
        except InvalidSettings as error:
            return jsonify(error.response()), 400
        except RevisionConflict:
            return jsonify(error="Profile changed. Reload before saving again."), 409
        except (SettingsUnavailable, sqlite3.Error):
            return jsonify(error="Encrypted profile storage unavailable."), 503

    @app.get("/admin/settings")
    def admin_page():
        if not has_admin_access():
            abort(403)
        return render_template("admin_settings.html", csrf=session["csrf"])

    @app.get("/api/admin/health")
    def admin_health():
        if not has_admin_access():
            abort(403)
        try:
            return jsonify(web_release=release(), version=semantic_version(), **deployment_health(database))
        except sqlite3.Error:
            return jsonify(error="The database did not respond."), 503

    @app.post("/api/admin/renderer-probe")
    def admin_renderer_probe():
        if not has_admin_access():
            abort(403)
        from .renderers import probe
        document = request.get_json(silent=True)
        if not isinstance(document, dict) or set(document) not in ({"provider"}, {"provider", "endpoint"}) or document["provider"] not in ("firecrawl", "browserless"):
            return jsonify(error="Choose an approved renderer."), 400
        settings = read_settings(database, app.config["SHOPSLEUTH_SETTINGS_KEY"])
        provider = document["provider"]
        record = settings["providers"][provider]
        endpoint = record["probe_endpoint"]
        if not settings["editable"]:
            return jsonify(error="Settings are unavailable."), 503
        from .private_endpoints import normalise as normalise_endpoint, probe_endpoint, effective
        probe_only = record["probe_only"]
        if "endpoint" in document and "endpoint" not in record["locked"]:
            entered = normalise_endpoint(provider, document["endpoint"])
            if not entered or entered != probe_endpoint(provider, entered):
                return jsonify(error="This service URL is not approved for testing. Ask your deployment administrator to approve it."), 400
            endpoint = entered
            probe_only = entered != effective(provider, entered)
        if not endpoint:
            if record.get("endpoint_draft") or "endpoint" in record["locked"]:
                return jsonify(error="This saved service URL is not approved for testing. Ask your deployment administrator to approve the URL and network access."), 400
            return jsonify(error="Enter and save the service URL before testing."), 400
        from .settings import saved_renderer_probe_secret
        credential = saved_renderer_probe_secret(database, app.config["SHOPSLEUTH_SETTINGS_KEY"], provider, endpoint)
        status = probe(provider, endpoint, credential) if credential else probe(provider, endpoint)
        label = "Firecrawl" if provider == "firecrawl" else "Browserless"
        if status is None:
            return jsonify(error=f"Could not connect to {label}. Check the service URL and network access."), 502
        if status in (401, 403):
            if credential:
                token_label = "token" if provider == "browserless" else "API key"
                return jsonify(error=f"{label} rejected the saved {token_label}. Check the {token_label} and try again.", http_status=status), 502
            if provider == "firecrawl":
                return jsonify(error="Firecrawl refused access. Check whether the service requires an API key.", http_status=status), 502
            message = "Browserless responded, but a token is required. Save its URL and token, then test again."
        elif status != 200:
            return jsonify(error=f"{label} responded but is not ready. Check the service and try again.", http_status=status), 502
        else:
            message = f"{label} is connected. Page fetching has not been tested."
        if probe_only:
            message += " Page fetching is disabled until network isolation is confirmed."
        if "endpoint" in document and endpoint != record["probe_endpoint"]:
            message += " Save the URL to keep it."
        return jsonify(message=message, http_status=status, probe_only=probe_only)

    @app.post("/api/admin/openrouter-models")
    def admin_openrouter_models():
        if not has_admin_access():
            abort(403)
        from .sources import openrouter_models
        document = request.get_json(silent=True)
        if not isinstance(document, dict) or set(document) != {"refresh"} or type(document["refresh"]) is not bool:
            return jsonify(error="Invalid catalog request."), 400
        try:
            return jsonify(models=openrouter_models(document["refresh"]))
        except Exception:
            return jsonify(error="Model catalog unavailable. Try refreshing again shortly."), 502

    @app.post("/api/admin/openrouter-pricing")
    def admin_openrouter_pricing():
        if not has_admin_access():
            abort(403)
        from .settings import MODEL
        from .sources import openrouter_pricing
        document = request.get_json(silent=True)
        if (not isinstance(document, dict) or set(document) != {"model"}
                or not isinstance(document["model"], str) or len(document["model"]) > 128
                or not MODEL.fullmatch(document["model"])):
            return jsonify(error="Enter a provider/model identifier."), 400
        try:
            return jsonify(openrouter_pricing(document["model"]))
        except Exception:
            # No raw upstream errors or data in the UI.
            return jsonify(error="Fixed prices were unavailable for this exact model. Check the model ID and enter prices manually."), 502

    @app.post("/api/admin/browserless-cloud-test")
    def admin_browserless_cloud_test():
        if not has_admin_access():
            abort(403)
        from .db import reserve_render
        from .renderers import CLOUD_ENDPOINTS, cloud_probe
        from .settings import saved_renderer_probe_secret
        document = request.get_json(silent=True)
        if not isinstance(document, dict) or set(document) != {"confirmed"} or document["confirmed"] is not True:
            return jsonify(error="Confirm the test first. It may use Browserless account units."), 400
        settings = read_settings(database, app.config["SHOPSLEUTH_SETTINGS_KEY"])
        if not settings["editable"]:
            return jsonify(error="Settings are unavailable."), 503
        record = settings["providers"]["browserless_cloud"]
        endpoint = record["endpoint"]
        credential = saved_renderer_probe_secret(database, app.config["SHOPSLEUTH_SETTINGS_KEY"], "browserless_cloud", endpoint)
        if endpoint not in CLOUD_ENDPOINTS or not credential:
            return jsonify(error="Save a valid Browserless Cloud region and token first."), 400
        if not reserve_render(database, record["monthly_limit"]):
            return jsonify(error="The monthly Browserless Cloud request limit has been reached or is set to zero."), 429
        status = cloud_probe(endpoint, credential)
        if status == 200:
            return jsonify(message="Browserless Cloud is connected. A sample page loaded successfully. This used one monthly request.")
        if status in (401, 403):
            message = "Browserless Cloud refused access. Check the token, region and account balance."
        elif status == 402:
            message = "Browserless Cloud has insufficient account units."
        elif status == 429:
            message = "Browserless Cloud is busy or has reached its account limit. Check your usage before trying again."
        elif status is None:
            message = "Browserless Cloud could not load the sample page. Check the region and account status."
        else:
            message = "Browserless Cloud could not load the sample page. Try again later."
        return jsonify(error=message + " This used one monthly request.", http_status=status), 502

    @app.post("/api/admin/direct-models")
    def admin_direct_models():
        if not has_admin_access():
            abort(403)
        from .sources import synced_direct_models
        from .settings import saved_direct_ai_secret
        body = request.get_json(silent=True)
        if not isinstance(body, dict) or set(body) not in ({"provider"}, {"provider", "refresh"}) or body["provider"] not in ("openai", "groq", "ollama") or type(body.get("refresh", False)) is not bool:
            return jsonify(error="Choose a supported direct AI provider."), 400
        try:
            name = body["provider"]
            if name == "ollama":
                settings = read_settings(database, app.config["SHOPSLEUTH_SETTINGS_KEY"])
                if not settings["editable"]:
                    return jsonify(error="Settings unavailable."), 503
                endpoint = settings["providers"]["ollama"]["endpoint"]
                if not endpoint:
                    return jsonify(error="Configure an approved local-only Ollama endpoint first."), 400
                return jsonify(models=synced_direct_models(name, endpoint, body.get("refresh", False)))
            key = saved_direct_ai_secret(database, app.config["SHOPSLEUTH_SETTINGS_KEY"], name)
            if not key:
                return jsonify(error="Save the provider's global credential before loading models."), 400
            return jsonify(models=synced_direct_models(name, key, body.get("refresh", False)))
        except (SettingsUnavailable, sqlite3.Error):
            return jsonify(error="Encrypted settings are unavailable."), 503
        except Exception:
            return jsonify(error="Provider model listing unavailable. You can still enter a model manually."), 502

    @app.post("/api/admin/provider-test")
    def admin_provider_test():
        if not has_admin_access():
            abort(403)
        from .provider_probe import PROVIDERS, QUOTA, ProbeConfiguration, ProbeUnavailable, probe
        body = request.get_json(silent=True)
        if (not isinstance(body, dict) or set(body) not in ({"provider"}, {"provider", "confirmed"})
                or body["provider"] not in PROVIDERS):
            return jsonify(error="Choose a supported provider."), 400
        name = body["provider"]
        if name in QUOTA and body.get("confirmed") is not True:
            return jsonify(error="Confirm the test first. It may use your provider allowance."), 400
        try:
            return jsonify(message=probe(database, app.config["SHOPSLEUTH_SETTINGS_KEY"], name))
        except ProbeConfiguration as exc:
            return jsonify(error=str(exc)), 400
        except ProbeUnavailable as exc:
            return jsonify(error=str(exc)), exc.status
        except (SettingsUnavailable, sqlite3.Error):
            return jsonify(error="Encrypted settings are unavailable."), 503
        except Exception:
            message = "Could not connect. Check the saved settings and network access."
            if name in QUOTA:
                message += " This test may count toward your provider allowance."
            return jsonify(error=message), 502

    @app.get("/api/admin/fetch-health")
    def admin_fetch_health():
        if not has_admin_access():
            abort(403)
        from .db import fetch_health
        try:
            snapshot = fetch_health(database)
            current = read_settings(database, app.config["SHOPSLEUTH_SETTINGS_KEY"])
            snapshot["cloud_cap"] = current["providers"]["browserless_cloud"]["monthly_limit"]
            return jsonify(snapshot)
        except sqlite3.Error:
            return jsonify(error="Fetch diagnostics unavailable."), 503

    @app.route("/api/admin/settings", methods=["GET", "POST"])
    def admin_settings():
        if not has_admin_access():
            abort(403)
        key = app.config["SHOPSLEUTH_SETTINGS_KEY"]
        if request.method == "GET":
            return jsonify(read_settings(database, key))
        try:
            return jsonify(save_settings(database, key, request.get_json(silent=True)))
        except InvalidSettings as error:
            return jsonify(error.response()), 400
        except RevisionConflict:
            return jsonify(error="Settings changed. Reload before saving again."), 409
        except SettingsUnavailable:
            return jsonify(error="Encrypted settings storage is unavailable."), 503

    def login_icon_available():
        try:
            return identity_media.icon_status(database)["configured"]
        except sqlite3.Error:
            return False

    @app.get("/login-icon")
    def login_icon():
        try:
            image = identity_media.icon(database)
        except sqlite3.Error:
            abort(404)
        if not image:
            abort(404)
        return Response(image, mimetype="image/png")

    @app.route("/api/admin/login-icon", methods=["GET", "POST"])
    def admin_login_icon():
        if not has_admin_access():
            abort(403)
        try:
            if request.method == "GET":
                return jsonify(identity_media.icon_status(database))
            # Increase this one request's limit, not the application-wide limit.
            request.max_content_length = identity_media.MAX_ENCODED + 128
            body = request.get_json(silent=True)
            if not isinstance(body, dict) or set(body) != {"image"}:
                return jsonify(error="Choose an image."), 400
            if body["image"] is None and request.headers.get("X-Confirm-Destructive") != "yes":
                return jsonify(error="Confirm removal first."), 400
            if body["image"] is not None and identity_media.icon_status(database)["configured"] and request.headers.get("X-Confirm-Destructive") != "yes":
                return jsonify(error="Confirm replacement first."), 400
            return jsonify(identity_media.set_icon(database, body["image"]))
        except ValueError as error:
            return jsonify(error=str(error)), 400
        except sqlite3.Error:
            return jsonify(error="Image storage unavailable."), 503

    @app.get("/api/account/avatar")
    def account_avatar():
        avatar = session.get("avatar")
        if not avatar:
            abort(404)
        return Response(identity_media.decode(avatar), mimetype="image/png")

    def verified_account(client, token, current):
        claim = identity_http.account_claim(client, token, issuer)
        if claim.get("iss") != issuer or not isinstance(claim.get("sub"), str) or not claim["sub"]:
            raise ValueError("Unexpected identity")
        groups = claim.get("groups", [])
        if not isinstance(groups, list) or not all(isinstance(group, str) for group in groups):
            groups = []
        admin_group = next((group for group in app.config["OIDC_ADMIN_GROUPS"] if group in groups), None)
        member_groups = current.get("groups", Config.member_groups(app.config))
        allowed = bool(set(Config.member_groups(app.config)).intersection(groups)
                       and (admin_group or set(member_groups).intersection(groups)))
        owner = json.dumps([issuer, claim["sub"]])
        return owner, claim, admin_group, allowed

    def apply_account(owner, claim, admin_group):
        avatar = identity_media.avatar(claim, issuer)
        if avatar:
            session["avatar"] = avatar
        else:
            session.pop("avatar", None)
        session.pop("admin_group", None)
        session.pop("admin_until", None)
        if admin_group:
            session.update(admin_group=admin_group, admin_until=int(time.time()) + ADMIN_AGE)
        session.needs_save = True
        try:
            identity_store.observe(database, owner, claim, bool(admin_group), app.config["SECRET_KEY"],
                                   approved_groups=(*Config.member_groups(app.config), *app.config["OIDC_ADMIN_GROUPS"]))
        except sqlite3.Error:
            app.logger.warning("Could not record app sign-in in directory")

    @app.get("/login")
    def login():
        if session.get("owner"):
            return redirect("/")
        session.needs_save = True
        try:
            _, client, binding, options = current_identity()
            session["oidc_login_binding"] = binding
            kwargs = {"prompt": options["prompt"]} if options["prompt"] else {}
            return client.authorize_redirect(app.config["APP_URL"] + "/oauth/callback", **kwargs)
        except Exception:
            app.logger.warning("OIDC authorisation unavailable")
            return "Sign-in is currently unavailable.", 503

    @app.get("/account/refresh")
    def account_refresh():
        # Destination is a fixed application route, never a supplied URL.
        destinations = {"admin", "identity", "profile"}
        destination = request.args.get("return", "profile")
        if destination not in destinations:
            abort(400)
        try:
            _, client, binding, options = current_identity()
            state = secrets.token_urlsafe(32)
            session.pop("oidc_trial", None)
            session["oidc_refresh"] = {"state": state, "binding": binding, "owner": session["owner"],
                                       "return": destination, "expires": int(time.time()) + 600}
            session.needs_save = True
            # Reuse the identity provider's own SSO session unless the chosen
            # deployment explicitly requires a fresh authentication prompt.
            kwargs = {"prompt": options["prompt"]} if options["prompt"] else {}
            return client.authorize_redirect(app.config["APP_URL"] + "/oauth/callback", state=state, **kwargs)
        except Exception:
            session.pop("oidc_refresh", None)
            app.logger.warning("OIDC account refresh unavailable")
            return "Could not refresh your account. Return to your profile and try again.", 503

    def refreshed_callback():
        proof = session.pop("oidc_refresh", None)
        session.needs_save = True
        try:
            current, client, binding, _ = current_identity()
            if (not proof or proof["expires"] < time.time() or proof["owner"] != session["owner"]
                    or proof["binding"] != binding or not secrets.compare_digest(proof["state"], request.args.get("state", ""))):
                raise ValueError("Unexpected refresh callback")
            owner, claim, admin_group, allowed = verified_account(client, client.authorize_access_token(), current)
            if owner != session["owner"]:
                raise ValueError("Different account")
        except Exception:
            # A failed refresh does not restore any expired admin privilege.
            app.logger.warning("OIDC account refresh rejected")
            return "Account refresh could not be completed. Return to your profile and try again.", 400
        if not allowed:
            try:
                identity_store.observe(database, owner, claim, False, app.config["SECRET_KEY"], allowed=False,
                                       approved_groups=(*Config.member_groups(app.config), *app.config["OIDC_ADMIN_GROUPS"]))
            except sqlite3.Error:
                app.logger.warning("Could not record revoked account in directory")
            revoke(database)
            session.clear()
            return "Your account no longer has access to ShopSleuth.", 403
        apply_account(owner, claim, admin_group)
        if proof["return"] in {"admin", "identity"}:
            if not admin_group:
                return redirect("/profile?sync=changed")
            return redirect("/admin/settings" if proof["return"] == "admin" else "/admin/identity")
        return redirect("/profile?sync=ok")

    @app.get("/oauth/callback")
    def callback():
        if session.get("owner"):
            if session.get("oidc_refresh"):
                return refreshed_callback()
            if session.get("oidc_trial"):
                return identity_http.verify_callback(app, database, has_admin_access)
            return redirect("/")
        if not session or not revoke(database):
            return "Sign-in expired. Return to the home page and try again.", 400
        session.needs_save = True
        try:
            current, client, binding, _ = current_identity()
            if session.get("oidc_login_binding", "deployment") != binding:
                raise ValueError("OIDC settings changed during sign-in")
            owner, claim, admin_group, allowed = verified_account(client, client.authorize_access_token(), current)
            if not allowed:
                session.clear()
                return "Your account does not have access to ShopSleuth.", 403
        except Exception:
            app.logger.warning("OIDC callback rejected")
            session.clear()
            return "Sign-in could not be completed. Return to the home page and try again.", 400
        session.clear()
        session.sid = secrets.token_urlsafe(32)
        session.expires = None
        session.update(owner=owner, csrf=secrets.token_urlsafe(32))
        apply_account(owner, claim, admin_group)
        return redirect("/")

    @app.post("/logout")
    def logout():
        revoke(database)
        session.clear()
        session.needs_save = True
        return "", 204

    @app.post("/api/jobs")
    def create_job():
        body = request.get_json(silent=True)
        raw = body.get("url") if isinstance(body, dict) else None
        if not isinstance(raw, str):
            return jsonify(error="Enter a website or product URL."), 400
        try:
            url = normalise(raw.strip(), app.config["BLOCKED_SUFFIXES"])
            limits = app_policy(database, app.config["SHOPSLEUTH_SETTINGS_KEY"])
            context = community.prepare(app.config["SECRET_KEY"], session["owner"], url, body)
            region=body.get("region",DEFAULT_REGION)
            if not isinstance(region,str) or region not in REGIONS:
                raise ValueError("Choose a listed shopping country.")
            refresh=body.get("refresh",False)
            if type(refresh) is not bool:
                raise ValueError("Choose whether to run a fresh check.")
            key = app.config["SHOPSLEUTH_SETTINGS_KEY"]
            revision, snapshot = worker_settings(database, key, owner=session["owner"])
            from .active_scans import LABELS, eligible
            active_scans=body.get("active_scans",[])
            if not isinstance(active_scans,list) or any(not isinstance(n,str) or n not in LABELS for n in active_scans) or len(active_scans)>2:
                raise ValueError("Choose listed scan providers.")
            if active_scans and (not community.candidate_allowed(url,body) or not eligible(url) or any(n not in snapshot.get("active_scan_limits",{}) for n in active_scans)):
                raise ValueError("Active scanning requires an eligible public HTTPS product link without private details and a configured provider.")
            scope = evidence_scope(key, revision, snapshot, app.config["BLOCKED_SUFFIXES"], session["owner"])
            job_id = enqueue(database, session["owner"], url, max_active_jobs=limits["max_active_jobs"],
                             jobs_per_hour=limits["jobs_per_hour"], context=context,
                             community_candidate=community.candidate_allowed(url, body), evidence_scope=scope,
                             share_candidate=community.candidate_allowed(url, body) and not context and not active_scans, refresh=refresh,region=region,active_scans=active_scans)
        except UnsafeURL as error:
            return jsonify(error=str(error)), 400
        except QueueFull:
            return jsonify(error="Investigation limit reached. Try again later."), 429
        except ValueError as error:
            return jsonify(error=str(error)), 400
        return jsonify(id=job_id), 202

    @app.get("/api/jobs/<job_id>")
    def job(job_id):
        result = get_job(database, session["owner"], job_id)
        if result is None:
            abort(404)
        with connection(database) as db:
            context = db.execute(
                "SELECT job_context.payload FROM job_context JOIN jobs ON jobs.id=job_context.job_id "
                "WHERE jobs.owner=? AND jobs.id=?", (session["owner"], job_id)
            ).fetchone()
        if context:
            data = community.decode(app.config["SECRET_KEY"], context["payload"])
            if data:
                result["context"] = {"source": community.SOURCES.get(data["source"], ""), "notes": data["notes"]}
        return jsonify(result)

    @app.get("/history")
    def history_page():
        return render_template("history.html", csrf=session["csrf"])

    @app.get("/api/history")
    def history():
        page = request.args.get("page", "1")
        if not page.isascii() or not page.isdigit() or len(page) > 3 or not 1 <= int(page) <= 100:
            return jsonify(error="Choose a valid page."), 400
        return jsonify(shares.history(database, session["owner"], app.config["SECRET_KEY"], int(page)))

    @app.post("/api/history/<job_id>/share")
    def create_share(job_id):
        if request.get_json(silent=True) != {"confirmed": True} or request.headers.get("X-Confirm-Destructive") != "yes":
            return jsonify(error="Confirm this public share before continuing."), 400
        try:
            result = shares.create(database, session["owner"], app.config["SECRET_KEY"], job_id)
        except ValueError as error:
            return jsonify(error=str(error)), 400
        if result is None:
            abort(404)
        return jsonify(result), 201

    @app.post("/api/shares/<identifier>/revoke")
    def revoke_share(identifier):
        if request.get_json(silent=True) != {"confirmed": True} or request.headers.get("X-Confirm-Destructive") != "yes":
            return jsonify(error="Confirm revoking access."), 400
        if not shares.revoke(database, session["owner"], identifier):
            abort(404)
        return "", 204

    @app.get("/shared")
    def shared_page():
        response = app.make_response(render_template("shared.html"))
        response.headers["X-Robots-Tag"] = "noindex, nofollow, noarchive"
        return response

    @app.post("/api/shared/report")
    def shared_report():
        # Anonymous, read-only lookup; bearer capability stays out of URLs.
        body = request.get_json(silent=True)
        result = shares.resolve(database, app.config["SECRET_KEY"], body.get("token")) if isinstance(body, dict) and set(body) == {"token"} else None
        response = jsonify(result) if result else jsonify(error="This link is unavailable. Ask the owner for the current link.")
        response.status_code = 200 if result else 404
        response.headers["X-Robots-Tag"] = "noindex, nofollow, noarchive"
        return response

    @app.route("/api/profile/statistics", methods=["GET", "POST"])
    def profile_statistics():
        if request.method == "POST":
            body = request.get_json(silent=True)
            if not isinstance(body, dict) or set(body) != {"enabled"} or type(body["enabled"]) is not bool:
                return jsonify(error="Choose whether to include anonymous statistics."), 400
            community.set_sharing(database, session["owner"], body["enabled"])
        return jsonify(enabled=community.sharing_enabled(database, session["owner"]))

    return app
