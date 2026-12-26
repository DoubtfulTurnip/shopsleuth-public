"""Private identity controls and a same-issuer OIDC trial flow."""
import json
import secrets
import sqlite3
import time
from urllib.parse import urlsplit

import requests

from authlib.integrations.flask_client.apps import FlaskOAuth2App
from authlib.integrations.flask_client.integration import FlaskIntegration
from flask import abort, jsonify, redirect, render_template, request, session

from . import identity
from .config import Config
from .settings import InvalidSettings, RevisionConflict, SettingsUnavailable

CLIENT_KWARGS = {"scope": "openid profile", "code_challenge_method": "S256", "timeout": 8}


def auth_client(config, name, credentials, options=None):
    options = options or Config.protocol_defaults(config)
    return FlaskOAuth2App(FlaskIntegration(name), name=name,
                          client_id=credentials["client_id"], client_secret=credentials["client_secret"],
                          client_kwargs=CLIENT_KWARGS | {"scope": " ".join(options["scopes"])},
                          server_metadata_url=config["OIDC_ISSUER"] + ".well-known/openid-configuration")



def account_claim(client, token, issuer):
    """Supplement the verified ID-token claims with the issuer's UserInfo.

    Signed values take precedence; only the same subject and exact HTTPS
    issuer origin may supply additional profile/group attributes.
    """
    claim = dict(token["userinfo"])
    if claim.get("iss") != issuer or not isinstance(claim.get("sub"), str) or not claim["sub"]:
        raise ValueError("Unexpected identity")
    if ("groups" in claim and "picture" in claim) or not token.get("access_token"):
        return claim
    try:
        endpoint = client.load_server_metadata().get("userinfo_endpoint", "")
        target, approved = urlsplit(endpoint), urlsplit(issuer)
        if (target.scheme != "https" or target.hostname != approved.hostname
                or (target.port or 443) != (approved.port or 443) or target.username or target.password
                or target.fragment or target.query):
            return claim
        deadline = time.monotonic() + 4
        with client.get(endpoint, token=token, timeout=(2, 2), allow_redirects=False, stream=True) as response:
            if response.status_code != 200:
                return claim
            raw = bytearray()
            for part in response.iter_content(4096):
                raw += part
                if len(raw) > 65536 or time.monotonic() > deadline:
                    return claim
        info = json.loads(raw)
        if not isinstance(info, dict) or info.get("sub") != claim["sub"] or info.get("iss", issuer) != issuer:
            return claim
        for name in ("groups", "picture", "name", "preferred_username"):
            if name not in claim and name in info:
                claim[name] = info[name]
    except Exception:
        # Missing optional profile data cannot change a signed group claim.
        # With no group claim the caller denies member or administrator access.
        pass
    return claim



def _secure_endpoint(value):
    if not isinstance(value, str) or not value or len(value) > 2048 or any(ord(c) < 32 for c in value):
        raise ValueError("Invalid provider endpoint")
    target = urlsplit(value)
    if target.scheme != "https" or not target.hostname or target.username is not None or target.password is not None or target.fragment:
        raise ValueError("Invalid provider endpoint")
    return target.hostname, target.port or 443


def _public_json(client, url):
    """Read bounded public metadata; never send a client secret or follow redirects."""
    deadline = time.monotonic() + 5
    with client.get(url, headers={"Accept": "application/json"}, timeout=(3, 3),
                    allow_redirects=False, stream=True) as response:
        if response.status_code != 200:
            raise ValueError("Metadata not available")
        raw = bytearray()
        for part in response.iter_content(4096):
            raw += part
            if len(raw) > 131072 or time.monotonic() > deadline:
                raise ValueError("Metadata too large or slow")
    result = json.loads(raw)
    if not isinstance(result, dict):
        raise ValueError("Invalid metadata")
    return result


def discovery_check(config, options):
    """Validate metadata from the deployment-pinned issuer, not an arbitrary URL."""
    issuer = config["OIDC_ISSUER"]
    approved = _secure_endpoint(issuer)
    with requests.Session() as client:
        client.trust_env = False
        metadata = _public_json(client, issuer + ".well-known/openid-configuration")
        if metadata.get("issuer") != issuer:
            raise ValueError("Issuer mismatch")
        for name in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
            _secure_endpoint(metadata.get(name))
        userinfo = metadata.get("userinfo_endpoint")
        if userinfo is not None:
            _secure_endpoint(userinfo)
        for field, required in (("response_types_supported", "code"), ("code_challenge_methods_supported", "S256")):
            advertised = metadata.get(field)
            if advertised is not None and (not isinstance(advertised, list) or required not in advertised):
                raise ValueError("Required sign-in method is not advertised")
        keys_checked = _secure_endpoint(metadata["jwks_uri"]) == approved
        if keys_checked:
            keys = _public_json(client, metadata["jwks_uri"]).get("keys")
            if not isinstance(keys, list) or not keys or not all(isinstance(k, dict) and isinstance(k.get("kty"), str) for k in keys):
                raise ValueError("Signing keys not available")
    message = "Provider discovery is connected. "
    message += "Public signing keys were found. " if keys_checked else "Signing keys will be checked during sign-in. "
    scopes = metadata.get("scopes_supported")
    if isinstance(scopes, list) and any(scope not in scopes for scope in options["scopes"]):
        message += "Some requested scopes were not advertised by the provider. "
    if metadata.get("code_challenge_methods_supported") is None:
        message += "PKCE support will be checked during sign-in. "
    return message + "Sign-in has not been tested."


def trial_configuration(config, current, kind):
    """Resolve a staged credential or protocol proof without accepting caller endpoints."""
    if kind == "protocol":
        draft = identity.protocol_draft(config, current)
        if not draft:
            raise InvalidSettings("Save the current protocol draft first.")
        return draft, identity.credentials(config, current), draft["options"], draft["context"]
    draft = current.get("candidate")
    if not draft:
        raise InvalidSettings("Save an OIDC client draft first.")
    return draft, draft, identity.protocol_values(config, current), None


def verify_callback(app, path, has_admin_access):
    trial = session.pop("oidc_trial", None)
    if trial is not None:
        session.needs_save = True
    if trial is None or not has_admin_access():
        return redirect("/admin/identity?trial=failed")
    try:
        if not secrets.compare_digest(trial["state"], request.args.get("state", "")) or trial["expires"] < time.time():
            raise ValueError("Unexpected proof callback")
        kind = trial.get("kind", "client")
        current = identity.available(path, app.config)
        draft, credentials, options, context = trial_configuration(app.config, current, kind)
        if draft["id"] != trial["draft"] or options != trial.get("options") or context != trial.get("context"):
            raise RevisionConflict
        client = auth_client(app.config, "oidc_trial", credentials, options)
        token = client.authorize_access_token()
        issuer = app.config["OIDC_ISSUER"]
        claim = account_claim(client, token, issuer)
        groups = claim.get("groups")
        if (claim.get("iss") != issuer
                or json.dumps([issuer, claim.get("sub")]) != session["owner"]
                or not isinstance(groups, list)
                or not any(g in groups for g in Config.member_groups(app.config))
                or not any(g in groups for g in app.config["OIDC_ADMIN_GROUPS"])):
            raise ValueError("Unexpected administrator proof identity")
        if kind == "protocol":
            identity.prove_protocol(path, app.config, draft["id"], session["owner"], context)
        else:
            identity.prove(path, app.config, draft["id"], session["owner"], options)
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
            return jsonify(err.response()), 400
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

    @app.post("/api/admin/identity/discovery")
    def identity_discovery():
        if not has_admin_access():
            abort(403)
        if request.get_json(silent=True) != {}:
            return jsonify(error="Use the configured issuer URL."), 400
        try:
            state = identity.available(path, app.config)
            message = discovery_check(app.config, identity.protocol_values(app.config, state))
            return jsonify(message=message)
        except (ValueError, TypeError, OSError, requests.RequestException, sqlite3.Error):
            return jsonify(error="Could not verify provider discovery. Check the trusted issuer URL, network access and provider configuration."), 502

    @app.post("/api/admin/identity/test")
    def test_identity_settings():
        if not has_admin_access():
            abort(403)
        document = request.get_json(silent=True)
        if document not in ({}, {"kind": "protocol"}):
            return jsonify(error="Choose a supported OIDC draft."), 400
        kind = document.get("kind", "client")
        if kind == "client" and (lock := identity.editability(app.config)[0]):
            return jsonify(error=lock), 400
        try:
            current = identity.available(path, app.config)
            draft, credentials, options, context = trial_configuration(app.config, current, kind)
            state = secrets.token_urlsafe(32)
            session["oidc_trial"] = {"draft": draft["id"], "kind": kind, "options": options, "context": context,
                                     "state": state, "expires": int(time.time()) + 600}
            session.needs_save = True
            response = auth_client(app.config, "oidc_trial", credentials, options).authorize_redirect(
                app.config["APP_URL"] + "/oauth/callback", state=state, prompt="login")
            return jsonify(url=response.headers["Location"])
        except InvalidSettings as error:
            return jsonify(error.response()), 400
        except Exception:
            session.pop("oidc_trial", None)
            app.logger.warning("OIDC draft verification unavailable")
            return jsonify(error="The trusted provider could not start the test."), 503
