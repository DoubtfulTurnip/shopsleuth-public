"""Admin identity migration state and a minimal directory of successful app sign-ins."""
import hmac
import json
import re
import secrets
import time
import unicodedata

from cryptography.fernet import InvalidToken

from .config import Config
from .db import connection
from .settings import InvalidSettings, RevisionConflict, SettingsUnavailable, app_policy, cipher


def label_for(identity):
    for key in ("preferred_username", "name"):
        text = identity.get(key)
        if isinstance(text, str):
            value = text.strip()
            if value and "@" not in value and not any(unicodedata.category(c).startswith("C") for c in value):
                return value[:80]
    return "App user"


def observe(path, owner, identity, admin, app_secret, *, allowed=True, approved_groups=None):
    key = hmac.digest(app_secret.encode(), owner.encode(), "sha256").hex()
    with connection(path) as db:
        db.execute("INSERT INTO identity_directory VALUES (?, ?, ?, ?, ?) ON CONFLICT(owner) "
                   "DO UPDATE SET label=excluded.label, role=excluded.role, last_seen=excluded.last_seen",
                   (key, secrets.token_hex(4), label_for(identity), "admin" if admin else "member" if allowed else "revoked", int(time.time())))
        if approved_groups is not None:
            claims = identity.get("groups", [])
            groups = sorted(set(approved_groups).intersection(group for group in claims if isinstance(group, str))) if isinstance(claims, list) else []
            db.execute("INSERT INTO identity_directory_groups VALUES (?, ?) ON CONFLICT(owner) "
                       "DO UPDATE SET groups=excluded.groups", (key, json.dumps(groups)))


def directory(path, page=1):
    with connection(path) as db:
        rows = db.execute("SELECT reference, label, role, last_seen, groups FROM identity_directory "
                          "LEFT JOIN identity_directory_groups USING (owner) ORDER BY last_seen DESC, reference DESC LIMIT 51 OFFSET ?", ((page - 1)*50,)).fetchall()
    return {"users": [dict(row) | {"groups": json.loads(row["groups"]) if row["groups"] else None} for row in rows[:50]],
            "page": page, "has_more": len(rows) > 50}


def load(db, box):
    row = db.execute("SELECT revision, payload FROM identity_config WHERE id=1").fetchone()
    if not row:
        return 0, {}
    try:
        state = json.loads(box.decrypt(row["payload"]))
        if not isinstance(state, dict):
            raise ValueError()
        return row["revision"], state
    except (InvalidToken, ValueError, TypeError):
        raise SettingsUnavailable from None


def read(path, key):
    with connection(path) as db:
        return load(db, cipher(key))


def save(db, box, revision, state):
    db.execute("INSERT INTO identity_config VALUES (1, ?, ?) ON CONFLICT(id) "
               "DO UPDATE SET revision=excluded.revision, payload=excluded.payload",
               (revision, box.encrypt(json.dumps(state, separators=(",", ":")).encode())))


def scope(config):
    return {"issuer": config["OIDC_ISSUER"], "client_id": Config.deployment_client(config)["client_id"],
            "base_url": config["APP_URL"], "allow": list(Config.member_groups(config)),
            "admins": list(config["OIDC_ADMIN_GROUPS"]),
            "env_client": Config.env_client(config), "env_groups": Config.env_member_groups(config)}


def editability(config):
    if config["OIDC_USE_DEPLOYMENT_ONLY"]:
        why = "Managed by OIDC_USE_DEPLOYMENT_ONLY."
        return why, why
    client = ("Managed by OIDC_CLIENT_ID and OIDC_CLIENT_SECRET. To manage here, remove both, enable OIDC_ALLOW_WEB_CLIENT and keep valid deployment recovery credentials." if Config.env_client(config)
              else None if config["OIDC_ALLOW_WEB_CLIENT"] else "Locked unless OIDC_ALLOW_WEB_CLIENT is enabled.")
    groups = "Managed by OIDC_ALLOWED_GROUPS. Remove it to edit within OIDC_ALLOWED_MEMBER_GROUPS." if Config.env_member_groups(config) else None
    return client, groups


def applicable(state, config):
    if state.get("scope") != scope(config):
        return {}
    client_lock, group_lock = editability(config)
    result = dict(state)
    if client_lock:
        result.pop("active", None)
        result.pop("candidate", None)
    if group_lock:
        result.pop("groups", None)
    return result


def available(path, config):
    if config["OIDC_USE_DEPLOYMENT_ONLY"]:
        return {}
    try:
        _, state = read(path, config["SHOPSLEUTH_SETTINGS_KEY"])
    except SettingsUnavailable:
        return {}
    # Any change to the underlying trust policy requires re-staging.
    return applicable(state, config)


PROTOCOL_ENV = {"scopes": "OIDC_SCOPE", "prompt": "OIDC_PROMPT"}


def protocol_locks(config):
    return {key: ("OIDC_USE_DEPLOYMENT_ONLY" if config["OIDC_USE_DEPLOYMENT_ONLY"]
                  else env if config[env] is not None else None) for key, env in PROTOCOL_ENV.items()}


def protocol_values(config, state):
    defaults = Config.protocol_defaults(config)
    locks = protocol_locks(config)
    active = state.get("protocol_active", {})
    return {key: defaults[key] if locks[key] else active.get(key, defaults[key]) for key in PROTOCOL_ENV}


def credentials(config, state):
    return state.get("active") or Config.deployment_client(config)


def protocol_context(config, state):
    client = credentials(config, state)
    # Bind a protocol proof to the exact current client, but never store its secret in the draft.
    fingerprint = hmac.digest(config["SECRET_KEY"].encode(), client["client_secret"].encode(), "sha256").hex()
    return {"client_id": client["client_id"], "client": client.get("id", "deployment"),
            "fingerprint": fingerprint, "values": protocol_values(config, state), "locks": protocol_locks(config)}


def protocol_draft(config, state):
    draft = state.get("protocol_candidate")
    if draft and draft.get("context") == protocol_context(config, state):
        return draft
    return None


def proof_valid(proof, owner):
    now = int(time.time())
    return proof.get("owner") == owner and now - 600 <= proof.get("at", 0) <= now


def protocol_update(state, config, action, document, owner):
    effective_state = applicable(state, config)
    locks = protocol_locks(config)
    if action != "protocol_stage" and all(locks.values()):
        raise InvalidSettings("OIDC protocol fields are deployment-managed.")
    if action == "protocol_stage":
        changes = document["changes"]
        if not isinstance(changes, dict) or not changes or not set(changes).issubset(PROTOCOL_ENV):
            raise InvalidSettings("Choose a supported OIDC protocol option.")
        clean = {}
        for field, value in changes.items():
            if lock := locks[field]:
                raise InvalidSettings("Managed by " + lock + ". Remove it from deployment before editing.")
            if field == "scopes":
                try:
                    clean[field] = Config.normalise_scopes(value)
                except ValueError as error:
                    raise InvalidSettings(str(error)) from None
            elif value not in Config.PROMPTS:
                raise InvalidSettings("Choose provider default or require sign-in.", field="oidc-prompt")
            else:
                clean[field] = value
        state["protocol_candidate"] = {"id": secrets.token_hex(12), "changes": clean,
                    "options": protocol_values(config, effective_state) | clean,
                    "context": protocol_context(config, effective_state)}
    elif action == "protocol_discard":
        state.pop("protocol_candidate", None)
    else:
        draft = protocol_draft(config, effective_state)
        if not draft or not proof_valid(draft.get("proof", {}), owner):
            raise InvalidSettings("Verify the current protocol draft with your administrator account before activation.")
        if any(locks[field] for field in draft["changes"]):
            raise InvalidSettings("A deployment variable now owns a draft field. Stage again.")
        state["protocol_active"] = state.get("protocol_active", {}) | draft["changes"]
        state.pop("protocol_candidate", None)
        # A credential proof verifies the current scope set; require another proof after changing it.
        if state.get("candidate"):
            state["candidate"].pop("proof", None)


def update(path, config, document, owner):
    if config["OIDC_USE_DEPLOYMENT_ONLY"]:
        raise InvalidSettings("Deployment-only recovery is enabled.")
    if not isinstance(document, dict) or type(document.get("revision")) is not int:
        raise InvalidSettings("A valid revision is required.")
    action = document.get("action")
    expected = {
        "stage": {"client_id", "client_secret"},
        "activate": set(),
        "discard": set(),
        "groups": {"groups"},
        "protocol_stage": {"changes"},
        "protocol_activate": set(),
        "protocol_discard": set(),
    }
    if not isinstance(action,str) or action not in expected or set(document) != ({"revision", "action"} | expected[action]):
        raise InvalidSettings("Unknown or deployment-only identity setting.")
    client_lock, group_lock = editability(config)
    lock = None if action.startswith("protocol_") else group_lock if action == "groups" else client_lock
    if lock:
        raise InvalidSettings(lock)
    box = cipher(config["SHOPSLEUTH_SETTINGS_KEY"])
    with connection(path) as db:
        db.execute("BEGIN IMMEDIATE")
        revision, state = load(db, box)
        if document["revision"] != revision:
            raise RevisionConflict
        bounds = scope(config)
        if state.get("scope") != bounds:
            state = {"scope": bounds}
        if action.startswith("protocol_"):
            protocol_update(state, config, action, document, owner)
        elif action == "stage":
            client, secret = document["client_id"], document["client_secret"]
            if not isinstance(client, str) or not re.fullmatch(r"[A-Za-z0-9._~-]{1,128}", client):
                raise InvalidSettings("Enter a valid OIDC client ID.", field="oidc-client-id")
            if not isinstance(secret, str) or not re.fullmatch(r"[!-~]{8,512}", secret):
                raise InvalidSettings("Enter the replacement OIDC client secret.", field="oidc-secret")
            state["candidate"] = {"id": secrets.token_hex(12), "client_id": client, "client_secret": secret}
        elif action == "discard":
            state.pop("candidate", None)
        elif action == "activate":
            draft = state.get("candidate")
            proof = (draft or {}).get("proof", {})
            if not proof_valid(proof, owner) or proof.get("protocol") != protocol_values(config, applicable(state, config)):
                raise InvalidSettings("Verify the draft with your administrator account before activation.")
            state["active"] = {k: draft[k] for k in ("id", "client_id", "client_secret")}
            state.pop("candidate", None)
        else:
            groups = document["groups"]
            if groups is None:
                state.pop("groups", None)
            elif (not isinstance(groups, list) or not groups
                  or any(not isinstance(g, str) or g not in bounds["allow"] for g in groups)):
                raise InvalidSettings("Select from the deployment-approved user groups.")
            else:
                state["groups"] = list(dict.fromkeys(groups))
        save(db, box, revision + 1, state)


def prove(path, config, draft_id, owner, options):
    box = cipher(config["SHOPSLEUTH_SETTINGS_KEY"])
    with connection(path) as db:
        db.execute("BEGIN IMMEDIATE")
        revision, state = load(db, box)
        draft = state.get("candidate", {})
        if editability(config)[0] or state.get("scope") != scope(config) or draft.get("id") != draft_id:
            raise RevisionConflict
        if options != protocol_values(config, applicable(state, config)):
            raise RevisionConflict
        draft["proof"] = {"owner": owner, "at": int(time.time()), "protocol": options}
        save(db, box, revision + 1, state)


def prove_protocol(path, config, draft_id, owner, context):
    box = cipher(config["SHOPSLEUTH_SETTINGS_KEY"])
    with connection(path) as db:
        db.execute("BEGIN IMMEDIATE")
        revision, state = load(db, box)
        draft = protocol_draft(config, applicable(state, config))
        if not draft or draft["id"] != draft_id or draft["context"] != context:
            raise RevisionConflict
        draft["proof"] = {"owner": owner, "at": int(time.time())}
        save(db, box, revision + 1, state)


def view(path, config, owner):
    client_lock, group_lock = editability(config)
    try:
        revision, state = read(path, config["SHOPSLEUTH_SETTINGS_KEY"])
    except SettingsUnavailable:
        revision, state = None, {}
        client_lock = client_lock or "Encrypted identity settings are unavailable."
        group_lock = group_lock or "Encrypted identity settings are unavailable."
    bounds = scope(config)
    state = applicable(state, config)
    candidate = state.get("candidate")
    active = state.get("active")
    values = protocol_values(config, state)
    proof = (candidate or {}).get("proof", {})
    ready = proof_valid(proof, owner) and proof.get("protocol") == values
    locks = protocol_locks(config)
    protocol = {key: {"value": values[key], "env": env,
                      "source": "env" if config[env] is not None else "WebUI" if not locks[key] and key in state.get("protocol_active", {}) else "default",
                      "lock": ("Managed by " + locks[key] + "." if locks[key] else None) or ("Encrypted identity settings unavailable." if revision is None else None)}
                for key, env in PROTOCOL_ENV.items()}
    protocol_candidate = protocol_draft(config, state)
    recovery = bool(config["OIDC_RECOVERY_CLIENT_ID"] and config["OIDC_RECOVERY_CLIENT_SECRET"])
    return {"revision": revision, "editable": not client_lock or not group_lock,
            "login_label": app_policy(path, config["SHOPSLEUTH_SETTINGS_KEY"])["login_button_text"],
            "client_lock": client_lock, "group_lock": group_lock,
            "issuer": bounds["issuer"], "callback": bounds["base_url"] + "/oauth/callback",
            "current_id": active["client_id"] if active else bounds["client_id"],
            "source": "admin" if active else "env" if Config.env_client(config) else "recovery",
            "recovery_id": config["OIDC_RECOVERY_CLIENT_ID"] if recovery else None,
            "candidate_id": candidate["client_id"] if candidate else None,
            "proof_ready": ready, "allowed_groups": bounds["allow"],
            "protocol": protocol, "protocol_draft": protocol_candidate["options"] if protocol_candidate else None,
            "protocol_proof_ready": bool(protocol_candidate and proof_valid(protocol_candidate.get("proof", {}), owner)),
            "discovery_url": bounds["issuer"] + ".well-known/openid-configuration",
            "deployment_only": config["OIDC_USE_DEPLOYMENT_ONLY"], "web_client_allowed": config["OIDC_ALLOW_WEB_CLIENT"],
            "member_groups": state.get("groups", bounds["allow"]), "admin_groups": bounds["admins"]}
