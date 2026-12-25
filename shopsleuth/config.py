"""Runtime configuration. Secrets are supplied only at deployment."""
import os
from urllib.parse import urlsplit


def env_groups(name):
    value = os.getenv(name)
    return None if value is None else tuple(group.strip() for group in value.split(",") if group.strip())


class Config:
    SECRET_KEY = os.getenv("SHOPSLEUTH_SESSION_SECRET")
    OIDC_ISSUER = os.getenv("OIDC_ISSUER", "").rstrip("/") + "/"
    OIDC_SCOPE = os.getenv("OIDC_SCOPE")
    OIDC_PROMPT = os.getenv("OIDC_PROMPT")
    OIDC_CLIENT_ID = os.getenv("OIDC_CLIENT_ID")
    OIDC_CLIENT_SECRET = os.getenv("OIDC_CLIENT_SECRET")
    OIDC_RECOVERY_CLIENT_ID = os.getenv("OIDC_RECOVERY_CLIENT_ID")
    OIDC_RECOVERY_CLIENT_SECRET = os.getenv("OIDC_RECOVERY_CLIENT_SECRET")
    OIDC_ALLOW_WEB_CLIENT = os.getenv("OIDC_ALLOW_WEB_CLIENT", "0").lower() in {"1", "true", "yes"}
    OIDC_USE_DEPLOYMENT_ONLY = os.getenv("OIDC_USE_DEPLOYMENT_ONLY", "0").lower() in {"1", "true", "yes"}
    APP_URL = os.getenv("APP_URL", "").rstrip("/")
    DATABASE = os.getenv("SHOPSLEUTH_DATABASE", "/data/shopsleuth.db")
    ALLOWED_GROUPS = env_groups("OIDC_ALLOWED_GROUPS")
    OIDC_ALLOWED_MEMBER_GROUPS = env_groups("OIDC_ALLOWED_MEMBER_GROUPS") or ()
    OIDC_ADMIN_GROUPS = tuple(
        value.strip() for value in os.getenv("OIDC_ADMIN_GROUPS", "").split(",") if value.strip()
    )
    SHOPSLEUTH_SETTINGS_KEY = os.getenv("SHOPSLEUTH_SETTINGS_KEY", "")
    BLOCKED_SUFFIXES = tuple(
        value.strip().lower().strip(".")
        for value in os.getenv("BLOCKED_SUFFIXES", "localhost,local,internal.example").split(",") if value.strip()
    )
    SESSION_COOKIE_NAME = "__Host-shopsleuth"
    SESSION_COOKIE_SECURE = True
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    MAX_CONTENT_LENGTH = 8192

    @staticmethod
    def env_client(config):
        return config["OIDC_CLIENT_ID"] is not None or config["OIDC_CLIENT_SECRET"] is not None

    @staticmethod
    def env_member_groups(config):
        return config["ALLOWED_GROUPS"] is not None

    @staticmethod
    def member_groups(config):
        if Config.env_member_groups(config):
            return config["ALLOWED_GROUPS"]
        return config["OIDC_ALLOWED_MEMBER_GROUPS"]

    @staticmethod
    def deployment_client(config):
        if Config.env_client(config):
            client_id, secret = config["OIDC_CLIENT_ID"], config["OIDC_CLIENT_SECRET"]
            if not client_id or not secret or not client_id.strip() or not secret.strip():
                raise RuntimeError("Set both OIDC_CLIENT_ID and OIDC_CLIENT_SECRET, or leave both unset.")
            return {"client_id": client_id, "client_secret": secret}
        if not (config["OIDC_ALLOW_WEB_CLIENT"] or config["OIDC_USE_DEPLOYMENT_ONLY"]):
            raise RuntimeError("OIDC client credentials are required.")
        client_id, secret = config["OIDC_RECOVERY_CLIENT_ID"], config["OIDC_RECOVERY_CLIENT_SECRET"]
        if not client_id or not secret or not client_id.strip() or not secret.strip():
            raise RuntimeError("Both OIDC_RECOVERY_CLIENT_ID and OIDC_RECOVERY_CLIENT_SECRET are required.")
        return {"client_id": client_id, "client_secret": secret}

    SCOPES = ("openid", "profile", "email", "groups")
    REQUIRED_SCOPES = ("openid", "profile")
    PROMPTS = ("", "login")

    @staticmethod
    def normalise_scopes(scopes):
        if (not isinstance(scopes, list) or any(not isinstance(item, str) for item in scopes)
                or not set(Config.REQUIRED_SCOPES).issubset(scopes) or not set(scopes).issubset(Config.SCOPES)):
            raise ValueError("Keep openid and profile; optional scopes are email and groups.")
        return [scope for scope in Config.SCOPES if scope in scopes]

    @staticmethod
    def protocol_defaults(config):
        scope = config["OIDC_SCOPE"]
        prompt = config["OIDC_PROMPT"]
        try:
            scopes = Config.normalise_scopes(scope.split() if isinstance(scope, str) else list(Config.REQUIRED_SCOPES) if scope is None else scope)
        except ValueError as error:
            raise RuntimeError("OIDC_SCOPE is invalid. " + str(error)) from None
        if prompt is not None and prompt not in Config.PROMPTS:
            raise RuntimeError("OIDC_PROMPT must be empty (provider default) or login.")
        return {"scopes": scopes, "prompt": prompt or ""}

    @staticmethod
    def require_auth(config):
        Config.protocol_defaults(config)
        if set(Config.member_groups(config)) & set(config["OIDC_ADMIN_GROUPS"]):
            raise RuntimeError("OIDC administration requires a separate, restricted group.")
        if config["SHOPSLEUTH_SETTINGS_KEY"] and config["SHOPSLEUTH_SETTINGS_KEY"] == config["SECRET_KEY"]:
            raise RuntimeError("The settings encryption key must be separate from the session secret.")
        for name in ("APP_URL", "OIDC_ISSUER"):
            url = urlsplit(config[name])
            if url.scheme != "https" or not url.hostname or url.username or url.query or url.fragment:
                raise RuntimeError(f"{name} must be a configured HTTPS URL")
        Config.deployment_client(config)
        if len(config["SECRET_KEY"] or "") < 32 or not Config.member_groups(config):
            raise RuntimeError("A strong session secret and explicit OIDC access groups are required")
