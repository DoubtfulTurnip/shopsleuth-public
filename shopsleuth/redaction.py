"""Remove known active provider credentials from evidence and reports."""
import os

from .settings import KEYS


def redact_credentials(report, settings):
    """Do not retain provider credentials even if upstream returns them."""
    settings = os.environ if settings is None else settings
    values = {settings.get(env) for env in KEYS.values()}
    tools = settings.get("fetch_tools", {})
    if isinstance(tools, dict):
        values.update(cfg.get("secret") for cfg in tools.values())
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

