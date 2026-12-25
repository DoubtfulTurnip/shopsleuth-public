"""Explicit confirmation marker for disruptive API mutations.

This is an intent guard, not an authentication boundary. Session, CSRF,
administrator, revision and deployment-lock checks continue to apply.
"""


def required(endpoint, document):
    if not isinstance(document, dict):
        return False
    if endpoint == "admin_settings":
        changes = document.get("providers")
        if isinstance(changes, dict):
            for name, fields in changes.items():
                if isinstance(fields, dict) and (fields.get("clear_secret") is True
                        or fields.get("enabled") is False
                        or fields.get("endpoint") == ""
                        or (name in ("ollama", "openrouter", "openai", "groq") and fields.get("enabled") is True)):
                    return True
        app = document.get("app")
        return isinstance(app, dict) and any(value is None for value in app.values())
    if endpoint == "notification_settings":
        changes = document.get("changes")
        return isinstance(changes, dict) and (
            changes.get("clear_secret") is True or changes.get("enabled") is False or changes.get("endpoint") == "")
    if endpoint == "notification_test":
        return True
    if endpoint == "profile_settings":
        keys = document.get("keys")
        return isinstance(keys, dict) and any(value is None for value in keys.values())
    if endpoint == "profile_statistics":
        return document.get("enabled") is False
    if endpoint == "admin_identity_settings":
        return document.get("action") in ("discard", "activate", "groups", "protocol_discard", "protocol_activate")
    if endpoint == "feedback_resolve":
        return document.get("status") in ("resolved", "closed")
    return False
