"""Bounded application settings; infrastructure never enters the editable policy."""
import os
import re
import unicodedata

# Field -> (deployment environment variable, default, min, max).
FIELDS = {
    "max_active_jobs": ("SHOPSLEUTH_MAX_ACTIVE_JOBS", 25, 1, 50),
    "jobs_per_hour": ("SHOPSLEUTH_JOBS_PER_HOUR", 10, 1, 30),
    "retailer_read_seconds": ("SHOPSLEUTH_RETAILER_READ_SECONDS", 4, 2, 8),
}
DEFAULTS = {field: spec[1] for field, spec in FIELDS.items()}
LOGIN_FIELD = "login_button_text"
LOGIN_DEFAULT = "Sign in with Authentik"
LOGIN_ENV = "SHOPSLEUTH_LOGIN_BUTTON_TEXT"
EDITABLE_FIELDS = {*FIELDS, LOGIN_FIELD}


def valid_login_label(value):
    return (isinstance(value, str) and 1 <= len(value.strip()) <= 48
            and all(not unicodedata.category(char).startswith("C") for char in value))



def valid(field, value):
    _, _, minimum, maximum = FIELDS[field]
    return type(value) is int and minimum <= value <= maximum


def envelope(field):
    return LOGIN_ENV if field == LOGIN_FIELD else FIELDS[field][0]


def view(saved):
    values = {}
    for field, (env, default, minimum, maximum) in FIELDS.items():
        if env in os.environ:
            raw = os.environ[env]
            parsed = int(raw) if re.fullmatch(r"[0-9]{1,2}", raw) else 0
            ok = minimum <= parsed <= maximum
            values[field] = {"value": parsed if ok else default, "source": "env", "env": env, "invalid": not ok}
        elif valid(field, saved.get(field)):
            values[field] = {"value": saved[field], "source": "admin"}
        else:
            values[field] = {"value": default, "source": "default"}
    value = saved.get(LOGIN_FIELD)
    if LOGIN_ENV in os.environ:
        raw = os.environ[LOGIN_ENV]
        ok = valid_login_label(raw)
        values[LOGIN_FIELD] = {"value": raw.strip() if ok else LOGIN_DEFAULT,
                               "source": "env", "env": LOGIN_ENV, "invalid": not ok}
    elif valid_login_label(value):
        values[LOGIN_FIELD] = {"value": value.strip(), "source": "admin"}
    else:
        values[LOGIN_FIELD] = {"value": LOGIN_DEFAULT, "source": "default"}
    return values


def release():
    version = os.getenv("SHOPSLEUTH_RELEASE", "")
    return version.lower() if re.fullmatch(r"[0-9a-fA-F]{7,40}", version) else None


def semantic_version():
    value = os.getenv("SHOPSLEUTH_VERSION", "")
    return value if re.fullmatch(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})", value) else None
