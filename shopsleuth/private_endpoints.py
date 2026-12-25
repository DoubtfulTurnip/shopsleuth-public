"""Exact transport destinations owned by deployment, never by a web requester."""
import ipaddress
import os
import re

PRIVATE_RANGES = tuple(ipaddress.ip_network(network) for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
_TARGET = re.compile(r"http://([0-9.]{7,15})(?::([1-9][0-9]{0,4}))?(/(?:search)?)?", re.ASCII)
_GUARDS = {"searxng": None, "ollama": "SHOPSLEUTH_OLLAMA_LOCAL_ONLY",
           "firecrawl": "SHOPSLEUTH_ISOLATED_RENDERERS", "browserless": "SHOPSLEUTH_ISOLATED_RENDERERS"}


def _guarded(name):
    return name in _GUARDS and (_GUARDS[name] is None or os.getenv(_GUARDS[name]) == "1")


def _key(name):
    return f"SHOPSLEUTH_{name.upper()}_URL"


def normalise(name, raw):
    """Canonicalise a deployment-provided URL, not a selected value."""
    match = _TARGET.fullmatch(raw) if name in _GUARDS and isinstance(raw, str) else None
    if not match:
        return ""
    host, port, path = match.groups()
    if path == "/search" and name != "searxng":
        return ""
    try:
        address = ipaddress.IPv4Address(host)
    except ValueError:
        return ""
    if not any(address in network for network in PRIVATE_RANGES) or (port and int(port) > 65535):
        return ""
    if not port and name == "ollama":
        port = "11434"
    return f"http://{address}" + (f":{port}" if port else "")


def choices(name):
    """Return dropdown options; a present single URL always suppresses choices."""
    if not _guarded(name) or _key(name) in os.environ:
        return ()
    raw = os.getenv(f"SHOPSLEUTH_{name.upper()}_ALLOWED_URLS", "")
    values = (normalise(name, entry.strip()) for entry in raw.split(",")[:64])
    return tuple(dict.fromkeys(origin for origin in values if origin))


def effective(name, selected=None):
    """Resolve a fixed deployment pin or a previously selected exact option."""
    if not _guarded(name):
        return ""
    if _key(name) in os.environ:
        return normalise(name, os.environ[_key(name)])
    return selected if isinstance(selected, str) and selected in choices(name) else ""


def probe_endpoint(name, selected=None):
    """A saved, exact origin approved for credential-free reachability only.

    Probe approval does not grant rendering readiness or worker access.
    Deployment pins, including explicitly blank pins, retain precedence.
    """
    if name not in ("firecrawl", "browserless"):
        return ""
    active = effective(name, selected)
    if active:
        return active
    if _key(name) in os.environ:
        selected = normalise(name, os.environ[_key(name)])
    if not selected or selected != normalise(name, selected):
        return ""
    allowed = os.getenv(f"SHOPSLEUTH_{name.upper()}_PROBE_ALLOWED_URLS", "")
    origins = {normalise(name, value.strip()) for value in allowed.split(",")[:64]}
    return selected if selected in origins else ""
