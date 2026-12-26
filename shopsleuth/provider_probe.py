"""Explicit administrator-only health checks. No inference or user evidence."""
from . import domain_context, searx, settings
from .db import connection
from .sources import provider_json

PROVIDERS = ("searxng", "brave", "web_risk", "urlscan", "phishtank", "urlhaus", "checkphish", "urlscan_private", "dns_context", "rdap_context", "openrouter", "openai", "groq", "ollama")
QUOTA = ("brave", "web_risk", "urlscan", "phishtank", "urlhaus", "checkphish", "urlscan_private")
FIXTURE_DOMAIN = "example.com"
FIXTURE_URL = "https://example.com/"
FIXTURE_QUERY = "IANA example domains"
METADATA = {"openai": "https://api.openai.com/v1/models", "groq": "https://api.groq.com/openai/v1/models"}


class ProbeConfiguration(ValueError):
    """Only fixed operator-facing messages may be propagated."""


def _model_message(data, model, label):
    entries = data.get("data")
    if not isinstance(entries, list):
        raise ValueError("Unexpected response")
    if model:
        found = any(isinstance(row, dict) and row.get("id") == model for row in entries[:1000])
        message = (f"{label} is connected. Your selected model is listed." if found else
                   f"{label} is connected, but your selected model was not found. Choose another model.")
    else:
        message = f"{label} is connected. Choose a model before using it."
    return message + " No AI analysis was run."


def probe(path, storage_key, name):
    if name not in PROVIDERS:
        raise ProbeConfiguration("Choose a supported provider.")
    with connection(path) as db:
        _, values = settings.load(db, settings.cipher(storage_key))
        config = values.get(name, {})
    if name in ("searxng", "ollama"):
        endpoint = settings.endpoint_field(name, config)[0]
        if not endpoint:
            raise ProbeConfiguration("Enter and save an approved service URL before testing.")
        if name == "searxng":
            data = provider_json(searx.endpoint({searx.ENDPOINT: endpoint}),
                                 params={"q": FIXTURE_QUERY, "format": "json", "language": "en-NZ"}, deadline=15)
            if not isinstance(data.get("results"), list):
                raise ValueError("Unexpected response")
            return "SearXNG is connected. A test search worked."
        data = provider_json(endpoint + "/v1/models", deadline=5)
        return _model_message(data, settings.ollama_model(config)[0], "Ollama")
    if name == "dns_context":
        if not domain_context.dns(FIXTURE_DOMAIN):
            raise ValueError("No usable records")
        return "Public DNS is connected. A test domain lookup worked."
    if name == "rdap_context":
        if not domain_context.rdap(FIXTURE_DOMAIN):
            raise ValueError("No usable records")
        return "Domain registration lookup is connected. A test lookup worked."
    key = settings.secret_for(name, config)
    if not key:
        raise ProbeConfiguration("Save a shared API key before testing. Personal keys are not used.")
    if name == "brave":
        data = provider_json("https://api.search.brave.com/res/v1/web/search",
                             params={"q": FIXTURE_QUERY, "count": 1, "country": "NZ"},
                             headers={"X-Subscription-Token": key}, deadline=5)
        if data.get("type") != "search" or not isinstance(data.get("web", {}).get("results"), list):
            raise ValueError("Unexpected response")
        return "Brave is connected. A test search worked. This may count toward your provider allowance."
    if name == "web_risk":
        data = provider_json("https://webrisk.googleapis.com/v1/uris:search",
                             params={"uri": FIXTURE_URL, "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING"]},
                             headers={"x-goog-api-key": key}, deadline=5)
        if data and not isinstance(data.get("threat"), dict):
            raise ValueError("Unexpected response")
        return "Web Risk is connected. A test safety lookup worked. This may count toward your provider allowance."
    if name == "urlscan":
        from .urlscan import sightings
        sightings(FIXTURE_DOMAIN,key)
        return "urlscan.io is connected. A public history lookup worked. No website was scanned."
    if name == "urlscan_private":
        from .active_scans import private_quota
        private_quota(key)
        return "urlscan.io is connected and your account provides private scans. No website was scanned."
    if name == "checkphish":
        from .active_scans import run_scan
        from .db import reserve_active_scan
        if not reserve_active_scan(path,name,settings.scan_limit(name,config)[0]):
            raise ProbeConfiguration("Scan allowance reached or another scan started recently. Try again later.")
        result=run_scan(name,key,FIXTURE_URL)
        return "CheckPhish accepted an example scan. " + ("A result was returned." if result["signals"] else "Result still pending or inconclusive.")
    if name in settings.SHARED_ONLY:
        from .threat_feeds import probe_connection
        return probe_connection(name,key)
    if name == "openrouter":
        data = provider_json("https://openrouter.ai/api/v1/key", headers={"Authorization": "Bearer " + key}, deadline=5)
        if not isinstance(data.get("data"), dict):
            raise ValueError("Unexpected response")
        return "OpenRouter is connected. The saved API key works. Model access has not been tested. No AI analysis was run."
    data = provider_json(METADATA[name], headers={"Authorization": "Bearer " + key}, deadline=5)
    return _model_message(data, settings.model_field("model", config, name)[0], {"openai": "OpenAI", "groq": "Groq"}[name])
