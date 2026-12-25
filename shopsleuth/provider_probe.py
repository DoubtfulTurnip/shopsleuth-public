"""Explicit administrator-only health checks. No inference or user evidence."""
from . import domain_context, searx, settings
from .db import connection
from .sources import provider_json

PROVIDERS = ("searxng", "brave", "web_risk", "dns_context", "rdap_context", "openrouter", "openai", "groq", "ollama")
QUOTA = ("brave", "web_risk")
FIXTURE_DOMAIN = "example.com"
FIXTURE_URL = "https://example.com/"
FIXTURE_QUERY = "IANA example domains"
METADATA = {"openai": "https://api.openai.com/v1/models", "groq": "https://api.groq.com/openai/v1/models"}


class ProbeConfiguration(ValueError):
    """Only fixed operator-facing messages may be propagated."""


def _model_message(data, model):
    entries = data.get("data")
    if not isinstance(entries, list):
        raise ValueError("Unexpected response")
    if model:
        found = any(isinstance(row, dict) and row.get("id") == model for row in entries[:1000])
        return ("Connection passed. The saved model is listed. No inference was performed." if found else
                "Connection passed. The saved model was not found in the returned model list. No inference was performed.")
    return "Connection passed. The model list was returned; configure a model before use. No inference was performed."


def probe(path, storage_key, name):
    if name not in PROVIDERS:
        raise ProbeConfiguration("Choose a supported provider.")
    with connection(path) as db:
        _, values = settings.load(db, settings.cipher(storage_key))
        config = values.get(name, {})
    if name in ("searxng", "ollama"):
        endpoint = settings.endpoint_field(name, config)[0]
        if not endpoint:
            raise ProbeConfiguration("Save an approved private service URL before testing.")
        if name == "searxng":
            data = provider_json(searx.endpoint({searx.ENDPOINT: endpoint}),
                                 params={"q": FIXTURE_QUERY, "format": "json", "language": "en-NZ"}, deadline=15)
            if not isinstance(data.get("results"), list):
                raise ValueError("Unexpected response")
            return "Connection passed. SearXNG returned a JSON search response to the fixed example query."
        data = provider_json(endpoint + "/v1/models", deadline=5)
        return _model_message(data, settings.ollama_model(config)[0])
    if name == "dns_context":
        if not domain_context.dns(FIXTURE_DOMAIN):
            raise ValueError("No usable records")
        return "Connection passed. Public DNS returned nameserver metadata for the fixed example domain."
    if name == "rdap_context":
        if not domain_context.rdap(FIXTURE_DOMAIN):
            raise ValueError("No usable records")
        return "Connection passed. The registry returned registration metadata for the fixed example domain."
    key = settings.secret_for(name, config)
    if not key:
        raise ProbeConfiguration("Save the global provider credential before testing. Personal keys are not used.")
    if name == "brave":
        data = provider_json("https://api.search.brave.com/res/v1/web/search",
                             params={"q": FIXTURE_QUERY, "count": 1, "country": "NZ"},
                             headers={"X-Subscription-Token": key}, deadline=5)
        if data.get("type") != "search" or not isinstance(data.get("web", {}).get("results"), list):
            raise ValueError("Unexpected response")
        return "Connection passed. Brave returned a search response. One search attempt may count toward quota."
    if name == "web_risk":
        data = provider_json("https://webrisk.googleapis.com/v1/uris:search",
                             params={"uri": FIXTURE_URL, "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING"]},
                             headers={"x-goog-api-key": key}, deadline=5)
        if data and not isinstance(data.get("threat"), dict):
            raise ValueError("Unexpected response")
        return "Connection passed. Web Risk returned a lookup response. One lookup attempt may count toward quota."
    if name == "openrouter":
        data = provider_json("https://openrouter.ai/api/v1/key", headers={"Authorization": "Bearer " + key}, deadline=5)
        if not isinstance(data.get("data"), dict):
            raise ValueError("Unexpected response")
        return "Connection passed. OpenRouter accepted the saved credential. Model access and inference were not tested."
    data = provider_json(METADATA[name], headers={"Authorization": "Bearer " + key}, deadline=5)
    return _model_message(data, settings.model_field("model", config, name)[0])
