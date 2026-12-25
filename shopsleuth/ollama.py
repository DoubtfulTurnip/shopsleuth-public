"""Optional private Ollama synthesis, with no web-configurable network target."""
import json
import os
import re
import time

import requests

from .private_endpoints import effective

ENDPOINT_ENV = "SHOPSLEUTH_OLLAMA_URL"
MODEL_ENV = "SHOPSLEUTH_OLLAMA_MODEL"
MAX_BODY = 64 * 1024


def endpoint(selected=None):
    return effective("ollama", selected)


def valid_model(value):
    return (isinstance(value, str) and 1 <= len(value) <= 128
            and re.fullmatch(r"[\w.-]+(?:/[\w.-]+)?(?::[\w.-]+)?", value, re.ASCII) is not None
            and not value.lower().endswith(("-cloud", ":cloud")))


def model_field(config):
    if "model" in config:
        return config["model"], "admin"
    value = os.getenv(MODEL_ENV, "")
    return (value, "env") if valid_model(value) else ("", "unset")


def chat(config, messages, *, deadline):
    """Call a deployment-pinned local Ollama instance; never load or pull a model."""
    url = endpoint(config.get("endpoint"))
    model = config.get("model")
    if not url or config.get("endpoint") != url or not valid_model(model):
        return None
    read_timeout = min(max(deadline, 1), 20)
    expires = time.monotonic() + read_timeout + 2
    with requests.Session() as session:
        session.trust_env = False
        with session.post(
            url + "/api/chat",
            json={"model": model, "messages": messages, "format": "json", "stream": False,
                  "options": {"num_predict": 160, "num_ctx": 4096}},
            headers={"Accept": "application/json", "Accept-Encoding": "identity"},
            timeout=(2, read_timeout),
            stream=True,
            allow_redirects=False,
        ) as response:
            ctype = response.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
            encoding = response.headers.get("Content-Encoding", "identity").strip().lower()
            if response.status_code != 200 or ctype != "application/json" or encoding != "identity":
                raise ValueError("The local model did not return an explanation.")
            body = bytearray()
            for part in response.iter_content(chunk_size=4096):
                if time.monotonic() > expires or len(body) + len(part) > MAX_BODY:
                    raise ValueError("The local model response exceeded its limits.")
                body.extend(part)
    document = json.loads(body)
    content = document.get("message", {}).get("content") if isinstance(document, dict) else None
    return content if isinstance(content, str) else None
