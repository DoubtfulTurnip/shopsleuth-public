"""Optional fixed internal SearXNG search; never retrieve linked pages."""
import json
import os
import re
import time
from urllib.parse import urlsplit

import requests
from bs4 import BeautifulSoup

from .fetch import normalise
from .regions import REGIONS
from .private_endpoints import effective, normalise as normalise_endpoint

ENABLE = "SHOPSLEUTH_SEARXNG_ENABLED"
ENDPOINT = "SHOPSLEUTH_SEARXNG_URL"
MAX_BYTES = 512 * 1024
PRODUCT_PARENTS = {"product", "products", "item", "items"}
PRIVATE_WORDS = {"account", "address", "auth", "callback", "checkout", "coupon", "credential", "customer",
                 "email", "invite", "key", "login", "order", "password", "private", "reset", "secret",
                 "session", "share", "token", "tracking", "verify"}


def enabled(settings=None):
    values = os.environ if settings is None else settings
    return values.get(ENABLE) == "1"


def endpoint(settings=None):
    selected = settings.get(ENDPOINT) if settings is not None else None
    origin = effective("searxng", selected)
    if not origin or (settings is not None and (
        normalise_endpoint("searxng", selected) != origin if ENDPOINT in os.environ else selected != origin
    )):
        raise ValueError("This SearXNG endpoint is not approved by deployment.")
    parts = urlsplit(origin)
    return f"http://{parts.hostname}:{parts.port or 80}/search"


def search_query(url, region="NZ"):
    parts = urlsplit(url)
    market = " " + REGIONS[region] if region!="WORLD" else ""
    path = parts.path.rstrip("/").split("/")
    slug = ""
    if len(path) >= 3 and path[-2] in PRODUCT_PARENTS:
        slug = path[-1].lower()
    elif len(path) >= 4 and path[-3] == "p" and re.fullmatch(r"[A-Za-z]?[0-9]{4,12}[.]html",path[-1]):
        # Retailer public catalogue route /p/description/item-id.html;
        # the opaque item code and any query/fragment are not sent.
        slug = path[-2].lower()
    if slug:
        if len(slug) <= 140 and re.fullmatch(r"(?:[a-z0-9]{1,26}-){2,11}[a-z0-9]{1,26}", slug):
            words = slug.split("-")
            if (
                len([w for w in words if len(w) >= 3 and w.isalpha()]) >= 3
                and not PRIVATE_WORDS.intersection(words)
                and not any(w.isdigit() and len(w) > 4 for w in words)
            ):
                return " ".join(words) + market
    return f'"{parts.hostname}" reviews retailer' + market


def _lookup(url, query, *, language="en-NZ"):
    deadline = time.monotonic() + 17
    with requests.Session() as session:
        session.trust_env = False
        with session.get(
            url,
            params={"q": query, "format": "json", "language": language},
            headers={"Accept": "application/json", "Accept-Encoding": "identity"},
            timeout=(2, 15),
            stream=True,
            allow_redirects=False,
        ) as response:
            if response.status_code != 200:
                raise ValueError("The SearXNG search did not return results.")
            content_type = (response.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
            encoding = (response.headers.get("Content-Encoding") or "identity").strip().lower()
            if content_type != "application/json" or encoding != "identity":
                raise ValueError("The SearXNG search returned unsupported content.")
            body = bytearray()
            for part in response.iter_content(chunk_size=8192):
                if time.monotonic() > deadline or len(body) + len(part) > MAX_BYTES:
                    raise ValueError("The SearXNG result exceeded its retrieval limits.")
                body.extend(part)
    data = json.loads(body)
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise ValueError("The SearXNG result did not contain a result list.")
    return data["results"]


def _text(value, limit):
    if not isinstance(value, str):
        return ""
    return BeautifulSoup(value[:512], "html.parser").get_text(" ", strip=True)[:limit]


def references(url, blocked, *, settings=None, region="NZ"):
    if not enabled(settings):
        return []
    url = normalise(url, blocked)
    own = urlsplit(url).hostname.removeprefix("www.")
    found = _lookup(endpoint(settings), search_query(url,region)) if region=="NZ" else _lookup(endpoint(settings),search_query(url,region),language="en")
    result = []
    seen_hosts = set()
    for item in found[:32]:
        if not isinstance(item, dict) or not isinstance(item.get("url"), str):
            continue
        try:
            link = normalise(item["url"], blocked)
        except ValueError:
            continue
        parts = urlsplit(link)
        host = parts.hostname.removeprefix("www.")
        if parts.query or host in seen_hosts:
            continue
        seen_hosts.add(host)
        source = "SearXNG retailer listing reference" if host == own or host.endswith("." + own) else "SearXNG search reference"
        title = _text(item.get("title"), 160) or host
        snippet = _text(item.get("content"), 200)
        facts = [title]
        if snippet:
            facts.append("Search snippet: " + snippet)
        facts.append("Search result only. The listing and claims are not verified.")
        result.append({"source": source, "url": link, "facts": facts})
        if len(result) == 5:
            break
    return result
