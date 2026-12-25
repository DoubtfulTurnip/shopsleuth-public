"""Opt-in ordinary product page rendering through fixed, approved providers."""
import json
import re
import time
from urllib.parse import urlsplit

import urllib3
from bs4 import BeautifulSoup

from .fetch import MAX_BYTES, UnsafeURL, normalise, pinned_ip
from .private_endpoints import effective, probe_endpoint
from .searx import PRIVATE_WORDS, PRODUCT_PARENTS

LABELS = {"firecrawl": "Firecrawl", "browserless": "Browserless (self-hosted)",
          "browserless_cloud": "Browserless Cloud"}
CLOUD_ENDPOINTS = {f"https://production-{region}.browserless.io" for region in ("sfo", "lon", "ams")}
DEFAULT_CLOUD_ENDPOINT = "https://production-sfo.browserless.io"
READ_LIMIT = 2 * MAX_BYTES


class RenderingUnavailable(ValueError):
    pass


class RenderingRefused(ValueError):
    pass


def deployment_endpoint(name, selected=None):
    # The rendering service must itself isolate redirects and subresources.
    return effective(name, selected) if name in ("firecrawl", "browserless") else ""


def product_url(url, blocked):
    try:
        if url != normalise(url, blocked):
            return False
        parts = urlsplit(url)
    except UnsafeURL:
        return False
    # Deliberately exclude query values, encoded path components, and anything
    # outside a recognisable public product route.
    path = parts.path.strip("/").lower().split("/")
    return (
        parts.scheme == "https" and not parts.query and 2 <= len(path) <= 4
        and path[-2] in PRODUCT_PARENTS
        and all(re.fullmatch(r"[a-z0-9][a-z0-9-]{0,119}", component) for component in path)
        and not (set(re.split(r"[/\W_]+", parts.path.lower())) & PRIVATE_WORDS)
    )


def is_challenge(soup):
    title = soup.title.get_text(" ", strip=True).lower() if soup.title else ""
    return any(needle in title for needle in (
        "just a moment", "access denied", "verify you are human", "request blocked",
        "security check", "checking your browser", "too many requests", "robot or human", "attention required",
    ))


def check_status(status):
    if str(status) in {"401", "403", "429", "451"}:
        raise RenderingRefused
    if str(status) != "200":
        raise RenderingUnavailable


def render(name, config, url, blocked, reserve):
    if name not in LABELS or not product_url(url, blocked):
        raise RenderingUnavailable
    try:
        pinned_ip(urlsplit(url).hostname, 443)
    except (OSError, UnsafeURL):
        raise RenderingRefused from None
    cloud = name == "browserless_cloud"
    endpoint = config["endpoint"]
    if cloud:
        if endpoint not in CLOUD_ENDPOINTS or not config.get("secret") or not reserve:
            raise RenderingUnavailable
        if not reserve(config["monthly_limit"]):
            raise RenderingUnavailable("ShopSleuth’s monthly Browserless Cloud request cap was reached.")
    elif not endpoint or endpoint != deployment_endpoint(name, endpoint):
        raise RenderingUnavailable

    firecrawl = name == "firecrawl"
    headers = {"Content-Type": "application/json", "Accept-Encoding": "identity"}
    if config.get("secret"):
        headers["Authorization"] = "Bearer " + config["secret"]
    request = {"url": url}
    if firecrawl:
        request.update(formats=["rawHtml"], timeout=18000)
    version = config.get("api_version", "v2") if firecrawl else None
    if firecrawl and version not in ("v1", "v2"):
        raise RenderingUnavailable
    path = f"/{version}/scrape" if firecrawl else "/content"
    # Bounded read, no environment proxies, redirects, credentials in URLs or
    # retries. No bot-solving, traffic-masking or browser scripting parameters.
    pool = urllib3.PoolManager(cert_reqs="CERT_REQUIRED")
    response = None
    # A cold self-hosted browser may take over 13 seconds to start and
    # render; keep local calls bounded, and retain the hosted cost/time bound.
    total = 15 if cloud else 23
    read_timeout = 13 if cloud else 20
    deadline = time.monotonic() + total + 1
    try:
        response = pool.request("POST", endpoint + path, body=json.dumps(request).encode(),
                                headers=headers, redirect=False, retries=False,
                                timeout=urllib3.Timeout(connect=3, read=read_timeout, total=total),
                                preload_content=False, decode_content=False)
        if response.status in (401, 403, 429, 451) or response.headers.get("cf-mitigated", "").strip().lower() == "challenge":
            raise RenderingRefused
        if response.status != 200 or response.headers.get("Content-Encoding", "identity").lower() != "identity":
            raise RenderingUnavailable
        data = bytearray()
        while time.monotonic() < deadline and len(data) <= READ_LIMIT:
            chunk = response.read1(min(16384, READ_LIMIT + 1 - len(data)), decode_content=False)
            if time.monotonic() >= deadline:
                raise RenderingUnavailable
            if not chunk:
                break
            data.extend(chunk)
        else:
            raise RenderingUnavailable
        data = bytes(data)
        if firecrawl:
            content = json.loads(data)
            if content.get("success") is not True:
                raise RenderingUnavailable
            result = content["data"]
            metadata = result["metadata"]
            check_status(metadata.get("statusCode"))
            reported = metadata.get("url", metadata.get("sourceURL"))
            if reported != url:
                raise RenderingRefused
            data = result["rawHtml"].encode()
        else:
            check_status(response.headers.get("X-Response-Code"))
            if response.headers.get("X-Response-URL") != url:
                raise RenderingRefused
            if response.headers.get("Content-Type", "").split(";")[0].lower() != "text/html":
                raise RenderingUnavailable
        if not data or len(data) > MAX_BYTES:
            raise RenderingUnavailable
        if is_challenge(BeautifulSoup(data, "html.parser")):
            raise RenderingRefused
        return data
    except (urllib3.exceptions.HTTPError, OSError, KeyError, TypeError, AttributeError, UnicodeError, json.JSONDecodeError):
        raise RenderingUnavailable from None
    finally:
        if response is not None:
            response.close()
        pool.clear()


def probe(name, endpoint, secret=None):
    """Return the HTTP status of a saved approved origin, or None.

    A probe-only origin cannot be used by render(). Only the credential bound
    to the saved approved origin may be supplied by the admin route. No response
    body, redirects, retailer requests or caller-provided paths are involved.
    Firecrawl readiness uses its current health endpoint, falling back to the
    legacy readiness path only when the current endpoint is not found.
    """
    if not endpoint or endpoint != probe_endpoint(name, endpoint):
        return None
    pool = urllib3.PoolManager(cert_reqs="CERT_REQUIRED")
    response = None
    try:
        paths = ("/health/readiness", "/v0/health/readiness") if name == "firecrawl" else ("/pressure",)
        deadline = time.monotonic() + 4
        for path in paths:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            auth = {"headers": {"Authorization": "Bearer " + secret}} if secret else {}
            response = pool.request("GET", endpoint + path, redirect=False, retries=False,
                                    **auth, timeout=urllib3.Timeout(connect=min(2, remaining), read=min(2, remaining),
                                                            total=remaining),
                                    preload_content=False, decode_content=False)
            status = response.status
            if status != 404 or path == paths[-1]:
                return status if 100 <= status < 600 else None
            response.close()
            response = None
    except (urllib3.exceptions.HTTPError, OSError):
        return None
    finally:
        if response is not None:
            response.close()
        pool.clear()

def cloud_probe(endpoint, secret):
    """Explicit tiny inline content test; never sends a retailer URL or proxy options."""
    if endpoint not in CLOUD_ENDPOINTS or not secret:
        return None
    marker = b"shopsleuth-connection-test"
    pool = urllib3.PoolManager(cert_reqs="CERT_REQUIRED")
    response = None
    deadline = time.monotonic() + 16
    try:
        response = pool.request(
            "POST", endpoint + "/content",
            body=json.dumps({"html": "<html><body>shopsleuth-connection-test</body></html>"}).encode(),
            headers={"Authorization": "Bearer " + secret, "Content-Type": "application/json",
                     "Accept-Encoding": "identity"},
            redirect=False, retries=False, preload_content=False, decode_content=False,
            timeout=urllib3.Timeout(connect=3, read=13, total=15))
        if response.status != 200:
            return response.status
        if (response.headers.get("Content-Type", "").split(";")[0].lower() != "text/html"
                or response.headers.get("Content-Encoding", "identity").lower() != "identity"):
            return None
        data = bytearray()
        while time.monotonic() < deadline and len(data) <= 4096:
            chunk = response.read1(min(1024, 4097 - len(data)), decode_content=False)
            if time.monotonic() >= deadline:
                return None
            if not chunk:
                return 200 if marker in data else None
            data.extend(chunk)
        return None
    except (urllib3.exceptions.HTTPError, OSError, ValueError):
        return None
    finally:
        if response is not None:
            response.close()
        pool.clear()
