"""Bounded public web retrieval with DNS pinning on every hop."""
import ipaddress
import re
import socket
import time
from urllib.parse import urljoin, urlsplit, urlunsplit

import urllib3

from .policy import DEFAULTS

MAX_BYTES = 1024 * 1024
HOST = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class UnsafeURL(ValueError):
    pass


class FetchFailure(ValueError):
    """A retrieval problem with a concise, user-safe explanation."""


def _http_failure(status):
    if status == 429:
        return FetchFailure("The retailer rate limited this request (HTTP 429).")
    if status in (401, 403, 451):
        return FetchFailure(f"The retailer did not permit this request (HTTP {status}).")
    if status in (404, 410):
        return FetchFailure(f"The requested page was unavailable (HTTP {status}).")
    return FetchFailure(f"The retailer returned HTTP {status} instead of the requested page.")


def normalise(url, blocked_suffixes=()):
    if len(url) > 2048 or any(ord(c) < 33 or c == "\\" for c in url):
        raise UnsafeURL("Enter a valid public HTTP or HTTPS URL.")
    try:
        parts = urlsplit(url)
        hostname = (parts.hostname or "").rstrip(".").encode("idna").decode().lower()
        port = parts.port
    except (ValueError, UnicodeError):
        raise UnsafeURL("Enter a valid public HTTP or HTTPS URL.") from None
    default_port = {"http": 80, "https": 443}.get(parts.scheme)
    suffixes = ("localhost", "local", "internal", "home.arpa", *blocked_suffixes)
    if (
        not default_port or port not in (None, default_port) or parts.username is not None
        or parts.password is not None or not HOST.fullmatch(hostname)
        or any(hostname == suffix or hostname.endswith("." + suffix) for suffix in suffixes)
    ):
        raise UnsafeURL("Only public websites on standard ports can be investigated.")
    return urlunsplit((parts.scheme, hostname, parts.path or "/", parts.query, ""))


def public_ip(address):
    ip = ipaddress.ip_address(address)
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped or ip.sixtofour or ip.teredo or ip in ipaddress.ip_network("64:ff9b::/96"):
            return False
    return ip.is_global and not (ip.is_multicast or ip.is_reserved)


def pinned_ip(hostname, port):
    results = socket.getaddrinfo(hostname + ".", port, type=socket.SOCK_STREAM)
    addresses = list(dict.fromkeys(record[4][0] for record in results))
    if not addresses or not all(public_ip(address) for address in addresses):
        raise UnsafeURL("The website resolves to a protected network.")
    return addresses[0]


def fetch(url, blocked_suffixes=(), allowed_types=("text/html", "application/xhtml+xml"),
          *, read_seconds=DEFAULTS["retailer_read_seconds"]):
    for _ in range(5):
        url = normalise(url, blocked_suffixes)
        parts = urlsplit(url)
        encrypted = parts.scheme == "https"
        port = 443 if encrypted else 80
        try:
            ip = pinned_ip(parts.hostname, port)
        except socket.gaierror:
            raise FetchFailure("The retailer's domain could not be resolved.") from None
        timeout = urllib3.Timeout(connect=3, read=read_seconds, total=read_seconds + 2)
        if encrypted:
            pool = urllib3.HTTPSConnectionPool(
                ip, port, timeout=timeout, assert_hostname=parts.hostname,
                server_hostname=parts.hostname, cert_reqs="CERT_REQUIRED",
            )
        else:
            pool = urllib3.HTTPConnectionPool(ip, port, timeout=timeout)
        target = urlunsplit(("", "", parts.path, parts.query, ""))
        response = None
        deadline = time.monotonic() + read_seconds + 2
        try:
            response = pool.request(
                "GET", target, headers={
                    "Host": parts.hostname, "User-Agent": "ShopSleuth/0.1",
                    "Accept-Encoding": "identity",
                }, redirect=False, retries=False, preload_content=False,
                decode_content=False,
            )
            if response.headers.get("cf-mitigated", "").strip().lower() == "challenge":
                raise FetchFailure(f"The retailer presented a verification challenge (HTTP {response.status}).")
            if response.status in (301, 302, 303, 307, 308) and response.headers.get("Location"):
                url = urljoin(url, response.headers["Location"])
                continue
            content_type = response.headers.get("Content-Type", "").split(";")[0].strip().lower()
            if not 200 <= response.status < 300:
                raise _http_failure(response.status)
            if content_type not in allowed_types:
                raise FetchFailure("The retailer did not return a supported HTML page.")
            if response.headers.get("Content-Encoding", "identity").lower() != "identity":
                raise FetchFailure("The retailer returned a compression format this check does not support.")
            data = bytearray()
            # A socket inactivity timeout alone permits a slow stream to
            # occupy the single worker indefinitely. Read bounded chunks
            # and enforce an additional elapsed deadline between reads.
            while time.monotonic() < deadline:
                chunk = response.read1(min(16384, MAX_BYTES + 1 - len(data)), decode_content=False)
                if time.monotonic() >= deadline:
                    break
                if not chunk:
                    return url, bytes(data)
                data.extend(chunk)
                if len(data) > MAX_BYTES:
                    raise FetchFailure("The retailer page exceeded the retrieval limit.")
            raise FetchFailure("The retailer did not respond within the check's time limit.")
        except urllib3.exceptions.TimeoutError:
            raise FetchFailure("The retailer did not respond within the check's time limit.") from None
        except urllib3.exceptions.SSLError:
            raise FetchFailure("The retailer's HTTPS connection could not be verified.") from None
        except (urllib3.exceptions.HTTPError, OSError):
            raise FetchFailure("The retailer connection could not be completed.") from None
        finally:
            if response is not None:
                response.close()
            pool.close()
    raise FetchFailure("The website exceeded the redirect limit.")
