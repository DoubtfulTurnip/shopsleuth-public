"""Optional passive public-domain evidence; never retain raw provider records."""
from datetime import date, datetime, timezone
import re
from urllib.parse import urlsplit

from .fetch import normalise, pinned_ip, HOST
from .sources import provider_json

NAMES = {"dns_context": "Public DNS context", "rdap_context": "Domain registration (RDAP)"}
# Deliberately fixed, curated public suffix coverage instead of guessing the
# registrable portion of arbitrary multi-label domains. No arbitrary subdomains.
SUFFIXES = ("co.nz", "org.nz", "net.nz", "com.au", "net.au", "org.au", "co.uk", "org.uk",
            "com", "net", "org", "nz", "au", "uk")
REGISTRIES = {
    "com": "https://rdap.verisign.com/com/v1/domain/",
    "net": "https://rdap.verisign.com/net/v1/domain/",
    "org": "https://rdap.publicinterestregistry.org/rdap/domain/",
}


def approved_domain(url, blocked):
    try:
        original = urlsplit(url)
        if original.query or original.fragment:
            return None
        host = urlsplit(normalise(url, blocked)).hostname
        # Match only an explicit base domain or its conventional www host.
        candidate = host.removeprefix("www.") if host.count(".") >= 2 else host
        suffix = next((s for s in SUFFIXES if candidate.endswith("." + s)), None)
        if candidate in SUFFIXES or not suffix or candidate.count(".") != suffix.count(".") + 1:
            return None
        if candidate.split(".")[0] in ("www", "example", "test", "invalid", "localhost"):
            return None
        normalise("https://" + candidate, blocked)
        pinned_ip(host, 443)
        if host != candidate:
            pinned_ip(candidate, 443)
        return candidate
    except (ValueError, OSError):
        return None


def dns(domain):
    data = provider_json("https://dns.google/resolve", params={"name": domain + ".", "type": "NS",
                        "edns_client_subnet": "0.0.0.0/0"}, deadline=4)
    if data.get("Status") != 0 or data.get("TC") is not False:
        return []
    questions = data.get("Question")
    if not isinstance(questions, list) or len(questions) != 1 or questions[0] != {"name": domain + ".", "type": 2}:
        return []
    rows = data.get("Answer")
    if not isinstance(rows, list):
        return []
    servers = {r["data"].rstrip(".").lower() for r in rows[:32] if isinstance(r, dict)
               and r.get("name", "") == domain + "." and r.get("type") == 2
               and isinstance(r.get("data"), str) and HOST.fullmatch(r["data"].rstrip(".").lower())}
    if not servers:
        return []
    facts = ["Public DNS returned nameserver records for " + domain + ".",
             "DNS delegation alone does not establish the identity or reliability of a retailer."]
    if data.get("AD") is True:
        facts.insert(1, "The resolver reported DNSSEC-validated data for this response.")
    return [{"source": NAMES["dns_context"], "url": "https://developers.google.com/speed/public-dns",
             "facts": facts}]


def rdap(domain):
    base = REGISTRIES.get(domain.rsplit(".", 1)[-1])
    if not base:
        return []
    data = provider_json(base + domain, headers={"Accept": "application/rdap+json"}, deadline=4)
    if data.get("objectClassName") != "domain" or str(data.get("ldhName", "")).lower() != domain:
        return []
    events = data.get("events")
    if not isinstance(events, list):
        return []
    dates = set()
    for event in events[:32]:
        if not isinstance(event, dict) or event.get("eventAction") != "registration":
            continue
        value = event.get("eventDate")
        if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z", value):
            continue
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00")).date()
            if date(1985, 1, 1) <= parsed <= datetime.now(timezone.utc).date():
                dates.add(parsed.isoformat())
        except ValueError:
            continue
    if len(dates) != 1:
        return []
    registered=dates.pop()
    signals=["recent_domain"] if (datetime.now(timezone.utc).date()-date.fromisoformat(registered)).days<90 else []
    return [{"source": NAMES["rdap_context"], "url": "https://www.iana.org/assignments/rdap-dns", "signals":signals,
             "facts": ["Registry-reported registration date for " + domain + ": " + registered + ".",
                       "Registration age does not verify current ownership, trading history, or retailer reliability."]}]


def lookup(name, url, blocked):
    domain = approved_domain(url, blocked)
    if not domain:
        return []
    return (dns if name == "dns_context" else rdap)(domain)
