"""Collect retailer evidence and produce an assessment with explicit coverage."""
import json
import re
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from decimal import Decimal
from urllib.parse import urlsplit, urlunsplit

from bs4 import BeautifulSoup

from . import domain_context, renderers, searx, research, urlscan, threat_feeds, regions
from .classification import ordinary_product
from .redaction import redact_credentials
from .fetch import FetchFailure, UnsafeURL, fetch
from .sources import provider_setting, search_links, synthesis, threat

SCOPE = "Independent business registration is not checked; retailer and review claims may be incomplete."


def public_link(url):
    parsed = urlsplit(url)
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))


def _clean_text(value, limit=120):
    if not isinstance(value, str):
        return ""
    return " ".join(value.split())[:limit]


def _schema_name(value):
    if not isinstance(value, str):
        return ""
    return re.sub(r"^https?://schema[.]org/", "", value)


def _listed_price(currency, price):
    if not re.fullmatch(r"[A-Z]{3}", str(currency)) or not re.fullmatch(
        r"[0-9]{1,9}(\.[0-9]{1,4})?", str(price),
    ):
        return None
    return str(currency), str(price)


def _gtin(value):
    if not isinstance(value, (str, int)) or isinstance(value, bool):
        return ""
    digits = str(value).strip()
    if not re.fullmatch(r"[0-9]+", digits) or len(digits) not in (8, 12, 13, 14):
        return ""
    weighted = sum(int(digit) * (3 if index % 2 == 0 else 1)
                   for index, digit in enumerate(reversed(digits[:-1])))
    return digits if (-weighted % 10) == int(digits[-1]) else ""


def _product_label(record):
    name = _clean_text(record.get("name"))
    if not name:
        return ""
    raw_offers = record.get("offers")
    offers = raw_offers[:8] if isinstance(raw_offers, list) else [raw_offers]
    prices = {}
    availability = set()
    states = {"InStock": "in stock", "OutOfStock": "out of stock", "PreOrder": "pre-order",
              "BackOrder": "back order", "SoldOut": "sold out", "LimitedAvailability": "limited availability"}
    for offer in offers:
        if not isinstance(offer, dict):
            continue
        price = _listed_price(offer.get("priceCurrency"), offer.get("price"))
        if price:
            currency, amount = price
            prices.setdefault((currency, Decimal(amount)), currency + " " + amount)
        state = states.get(_schema_name(offer.get("availability")))
        if state:
            availability.add(state)
    parts = [name]
    if len(prices) == 1:
        parts.append(next(iter(prices.values())))
    elif len(prices) > 1:
        parts.append("multiple listed prices")
    if len(availability) == 1:
        parts.append(next(iter(availability)))
    elif len(availability) > 1:
        parts.append("availability varies by offer")
    mpn = _clean_text(record.get("mpn"), 48)
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._/+-]{0,47}", mpn):
        parts.append("MPN " + mpn)
    for key in ("gtin", "gtin14", "gtin13", "gtin12", "gtin8"):
        gtin = _gtin(record.get(key))
        if gtin:
            parts.append("GTIN " + gtin)
            break
    return " · ".join(parts)


def _products(soup):
    products = []
    for tag in soup.find_all("script", type="application/ld+json", limit=12):
        try:
            records = json.loads(tag.get_text() or "")
        except (ValueError, RecursionError):
            continue
        if isinstance(records, dict):
            records = records.get("@graph", [records])
        if not isinstance(records, list):
            continue
        for record in records[:30]:
            if not isinstance(record, dict):
                continue
            types = record.get("@type")
            types = types[:8] if isinstance(types, list) else [types]
            if not any(_schema_name(kind) == "Product" for kind in types):
                continue
            label = _product_label(record)
            if label and label not in products:
                products.append(label)
                if len(products) == 3:
                    return products
    if products:
        return products

    def meta(property_name):
        tag = soup.find("meta", attrs={"property": property_name})
        return tag.get("content") if tag else ""

    if meta("og:type") == "product":
        label = _product_label({
            "name": meta("og:title"),
            "offers": {"price": meta("product:price:amount"), "priceCurrency": meta("product:price:currency")},
        })
        if label:
            return [label]
    return []


def site(url, blocked, *, settings=None, reserve=None, record_fetch=None, classify=None, product_capture=None):
    read_seconds = (settings or {}).get("retailer_read_seconds")
    record = record_fetch or (lambda *args: None)
    try:
        final, data = (fetch(url, blocked, read_seconds=read_seconds) if read_seconds else fetch(url, blocked))
    except UnsafeURL:
        record("direct", "unsafe")
        record("overall", "failed")
        raise
    except FetchFailure:
        record("direct", "failed")
        record("overall", "failed")
        raise
    soup = BeautifulSoup(data, "html.parser")
    if renderers.is_challenge(soup):
        record("direct", "refused")
        record("overall", "failed")
        raise FetchFailure("The retailer presented a verification challenge.")
    products = _products(soup)
    record("direct", "success" if products else "no_product")
    rendered_by = ""
    notes = []
    if not products and renderers.product_url(url, blocked) and renderers.product_url(final, blocked):
        for name, config in (settings or {}).get("fetch_tools", {}).items():
            label = renderers.LABELS[name]
            try:
                rendered = renderers.render(name, config, final, blocked, reserve)
            except renderers.RenderingRefused:
                record(name, "refused")
                notes.append("The retailer or renderer did not permit the request. No further renderers were used.")
                break
            except renderers.RenderingUnavailable as exc:
                record(name, "unavailable")
                notes.append(str(exc) or (label + " was unavailable."))
                continue
            rendered_soup = BeautifulSoup(rendered, "html.parser")
            products = _products(rendered_soup)
            record(name, "success" if products else "no_product")
            if products:
                soup, rendered_by = rendered_soup, label
                break
    title = soup.title.get_text(" ", strip=True)[:150] if soup.title else ""
    facts = []
    signals = []
    if title:
        facts.append("Page title: " + title)
    if urlsplit(final).hostname != urlsplit(url).hostname:
        facts.append("The request was redirected from the submitted hostname.")
        signals.append("redirected_host")
    if urlsplit(final).scheme == "https":
        facts.append("The page loaded over HTTPS. This only describes the connection.")
    else:
        facts.append("The page used unencrypted HTTP. Do not enter payment or account details on it.")
        signals.append("unencrypted_page")
    if products:
        facts.append("Retailer-supplied product information: " + " / ".join(products))
        facts.append("Listed prices and availability were not verified at checkout.")
    else:
        facts.append("No product listing was identified on the returned page.")
    record("overall", "success" if products else "no_product")
    source = "Retailer website" + (" via " + rendered_by if rendered_by else "")
    if product_capture is not None and research.safe_public_url(url) and url == final:
        try:
            product_capture(research.product(soup) if products else None,
                            bool(products and not rendered_by and ordinary_product(soup,url,final)))
        except Exception:
            pass
    if classify is not None and products and not rendered_by:
        # Isolated, non-reporting classification of fresh direct evidence.
        # Failure never prevents a user's investigation and never contributes.
        try:
            classify(ordinary_product(soup, url, final))
        except Exception:
            pass
    return [{"source": source, "url": public_link(final), "facts": facts + notes, "signals":signals}]


def search(url, blocked, *, settings=None, region="NZ"):
    if searx.enabled(settings):
        return searx.references(url, blocked, settings=settings) if region=="NZ" else searx.references(url,blocked,settings=settings,region=region)
    key = provider_setting("BRAVE_SEARCH_API_KEY", settings)
    if not key:
        return []
    domain = urlsplit(url).hostname
    if region=="NZ":
        found=search_links(f'"{domain}" reviews retailer',blocked,settings=settings)
    else:
        from .regions import REGIONS
        query=f'"{domain}" reviews retailer' + (" "+REGIONS[region] if region!="WORLD" else "")
        found=search_links(query,blocked,settings=settings,country="ALL")
    results = []
    seen = {domain}
    for url, title in found:
        link = public_link(url)
        hostname = urlsplit(link).hostname
        if hostname in seen or hostname.endswith("." + domain) or domain.endswith("." + hostname):
            continue
        seen.add(hostname)
        label = BeautifulSoup(title, "html.parser").get_text(" ", strip=True)
        results.append({
            "source": "Search reference", "url": link,
            "facts": [label[:160], "Search result only. The underlying claim has not been verified."],
        })
    return results


def investigate(url, blocked, *, settings=None, reserve=None, record_fetch=None, classify=None, research_cache=None, region=regions.DEFAULT_REGION, feed_lookup=None, active_scans=(), scan_lookup=None):
    evidence = []
    gaps = [SCOPE]
    search_configured = searx.enabled(settings) or bool(provider_setting("BRAVE_SEARCH_API_KEY", settings))
    if not search_configured:
        gaps.append("Independent search is not configured.")
    if feed_lookup is not None:
        from .settings import KEYS
        with ThreadPoolExecutor(max_workers=2) as pool:
            checks=[(name,pool.submit(feed_lookup,name,url)) for name in threat_feeds.LABELS
                    if provider_setting(KEYS[name],settings)]
            for name,task in checks:
                try:
                    evidence.append(task.result())
                except Exception:
                    gaps.append(threat_feeds.LABELS[name]+" was unavailable; no safety conclusion from this source.")
    if not provider_setting("WEB_RISK_API_KEY", settings) or not research.safe_public_url(url):
        gaps.append("Google Web Risk was not checked for this URL.")
    try:
        if research.safe_public_url(url) and not any("verified_threat" in item.get("signals",[]) for item in evidence):
            evidence.extend(threat(url, settings=settings))
    except Exception:
        gaps.append("The threat intelligence provider is unavailable.")
    matched = any("verified_threat" in item.get("signals", []) for item in evidence)
    checks = []
    identified = None
    ordinary = False
    def capture(value, eligible):
        nonlocal identified, ordinary
        identified, ordinary = value, eligible
    with ThreadPoolExecutor(max_workers=4) as pool:
        if matched:
            gaps.append("The retailer site was not opened because of a threat match.")
        else:
            checks.append(("Retailer website", pool.submit(site, url, blocked, settings=settings, reserve=reserve, record_fetch=record_fetch, classify=classify, product_capture=capture)))
        if provider_setting("URLSCAN_API_KEY",settings):
            checks.append((urlscan.LABEL,pool.submit(urlscan.lookup,url,blocked,settings)))
        for name, label in domain_context.NAMES.items():
            if (settings or {}).get(name) is True:
                checks.append((label, pool.submit(domain_context.lookup, name, url, blocked)))
            else:
                gaps.append(label + " is not enabled.")
        for label, task in checks:
            try:
                items = task.result()
                evidence.extend(items)
                if label == "Independent search" and search_configured and not items:
                    gaps.append("Independent search returned no usable references.")
                if label in domain_context.NAMES.values() and not items:
                    gaps.append(label + " returned no usable records or was outside supported coverage.")
            except FetchFailure as exc:
                gaps.append(label + " could not be checked: " + str(exc))
            except UnsafeURL:
                gaps.append(label + " could not be checked because the URL or redirect did not pass the public-network safety check.")
            except Exception:
                gaps.append(label + " could not be checked.")
    if active_scans:
        from .active_scans import LABELS, eligible
        if not matched and ordinary and identified and eligible(url) and scan_lookup is not None:
            for name in active_scans:
                if name not in LABELS:
                    continue
                try:
                    evidence.append(scan_lookup(name,url))
                except Exception:
                    gaps.append(LABELS[name]+": scan unavailable or allowance exhausted; no conclusion.")
        else:
            gaps.append("Active scanning was skipped: a confirmed ordinary public product page is required and known dangerous links are not submitted.")
    concern=any("active_scan_concern" in row.get("signals",[]) for row in evidence)
    # Infer the market only from the successfully fetched, exact public
    # listing. Never infer a user's location, or trust an unvisited URL.
    listing_url = url if research.safe_public_url(url) and not matched and any(
        row.get("source","").startswith("Retailer website") and row.get("url") == url
        and "redirected_host" not in row.get("signals",[]) for row in evidence) else ""
    region, region_source = regions.resolve(region, identified, listing_url)
    reviews, offers, possible, listings = [], [], [], []
    if not matched and any(row.get("source","").startswith("Retailer website") for row in evidence) and research.safe_public_url(url):
        try:
            refs, reviews, offers, possible, listings = research.collect(url, identified, blocked, settings,
                cache=research_cache if ordinary else None,region=region)
            evidence.extend(refs)
            if search_configured and not refs:
                gaps.append("No relevant independent product or shop references were found.")
        except Exception:
            gaps.append("Independent product research could not be completed.")
    elif not matched:
        try:
            refs = search(url, blocked, settings=settings) if region=="NZ" else search(url,blocked,settings=settings,region=region)
            # Keep references first for existing report consumers. Suppress
            # encyclopedia noise and own-site generic FAQ in fallback search.
            refs = [r for r in refs if not any(research.hostname(r["url"])==g or research.hostname(r["url"]).endswith("."+g) for g in research.GENERIC)
                    and "retailer listing reference" not in r.get("source","")]
            evidence[0:0] = refs
            if search_configured and not refs:
                gaps.append("Independent search returned no usable references.")
        except Exception:
            gaps.append("Independent search could not be checked.")
    # Provider responses can echo their credentials. Strip them before
    # forwarding any evidence to a separately configured AI provider.
    evidence = redact_credentials(evidence, settings)
    for index, item in enumerate(evidence, 1):
        item.update(id=f"E{index}", checked=datetime.now(timezone.utc).isoformat(timespec="seconds"))
    try:
        commentary = None if matched else redact_credentials(synthesis(evidence, settings=settings), settings)
    except Exception:
        commentary = None
        gaps.append("AI-assisted explanation is unavailable.")
    shopping = redact_credentials(research.assessment(evidence, identified, reviews, offers, possible, listings, region, region_source=region_source), settings)
    if matched:
        summary = "The submitted URL matched a threat intelligence source."
    elif concern:
        summary = "An active scanner reported a possible security concern. Check the shop independently before paying."
    elif evidence:
        summary = "We found some information, but could not establish whether this shop is reliable."
        if shopping["website"]["score"] is not None:
            summary = "Independent published ratings give some insight into this shop. They do not guarantee safe shopping."
    else:
        summary = "No evidence was collected. This does not establish that the retailer is safe or unsafe."
    return {
        "recommendation": "Avoid" if matched else "Caution" if concern else "Insufficient information",
        "confidence": "High" if matched else shopping["website"]["confidence"],
        "summary": summary,
        "ai_explanation": commentary, "shopping": shopping,
        "evidence": evidence, "limitations": gaps, "checked_at": int(time.time()),
    }
