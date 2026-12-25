"""Fail-closed local eligibility check for anonymous community totals.

Uses only the already-fetched retailer document. No request, model, raw
category, reason, product data, or classification appears in telemetry.
An allowlist intentionally covers only clear ordinary shopping categories.
Unknown evidence is excluded rather than guessed.
"""
import json
import re
import unicodedata
from urllib.parse import unquote, urlsplit


# Exact taxonomy leaves and independent product-name evidence. Broad or
# dual-use labels (health, clothing, books, toys, accessories etc.) do not
# qualify on their own. The product noun must agree with the category.
ORDINARY = {
    "coffee machines": r"coffee machine|espresso machine|coffee maker|espresso maker",
    "coffee makers": r"coffee machine|espresso machine|coffee maker|espresso maker",
    "espresso machines": r"espresso machine|coffee machine|espresso maker",
    "kettles": r"kettle",
    "toasters": r"toaster",
    "blenders": r"blender",
    "rice cookers": r"rice cooker",
    "air fryers": r"air fryer",
    "vacuum cleaners": r"vacuum cleaner|stick vacuum|robot vacuum",
    "washing machines": r"washing machine|washer",
    "dishwashers": r"dishwasher",
    "refrigerators": r"refrigerator|fridge",
    "fridges": r"refrigerator|fridge",
    "laptops": r"laptop|notebook computer|macbook|chromebook",
    "desktop computers": r"desktop computer|desktop pc",
    "computer monitors": r"computer monitor|gaming monitor|display monitor",
    "keyboards": r"keyboard",
    "computer mice": r"computer mouse|gaming mouse|wireless mouse",
    "televisions": r"television|smart tv|led tv|oled tv",
    "board games": r"(?:family|classic|kids) board game",
    "jigsaw puzzles": r"jigsaw puzzle",
    "garden tools": r"garden rake|garden hoe|garden trowel|pruning shears",
    "lawn mowers": r"lawn mower|lawnmower",
    "cookware": r"frying pan|saucepan|stockpot|casserole dish",
    "dinnerware": r"dinner plate|dinnerware set|dinner set|serving bowl",
    "furniture": r"bookcase|coffee table|dining table|office desk|tv stand",
}
PARENTS = {"home", "home & garden", "home and garden", "home appliances", "appliances",
           "small appliances", "kitchen", "kitchen appliances", "kitchen & dining",
           "kitchen and dining", "household appliances", "electronics", "computers",
           "computers & electronics", "computers and electronics", "computer accessories",
           "computer peripherals", "computer hardware", "tv & audio", "tv and audio",
           "toys & games", "toys and games", "games", "puzzles", "garden", "outdoor",
           "garden & outdoor", "garden and outdoor", "home & living", "home and living"}
# A negative check supplements, never replaces, the positive category/name
# requirement. The whole bounded structured product record is considered, not
# just a category label that could conceal an obviously sensitive product.
SENSITIVE = re.compile(
    r"adult|porn|erotic|sexual|sex[-_ /]?toy|\bsex\b|fetish|nsfw|"
    r"vibrat|dildo|masturb|orgasm|intimat|lingerie|bondage|lubricant|condom|"
    r"menstrual|tampon|sanitary|incontinen|contracep|erectile|"
    r"medical|medicin|medication|prescrip|diagnos|disease|pharma|"
    r"health|therapy|therapist|disabil|hospital|surgic|prosthe|"
    r"fertilit|pregnan|abortion|lactat|breast|postpartum|"
    r"religio|politic|church|mosque|synagogue|bible|quran|prayer|"
    r"transgend|gender[-_ /]?affirm|sexuality|pride[-_ /]?flag|lgbt|\bqueer\b|"
    r"weapon|firearm|gun[-_ /]?safe|ammunition|cannabis|marijuana|"
    r"drug[-_ /]?test|gambl|casino|addiction|rehab|tobacco|nicotine|vaping|vape[-_ /]?pen|"
    r"funer|cremation|memorial|bereavement|personal[-_ /]?care|"
    r"massager|body[-_ /]?safe|anal[-_ /]?plug|bdsm|"
    r"diabet|insulin|blood[-_ /]?pressure|hearing[-_ /]?aid|"
    r"wheelchair|mental[-_ /]?health|autis|adhd|hiv|sti[-_ /]?test|"
    r"age[-_ /]?restricted|18\s*\+|against humanity|drinking game|truth or dare|naughty|strip poker", re.I
)


def _text(value, maximum):
    if not isinstance(value, str) or len(value) > maximum:
        return None
    value = unicodedata.normalize("NFKC", value).casefold()
    # Unrecognised alphabets, controls, bidi/zero-width characters and encoded
    # metadata that cannot be safely interpreted are excluded, never guessed.
    if any(not (32 <= ord(ch) <= 126 or ch in "\t\r\n") for ch in value):
        return None
    value = " ".join(value.split())
    return value if len(value) <= maximum else None


def ordinary_product(soup, url, final):
    """True only for one unambiguous, positively identified ordinary product."""
    parts = urlsplit(url)
    if (url != final or parts.scheme != "https" or parts.query or urlsplit(final).query
            or parts.path in ("", "/")):
        return False
    decoded = url
    for _ in range(2):
        decoded = unquote(decoded)
    url_text = _text(decoded, 2048)
    if not url_text or "%" in url_text or SENSITIVE.search(url_text):
        return False
    title = _text(soup.title.get_text(" ", strip=True), 300) if soup.title else None
    if title and SENSITIVE.search(title):
        return False
    if soup.title and title is None:
        return False

    # Classify only a complete, bounded JSON-LD evidence set. A truncated,
    # unreadable, oversized, nested or conflicting product graph is unknown.
    tags = soup.find_all("script", type="application/ld+json", limit=13)
    if not tags or len(tags) > 12:
        return False
    products = []
    for tag in tags:
        raw = tag.get_text()
        if not raw or len(raw) > 16000:
            return False
        try:
            document = json.loads(raw)
        except (ValueError, RecursionError):
            return False
        if isinstance(document, dict) and "@graph" in document and set(document) - {"@context", "@graph"}:
            return False
        records = document.get("@graph", [document]) if isinstance(document, dict) else document
        if not isinstance(records, list) or len(records) > 30:
            return False
        for record in records:
            if not isinstance(record, dict):
                return False
            types = record.get("@type")
            types = types if isinstance(types, list) else [types]
            if len(types) > 8:
                return False
            names = {re.sub(r"^https?://schema[.]org/", "", t) for t in types if isinstance(t, str)}
            if names & {"ProductGroup", "IndividualProduct", "ProductModel", "SomeProducts", "Drug", "MedicalDevice"}:
                return False
            if "Product" not in names:
                # Additional product records nested under other schema types
                # are ambiguous even when the normal report only lists one.
                try:
                    other = _text(json.dumps(record, ensure_ascii=False), 12000)
                    if other is None or SENSITIVE.search(other):
                        return False
                    if re.search(r'"@type"\s*:\s*(?:\[[^\]]{0,200})?\s*"(?:(?:https?://schema[.]org/)?Product(?:Group|Model)?)"', json.dumps(record)):
                        return False
                except (ValueError, RecursionError):
                    return False
                continue
            if len(products) or names - {"Product", "Thing"}:
                return False
            products.append(record)
    if len(products) != 1:
        return False
    product = products[0]
    try:
        record = _text(json.dumps(product, ensure_ascii=False), 12000)
    except (ValueError, RecursionError):
        return False
    if not record or SENSITIVE.search(record) or "%" in record:
        return False
    # Reject nested product types beneath the top-level structured record.
    # The bounded JSON serialization above prevents unbounded traversal.
    pending = list(product.values())
    while pending:
        value = pending.pop()
        if isinstance(value, list):
            pending.extend(value)
        elif isinstance(value, str):
            safe = _text(value, 12000)
            if safe is None or SENSITIVE.search(safe):
                return False
        elif isinstance(value, dict):
            types = value.get("@type", [])
            types = types if isinstance(types, list) else [types]
            if any(isinstance(kind, str) and "product" in kind.casefold() for kind in types):
                return False
            pending.extend(value.values())
    name = _text(product.get("name"), 160)
    category = _text(product.get("category"), 200)
    if not name or not category:
        return False
    # URLs, category codes, lists and unrecognised hierarchy parents fail
    # closed. A generic title or conflicting product name cannot qualify.
    parts = [part.strip() for part in category.split(">")]
    if not parts or len(parts) > 4 or any(part not in PARENTS for part in parts[:-1]):
        return False
    pattern = ORDINARY.get(parts[-1])
    if not pattern or not re.search(r"\b(?:" + pattern + r")\b", name):
        return False
    if title and not re.search(r"\b(?:" + pattern + r")\b", title):
        return False
    # The visible primary product heading must agree if the retailer
    # provides one. Contradictory metadata or an oversized evidence set is
    # unknown, not ordinary.
    headings = soup.find_all("h1", limit=2)
    if len(headings) > 1:
        return False
    if headings:
        heading = _text(headings[0].get_text(" ", strip=True), 300)
        if not heading or SENSITIVE.search(heading) or not re.search(r"\b(?:" + pattern + r")\b", heading):
            return False
    metadata = soup.find_all("meta", limit=101)
    if len(metadata) > 100:
        return False
    for meta in metadata:
        field = meta.get("property") or meta.get("name")
        field = field.casefold() if isinstance(field, str) else ""
        if field not in {"og:type", "product:category", "og:title", "description", "og:description"}:
            continue
        value = _text(meta.get("content"), 1500)
        if not value or SENSITIVE.search(value):
            return False
        if field == "og:type" and value != "product":
            return False
        if field == "product:category" and value not in (category, parts[-1]):
            return False
        if field == "og:title" and not re.search(r"\b(?:" + pattern + r")\b", value):
            return False
    # A product must have a recognisable offer as well as a category/name.
    # An injected taxonomy record on a non-product page cannot count.
    offers = product.get("offers")
    offers = offers if isinstance(offers, list) else [offers]
    if not offers or len(offers) > 8:
        return False
    if not all(isinstance(offer, dict) and re.fullmatch(r"[A-Z]{3}", str(offer.get("priceCurrency", "")))
               and re.fullmatch(r"[0-9]{1,9}(?:[.][0-9]{1,4})?", str(offer.get("price", "")))
               for offer in offers):
        return False
    return True
