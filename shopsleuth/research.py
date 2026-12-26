"""Bounded, evidence-led shopping research. No model-supplied URLs or scores."""
import json
import re
from .redaction import redact_credentials
from concurrent.futures import ThreadPoolExecutor
from itertools import zip_longest
from decimal import Decimal, InvalidOperation
from urllib.parse import urlsplit

from bs4 import BeautifulSoup

from . import searx, renderers, regions
from .fetch import fetch, normalise
from .sources import search_links, provider_setting

# A public-looking path is not enough to establish that a product is ordinary.
# This gate excludes obvious private/tokenised paths; cross-account reuse also
# requires the separate fail-closed classifier on the fresh direct page.
PRIVATE = re.compile(r"(?:^|[^a-z])(?:account|auth|callback|checkout|credential|customer|email|invite|login|order|password|private|profile|reset|secret|session|share|token|tracking|verify|invoice|receipt|payment|user|member|person|download)(?:$|[^a-z])",re.I)
SAFE_PATH = re.compile(r"^/[A-Za-z0-9._~/+-]{0,350}$")
TEXT = re.compile(r"[A-Za-z0-9][A-Za-z0-9 .&_/+()'-]{0,119}")
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{1,47}")
GENERIC = {"wikipedia.org","britannica.com","wiktionary.org"}
MAX_LINKS = 5


def hostname(url):
    return (urlsplit(url).hostname or "").removeprefix("www.")


def safe_public_url(url):
    try:
        parts = urlsplit(url)
        return (parts.scheme in ("http","https") and not parts.query and not parts.fragment
                and not parts.username and not parts.password and bool(SAFE_PATH.fullmatch(parts.path or "/"))
                and not PRIVATE.search(parts.path) and not any(len(s)>90 for s in parts.path.split("/"))
                and not re.search(r"[0-9a-f]{24,}", parts.path, re.I))
    except ValueError:
        return False


def clean(value, limit=120):
    if not isinstance(value,str):
        return ""
    value = " ".join(value.split())
    return value if len(value) <= limit and TEXT.fullmatch(value) and not PRIVATE.search(value) else ""


def records(soup):
    """Only bounded top-level schema records, not arbitrary nested entities."""
    for tag in soup.find_all("script",type="application/ld+json",limit=12):
        try:
            data = json.loads(tag.get_text() or "")
        except (ValueError,RecursionError):
            continue
        if isinstance(data,dict):
            data = data.get("@graph",[data])
        if not isinstance(data,list):
            continue
        yield from (row for row in data[:30] if isinstance(row,dict))


def types(row):
    raw = row.get("@type",[])
    raw = raw if isinstance(raw,list) else [raw]
    return {re.sub(r"^https?://schema[.]org/","",x) for x in raw[:8] if isinstance(x,str)}


def rating(row):
    aggregate=row.get("aggregateRating")
    if not isinstance(aggregate,dict):
        return None
    try:
        value=Decimal(str(aggregate["ratingValue"]))
        top=Decimal(str(aggregate.get("bestRating",5)))
        bottom=Decimal(str(aggregate.get("worstRating",1)))
        count=int(aggregate.get("reviewCount",aggregate.get("ratingCount",0)))
        if not all(x.is_finite() for x in (value,top,bottom)) or not 0 <= bottom <= value <= top <= 10 or top<=bottom or not 3 <= count <= 10000000:
            return None
    except (ValueError,KeyError,TypeError,InvalidOperation):
        return None
    # Source's rating scale: normalize using bestRating, not count-weighted
    # pooling, because published votes are not independently audited.
    return {"rating":float(value/top*5),"count":count}


def offer_geography(offer):
    """Self-reported seller location and shipping destination are different facts."""
    seller=offer.get("seller")
    address=seller.get("address") if isinstance(seller,dict) else None
    code=regions.country_code(address.get("addressCountry")) if isinstance(address,dict) else ""
    destinations=set()
    details=offer.get("shippingDetails",[])
    details=details if isinstance(details,list) else [details]
    for item in details[:8]:
        if not isinstance(item,dict):
            continue
        dest=item.get("shippingDestination",[])
        dest=dest if isinstance(dest,list) else [dest]
        for one in dest[:8]:
            if not isinstance(one,dict):
                continue
            values=one.get("addressCountry",[])
            values=values if isinstance(values,list) else [values]
            destinations.update(filter(None,(regions.country_code(value) for value in values[:32])))
    return {"seller_country":code,"delivery_countries":sorted(destinations)}


def product(soup):
    from .investigate import _gtin, _listed_price, _schema_name
    rows=[row for row in records(soup) if "Product" in types(row)]
    if len(rows)!=1:
        return None
    row=rows[0]
    name=clean(row.get("name"))
    if not name:
        return None
    brand=row.get("brand")
    brand=clean(brand.get("name") if isinstance(brand,dict) else brand,60)
    gtins={_gtin(row.get(key)) for key in ("gtin","gtin14","gtin13","gtin12","gtin8")}
    gtins.discard("")
    gtins={x.zfill(14) for x in gtins}
    mpn=row.get("mpn","")
    mpn=mpn.strip() if isinstance(mpn,str) else ""
    if not IDENTIFIER.fullmatch(mpn) or PRIVATE.search(mpn):
        mpn=""
    original_gtin=next((_gtin(row.get(key)) for key in ("gtin","gtin14","gtin13","gtin12","gtin8") if _gtin(row.get(key))),"")
    p={"name":name,"brand":brand,"mpn":mpn,"gtin":original_gtin if len(gtins)==1 else "",
       "variants":{key:clean(row.get(key),60) for key in ("color","size","material","model") if clean(row.get(key),60)}}
    offers=row.get("offers")
    if isinstance(offers,list):
        offers=offers[0] if len(offers)==1 else None
    if isinstance(offers,dict):
        p.update(offer_geography(offers))
    if (isinstance(offers,dict) and "AggregateOffer" not in types(offers) and not any(k in offers for k in ("eligibleQuantity","priceSpecification","unitCode","unitText"))):
        price = _listed_price(offers.get("priceCurrency"),offers.get("price"))
        if price:
            p.update(currency=price[0],price=price[1],stock=_schema_name(offers.get("availability")),
                     condition=_schema_name(offers.get("itemCondition")))
    r=rating(row)
    if r:
        p["published_rating"]=r
    return p


def product_queries(p):
    if not p:
        return []
    name=p["name"]
    queries=[]
    if p.get("gtin"):
        queries.append(f'"{p["gtin"]}"')
    if p.get("mpn"):
        # Broad model-family provenance research, not a declaration of identity.
        queries.append('"'+p["mpn"]+'" '+ " ".join(name.split()[-2:]))
    if not queries and p.get("brand") and len(name.split())>=3:
        queries.append('"'+name+'" reviews price')
    return queries[:2]


def regional_queries(p,region):
    base=product_queries(p)
    if region=="WORLD":
        return base
    label=regions.REGIONS[region]
    return [q for query in base for q in (query+" "+label,query)]


def norm(value):
    return re.sub(r"[^a-z0-9]","",value.casefold())


def match(a,b):
    if not a or not b:
        return "unrelated"
    model = bool(a["mpn"] and b["mpn"] and norm(a["mpn"])==norm(b["mpn"]))
    gtin = bool(a["gtin"] and b["gtin"] and a["gtin"].zfill(14)==b["gtin"].zfill(14))
    variant_conflict=any(norm(a["variants"].get(k,""))!=norm(b["variants"].get(k,"")) for k in set(a["variants"])&set(b["variants"]))
    variants_complete=a["variants"]==b["variants"]
    brand_conflict=bool(a["brand"] and b["brand"] and norm(a["brand"])!=norm(b["brand"]))
    code_conflict=bool(a["gtin"] and b["gtin"] and not gtin)
    if not variant_conflict and not brand_conflict and not code_conflict and (
        gtin or (model and variants_complete and a["brand"] and b["brand"] and norm(a["brand"])==norm(b["brand"]) and norm(a["name"])==norm(b["name"]))
    ):
        return "exact"
    name_match=bool(a["brand"] and b["brand"] and norm(a["brand"])==norm(b["brand"]) and norm(a["name"])==norm(b["name"]))
    return "possible" if model or gtin or name_match else "unrelated"


def comparable_offer(a,b,url):
    if (match(a,b)!="exact" or not a.get("currency") or a["currency"]!=b.get("currency")
            or not a.get("price") or not b.get("price") or b.get("stock")!="InStock"
            or a.get("condition")!="NewCondition" or b.get("condition")!="NewCondition"):
        return None
    saving=Decimal(a["price"])-Decimal(b["price"])
    if saving.quantize(Decimal("0.01"))<=0:
        return None
    return {"url":url,"retailer":hostname(url),"currency":b["currency"],"price":b["price"],
            "saving":format(saving,".2f"),"note":"Listed item price only. Verify shipping, seller, stock and checkout total."}


def listing_record(original,other,url,region):
    country=other.get("seller_country","")
    offer=comparable_offer(original,other,url)
    return {"url":url,"retailer":hostname(url),"region":regions.group(region,country),
            "seller_country":regions.REGIONS.get(country,""),"delivery_listed":region in other.get("delivery_countries",[]),
            "currency":other.get("currency"),"price":other.get("price"),
            "stock":other.get("stock"),"condition":other.get("condition"),
            "listed_saving":offer["saving"] if offer else None,
            "note":"Listed item price only. Verify seller, shipping, stock and checkout total."}


def query_links(query,blocked,settings):
    if searx.enabled(settings):
        rows=searx._lookup(searx.endpoint(settings),query,language="en")
        return [{"url":row.get("url"),"title":searx._text(row.get("title"),160),
                 "snippet":searx._text(row.get("content"),220)} for row in rows[:20] if isinstance(row,dict)]
    return [{"url":link,"title":BeautifulSoup(title,"html.parser").get_text(" ",strip=True)[:160],"snippet":""}
            for link,title in search_links(query,blocked,settings=settings,country="ALL")]


def _relevant(rows,scope,p,domain,blocked):
    result=[]; seen=set()
    for row in rows[:30]:
        try:
            url=normalise(row["url"],blocked)
        except (ValueError,KeyError,TypeError):
            continue
        host=hostname(url)
        if (not safe_public_url(url) or host in seen or host==domain or host.endswith("."+domain)
                or domain.endswith("."+host) or host in GENERIC or any(host.endswith("."+g) for g in GENERIC)):
            continue
        title=row.get("title","")[:160]; snippet=row.get("snippet","")[:220]
        hay=title+" "+snippet
        if scope=="domain":
            # Identifies the actual domain, not ambiguous brand-only matches.
            relevant=bool(re.search(r"(?<![a-z0-9.-])"+re.escape(domain)+r"(?![a-z0-9.-])",hay,re.I)
                          or domain in urlsplit(url).path.lower()
                          or (len(domain.split(".")[0]) >= 5 and "review" in hay.casefold()
                              and norm(urlsplit(url).path.rstrip("/").rsplit("/",1)[-1]) == norm(domain.split(".")[0])))
        else:
            ids=[p.get("gtin"),p.get("mpn")]
            id_match=any(x and re.search(r"(?<![a-z0-9])"+re.escape(x)+r"(?![a-z0-9])",hay,re.I) for x in ids)
            title_match=bool(p.get("brand") and len(p["name"].split())>=3 and norm(p["name"]) in norm(title))
            relevant=id_match or title_match
        if not relevant:
            continue
        seen.add(host)
        result.append({"url":url,"title":title,"snippet":snippet,"identifier_match":bool(id_match) if scope=="product" else False})
        if len(result)>=MAX_LINKS:
            break
    return result


def _merchant_rating(soup,domain):
    candidates=[]
    for row in records(soup):
        subject=row.get("itemReviewed",row)
        if not isinstance(subject,dict) or not types(subject)&{"Organization","LocalBusiness","Store","OnlineStore"}:
            continue
        target=subject.get("url")
        try:
            if not isinstance(target,str) or urlsplit(target).scheme not in ("http","https") or urlsplit(target).username is not None or urlsplit(target).password is not None or hostname(target)!=domain:
                continue
        except ValueError:
            continue
        r=rating(row) or rating(subject)
        if r:
            candidates.append(r)
    return candidates[0] if len(candidates)==1 else None


def _verify(row,p,domain,blocked,scope):
    url=row["url"]
    try:
        final,data=fetch(url,blocked,read_seconds=3)
        if not safe_public_url(final) or hostname(final)!=hostname(url):
            return None
        soup=BeautifulSoup(data,"html.parser")
        if renderers.is_challenge(soup):
            return None
    except Exception:
        return None
    if scope=="domain":
        r=_merchant_rating(soup,domain)
        if r:
            return {"kind":"website","source_host":hostname(final),"url":final,**r}
        return None
    found=product(soup)
    if not found:
        return None
    level=match(p,found)
    if level=="unrelated":
        return None
    value={"kind":"product","source_host":hostname(final),"url":final,"match":level,"product":found}
    if level=="exact" and found.get("published_rating"):
        value.update(found["published_rating"])
    return value


def collect(url,p,blocked,settings,cache=None,region="NZ"):
    """Search real identifiers; cap network calls, and only directly verify public leads."""
    if not (searx.enabled(settings) or provider_setting("BRAVE_SEARCH_API_KEY",settings)) or not safe_public_url(url):
        return [],[],[],[],[]
    domain=hostname(url)
    scopes=[("domain",domain,['"'+domain+'" customer reviews retailer check'])]
    if p and product_queries(p):
        identity = ("gtin:"+p["gtin"].zfill(14) if p.get("gtin") else
                    "model:"+norm(p["brand"])+":"+norm(p["mpn"])+":"+norm(p["name"]) if p.get("brand") else None)
        if identity:
            identity += ":"+json.dumps(p["variants"],sort_keys=True,separators=(",",":"))
        scopes.append(("product",identity,regional_queries(p,region)))
    # Paid Brave stays at one query per investigation, prioritize exact product.
    if not searx.enabled(settings):
        cache=None # Brave standard result-storage terms prohibit reuse.
        scopes=scopes[-1:]
        scopes=[(a,b,c[:1]) for a,b,c in scopes]
    leads=[]
    cache_keys={}
    with ThreadPoolExecutor(max_workers=3) as pool:
        for scope,key,queries in scopes:
            key=f"{region}:{key}" if key else None
            cached=cache.get(scope,key) if cache and key else None
            if cached:
                cached=[row for row in cached if safe_public_url(row.get("url",""))
                        and hostname(row["url"])!=domain and not hostname(row["url"]).endswith("."+domain)]
            if not cached:
                batches=[]
                jobs=[pool.submit(query_links,q,blocked,settings) for q in queries]
                for task in jobs:
                    try:
                        batches.append(task.result())
                    except Exception:
                        pass
                rows=[row for group in zip_longest(*batches) for row in group if row is not None]
                rows=_relevant(rows,scope,p,domain,blocked)
                if cache and key:
                    cache_keys[scope]=key
            else:
                rows=cached
            for row in rows:
                leads.append((scope,row))
        # At most six direct reads, three per evidence family, no renderers,
        # bypass or retries. Prioritize exact identifier results.
        jobs=[]
        for scope in ("product","domain"):
            jobs.extend((row,pool.submit(_verify,row,p,domain,blocked,scope),scope)
                        for s,row in [x for x in leads if x[0]==scope][:3])
        checks=[]
        for row,task,scope in jobs:
            try:
                result=task.result()
            except Exception:
                continue
            if result:
                checks.append(result)
    if cache:
        for scope,key in cache_keys.items():
            verified=[{"url": x["url"]} for x in checks
                      if x["kind"]==("website" if scope=="domain" else "product")
                      and (x["kind"]=="website" or x.get("match") in ("exact","possible"))]
            verified=[row for row in verified if redact_credentials(row,settings)==row]
            if verified:
                cache.put(scope,key,verified)
    evidence=[]; reviews=[]; offers=[]; possible=[]; listings=[]
    for scope,row in leads[:8]:
        check=next((x for x in checks if hostname(x["url"])==hostname(row["url"]) and x["kind"]==("website" if scope=="domain" else "product")),None)
        facts=[row["title"] or hostname(row["url"])]
        if row.get("observed_at"):
            facts.append("Previously verified public reference. The current page was checked again where possible.")
        if check and check.get("rating") is not None:
            vote={key:check[key] for key in ("kind","source_host","url","rating","count")}
            reviews.append(vote)
            facts.append(f'Published rating {vote["rating"]:.1f}/5 from {vote["count"]} ratings or reviews. Not independently audited.')
        if check and check["kind"]=="product":
            if check["match"]=="exact":
                facts.append("Matching product identifiers on the page.")
                row_listing=listing_record(p,check["product"],check["url"],region)
                # A supplier/wholesale lead is not a single-item retail offer.
                wholesale=bool(re.search(r"\b(?:wholesale|MOQ|minimum order|bulk quantity)\b",row["title"]+" "+row["snippet"],re.I))
                if wholesale:
                    row_listing["listed_saving"]=None
                    row_listing["note"]="Possible trade or wholesale listing. Minimum quantity and shipping may differ; not a verified retail comparison."
                    facts.append("Possible wholesale listing; not a comparable retail price.")
                listings.append(row_listing)
                found=None if wholesale else comparable_offer(p,check["product"],check["url"])
                if found:
                    offers.append(found)
                    facts.append(f'Listed {found["currency"]} {found["price"]}; checkout total not verified.')
            else:
                possible.append({"url":row["url"],"retailer":hostname(row["url"]),"reason":"Name or model resembles the original, but exact brand, barcode or variant is not confirmed.",
                                 "region":regions.group(region,check["product"].get("seller_country","")),"seller_country":regions.REGIONS.get(check["product"].get("seller_country",""),"")})
                facts.append("Possible shared model. Not an identical product or verified cheaper offer.")
        elif scope=="product":
            possible.append({"url":row["url"],"retailer":hostname(row["url"]),"region":"unknown","reason":"Earlier matching reference; current identity and price not verified." if row.get("observed_at") else ("Search result mentions the model or barcode; the page was not verified." if row.get("identifier_match") else "Search result resembles the product name; exact identity and price not verified.")})
            facts.append("Unverified product search reference. Listing and price not verified.")
        elif not check:
            facts.append("Independent search reference only. Claims not verified.")
        evidence.append({"source":"Product research" if scope=="product" else "Shop reputation research","url":row["url"],"facts":facts})
    return evidence,reviews,sorted(offers,key=lambda x:Decimal(x["price"])),possible,listings


def _rating(votes,kind):
    unique={}
    for row in votes:
        if row["kind"]==kind:
            host=row["source_host"]
            # Group subdomains rather than treating each as an independent
            # publisher. Common multi-part country suffixes are handled.
            parts=host.split(".")
            root=".".join(parts[-3:]) if len(parts)>=3 and parts[-2] in ("co","com","org","net","ac","gov") and len(parts[-1])==2 else ".".join(parts[-2:])
            unique.setdefault(root,row)
    rows=[]
    seen_votes=set()
    for row in unique.values():
        vote=(row["rating"],row["count"])
        if vote not in seen_votes:
            seen_votes.add(vote)
            rows.append(row)
    if len(rows)<2:
        detail="Not enough relevant published ratings to assign a score."
        if rows:
            detail=f'One site lists {rows[0]["rating"]:.1f}/5 from {rows[0]["count"]} ratings or reviews. More evidence is needed.'
        return {"score":None,"label":"Not rated","confidence":"Low","sources":len(rows),"detail":detail}
    values=[row["rating"] for row in rows]
    score=round(sum(values)/len(values)*20)
    return {"score":score,"label":"Mostly positive" if score>=75 else "Mixed" if score>=50 else "Mostly negative",
            "confidence":"Moderate" if max(values)-min(values)<=1 else "Low","sources":len(rows),
            "detail":"Published review ratings from separate sites. Publisher independence and review authenticity are not verified."}


def assessment(evidence,p,reviews,offers=None,possible=None,listings=None,region="NZ",*,region_source="selected"):
    website=_rating(reviews,"website")
    if any("verified_threat" in row.get("signals",[]) for row in evidence):
        website={"score":None,"label":"Dangerous link","confidence":"High","sources":0,
                 "detail":"A threat intelligence provider reported this exact link. Avoid opening or paying."}
    from .threat_feeds import LABELS
    safety_sources={"Google Web Risk",*LABELS.values()}
    completed_active = any(any(s in ("active_scan_clear","active_scan_concern") for s in row.get("signals",[])) for row in evidence)
    website["safety"]="Known threat reported" if website["label"]=="Dangerous link" else (
        "No known threat reported by the source checked" if any(row.get("source") in safety_sources for row in evidence) else "No threat reported by the completed active scan" if completed_active else "Known-dangerous-link check unavailable")
    product_rating=_rating(reviews,"product")
    if not p:
        product_rating["detail"]="No single identifiable product listing was confirmed."
    product_rating["listing"]=({k:p[k] for k in ("name","brand","mpn","gtin","price","currency","stock","published_rating") if k in p} if p else None)
    signals={signal for row in evidence for signal in row.get("signals",[])}
    warnings=[]
    if "active_scan_concern" in signals:
        warnings.append("A scan flagged a possible security concern. Do not enter payment details until you verify the shop independently.")
        if website["label"] != "Dangerous link":
            website["safety"]="Possible security concern reported"
    if "unencrypted_page" in signals:
        warnings.append("The shop page was not encrypted. Do not enter payment or login details.")
    if "redirected_host" in signals:
        warnings.append("The submitted link opened a different hostname. Check that it is the intended shop.")
    if "recent_domain" in signals:
        warnings.append("Registry data says the domain is less than 90 days old. New shops can be legitimate; verify who runs it.")
    if website["score"] is not None and website["score"]<50:
        warnings.append("The available published shop ratings are mostly negative.")
    if product_rating["score"] is not None and product_rating["score"]<50:
        warnings.append("The available published product ratings are mostly negative.")
    advice = "Check the actual seller, returns policy and secure payment options before buying."
    if website["label"]=="Dangerous link":
        advice="Avoid opening this link or paying. If you already paid, contact your payment provider."
    elif website["score"] is not None and website["score"]<75:
        advice="Read recent customer complaints and check the seller's refund policy and payment protection."
    elif offers:
        advice="Compare total prices, shipping, seller and returns before choosing an offer."
    return {"website":website,"product":product_rating,"offers":offers or [],"possible_matches":possible or [],
            "reviews":reviews,"warnings":warnings,"listings":listings or [],"region":region,"region_name":regions.REGIONS[region],"region_source":region_source,
            "seller_country":regions.REGIONS.get((p or {}).get("seller_country",""),""),"coverage":{"reputation_sources":website["sources"],"product_review_sources":product_rating["sources"],
                        "product_identified":bool(p),
                        "threat_check":completed_active or any(row.get("source") in safety_sources for row in evidence),
                        "website_read":any(row.get("source","").startswith("Retailer website") for row in evidence),
                        "registration_check":any(row.get("source")=="Domain registration (RDAP)" for row in evidence),
                        "public_history":any(row.get("source")=="urlscan.io public sightings" for row in evidence)},
            "advice":advice+" On marketplaces, the actual seller may differ from the site. Social-media advertising and low prices alone do not prove a scam."}
