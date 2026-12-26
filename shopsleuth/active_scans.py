"""Opt-in active scan clients. Never expose scan IDs, screenshots or raw responses."""
import time
import uuid
from urllib.parse import urlsplit
from .sources import provider_json
from .research import safe_public_url

LABELS = {"checkphish": "CheckPhish active scan", "urlscan_private": "urlscan.io private scan"}
DOCS = {"checkphish": "https://bolster.ai/kbarticles/scan-apis-for-checkphish-users",
        "urlscan_private": "https://docs.urlscan.io/pages/visibility"}
CHECK = "https://developers.bolster.ai/api/neo/scan"
URLSCAN = "https://urlscan.io/api/v1"
CONCERNS = {"phish", "likely_phish", "suspicious", "scam", "hacked_website", "cryptojacking"}

def eligible(url):
    return safe_public_url(url) and urlsplit(url).scheme == "https"

def identifier(value):
    if not isinstance(value,str):
        raise ValueError("Invalid scan response")
    return str(uuid.UUID(value))

def private_quota(key):
    data = provider_json(URLSCAN + "/quotas", headers={"API-Key": key}, deadline=3)
    limits = data["limits"]["private"]
    for period in ("day","hour","minute"):
        limit = limits[period]
        if (type(limit.get("limit")) is not int or limit["limit"] <= 0 or
                type(limit.get("remaining")) is not int or not 0 < limit["remaining"] <= limit["limit"] or
                type(limit.get("used")) is not int or not 0 <= limit["used"] < limit["limit"]):
            raise ValueError("Private scan allowance unavailable")
    return True

def evidence(name, concern):
    if concern is None:
        facts = ["The scan has not returned a conclusive result. Do not treat this as a safety check."]
        signals = []
    elif concern:
        facts = ["The scanner flagged a possible security concern. Avoid entering payment details until you verify the shop independently."]
        signals = ["active_scan_concern"]
    else:
        facts = ["The scanner reported no threat in this scan. This does not establish that the shop is legitimate."]
        signals = ["active_scan_clear"]
    return {"source": LABELS[name], "url": DOCS[name], "facts": facts, "signals": signals}

def run_scan(name,key,url):
    if name not in LABELS or not key or not eligible(url):
        raise ValueError("Scan unavailable")
    if name == "checkphish":
        submitted = provider_json(CHECK, body={"apiKey":key,"urlInfo":{"url":url},"scanType":"quick"}, deadline=3)
        scan_id = identifier(submitted.get("jobID"))
    else:
        private_quota(key)
        submitted = provider_json(URLSCAN + "/scan", headers={"API-Key":key},
                                  body={"url":url,"visibility":"private"}, deadline=3)
        if submitted.get("visibility") != "private" or submitted.get("url") != url:
            raise ValueError("Private visibility or URL not confirmed")
        scan_id = identifier(submitted.get("uuid"))
    # No repeat submission. The request may finish after our bounded polling window.
    until = time.monotonic() + (24 if name == "urlscan_private" else 17)
    for attempt in range(3):
        pause = 10 if name == "urlscan_private" and attempt == 0 else 4
        if time.monotonic() + pause >= until:
            break
        time.sleep(pause)
        if name == "checkphish":
            result = provider_json(CHECK + "/status", body={"apiKey":key,"jobID":scan_id}, deadline=3)
            if result.get("status") != "DONE":
                continue
            if identifier(result.get("job_id",result.get("jobID"))) != scan_id or result.get("url") != url:
                raise ValueError("Scan result identity mismatch")
            status = result.get("disposition")
            return evidence(name, True if status in CONCERNS else False if status == "clean" else None)
        result = provider_json(URLSCAN + "/result/" + scan_id + "/", headers={"API-Key":key},
                               deadline=3, maximum=4*1024*1024, pending_status=404)
        if result is None:
            continue
        task = result.get("task",{})
        if task.get("visibility") != "private" or task.get("url") != url or identifier(task.get("uuid")) != scan_id:
            raise ValueError("Result privacy or identity mismatch")
        if result.get("page",{}).get("url") != url:
            return evidence(name,None)
        verdict = result.get("verdicts",{}).get("overall",{}).get("malicious")
        return evidence(name, verdict if type(verdict) is bool else None)
    return evidence(name,None)

