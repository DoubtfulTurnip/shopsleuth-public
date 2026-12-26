"""Passive recent public sightings from urlscan.io; never submits a scan."""
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from .domain_context import approved_domain
from .fetch import HOST, normalise
from .research import safe_public_url
from .sources import provider_json, provider_setting

LABEL="urlscan.io public sightings"
ENDPOINT="https://urlscan.io/api/v1/search"


def sightings(host,key):
    if not isinstance(host,str) or not HOST.fullmatch(host) or not key:
        return []
    data=provider_json(ENDPOINT,params={"q":f"task.visibility:public AND page.domain.keyword:{host} AND date:>now-30d","size":5},
                       headers={"API-Key":key},deadline=7,maximum=256*1024)
    rows=data.get("results")
    if not isinstance(rows,list):
        raise ValueError("Unexpected public sightings response.")
    now=datetime.now(timezone.utc)
    count=0
    for row in rows[:5]:
        if not isinstance(row,dict):
            continue
        task=row.get("task"); page=row.get("page")
        if not isinstance(task,dict) or not isinstance(page,dict) or task.get("visibility")!="public" or page.get("domain")!=host:
            continue
        try:
            url=urlsplit(task["url"])
            when=datetime.fromisoformat(task["time"].replace("Z","+00:00"))
            if url.hostname==host and url.scheme in ("https","http") and when.tzinfo and now-timedelta(days=30)<=when<=now:
                count+=1
        except (KeyError,ValueError,TypeError,AttributeError):
            continue
    return [{"source":LABEL,"url":"https://urlscan.io/docs/search/",
             "facts":[f"{count} recent public sightings returned in a sample of up to five.",
                      "This is historical website observation, not a safety or reputation verdict. No scan was submitted."]}]


def lookup(url,blocked,settings):
    key=provider_setting("URLSCAN_API_KEY",settings)
    if not key or not safe_public_url(url) or not approved_domain(url,blocked):
        return []
    host=urlsplit(normalise(url,blocked)).hostname
    return sightings(host,key)
