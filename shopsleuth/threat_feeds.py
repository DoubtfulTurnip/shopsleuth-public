"""Download-only community feeds, local exact-URL hash matching.

No URL provided by a shopper is sent to these services, and no malicious
link, report URL, feed credential or submitter record is persisted.
"""
import csv
import gzip
import hashlib
import hmac
import io
import re
import time
from datetime import datetime, timezone

import requests

from .db import connection
from .fetch import normalise

TTL = 3600
RETRY_DELAY = 300
MAX_DOWNLOAD = 256 * 1024 * 1024
MAX_EXPANDED = 320 * 1024 * 1024
MAX_ROWS = 1500000
MAX_HASHES = 250000
MAX_LINE = 65536
KEY_PATTERN = r"[A-Za-z0-9_-]{8,256}"
LABELS = {"phishtank": "PhishTank verified phishing feed", "urlhaus": "URLhaus active malware feed"}
ENDPOINTS = {
    "phishtank": "https://data.dev.phishtank.com/data/{key}/online-valid.csv.gz",
    "urlhaus": "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv",
}
REFERENCES = {"phishtank": "https://phishtank.org/developer_info.php",
              "urlhaus": "https://urlhaus.abuse.ch/api/"}


class FeedUnavailable(ValueError):
    """Fixed, credential-free failure message."""
    def __init__(self):
        super().__init__("Threat feed unavailable or outside supported size and format limits.")


def indicator(url):
    try:
        if not isinstance(url, str):
            return None
        return hashlib.sha256(normalise(url, ()).encode()).digest()
    except (ValueError, TypeError, UnicodeError):
        return None


class _BoundedStream(io.RawIOBase):
    """Bound compressed download bytes without holding a feed body in RAM."""
    def __init__(self,chunks,deadline):
        self.chunks=iter(chunks)
        self.deadline=deadline
        self.pending=b""
        self.total=0

    def readable(self):
        return True

    def readinto(self,target):
        if time.monotonic()>self.deadline:
            raise FeedUnavailable()
        while not self.pending:
            chunk=next(self.chunks,None)
            if chunk is None:
                return 0
            self.total+=len(chunk)
            if self.total>MAX_DOWNLOAD or time.monotonic()>self.deadline:
                raise FeedUnavailable()
            self.pending=chunk
        n=min(len(target),len(self.pending))
        target[:n]=self.pending[:n]
        self.pending=self.pending[n:]
        return n


def download(name,key,*,preview=False):
    if name not in ENDPOINTS or not isinstance(key,str) or not re.fullmatch(KEY_PATTERN,key):
        raise FeedUnavailable()
    # Official download paths include a credential. Never propagate the
    # underlying HTTP exception or response body (which can echo that URL).
    expires=time.monotonic()+(15 if preview else 60)
    try:
        with requests.Session() as session:
            session.trust_env=False
            with session.get(ENDPOINTS[name].format(key=key),
                    headers={"User-Agent":"ShopSleuth threat-feed client", "Accept-Encoding":"identity"},
                    timeout=(3,8),allow_redirects=False,stream=True) as response:
                if response.status_code!=200 or response.headers.get("Content-Encoding","identity").lower()!="identity":
                    raise FeedUnavailable()
                with io.BufferedReader(_BoundedStream(response.iter_content(chunk_size=65536),expires)) as stream:
                    if name=="phishtank":
                        with gzip.GzipFile(fileobj=stream) as expanded:
                            return _parse_stream(name,expanded,preview=preview,deadline=expires)
                    return _parse_stream(name,stream,preview=preview,deadline=expires)
    except Exception:
        raise FeedUnavailable() from None


def _parse_stream(name,stream,*,preview=False,deadline=float("inf")):
    """Read only expected CSV columns, hash explicitly active URLs, never store raw records."""
    total=0
    def lines():
        nonlocal total
        while True:
            raw=stream.readline(MAX_LINE+1)
            if not raw:
                return
            total+=len(raw)
            if len(raw)>MAX_LINE or total>MAX_EXPANDED or time.monotonic()>deadline:
                raise FeedUnavailable()
            yield raw.decode("utf-8-sig" if total==len(raw) else "utf-8")
    header=None
    rows=0
    values=set()
    expected={"url","verified","online"} if name=="phishtank" else {"url","url_status"}
    try:
        source=lines()
        for line in source:
            line=line.strip()
            if not line:
                continue
            comment=line.startswith("#")
            fields=next(csv.reader([line.lstrip("# ").strip() if comment else line],strict=True))
            names=[field.strip().strip('"').lower() for field in fields]
            if expected<=set(names) and len(names)==len(set(names)):
                header={field:names.index(field) for field in expected}
                width=len(names)
                break
            if not comment:
                raise FeedUnavailable()
        if not header:
            raise FeedUnavailable()
        for fields in csv.reader(source,strict=True):
            if not fields or (len(fields)==1 and fields[0].startswith("#")):
                continue
            rows+=1
            if rows>MAX_ROWS or len(fields)!=width:
                raise FeedUnavailable()
            active=(fields[header["verified"]].lower()=="yes" and fields[header["online"]].lower()=="yes"
                    if name=="phishtank" else fields[header["url_status"]].lower()=="online")
            if active:
                digest=indicator(fields[header["url"]])
                if digest:
                    values.add(digest)
                    if len(values)>MAX_HASHES:
                        raise FeedUnavailable()
            if preview:
                # An explicit admin test checks the response/key and a sample
                # record only. A partial feed must never be cached or used.
                return values
        if not rows:
            raise FeedUnavailable()
    except (csv.Error,UnicodeError,IndexError,StopIteration):
        raise FeedUnavailable() from None
    return values


def parse(name,raw):
    if name not in LABELS or not isinstance(raw,bytes) or len(raw)>MAX_EXPANDED:
        raise FeedUnavailable()
    return _parse_stream(name,io.BytesIO(raw))


def probe_connection(name,key):
    download(name,key,preview=True)
    return LABELS[name]+" is connected. A sample record was read. The complete feed loads during the next check; no website was scanned."


def snapshot(path,storage_key,name,key,*,now=None):
    """Shared per-provider reference snapshot, refreshed at most hourly.

    Reserve a failed-attempt cooldown in SQLite so worker/admin processes do
    not hammer the provider. Never treat stale/malformed data as a no-match.
    """
    if name not in LABELS or not storage_key or not isinstance(key,str) or not re.fullmatch(KEY_PATTERN,key):
        raise FeedUnavailable()
    now=int(time.time()) if now is None else now
    scope=hmac.digest(storage_key.encode(),f"shopsleuth:threat-feed:v1:{name}:{key}".encode(),"sha256").hex()
    with connection(path) as db:
        db.execute("BEGIN IMMEDIATE")
        row=db.execute("SELECT scope,attempted,checked,payload FROM threat_feed_cache WHERE provider=?",(name,)).fetchone()
        if row and row["scope"]==scope:
            payload=row["payload"]
            checked=row["checked"]
            if (isinstance(payload,bytes) and len(payload)%32==0 and len(payload)<=MAX_HASHES*32
                    and checked is not None and 0<=now-checked<TTL):
                return payload,checked,False
            if 0<=now-row["attempted"]<RETRY_DELAY:
                raise FeedUnavailable()
        db.execute("INSERT INTO threat_feed_cache VALUES (?,?,?,NULL,NULL) ON CONFLICT(provider) DO UPDATE SET scope=excluded.scope,attempted=excluded.attempted,checked=NULL,payload=NULL",
                   (name,scope,now))
    values=download(name,key)
    if not isinstance(values,set) or len(values)>MAX_HASHES or any(not isinstance(x,bytes) or len(x)!=32 for x in values):
        raise FeedUnavailable()
    payload=b"".join(sorted(values))
    with connection(path) as db:
        db.execute("UPDATE threat_feed_cache SET checked=?,payload=? WHERE provider=? AND scope=? AND attempted=?",
                   (now,payload,name,scope,now))
    return payload,now,True


def has_indicator(payload,digest):
    if digest is None:
        return False
    low,high=0,len(payload)//32
    while low<high:
        mid=(low+high)//2
        sample=payload[mid*32:(mid+1)*32]
        if sample==digest:
            return True
        if sample<digest:
            low=mid+1
        else:
            high=mid
    return False


def lookup(path,storage_key,name,key,url,*,now=None):
    payload,checked,_=snapshot(path,storage_key,name,key,now=now)
    matched=has_indicator(payload,indicator(url))
    status=("This exact link is in the downloaded verified online phishing list." if name=="phishtank" else
            "This exact link is in the downloaded recent active malware list.") if matched else (
            "No exact link match in the downloaded community list. This is not proof of safety.")
    return {"source":LABELS[name],"url":REFERENCES[name],"signals":["verified_threat"] if matched else [],
            "facts":[status,"Local comparison only; the submitted link was not sent to the provider.",
                    "Feed downloaded "+datetime.fromtimestamp(checked,timezone.utc).isoformat(timespec="seconds")+"."]}
