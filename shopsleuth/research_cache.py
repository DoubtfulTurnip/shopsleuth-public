"""Private, bounded 60-day public research-lead cache. Never caches verdicts or prices."""
import json
import hmac
import hashlib
import time

from .db import connection
from .research import safe_public_url, hostname

TTL=60*86400
MAX_ROWS=1600

def source_scope(settings,blocked):
    # This cache contains only validated public source references independent
    # of AI, threat and credentialed search providers. Keep compatible results
    # across app releases; any actual local search route/policy change misses.
    if settings.get("SHOPSLEUTH_SEARXNG_ENABLED")!="1" or not settings.get("SHOPSLEUTH_SEARXNG_URL"):
        return None
    scope=json.dumps({"version":1,"endpoint":settings["SHOPSLEUTH_SEARXNG_URL"],
                      "blocked":sorted(set(blocked))},sort_keys=True)
    return hashlib.sha256(scope.encode()).hexdigest()


class ResearchCache:
    def __init__(self,path,secret,scope,job_id=None):
        self.path,self.secret,self.scope,self.job_id=path,secret,scope,job_id

    def allowed(self,db):
        return self.job_id is None or db.execute(
            "SELECT 1 FROM community_eligibility WHERE job_id=?", (self.job_id,)).fetchone() is not None

    def key(self,kind,value):
        if kind not in ("domain","product") or not self.scope or not self.secret:
            raise ValueError("Invalid research cache scope")
        return hmac.digest(self.secret.encode(),f"shopsleuth:research:v1:{self.scope}:{kind}:{value}".encode(),"sha256").hex()

    def get(self,kind,value,*,now=None):
        now=int(time.time()) if now is None else now
        with connection(self.path) as db:
            if not self.allowed(db):
                return None
            row=db.execute("SELECT result FROM research_cache WHERE cache_key=? AND expires>?",
                           (self.key(kind,value),now)).fetchone()
        if row:
            try:
                return json.loads(row["result"])
            except (ValueError,TypeError):
                return None
        return None

    def put(self,kind,value,rows,*,now=None):
        now=int(time.time()) if now is None else now
        # Never persist free-text snippets from an upstream search. Public links
        # are independently validated before use; no owner, user notes, private
        # URL, credential or raw search query is stored.
        data=[{"url":row["url"],"title":hostname(row["url"]),"snippet":"","observed_at":now}
              for row in rows[:5] if isinstance(row,dict) and safe_public_url(row.get("url",""))]
        if not data:
            return
        with connection(self.path) as db:
            db.execute("BEGIN IMMEDIATE")
            if not self.allowed(db):
                return
            db.execute("DELETE FROM research_cache WHERE expires<=?",(now,))
            db.execute("INSERT OR REPLACE INTO research_cache VALUES (?,?,?)",
                       (self.key(kind,value),json.dumps(data),now+TTL))
            db.execute("DELETE FROM research_cache WHERE cache_key IN (SELECT cache_key FROM research_cache ORDER BY expires DESC LIMIT -1 OFFSET ?)",(MAX_ROWS,))
