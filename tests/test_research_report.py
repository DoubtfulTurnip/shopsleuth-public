"""Regression tests for consumer research, ratings and private research reuse."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from bs4 import BeautifulSoup

from shopsleuth import investigate, research, db, research_cache

URL = "https://shop.example/p/coffee-machine/123.html"
PRODUCT = {"@type":"Product", "name":"Acme Coffee Machine", "brand":{"name":"Acme"},
           "category":"Coffee machines", "gtin13":"9312432032506", "mpn":"EX-5866",
           "offers":{"price":"69.99","priceCurrency":"NZD","availability":"https://schema.org/InStock",
                     "itemCondition":"https://schema.org/NewCondition"}}

def html(record):
    return ("<title>Acme Coffee Machine</title><script type='application/ld+json'>"
            + json.dumps(record) + "</script>").encode()

def extract(record=PRODUCT):
    return research.product(BeautifulSoup(html(record), "html.parser"))

class ConsumerResearchTests(unittest.TestCase):
    def test_targeted_queries_from_product_not_raw_url(self):
        p = extract()
        queries = research.product_queries(p)
        self.assertTrue(any("9312432032506" in x for x in queries))
        self.assertTrue(any("EX-5866" in x and "Coffee Machine" in x for x in queries))
        self.assertNotIn("://", str(queries))
        self.assertFalse(research.safe_public_url(URL+"?token=secret"))
        self.assertFalse(research.safe_public_url("https://shop.example/account/invoice-123"))
        self.assertTrue(research.safe_public_url(URL))

    def test_same_gtin_with_matching_variant_and_currency_is_comparable(self):
        orig = extract()
        other = extract({**PRODUCT, "offers":{**PRODUCT["offers"],"price":"49.99"}})
        self.assertEqual(research.match(orig,other),"exact")
        offer = research.comparable_offer(orig,other,"https://other.example/p/coffee")
        self.assertEqual(offer["saving"],"20.00")
        self.assertEqual(offer["currency"],"NZD")
        for modifications in ({"priceCurrency":"USD"},{"availability":"https://schema.org/OutOfStock"},
                              {"itemCondition":"https://schema.org/UsedCondition"}):
            other = extract({**PRODUCT,"offers":{**PRODUCT["offers"],**modifications}})
            self.assertIsNone(research.comparable_offer(orig,other,"https://other.example/p/coffee"))

    def test_model_only_different_brand_is_possible_not_exact(self):
        other = extract({**PRODUCT, "gtin13":"", "brand":"Other"})
        self.assertEqual(research.match(extract(),other),"possible")
        self.assertIsNone(research.comparable_offer(extract(),other,"https://other.example/p/coffee"))

    def test_no_score_from_threat_negative_dns_or_snippets(self):
        e = [{"source":"Google Web Risk","facts":["No matches"],"signals":[]},
             {"source":"Public DNS context","facts":["Domain resolves"]},
             {"source":"Search reference","facts":["five stars"],"url":"https://reviews.example/foo"}]
        r = research.assessment(e,extract(),[])
        self.assertIsNone(r["website"]["score"])
        self.assertIsNone(r["product"]["score"])
        self.assertEqual(r["website"]["label"],"Not rated")

    def test_observed_warning_signals_do_not_create_a_false_scam_score(self):
        r=research.assessment([{"signals":["recent_domain","redirected_host","unencrypted_page"]}],extract(),[])
        self.assertEqual(len(r["warnings"]),3)
        self.assertIsNone(r["website"]["score"])
        self.assertIn("New shops can be legitimate"," ".join(r["warnings"]))

    def test_threat_override_and_independent_review_deduplication(self):
        r=research.assessment([{"signals":["verified_threat"]}],None,[])
        self.assertEqual(r["website"]["label"],"Dangerous link")
        votes=[{"kind":"product","source_host":"example.com","rating":4,"count":50},
               {"kind":"product","source_host":"example.com","rating":5,"count":900}]
        self.assertIsNone(research.assessment([],extract(),votes)["product"]["score"])
        votes.append({"kind":"product","source_host":"other.example","rating":2,"count":40})
        rating=research.assessment([],extract(),votes)["product"]
        self.assertIsNotNone(rating["score"])
        self.assertIn(rating["confidence"],("Low","Moderate"))

    def test_real_pipeline_searches_extracted_identity_and_omits_unrelated_results(self):
        other={**PRODUCT,"offers":{**PRODUCT["offers"],"price":"49.99"}}
        with patch.object(investigate,"fetch",return_value=(URL,html(PRODUCT))), \
             patch.object(research,"query_links",return_value=[
                 {"url":"https://en.wikipedia.org/wiki/World_Wide_Web","title":"World Wide Web","snippet":""},
                 {"url":"https://other.example/p/coffee","title":"Acme Coffee Machine EX-5866","snippet":"9312432032506"}
             ]), patch.object(research,"fetch",return_value=("https://other.example/p/coffee", html(other))):
            report=investigate.investigate(URL,(),settings={"SHOPSLEUTH_SEARXNG_ENABLED":"1"})
        self.assertNotIn("World Wide Web",str(report))
        self.assertEqual(report["shopping"]["offers"][0]["saving"],"20.00")
        self.assertEqual(report["shopping"]["website"]["label"],"Not rated")
        self.assertEqual(report["shopping"]["product"]["label"],"Not rated")

    def test_catalogue_model_query_never_turns_wholesale_lead_into_cheaper_offer(self):
        url="https://shop.example/p/acme-long-handled-desk-lamp/R1234567.html"
        fixture={"@type":"Product","name":"Acme Long Handled Desk Lamp","brand":"Acme",
                 "mpn":"EX-5866","gtin13":"9312432032506","offers":{"price":"69.99","priceCurrency":"NZD",
                 "availability":"https://schema.org/InStock","itemCondition":"https://schema.org/NewCondition"}}
        source="https://sourcing.example/product/EX-5866"
        review="https://reviews.example/company-reviews/store/shop"
        rows=[{"url":"https://en.wikipedia.org/wiki/World_Wide_Web","title":"World Wide Web","snippet":""},
              {"url":source,"title":"EX-5866 desk lamp manufacturer US$19","snippet":"Wholesale MOQ"},
              {"url":review,"title":"Shop Reviews","snippet":"Customer reviews"}]
        with patch.object(investigate,"fetch",return_value=(url,html(fixture))),              patch.object(research,"query_links",return_value=rows) as search,              patch.object(research,"fetch",side_effect=ValueError("Unavailable")):
            report=investigate.investigate(url,(),settings={"SHOPSLEUTH_SEARXNG_ENABLED":"1"})
        self.assertEqual(report["shopping"]["product"]["listing"]["price"],"69.99")
        self.assertEqual(report["shopping"]["website"]["label"],"Not rated")
        self.assertEqual(report["shopping"]["offers"],[])
        self.assertIn(source,[r["url"] for r in report["shopping"]["possible_matches"]])
        self.assertIn('"EX-5866"',str(search.call_args_list))
        self.assertNotIn("World Wide Web",str(report))

class ResearchCacheTests(unittest.TestCase):
    def test_separate_scope_expiry_and_no_raw_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=str(Path(tmp)/"db.sqlite")
            db.initialise(path)
            c=research_cache.ResearchCache(path,"secret","scope1")
            c.put("domain","shop.example",[{"title":"Public reference","url":"https://reviews.example/shop","snippet":""}],now=10)
            c.put("product",URL,[{"title":"Product reference","url":"https://other.example/p/coffee","snippet":""}],now=10)
            self.assertEqual(c.get("domain","shop.example",now=11)[0]["title"],"reviews.example")
            self.assertNotEqual(c.get("domain","shop.example",now=11),c.get("product",URL,now=11))
            self.assertIsNone(research_cache.ResearchCache(path,"secret","scope2").get("domain","shop.example",now=11))
            self.assertIsNone(c.get("domain","shop.example",now=10+60*86400))
            with db.connection(path) as con:
                rows=con.execute("select cache_key from research_cache").fetchall()
            self.assertTrue(rows)
            self.assertNotIn("shop.example",str([r[0] for r in rows]))


    def test_verified_reference_reuse_refreshes_prices_without_repeating_searches(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=str(Path(tmp)/"db.sqlite")
            db.initialise(path)
            cache=research_cache.ResearchCache(path,"secret","scope")
            review_url="https://reviews.example/shop.example"
            product_url="https://other.example/p/coffee"
            review={"@type":"Organization","url":"https://shop.example/","aggregateRating":{"ratingValue":4.2,"reviewCount":18}}
            product_data={**PRODUCT,"offers":{**PRODUCT["offers"],"price":"49.99"}}
            def search(query,*args):
                if "shop.example" in query:
                    return [{"url":review_url,"title":"shop.example reviews","snippet":"Public reference"}]
                return [{"url":product_url,"title":"EX-5866 9312432032506","snippet":"Original listing"}]
            def retrieve(url,*args,**kwargs):
                return url,html(review if url==review_url else product_data)
            settings={"SHOPSLEUTH_SEARXNG_ENABLED":"1"}
            with patch.object(research,"query_links",side_effect=search) as queries, patch.object(research,"fetch",side_effect=retrieve) as reads:
                a=research.collect(URL,extract(),(),settings,cache)
                self.assertEqual(a[2][0]["price"],"49.99")
                initial=queries.call_count
                product_data["offers"]["price"]="39.99"
                b=research.collect(URL,extract(),(),settings,cache)
                self.assertEqual(b[2][0]["price"],"39.99")
                self.assertEqual(queries.call_count,initial)
                self.assertGreaterEqual(reads.call_count,4)
            with db.connection(path) as con:
                stored=str([tuple(row) for row in con.execute("SELECT * FROM research_cache")])
            self.assertNotIn("Original listing",stored)
            self.assertNotIn("39.99",stored)
            self.assertNotIn("49.99",stored)

    def test_refresh_bypasses_completed_dedupe_but_not_active_queue(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=str(Path(tmp)/"db.sqlite")
            db.initialise(path)
            first=db.enqueue(path,"owner",URL,evidence_scope="scope")
            db.claim(path)
            db.finish(path,first,{"evidence":[]},evidence_scope="scope")
            self.assertEqual(db.enqueue(path,"owner",URL,evidence_scope="scope"),first)
            second=db.enqueue(path,"owner",URL,evidence_scope="scope",refresh=True)
            self.assertNotEqual(first,second)
            self.assertEqual(db.enqueue(path,"owner",URL,evidence_scope="scope",refresh=True),second)
            self.assertTrue(db.claim(path)["refresh_research"])



    def test_opt_out_during_job_stops_cache_write(self):
        from shopsleuth import community
        with tempfile.TemporaryDirectory() as tmp:
            path=str(Path(tmp)/"db.sqlite")
            db.initialise(path)
            job=db.enqueue(path,"owner",URL,community_candidate=True)
            c=research_cache.ResearchCache(path,"key","scope",job)
            community.set_sharing(path,"owner",False)
            c.put("domain","shop.example",[{"url":"https://reviews.example/shop"}])
            self.assertIsNone(c.get("domain","shop.example"))
            with db.connection(path) as con:
                self.assertEqual(con.execute("SELECT count(*) FROM research_cache").fetchone()[0],0)
