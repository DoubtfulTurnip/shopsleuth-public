"""Regional grouping is based on explicit seller evidence, never a TLD or currency."""
from unittest import TestCase
from shopsleuth import research
from test_research_report import extract, PRODUCT

class RegionTests(TestCase):
    def test_explicit_seller_country_and_delivery_are_separate(self):
        p=extract({**PRODUCT,"offers":{**PRODUCT["offers"],
          "seller":{"@type":"Organization","address":{"addressCountry":"Australia"}},
          "shippingDetails":{"shippingDestination":{"addressCountry":"NZ"}}}})
        self.assertEqual(p["seller_country"],"AU")
        self.assertIn("NZ",p["delivery_countries"])
        row=research.listing_record(extract(),p,"https://overseas.co.nz/shop","NZ")
        self.assertEqual(row["region"],"worldwide")
        self.assertTrue(row["delivery_listed"])
        unknown=research.listing_record(extract(),extract(),"https://shop.co.nz/product","NZ")
        self.assertEqual(unknown["region"],"unknown")

    def test_overseas_currency_still_shown_without_saving(self):
        p=extract({**PRODUCT,"offers":{**PRODUCT["offers"],"price":"19.00","priceCurrency":"USD",
                   "seller":{"address":{"addressCountry":"US"}}}})
        result=research.listing_record(extract(),p,"https://shop.example/item","NZ")
        self.assertEqual(result["currency"],"USD")
        self.assertEqual(result["region"],"worldwide")
        self.assertIsNone(result["listed_saving"])

    def test_local_and_worldwide_queries_use_selected_country(self):
        queries=research.regional_queries(extract(),"AU")
        self.assertTrue(any("Australia" in q for q in queries))
        self.assertTrue(any("Australia" not in q for q in queries))
        self.assertFalse(any("New Zealand" in q for q in queries))


    def test_job_region_partitions_completed_report_reuse(self):
        from shopsleuth import db
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as temp:
            path=str(Path(temp)/"db")
            db.initialise(path)
            first=db.enqueue(path,"owner","https://shop.example/item",region="NZ",evidence_scope="scope")
            self.assertEqual(db.claim(path)["region"],"NZ")
            db.finish(path,first,{"evidence":[]},evidence_scope="scope")
            self.assertEqual(db.enqueue(path,"owner","https://shop.example/item",region="NZ",evidence_scope="scope"),first)
            second=db.enqueue(path,"owner","https://shop.example/item",region="AU",evidence_scope="scope")
            self.assertNotEqual(second,first)
            self.assertEqual(db.claim(path)["region"],"AU")
    def test_auto_uses_product_country_and_not_shipping(self):
        from shopsleuth import regions
        p=extract({**PRODUCT,"offers":{**PRODUCT["offers"],
          "seller":{"address":{"addressCountry":"Australia"}},
          "shippingDetails":{"shippingDestination":{"addressCountry":"NZ"}}}})
        self.assertEqual(regions.resolve("AUTO", p, "https://shop.co.nz/item"), ("AU","seller"))
        self.assertEqual(regions.resolve("NZ", p, "https://shop.co.nz/item"), ("NZ","selected"))
        self.assertEqual(regions.resolve("WORLD", p, "https://shop.co.nz/item"), ("WORLD","selected"))

    def test_market_estimates_are_not_seller_locations(self):
        from shopsleuth import regions
        p=extract()
        self.assertEqual(regions.resolve("AUTO",p,"https://shop.co.nz/item"),("NZ","currency_domain"))
        self.assertEqual(regions.resolve("AUTO",p,"https://shop.example/item"),("NZ","currency"))
        self.assertEqual(regions.resolve("AUTO",p,"https://shop.com.au/item"),("WORLD","conflict"))
        self.assertEqual(regions.resolve("AUTO",{},"https://shop.co.nz/item"),("NZ","domain"))
        self.assertEqual(regions.resolve("AUTO",{"currency":"EUR"},"https://shop.de/item"),("DE","domain"))
        self.assertEqual(regions.resolve("AUTO",{"currency":"EUR"},"https://shop.example/item"),("WORLD","unknown"))
        self.assertEqual(regions.resolve("AUTO",{"currency":"USD"},"https://shop.io/item"),("WORLD","unknown"))
        self.assertEqual(regions.resolve("AUTO",{"delivery_countries":["NZ"]},"https://shop.example/item"),("WORLD","unknown"))
        self.assertEqual(regions.country_code("AUTO"),"")
        self.assertEqual(regions.group("NZ",p.get("seller_country","")),"unknown")

    def test_default_auto_uses_resolved_country_in_research_and_report(self):
        from unittest.mock import patch
        from shopsleuth import investigate
        from test_research_report import html
        url="https://shop.co.nz/item"
        with patch.object(investigate,"fetch",return_value=(url,html(PRODUCT))), \
             patch.object(research,"collect",return_value=([],[],[],[],[])) as collect:
            report=investigate.investigate(url,(),settings={})
        self.assertEqual(collect.call_args.kwargs["region"],"NZ")
        self.assertEqual(report["shopping"]["region"],"NZ")
        self.assertEqual(report["shopping"]["region_source"],"currency_domain")
        self.assertFalse(report["shopping"]["seller_country"])

    def test_auto_does_not_guess_when_product_page_is_unavailable(self):
        from unittest.mock import patch
        from shopsleuth import investigate
        with patch.object(investigate,"fetch",side_effect=investigate.FetchFailure("HTTP 429")), \
             patch.object(investigate,"search",return_value=[]) as search:
            report=investigate.investigate("https://shop.co.nz/item",(),region="AUTO",settings={})
        self.assertEqual(search.call_args.kwargs["region"],"WORLD")
        self.assertEqual(report["shopping"]["region_source"],"unknown")

    def test_automatic_and_worldwide_job_preferences_stay_distinct(self):
        from shopsleuth import db
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as temp:
            path=str(Path(temp)/"db")
            db.initialise(path)
            first=db.enqueue(path,"owner","https://shop.example/item",evidence_scope="scope")
            self.assertEqual(db.claim(path)["region"],"AUTO")
            db.finish(path,first,{"evidence":[]},evidence_scope="scope")
            second=db.enqueue(path,"owner","https://shop.example/item",region="WORLD",evidence_scope="scope")
            self.assertNotEqual(second,first)
            self.assertEqual(db.claim(path)["region"],"WORLD")
    def test_auto_does_not_use_private_or_redirected_listing_clues(self):
        from unittest.mock import patch
        from shopsleuth import investigate
        from test_research_report import html
        for url, final in (
            ("https://shop.co.nz/item?order=secret","https://shop.co.nz/item?order=secret"),
            ("https://shop.co.nz/item","https://shop.com.au/item"),
        ):
            with self.subTest(url=url, final=final), \
                 patch.object(investigate,"fetch",return_value=(final,html(PRODUCT))), \
                 patch.object(research,"collect",return_value=([],[],[],[],[])), \
                 patch.object(investigate,"search",return_value=[]):
                report=investigate.investigate(url,(),region="AUTO",settings={})
            self.assertEqual(report["shopping"]["region"],"WORLD")
            self.assertEqual(report["shopping"]["region_source"],"unknown")
