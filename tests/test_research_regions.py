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
