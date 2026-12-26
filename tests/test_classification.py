"""Conservative community classification, based on fresh retailer evidence."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from bs4 import BeautifulSoup
from cryptography.fernet import Fernet

from shopsleuth import db, investigate, worker
from shopsleuth.classification import ordinary_product


URL = "https://merchant.example/product/coffee-machine"
PRODUCT = {"@type": "Product", "name": "Example Coffee Machine",
           "category": "Home & Garden > Kitchen Appliances > Coffee Machines",
           "offers": {"@type": "Offer", "priceCurrency": "NZD", "price": "499.00"}}


def html(record=PRODUCT, *, title="Example Coffee Machine", extra=""):
    return (f"<title>{title}</title><script type='application/ld+json'>"
            + json.dumps(record, ensure_ascii=False)
            + "</script>" + extra).encode("utf-8")


class ClassificationTests(unittest.TestCase):
    def classify(self, record=PRODUCT, *, title="Example Coffee Machine", extra="", url=URL, final=URL):
        return ordinary_product(BeautifulSoup(html(record, title=title, extra=extra), "html.parser"), url, final)

    def test_positive_ordinary_product_evidence(self):
        self.assertTrue(self.classify())
        cases = [
            ("Kitchen > Kettles", "Electric Kettle"),
            ("Electronics > Computers > Laptops", "Example Laptop"),
            ("Furniture", "Oak Coffee Table"),
            ("Garden Tools", "Garden Rake"),
            ("Board Games", "Classic Board Game"),
        ]
        for category, name in cases:
            with self.subTest(category=category):
                self.assertTrue(self.classify(PRODUCT | {"name": name, "category": category}, title=name))
        # Normal report extraction accepts a standard Product graph.
        self.assertTrue(self.classify({"@graph": [{"@type": "WebSite", "name": "Example"}, PRODUCT]}))

    def test_unknown_and_dual_use_items_are_not_classified_by_url(self):
        for record in (
            PRODUCT | {"category": ""},
            PRODUCT | {"category": "Home & Garden"},
            PRODUCT | {"category": "Books"},
            PRODUCT | {"category": ["Coffee Machines", "Health"]},
            PRODUCT | {"category": "Restricted > Coffee Machines"},
            PRODUCT | {"name": "Unknown model"},
            PRODUCT | {"name": "Exercise Massager"},
            PRODUCT | {"offers": None},
            PRODUCT | {"offers": {"priceCurrency": "NZD", "price": "contact us"}},
            PRODUCT | {"@type": ["Product", "MedicalDevice"]},
        ):
            with self.subTest(record=record):
                self.assertFalse(self.classify(record))
        self.assertFalse(ordinary_product(BeautifulSoup("<title>Coffee Machine</title>", "html.parser"), URL, URL))

    def test_sensitive_signals_veto_positive_name_and_category(self):
        cases = [
            "adult sex toy", "erotic vibrator", "intimate lubricant", "medical device",
            "fertility monitor", "pregnancy product", "medication", "political campaign",
            "religious prayer", "hearing aid", "menstrual care", "incontinence pad",
            "funeral memorial", "firearm", "gambling casino", "cannabis", "sexual health",
            "18+ age restricted", "sensitive \u200b hidden", "ｓｅｘ toy",
        ]
        for description in cases:
            with self.subTest(description=description):
                self.assertFalse(self.classify(PRODUCT | {"description": description}))
        self.assertFalse(self.classify(PRODUCT | {"name": "Adult Coffee Machine"}))
        self.assertFalse(self.classify(title="Adult shop Coffee Machine"))
        self.assertFalse(self.classify(extra="<h1>Personal health Coffee Machine</h1>"))
        self.assertFalse(self.classify(extra='<meta property="og:description" content="adult item">'))

    def test_conflicting_nested_oversized_and_incomplete_evidence(self):
        other = PRODUCT | {"name": "Another Coffee Machine"}
        for record in ([PRODUCT, other], {"@graph": [PRODUCT, other]},
                       PRODUCT | {"isRelatedTo": other},
                       {"@graph": [PRODUCT, {"@type": "ItemList", "itemListElement": [other]}]},
                       PRODUCT | {"description": "x" * 13000}):
            self.assertFalse(self.classify(record))
        for extra in (
            '<script type="application/ld+json">broken</script>',
            '<meta property="product:category" content="Medical Devices">',
            '<meta property="PRODUCT:CATEGORY" content="Medical Devices">',
            '<script type="application/ld+json">{"@type":"BreadcrumbList","itemListElement":[{"name":"Adult Items"}]}</script>',
            '<meta property="og:type" content="article">',
            "<h1>Not the same item</h1>", "<h1>Coffee Machine</h1><h1>Another item</h1>",
            '<meta property="og:title" content="Different product">',
            '<script type="application/ld+json">{"@type":"Product","name":"Conflicting item"}</script>',
        ):
            self.assertFalse(self.classify(extra=extra))
        self.assertFalse(self.classify(url=URL + "?q=private", final=URL + "?q=private"))
        self.assertFalse(self.classify(final=URL + "/redirect"))
        for slug in ("adult", "%73ex-toy", "%2573ex-toy"):
            url = URL + "/" + slug
            self.assertFalse(self.classify(url=url, final=url))

    def test_classification_stays_out_of_report_and_provider_arguments(self):
        observed = []
        with patch.object(investigate, "fetch", return_value=(URL, html())), \
                patch.object(investigate, "threat", return_value=[]), \
                patch.object(investigate, "search", return_value=[]), \
                patch.object(investigate, "synthesis", return_value=None) as synthesis:
            report = investigate.investigate(URL, (), settings={}, classify=observed.append)
        self.assertEqual(observed, [True])
        self.assertNotIn("community", json.dumps(report))
        self.assertNotIn("Coffee Machines", json.dumps(report))
        self.assertEqual(synthesis.call_args.args[0], report["evidence"])
        self.assertEqual(synthesis.call_args.kwargs, {"settings": {}})

    def test_worker_classifies_fresh_direct_product_for_each_owner(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "db")
            db.initialise(path)
            key = Fernet.generate_key().decode()
            first = db.enqueue(path, "first", URL, community_candidate=True)
            with patch.object(worker.Config, "DATABASE", path), \
                 patch.object(worker.Config, "SHOPSLEUTH_SETTINGS_KEY", key), \
                 patch.object(worker.Config, "BLOCKED_SUFFIXES", ()), \
                 patch.object(investigate, "fetch", return_value=(URL, html())) as fetch, \
                 patch.object(investigate, "threat", return_value=[]), \
                 patch.object(investigate, "search", return_value=[]), \
                 patch.object(investigate, "synthesis", return_value=None):
                with patch.object(worker, "claim", side_effect=[db.claim(path), StopIteration]):
                    with self.assertRaises(StopIteration):
                        worker.run()
                self.assertEqual(fetch.call_count, 1)
                second = db.enqueue(path, "second", URL, community_candidate=True)
                with patch.object(worker, "claim", side_effect=[db.claim(path), StopIteration]):
                    with self.assertRaises(StopIteration):
                        worker.run()
                self.assertEqual(fetch.call_count, 2, "Full reports are not reused across owners; only public research references are cached")
            with db.connection(path) as connection:
                self.assertEqual(connection.execute("SELECT eligible FROM community_eligibility WHERE job_id=?",
                                                    (first,)).fetchone()[0], 1)
                self.assertEqual(connection.execute("SELECT eligible FROM community_eligibility WHERE job_id=?",
                                                    (second,)).fetchone()[0], 1)
            self.assertNotIn("community", json.dumps(db.get_job(path, "first", first)))
