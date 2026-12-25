"""Regression checks for retailer responses and public listing evidence."""
from unittest import TestCase
from unittest.mock import MagicMock, patch

from shopsleuth import investigate
from shopsleuth.fetch import fetch


class RetailerResponseTests(TestCase):
    def report_with_response(self, status, headers=None, html=b"", search_enabled=False):
        response = MagicMock(status=status, headers=headers or {"Content-Type": "text/html"})
        from io import BytesIO
        stream = BytesIO(html)
        response.read1.side_effect = lambda amount, **kw: stream.read(amount)
        pool = MagicMock()
        pool.request.return_value = response
        with patch.dict("os.environ", {"BRAVE_SEARCH_API_KEY": "test" if search_enabled else ""}, clear=True), \
                patch("shopsleuth.fetch.pinned_ip", return_value="93.184.216.34"), \
                patch("shopsleuth.fetch.urllib3.HTTPSConnectionPool", return_value=pool), \
                patch.object(investigate, "search_links", return_value=[
                    ("https://search.example/reference", "A public reference"),
                ]) as search:
            result = investigate.investigate("https://merchant.example/product", ())
        self.assertEqual(pool.request.call_count, 1)
        return result, search

    def test_rate_limited_retailer_is_explicit_without_retry_or_verdict(self):
        result, search = self.report_with_response(429)
        self.assertIn("HTTP 429", " ".join(result["limitations"]))
        self.assertIn("rate limit", " ".join(result["limitations"]).lower())
        self.assertEqual(result["evidence"], [])
        self.assertEqual((result["recommendation"], result["confidence"]), ("Insufficient information", "Low"))
        self.assertIn("No evidence", result["summary"])
        search.assert_not_called()

    def test_configured_search_provides_unverified_references_when_retailer_is_unavailable(self):
        result, search = self.report_with_response(429, search_enabled=True)
        search.assert_called_once()
        self.assertEqual(result["evidence"][0]["source"], "Search reference")
        self.assertIn("not been verified", " ".join(result["evidence"][0]["facts"]))
        self.assertEqual((result["recommendation"], result["confidence"]), ("Insufficient information", "Low"))

    def test_challenge_response_does_not_turn_challenge_title_into_evidence(self):
        result, _ = self.report_with_response(200, {
            "Content-Type": "text/html", "cf-mitigated": "challenge",
        }, b"<title>Just a moment</title>")
        self.assertEqual(result["evidence"], [])
        self.assertIn("verification challenge", " ".join(result["limitations"]))

    def test_forbidden_and_missing_pages_preserve_distinct_reasons(self):
        for code in (403, 404):
            with self.subTest(code=code):
                result, _ = self.report_with_response(code)
                self.assertIn(f"HTTP {code}", " ".join(result["limitations"]))
                self.assertEqual(result["evidence"], [])


class PublicProductTests(TestCase):
    def facts(self, page):
        with patch.object(investigate, "fetch", return_value=("https://merchant.example/product", page)):
            return " ".join(investigate.site("https://merchant.example/product", ())[0]["facts"])

    def test_structured_type_array_and_offer_array_convey_verified_shape_only(self):
        page = b'''<script type="application/ld+json">{
          "@graph": [{"@type": ["Thing", "https://schema.org/Product"], "name": "Coffee Machine",
          "mpn": "BNE800SST", "gtin13": "9312432032506", "offers": [
            {"price": "1099.00", "priceCurrency": "NZD", "availability": "https://schema.org/InStock"}
          ]}]}</script>'''
        facts = self.facts(page)
        for expected in ("Coffee Machine", "NZD 1099.00", "BNE800SST", "9312432032506", "in stock"):
            self.assertIn(expected, facts)
        self.assertIn("not verified", facts.lower())

    def test_multiple_offer_prices_are_not_presented_as_one_listing_price(self):
        page = b'''<script type="application/ld+json">{
          "@type": "Product", "name": "Kettle", "offers": [
            {"price": "49.90", "priceCurrency": "NZD"},
            {"price": "69.90", "priceCurrency": "NZD"}
          ]}</script>'''
        facts = self.facts(page)
        self.assertIn("multiple listed prices", facts)
        self.assertNotIn("49.90", facts)
        self.assertNotIn("69.90", facts)

    def test_explicit_product_metadata_is_a_fallback_when_ld_json_missing(self):
        page = b'''<meta property="og:type" content="product">
            <meta property="og:title" content=" Coffee Machine ">
            <meta property="product:price:amount" content="1099">
            <meta property="product:price:currency" content="NZD">'''
        self.assertIn("Coffee Machine", self.facts(page))
        self.assertIn("NZD 1099", self.facts(page))
