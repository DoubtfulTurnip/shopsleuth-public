"""Check the opt-in fixed SearXNG transport and conservative references."""
import json
from unittest import TestCase
from unittest.mock import MagicMock, patch

from shopsleuth import investigate, searx

ENV = {
    "SHOPSLEUTH_SEARXNG_ENABLED": "1",
    "SHOPSLEUTH_SEARXNG_URL": "http://10.253.12.34:8080",
}
PRODUCT = "https://www.retailer.example/products/breville-nespresso-creatista-plus?token=PRIVATE#FRAGMENT"


class SearxIntegrationTests(TestCase):
    def transport(self, responses, env=None, status=200, encoding=None):
        response = MagicMock(status_code=status)
        response.headers.get.side_effect = {
            "Content-Type": "application/json; charset=utf-8",
            "Content-Encoding": encoding,
        }.get
        response.iter_content.return_value = iter(responses)
        session = MagicMock()
        session.__enter__.return_value = session
        session.get.return_value.__enter__.return_value = response
        self.addCleanup(patch.stopall)
        patch.dict("os.environ", ENV if env is None else env, clear=True).start()
        patch.object(searx.requests, "Session", return_value=session).start()
        return session

    def test_transport_is_fixed_and_references_are_not_claims(self):
        rows = [
            {"url": "https://www.retailer.example/products/example#fragment", "title": "Retailer title", "content": "<b>Price?</b>"},
            {"url": "https://manufacturer.example/product", "title": "<em>Manufacturer</em>"},
            {"url": "http://10.0.0.37/secret", "title": "Internal"},
            {"url": "https://user:pass@external.example/", "title": "Credentials"},
            {"url": "https://track.example/item?q=credentials", "title": "Tracking link"},
            {"url": "https://shop.private-network.example/", "title": "Protected"},
        ]
        session = self.transport([json.dumps({"results": rows}).encode()])
        result = searx.references(PRODUCT, ("private-network.example",), settings=ENV)
        self.assertFalse(session.trust_env)
        ((endpoint,), kw) = session.get.call_args
        self.assertEqual(endpoint, "http://10.253.12.34:8080/search")
        self.assertFalse(kw["allow_redirects"])
        self.assertTrue(kw["stream"])
        self.assertEqual(kw["params"]["q"], "breville nespresso creatista plus New Zealand")
        for secret in ("https://", "PRIVATE", "FRAGMENT"):
            self.assertNotIn(secret, kw["params"]["q"])
        self.assertEqual([x["url"] for x in result], [
            "https://www.retailer.example/products/example", "https://manufacturer.example/product",
        ])
        self.assertIn("retailer", result[0]["source"].lower())
        self.assertIn("not verified", " ".join(result[0]["facts"]))

    def test_no_enable_and_settings_mismatch_never_connect(self):
        session = self.transport([])
        self.assertEqual(searx.references(PRODUCT, (), settings={}), [])
        wrong = {**ENV, "SHOPSLEUTH_SEARXNG_URL": "http://10.253.12.35:8080"}
        with self.assertRaises(ValueError):
            searx.references(PRODUCT, (), settings=wrong)
        session.get.assert_not_called()

    def test_public_search_service_endpoint_rejected(self):
        public = {**ENV, "SHOPSLEUTH_SEARXNG_URL": "http://8.8.8.8:8080"}
        session = self.transport([], env=public)
        with self.assertRaises(ValueError):
            searx.references(PRODUCT, ())
        session.get.assert_not_called()

    def test_no_follow_on_redirect_and_reject_oversize_or_encoding(self):
        for status, size, encoding in ((302, 5, None), (200, 600000, None), (200, 5, "gzip")):
            with self.subTest(status=status, size=size, encoding=encoding):
                session = self.transport([b"x" * size], status=status, encoding=encoding)
                with self.assertRaises(ValueError):
                    searx.references(PRODUCT, ())
                session.get.assert_called_once()

    def test_catalogue_style_public_path_uses_product_slug_without_item_code(self):
        url="https://shop.example/p/acme-long-handled-desk-lamp/R1234567.html"
        self.assertEqual(searx.search_query(url),"acme long handled desk lamp New Zealand")

    def test_private_or_unrecognised_path_not_sent_as_product_text(self):
        r = searx.search_query("https://retailer.example/products/private-api-secret-token-ONE?password=never#no")
        self.assertEqual(r, '"retailer.example" reviews retailer New Zealand')
        r = searx.search_query("https://retailer.example/accounts/real-name-delivery-details")
        self.assertEqual(r, '"retailer.example" reviews retailer New Zealand')

    def test_enabled_searx_failure_does_not_trigger_paid_brave(self):
        with patch.dict("os.environ", {**ENV, "BRAVE_SEARCH_API_KEY": "test"}, clear=True), \
                patch.object(searx, "references", side_effect=ValueError()), \
                patch.object(investigate, "search_links") as brave:
            with self.assertRaises(ValueError):
                investigate.search(PRODUCT, (), settings=ENV)
        brave.assert_not_called()

    def test_enabled_fixed_source_is_used_when_direct_retailer_is_rate_limited(self):
        reference = {"source": "SearXNG search reference", "url": "https://maker.example/model",
                     "facts": ["Model listing", "Search result only; the claim is not verified."]}
        with patch.dict("os.environ", ENV, clear=True), \
                patch.object(investigate, "fetch", side_effect=investigate.FetchFailure("HTTP 429")), \
                patch.object(searx, "references", return_value=[reference]) as search:
            result = investigate.investigate(PRODUCT, (), settings=ENV)
        search.assert_called_once_with(PRODUCT, (), settings=ENV, region="WORLD")
        self.assertEqual(len(result["evidence"]), 1)
        self.assertIn("HTTP 429", " ".join(result["limitations"]))
        self.assertNotIn("not configured", " ".join(result["limitations"]))
        self.assertEqual((result["recommendation"], result["confidence"]), ("Insufficient information", "Low"))
