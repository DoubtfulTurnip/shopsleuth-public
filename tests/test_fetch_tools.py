import json
import tempfile
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch, Mock

from shopsleuth import db, investigate, renderers
from shopsleuth.fetch import FetchFailure

URL = "https://merchant.example/products/electric-kettle"
PAGE = b'<title>Electric kettle</title><script type="application/ld+json">{"@type":"Product","name":"Electric Kettle"}</script>'


class FetchToolTests(TestCase):
    def test_renderer_only_after_accessible_html_without_product(self):
        for direct_result, expected in [(PAGE, False), (b"<title>Shop</title>", True)]:
            with patch.object(investigate, "fetch", return_value=(URL, direct_result)), \
                    patch.object(renderers, "render", return_value=PAGE) as render:
                source = investigate.site(URL, (), settings={"fetch_tools": {"browserless_cloud": {}}})[0]
                self.assertEqual(render.called, expected)
                self.assertIn("Electric Kettle", " ".join(source["facts"]))
                self.assertEqual(source["source"], "Retailer website via Browserless Cloud" if expected else "Retailer website")

    def test_access_denial_never_invokes_renderer(self):
        with patch.object(investigate, "fetch", side_effect=FetchFailure("HTTP 429")), \
                patch.object(renderers, "render") as render:
            report = investigate.investigate(URL, (), settings={"fetch_tools": {"browserless_cloud": {}}})
            self.assertIn("429", " ".join(report["limitations"]))
            render.assert_not_called()

    def test_access_denial_from_renderer_stops_later_renderers(self):
        with patch.object(investigate, "fetch", return_value=(URL, b"<title>Shop</title>")), \
                patch.object(renderers, "render", side_effect=renderers.RenderingRefused) as render:
            row = investigate.site(URL, (), settings={"fetch_tools": {"firecrawl": {}, "browserless_cloud": {}}})[0]
            self.assertIn("did not permit", " ".join(row["facts"]))
            render.assert_called_once()

    def test_sensitive_url_is_never_passed_to_renderer(self):
        for url in [URL + "?secret=1", "https://merchant.example/account/orders", URL + "/a"]:
            with patch.object(investigate, "fetch", return_value=(url, b"")), \
                    patch.object(renderers, "render") as render:
                investigate.site(url, (), settings={"fetch_tools": {"browserless_cloud": {}}})
                render.assert_not_called()

    def test_provider_is_not_called_until_dns_and_budget_pass(self):
        config = {"endpoint": "https://production-sfo.browserless.io", "secret": "fixture-only", "monthly_limit": 20}
        reserve = Mock(return_value=False)
        with patch.object(renderers, "pinned_ip"), patch.object(renderers.urllib3, "PoolManager") as network:
            with self.assertRaises(renderers.RenderingUnavailable):
                renderers.render("browserless_cloud", config, URL, (), reserve)
            reserve.assert_called_once_with(20)
            network.assert_not_called()

    def test_binding_and_budget_persist_across_jobs(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "shop.db")
            db.initialise(path)
            self.assertTrue(db.reserve_render(path, 1))
            self.assertFalse(db.reserve_render(path, 1))
            self.assertTrue(db.reserve_render(path, 2))
            self.assertFalse(db.reserve_render(path, 2))


    def response(self, data, headers, status=200):
        import io
        raw = io.BytesIO(data)
        response = Mock(status=status, headers=headers)
        response.read1.side_effect = lambda size, **kw: raw.read(size)
        return response

    def test_cloud_probe_is_fixed_inline_html_and_never_redirects(self):
        url = "https://production-sfo.browserless.io"
        marker = b"shopsleuth-connection-test"
        response = self.response(b"<html><body>" + marker + b"</body></html>", {"Content-Type": "text/html"})
        with patch.object(renderers.urllib3, "PoolManager") as pool:
            pool.return_value.request.return_value = response
            self.assertIsNone(renderers.cloud_probe("https://invalid.example", "fixture-only"))
            pool.assert_not_called()
            self.assertEqual(renderers.cloud_probe(url, "fixture-only"), 200)
            args, kwargs = pool.return_value.request.call_args
            self.assertEqual(args, ("POST", url + "/content"))
            self.assertEqual(set(json.loads(kwargs["body"])), {"html"})
            self.assertIn(marker.decode(), json.loads(kwargs["body"])["html"])
            self.assertEqual(kwargs["headers"]["Authorization"], "Bearer fixture-only")
            self.assertFalse(kwargs["redirect"])
            self.assertFalse(kwargs["retries"])
            response.close.assert_called_once()

    def test_cloud_api_uses_plain_content_and_does_not_put_token_in_url(self):
        config = {"endpoint": "https://production-sfo.browserless.io", "secret": "fixture-only", "monthly_limit": 20}
        response = self.response(PAGE, {"Content-Type": "text/html; charset=utf-8", "X-Response-Code": "200", "X-Response-URL": URL})
        with patch.object(renderers.urllib3, "PoolManager") as pool, patch.object(renderers, "pinned_ip"):
            pool.return_value.request.return_value = response
            self.assertEqual(renderers.render("browserless_cloud", config, URL, (), Mock(return_value=True)), PAGE)
            args, kwargs = pool.return_value.request.call_args
            self.assertEqual(args, ("POST", config["endpoint"] + "/content"))
            self.assertEqual(json.loads(kwargs["body"]), {"url": URL})
            self.assertFalse(kwargs["redirect"])
            self.assertFalse(kwargs["retries"])
            self.assertEqual(kwargs["headers"]["Authorization"], "Bearer fixture-only")
            response.close.assert_called_once()

    def test_firecrawl_accepts_only_successful_page_from_expected_url(self):
        config = {"endpoint": "http://10.0.0.23:3002", "secret": ""}
        with patch.object(renderers, "deployment_endpoint", return_value=config["endpoint"]), \
                patch.object(renderers.urllib3, "PoolManager") as pool, patch.object(renderers, "pinned_ip"):
            def provider_result(url, status):
                return self.response(json.dumps({"success": True, "data": {"rawHtml": PAGE.decode(),
                                     "metadata": {"statusCode": status, "sourceURL": url}}}).encode(), {})
            pool.return_value.request.return_value = provider_result(URL, 200)
            self.assertEqual(renderers.render("firecrawl", config, URL, (), None), PAGE)
            self.assertEqual(pool.return_value.request.call_args.args[1], config["endpoint"] + "/v2/scrape")
            self.assertEqual(json.loads(pool.return_value.request.call_args.kwargs["body"])["timeout"], 18000)
            self.assertEqual(pool.return_value.request.call_args.kwargs["timeout"].total, 23)
            pool.return_value.request.return_value = provider_result(URL, 200)
            self.assertEqual(renderers.render("firecrawl", config | {"api_version": "v1"}, URL, (), None), PAGE)
            self.assertEqual(pool.return_value.request.call_args.args[1], config["endpoint"] + "/v1/scrape")
            with self.assertRaises(renderers.RenderingUnavailable):
                renderers.render("firecrawl", config | {"api_version": "invalid"}, URL, (), None)
            for url, code in [(URL, 429), ("https://elsewhere.example/products/item", 200)]:
                pool.return_value.request.return_value = provider_result(url, code)
                with self.assertRaises(renderers.RenderingRefused):
                    renderers.render("firecrawl", config, URL, (), None)


    def test_direct_fetch_receives_configured_timeout(self):
        with patch.object(investigate, "fetch", return_value=(URL, PAGE)) as fetch:
            investigate.site(URL, (), settings={"retailer_read_seconds": 7})
            fetch.assert_called_once_with(URL, (), read_seconds=7)


    def test_renderer_refusal_on_outer_401_does_not_trigger_another_provider(self):
        config = {"endpoint": "https://production-sfo.browserless.io", "secret": "fixture-only", "monthly_limit": 20}
        response = self.response(b"", {}, status=401)
        with patch.object(renderers.urllib3, "PoolManager") as pool, patch.object(renderers, "pinned_ip"):
            pool.return_value.request.return_value = response
            with self.assertRaises(renderers.RenderingRefused):
                renderers.render("browserless_cloud", config, URL, (), Mock(return_value=True))

    def test_renderer_challenge_header_fails_closed_even_for_successful_body(self):
        config = {"endpoint": "https://production-sfo.browserless.io", "secret": "fixture-only", "monthly_limit": 20}
        response = self.response(PAGE, {"Content-Type": "text/html", "X-Response-Code": "200",
                                        "X-Response-URL": URL, "cf-mitigated": "challenge"})
        with patch.object(renderers.urllib3, "PoolManager") as pool, patch.object(renderers, "pinned_ip"):
            pool.return_value.request.return_value = response
            with self.assertRaises(renderers.RenderingRefused):
                renderers.render("browserless_cloud", config, URL, (), Mock(return_value=True))


    def test_browserless_must_report_matching_final_url(self):
        config = {"endpoint": "https://production-sfo.browserless.io", "secret": "fixture-only", "monthly_limit": 20}
        for final_url in (None, "https://different.example/products/item"):
            headers = {"Content-Type": "text/html", "X-Response-Code": "200"}
            if final_url:
                headers["X-Response-URL"] = final_url
            with patch.object(renderers.urllib3, "PoolManager") as pool, patch.object(renderers, "pinned_ip"):
                pool.return_value.request.return_value = self.response(PAGE, headers)
                with self.assertRaises(renderers.RenderingRefused):
                    renderers.render("browserless_cloud", config, URL, (), Mock(return_value=True))


    def test_renderer_late_end_of_body_is_not_accepted(self):
        config = {"endpoint": "https://production-sfo.browserless.io", "secret": "fixture-only", "monthly_limit": 20}
        response = self.response(PAGE, {"Content-Type": "text/html", "X-Response-Code": "200",
                                        "X-Response-URL": URL})
        elapsed = [0.0]
        def receive(*args, **kwargs):
            if elapsed[0] == 0:
                elapsed[0] = 15
                return PAGE
            elapsed[0] = 17
            return b""
        response.read1.side_effect = receive
        with patch.object(renderers.urllib3, "PoolManager") as pool, patch.object(renderers, "pinned_ip"), \
                patch("time.monotonic", side_effect=lambda: elapsed[0]):
            pool.return_value.request.return_value = response
            with self.assertRaises(renderers.RenderingUnavailable):
                renderers.render("browserless_cloud", config, URL, (), Mock(return_value=True))
