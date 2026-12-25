"""The runtime may use only administrator-deployed exact origins."""
import os
import unittest
from unittest.mock import patch

from shopsleuth import ollama, private_endpoints, renderers, searx

ONE = "http://192.168.10.20:8123"
TWO = "http://192.168.10.21:8123"


class PrivateEndpointsTests(unittest.TestCase):
    def test_admin_must_select_an_exact_preapproved_origin(self):
        with patch.dict(os.environ, {"SHOPSLEUTH_SEARXNG_ALLOWED_URLS": ONE + "," + TWO + "/search"}, clear=True):
            self.assertEqual(private_endpoints.choices("searxng"), (ONE, TWO))
            self.assertEqual(private_endpoints.effective("searxng"), "")
            self.assertEqual(private_endpoints.effective("searxng", TWO), TWO)
            self.assertEqual(searx.endpoint({searx.ENDPOINT: TWO}), TWO + "/search")
            for raw in (TWO + "/", TWO + "/search", TWO + "?x=1", "http://192.168.10.22:8123"):
                with self.assertRaises(ValueError):
                    searx.endpoint({searx.ENDPOINT: raw})

    def test_single_deployment_pin_owns_selection_even_if_blank_or_invalid(self):
        for raw, fixed in (("", ""), ("http://localhost:8123", ""), (ONE + "/search", ONE)):
            with patch.dict(os.environ, {"SHOPSLEUTH_SEARXNG_URL": raw,
                                       "SHOPSLEUTH_SEARXNG_ALLOWED_URLS": TWO}, clear=True):
                self.assertEqual(private_endpoints.choices("searxng"), ())
                self.assertEqual(private_endpoints.effective("searxng", TWO), fixed)
                with self.assertRaises(ValueError):
                    searx.endpoint({searx.ENDPOINT: TWO})
                if fixed:
                    self.assertEqual(searx.endpoint({searx.ENDPOINT: raw}), fixed + "/search")

    def test_endpoints_reject_non_rfc1918_or_noncanonical_network_origins(self):
        invalid = ["http://127.0.0.1", "http://169.254.169.254", "http://1.2.3.4", "http://100.64.0.1",
                   "http://host.local", "http://10.0.0.01", "http://[::1]", "http://u:p@10.0.0.1",
                   "http://10.0.0.1/path", "http://10.0.0.1?", "http://10.0.0.1#", "http://10.0.0.1:0",
                   "http://10.0.0.1:65536", "http://10.0.0.1\\bad", "http://10.0.0.\n1"]
        with patch.dict(os.environ, {"SHOPSLEUTH_BROWSERLESS_ALLOWED_URLS": ",".join(invalid + [ONE, ONE + "/"]),
                                   "SHOPSLEUTH_ISOLATED_RENDERERS": "1"}, clear=True):
            self.assertEqual(private_endpoints.choices("browserless"), (ONE,))
            self.assertEqual(renderers.deployment_endpoint("browserless", ONE), ONE)
            self.assertEqual(renderers.deployment_endpoint("browserless", TWO), "")

    def test_probe_only_origin_is_exact_and_does_not_authorise_rendering(self):
        with patch.dict(os.environ, {"SHOPSLEUTH_FIRECRAWL_PROBE_ALLOWED_URLS": ONE}, clear=True):
            self.assertEqual(private_endpoints.probe_endpoint("firecrawl", ONE), ONE)
            for invalid in (TWO, ONE + "/", ONE + "?x=1", "http://127.0.0.1"):
                self.assertEqual(private_endpoints.probe_endpoint("firecrawl", invalid), "")
            self.assertEqual(private_endpoints.probe_endpoint("browserless", ONE), "")
            self.assertEqual(renderers.deployment_endpoint("firecrawl", ONE), "")
            with patch.object(renderers.urllib3, "PoolManager") as pool:
                pool.return_value.request.return_value.status = 200
                self.assertEqual(renderers.probe("firecrawl", ONE), 200)
                args, kwargs = pool.return_value.request.call_args
                self.assertEqual(args, ("GET", ONE + "/health/readiness"))
                self.assertFalse(kwargs["redirect"])
                self.assertFalse(kwargs["retries"])
                self.assertFalse(kwargs["preload_content"])
                self.assertNotIn("headers", kwargs)
                pool.reset_mock()
                self.assertIsNone(renderers.probe("firecrawl", TWO))
                pool.assert_not_called()

    def test_guard_attestation_is_required_independently_of_allowlist(self):
        es = {"SHOPSLEUTH_OLLAMA_ALLOWED_URLS": ONE, "SHOPSLEUTH_FIRECRAWL_ALLOWED_URLS": TWO}
        with patch.dict(os.environ, es, clear=True):
            self.assertFalse(private_endpoints.choices("ollama"))
            self.assertFalse(private_endpoints.choices("firecrawl"))
            self.assertFalse(ollama.endpoint(ONE))
            self.assertFalse(renderers.deployment_endpoint("firecrawl", TWO))
        with patch.dict(os.environ, es | {"SHOPSLEUTH_OLLAMA_LOCAL_ONLY": "1",
                                         "SHOPSLEUTH_ISOLATED_RENDERERS": "1"}, clear=True):
            self.assertEqual(ollama.endpoint(ONE), ONE)
            self.assertEqual(renderers.deployment_endpoint("firecrawl", TWO), TWO)


if __name__ == "__main__":
    unittest.main()
