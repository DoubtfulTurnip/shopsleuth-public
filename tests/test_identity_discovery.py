"""The connection check never submits credentials or caller-selected destinations."""
import json
import unittest
from unittest.mock import MagicMock, patch

import test_identity_admin as fixture
from test_identity_admin import ISSUER

BASE = "/api/admin/identity/discovery"
METADATA = {
    "issuer": ISSUER, "authorization_endpoint": ISSUER + "authorize",
    "token_endpoint": ISSUER + "token", "jwks_uri": ISSUER + "jwks",
    "userinfo_endpoint": ISSUER + "userinfo",
    "response_types_supported": ["code"], "code_challenge_methods_supported": ["S256"],
    "scopes_supported": ["openid", "profile", "groups", "email"],
}


def response(document, status=200):
    result = MagicMock()
    result.__enter__.return_value.status_code = status
    result.__enter__.return_value.iter_content.return_value = [json.dumps(document).encode()]
    return result


class DiscoveryTests(unittest.TestCase):
    setUp = fixture.IdentityTests.setUp
    login = fixture.IdentityTests.login
    claim = fixture.IdentityTests.claim
    admin = fixture.IdentityTests.admin
    update = fixture.IdentityTests.update

    def test_pinned_discovery_and_same_origin_signing_keys_no_credentials(self):
        self.admin()
        with patch("shopsleuth.identity_http.requests.Session") as session:
            client = session.return_value.__enter__.return_value
            client.get.side_effect = [response(METADATA), response({"keys": [{"kty":"RSA","kid":"example"}]})]
            result = self.client.post(BASE, json={}, headers=self.headers)
        self.assertEqual(result.status_code, 200)
        self.assertIn("Provider discovery is connected", result.json["message"])
        self.assertIn("Sign-in has not been tested", result.json["message"])
        self.assertEqual([call.args[0] for call in client.get.call_args_list],
                         [ISSUER + ".well-known/openid-configuration", ISSUER + "jwks"])
        for call in client.get.call_args_list:
            self.assertFalse(call.kwargs["allow_redirects"])
            self.assertNotIn("auth", call.kwargs)
            self.assertNotIn("Authorization", call.kwargs.get("headers", {}))

    def test_denies_guest_member_csrf_and_caller_chosen_url(self):
        self.assertEqual(self.client.post(BASE, json={}).status_code, 401)
        status, headers = self.login(self.client, "member", ["shoppers"])
        self.assertEqual(status, 302)
        self.assertEqual(self.client.post(BASE, json={}, headers=headers).status_code, 403)
        self.admin()
        self.assertEqual(self.client.post(BASE, json={}).status_code, 403)
        with patch("shopsleuth.identity_http.requests.Session") as session:
            self.assertEqual(self.client.post(BASE, json={"issuer":"https://evil.example"}, headers=self.headers).status_code, 400)
            session.assert_not_called()

    def test_invalid_issuer_missing_endpoint_and_redirect_fail_closed(self):
        self.admin()
        for metadata, status in [(METADATA | {"issuer":"https://wrong.example/"}, 200),
                                 (METADATA | {"token_endpoint": "http://id.example/token"}, 200),
                                 (METADATA, 302), (METADATA | {"code_challenge_methods_supported":["plain"]}, 200)]:
            with self.subTest(metadata=metadata, status=status), patch("shopsleuth.identity_http.requests.Session") as session:
                client = session.return_value.__enter__.return_value
                client.get.return_value = response(metadata, status)
                result = self.client.post(BASE, json={}, headers=self.headers)
                self.assertEqual(result.status_code, 502)
                client.get.assert_called_once()

    def test_cross_origin_keys_not_fetched(self):
        self.admin()
        with patch("shopsleuth.identity_http.requests.Session") as session:
            client = session.return_value.__enter__.return_value
            client.get.return_value = response(METADATA | {"jwks_uri":"https://keys.other.example/jwks"})
            result = self.client.post(BASE, json={}, headers=self.headers)
            self.assertEqual(result.status_code, 200)
            self.assertIn("Signing keys will be checked during sign-in", result.json["message"])
            client.get.assert_called_once()
