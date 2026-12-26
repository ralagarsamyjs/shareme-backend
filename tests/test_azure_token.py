import unittest
from types import SimpleNamespace
from unittest.mock import patch

from app.analyzers.user_analyzer import UserAnalyzer
from app.utils import azure_token
from app.utils.azure_token import AzureTokenError, validate_azure_token


class AzureTokenValidationTests(unittest.TestCase):
    def _settings(self) -> SimpleNamespace:
        return SimpleNamespace(
            azure_ad_tenant_id="tenant-id",
            azure_ad_jwks_url="https://login.example/jwks",
            azure_ad_issuer="https://login.example/tenant",
        )

    @patch("app.utils.azure_token._fetch_jwks")
    def test_jwks_cache_is_separate_for_each_endpoint(self, fetch_jwks) -> None:
        azure_token._jwks_cache.clear()
        self.addCleanup(azure_token._jwks_cache.clear)
        first_key = {"kid": "same-kid", "value": "first"}
        second_key = {"kid": "same-kid", "value": "second"}
        fetch_jwks.side_effect = [
            {"keys": [first_key]},
            {"keys": [second_key]},
        ]

        self.assertEqual(azure_token._find_key("https://issuer-one/jwks", "same-kid"), first_key)
        self.assertEqual(azure_token._find_key("https://issuer-two/jwks", "same-kid"), second_key)
        self.assertEqual(fetch_jwks.call_count, 2)

    @patch("app.utils.azure_token._find_key", return_value={"kid": "signing-key"})
    @patch("app.utils.azure_token.jwk.construct", return_value=object())
    @patch("app.utils.azure_token.jwt.get_unverified_header", return_value={"kid": "signing-key"})
    @patch(
        "app.utils.azure_token.jwt.decode",
        return_value={"aud": "api://clearticket", "tid": "tenant-id"},
    )
    @patch("app.utils.azure_token.get_settings")
    def test_accepts_configured_clear_ticket_audience_without_scope_checks(
        self,
        get_settings,
        _decode,
        _header,
        _construct,
        _find_key,
    ) -> None:
        get_settings.return_value = self._settings()

        claims = validate_azure_token(
            "signed-token",
            audience="api://clearticket",
        )

        self.assertEqual(claims["aud"], "api://clearticket")

    @patch(
        "app.utils.azure_token._find_key",
        return_value={"kid": "signing-key"},
    )
    @patch("app.utils.azure_token.jwk.construct", return_value=object())
    @patch("app.utils.azure_token.jwt.get_unverified_header", return_value={"kid": "signing-key"})
    @patch(
        "app.utils.azure_token.jwt.decode",
        return_value={"aud": "api://other", "tid": "tenant-id"},
    )
    @patch("app.utils.azure_token.get_settings")
    def test_rejects_wrong_audience_without_required_scope_check(
        self,
        get_settings,
        _decode,
        _header,
        _construct,
        _find_key,
    ) -> None:
        get_settings.return_value = self._settings()

        with self.assertRaises(AzureTokenError):
            validate_azure_token(
                "signed-token",
                audience="api://clearticket",
            )

    @patch("app.analyzers.user_analyzer.validate_azure_token")
    @patch("app.analyzers.user_analyzer.get_settings")
    def test_user_analyzer_accepts_validated_clear_ticket_access_token(
        self,
        get_settings,
        validate_token,
    ) -> None:
        analyzer = UserAnalyzer.__new__(UserAnalyzer)
        analyzer.is_token_blacklisted = lambda _token: False
        analyzer.get_user = lambda _identifier: {"identifier": "alice@example.com"}
        get_settings.return_value = SimpleNamespace(
            azure_ad_client_id="api://clearticket",
        )
        validate_token.return_value = {"preferred_username": "alice@example.com"}

        self.assertEqual(
            analyzer.verify_token("azure-access-token"),
            "alice@example.com",
        )
        validate_token.assert_called_once_with(
            "azure-access-token",
            audience="api://clearticket",
        )


if __name__ == "__main__":
    unittest.main()
