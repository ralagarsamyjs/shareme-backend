"""Validation of Azure AD access tokens forwarded to ClearTicket by FLOW:Intel Studio (OAuth OBO flow)."""
import logging
from typing import Any, Dict, Optional

import requests
from jose import JWTError, jwk, jwt

from app.config import get_settings

logger = logging.getLogger(__name__)




class AzureTokenError(ValueError):
    """Raised when an Azure AD token cannot be validated."""

class AzureTokenValidator:
    def __init__(self) -> None:
        self._jwks_cache: Optional[Dict[str, Any]] = None

    def get_jwks(self,jkws_url: str) -> Dict[str, Any]:
        """Fetch JWT signing keys from Azure AD."""
        if self._jwks_cache is None:
            try:
                response = requests.get(url=jkws_url, timeout=10)
                response.raise_for_status()
                self._jwks_cache = response.json()
            except requests.exceptions.RequestException as e:
                logger.exception("Failed to fetch JWKS from Azure AD")
                raise ValueError("Unable to fetch Azure AD signing keys") from e
        return self._jwks_cache
    
    def validate_azure_token(self, token: str, *, audience: Optional[str] = None, auth_type:str) -> dict[str, Any]:

        """Validate an Azure AD JWT and return its claims.

        Checks signature (JWKS), expiry, issuer, audience and tenant.
        """
        if auth_type not in ("sso", "flow"):
            raise AzureTokenError(f"Unsupported auth_type: {auth_type}")
        use_mcp_settings = auth_type == "flow"
        settings = get_settings()

        if use_mcp_settings:
            audience = settings.azure_ad_mcp_client_id

        try:
            jwks = self.get_jwks(settings.azure_ad_jwks_url)
        except ValueError as exc:
            logger.error("Failed to fetch Azure AD JWKS: %s", exc)
            raise AzureTokenError("Unable to fetch Azure AD signing keys") from exc
        
        # Find the signing key used by this ID token.
        try:
            header = jwt.get_unverified_header(token)
        except JWTError as exc:
            raise AzureTokenError(f"Invalid token header: {exc}") from exc
        kid = header.get("kid")

        signing_key = None

        for key_data in jwks.get("keys", []):
            if key_data.get("kid") == kid:
                signing_key = jwk.construct(key_data,algorithm=key_data.get("alg", "RS256"),)
                break  
        if signing_key is None:
            logger.error("Unable to find Azure AD signing key for kid: %s", kid)
            raise AzureTokenError(f"Signing key not found for kid: {kid}")

        try:
            claims = jwt.decode(
                token,
                signing_key,
                algorithms=["RS256"],
                audience=audience,
                issuer=settings.azure_ad_issuer,
            )
        except JWTError as exc:
            raise AzureTokenError(f"Invalid token: {exc}") from exc

        if claims.get("tid") != settings.azure_ad_tenant_id:
            raise AzureTokenError("Token tenant mismatch")

        return claims
