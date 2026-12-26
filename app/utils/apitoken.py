
# utils/apitoken.py
from __future__ import annotations

import asyncio
import json
import time
from dataclasses import dataclass
from typing import Optional
from app.config import get_settings
import httpx  # pip install httpx

import logging
logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT = 15.0
DEFAULT_RETRIES = 3
DEFAULT_BACKOFF = 0.6
DEFAULT_SKEW = 30


@dataclass
class TokenConfig:
    # Configuration for CodeBig API token fetching
    endpoint: str
    dev_endpoint: Optional[str] = None
    eu_endpoint: Optional[str] = None
    client_id: Optional[str] = None
    client_secret: Optional[str] = None
    client_dev_secret: Optional[str] = None
    eu_client_id: Optional[str] = None
    eu_client_secret: Optional[str] = None
    client_timeout: float = DEFAULT_TIMEOUT
    client_retries: int = DEFAULT_RETRIES
    client_backoff: float = DEFAULT_BACKOFF
    token_client_skew_seconds: int = DEFAULT_SKEW
    token_client_useragent: str = "evvo-backend/1.0"
    token_client_accept_language: str = "en-US"

    @classmethod
    def from_settings(cls) -> "TokenConfig":
        settings = get_settings()
        return cls(
            endpoint=str(settings.codebig_endpoint).rstrip("/"),
            dev_endpoint=str(settings.codebig_dev_endpoint).rstrip("/"),
            eu_endpoint=str(settings.codebig_eu_endpoint).rstrip("/"),
            client_id=str(settings.codebig_client_id),
            client_secret=str(settings.codebig_client_secret),
            client_dev_secret=str(settings.codebig_dev_client_secret),
            eu_client_id=str(settings.codebig_eu_client_id),
            eu_client_secret=str(settings.codebig_eu_client_secret),
            client_timeout=float(settings.codebig_client_timeout),
            client_retries=int(settings.codebig_client_retries),
            client_backoff=float(settings.codebig_client_backoff),
            token_client_skew_seconds=int(
                settings.codebig_client_skew_seconds
            ),
            token_client_useragent=str(settings.codebig_client_useragent),
            token_client_accept_language=str(
                settings.codebig_client_accept_language
            ),
        )

    def validate(self) -> None:
        if not self.endpoint:
            raise ValueError("CODEBIG_ENDPOINT is required")
        # Accept either client credentials OR passthrough-only mode
        # (no creds, token forwarded from request).
        if not (self.client_id and self.client_secret):
            # No creds provided; caller must pass through a token
            pass


class TokenCache:
    """
    Simple in-memory token cache with expiry and thread/async safety.
    Suitable for a single-process service instance.
    """

    def __init__(self) -> None:
        self._token: Optional[str] = None
        self._eu_token: Optional[str] = None
        self._exp: float = 0.0
        self._eu_exp: float = 0.0
        self._lock = asyncio.Lock()

    async def get_valid(self, skew: int, eu: bool = False) -> Optional[str]:
        # Return token if not expired (with skew)
        now = time.time()
        token = self._eu_token if eu else self._token
        expires_at = self._eu_exp if eu else self._exp
        if token and now < (expires_at - skew):
            return token
        return None

    async def set(self, token: str, expires_in_seconds: int, eu: bool = False) -> None:
        async with self._lock:
            if eu:
                self._eu_token = token
                self._eu_exp = time.time() + max(1, int(expires_in_seconds or 3600))
            else:
                self._token = token
                self._exp = time.time() + max(1, int(expires_in_seconds or 3600))

    async def clear(self) -> None:
        async with self._lock:
            self._token = None
            self._eu_token = None
            self._exp = 0.0
            self._eu_exp = 0.0


class TokenClient:
    """
    Fetches and caches CodeBig API tokens.
    - If client credentials exist -> fetch token from CodeBig.
    - If not, you may pass through a provided Authorization header.
    """

    def __init__(self, cfg: Optional[TokenConfig] = None) -> None:
        self.cfg = cfg or TokenConfig.from_settings()
        self._cache = TokenCache()

    async def get_token(self, envtype: str = "production") -> str:
        """
        Returns a cached valid token or fetches a new one
        using client credentials.
        """
        # 1) Return cached if still valid
        cached = await self._cache.get_valid(
            self.cfg.token_client_skew_seconds
        )
        if cached:
            return cached

        # 2) Fetch new token
        token, expires_in = await self._fetch_token_with_retry(envtype=envtype)
        await self._cache.set(token, expires_in)
        return token

    async def invalidate_token(self) -> None:
        await self._cache.clear()

    async def get_eu_token(self) -> str:
        """
        Returns a cached valid EU token or fetches a new one using EU client credentials.
        """
        # 1) Return cached if still valid
        cached = await self._cache.get_valid(
            self.cfg.token_client_skew_seconds,
            eu=True
        )
        if cached:
            return cached

        # 2) Fetch new EU token
        token, expires_in = await self._fetch_eu_token_with_retry()
        await self._cache.set(token, expires_in, eu=True)
        return token

    async def _fetch_token_with_retry(self, envtype: str) -> tuple[str, int]:
        last_exc: Optional[Exception] = None
        for attempt in range(1, self.cfg.client_retries + 1):
            try:
                return await self._fetch_token_once(envtype=envtype)
            except Exception as e:
                last_exc = e
                # exponential backoff
                await asyncio.sleep(
                    self.cfg.client_backoff * (2 ** (attempt - 1))
                )
        # If we exit the loop, surface the last exception
        assert last_exc is not None
        raise last_exc

    async def _fetch_eu_token_with_retry(self) -> tuple[str, int]:
        last_exc: Optional[Exception] = None
        for attempt in range(1, self.cfg.client_retries + 1):
            try:
                return await self._fetch_eu_token_once()
            except Exception as e:
                last_exc = e
                # exponential backoff
                await asyncio.sleep(
                    self.cfg.client_backoff * (2 ** (attempt - 1))
                )
        # If we exit the loop, surface the last exception
        assert last_exc is not None
        raise last_exc

    async def _fetch_token_once(self, envtype: str, eu: bool = False) -> tuple[str, int]:
        """
        Implement your CodeBig token request here.
        Common patterns:
        - OAuth2 Client Credentials:
            POST {token_url}
            Content-Type: application/x-www-form-urlencoded
            body: grant_type=client_credentials
                  &client_id=...
                  &client_secret=...
                  &scope=...
        - Or a JSON protocol (adjust below accordingly).
        """
        if eu:
            if not (self.cfg.eu_client_id and self.cfg.eu_client_secret):
                raise RuntimeError(
                    "EU client credentials not configured. "
                    "Provide CODEBIG_EU_CLIENT_ID and CODEBIG_EU_CLIENT_SECRET."
                )
            client_id = self.cfg.eu_client_id
            client_secret = self.cfg.eu_client_secret
            url = self.cfg.eu_endpoint
        else:
            if not (self.cfg.client_id and self.cfg.client_secret):
                raise RuntimeError(
                    "Client credentials not configured. "
                    "Provide CODEBIG_CLIENT_ID and CODEBIG_CLIENT_SECRET."
                )
            client_id = self.cfg.client_id
            client_secret = self.cfg.client_secret
            url = self.cfg.endpoint
            if (
                envtype == "development"
                and self.cfg.dev_endpoint
                and self.cfg.client_dev_secret
            ):
                url = self.cfg.dev_endpoint
                client_secret = self.cfg.client_dev_secret

        headers = {
            "Accept-Language": self.cfg.token_client_accept_language,
            "User-Agent": self.cfg.token_client_useragent,
            "X-Client-Id": client_id,
            "X-Client-Secret": client_secret,
        }

        logger.info("Requesting CodeBig token from %s with client_id=%s for envtype=%s", url, client_id, envtype)

        async with httpx.AsyncClient(
            timeout=self.cfg.client_timeout
        ) as client:
            resp = await client.post(url, headers=headers)
            # Raise on HTTP errors
            resp.raise_for_status()
            data = resp.json()

        # Expected standard fields; adjust if CodeBig uses different names
        token = data.get("access_token") or data.get("token")
        expires_in = int(data.get("expires_in") or 3600)

        logger.info("Received CodeBig token %s...(expires in %d seconds)", token[:8], expires_in)

        if not token:
            # Avoid logging secrets; show a safe snippet only
            preview = json.dumps(
                {
                    k: ("***" if k in ("access_token", "token") else v)
                    for k, v in data.items()
                }
            )
            logger.error("CodeBig token response missing 'access_token': %s", preview)
            raise RuntimeError(
                f"CodeBig token response missing 'access_token': {preview}"
            )

        return token, expires_in

    async def _fetch_eu_token_once(self) -> tuple[str, int]:
        return await self._fetch_token_once(envtype="production", eu = True)

    # ---------- SYNC wrappers (if your codebase is sync) ----------
    def get_token_sync(self, envtype: str = "production") -> str:
        return asyncio.run(self.get_token(envtype=envtype))

    def get_eu_token_sync(self) -> str:
        return asyncio.run(self.get_eu_token())

    @staticmethod
    def extract_bearer(authorization_header: Optional[str]) -> Optional[str]:
        """
        Extracts raw bearer token from Authorization header
        without validation.
        Returns None if not present or malformed.
        """
        if not authorization_header:
            return None
        parts = authorization_header.split()
        if len(parts) == 2 and parts[0].lower() == "bearer":
            return parts[1]
        return None
