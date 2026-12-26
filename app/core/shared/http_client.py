"""Shared HTTP client utilities used by portal downloaders.

Centralises retry-session creation, basic-auth parsing, and auth-header
building so that ``rdkstackportal/downloader.py`` and
``rdkanalyticsportal/downloader.py`` no longer duplicate this logic.
"""

from __future__ import annotations

from typing import Dict, Optional, Tuple

import requests
from requests.adapters import HTTPAdapter, Retry


def build_session(
    retries: int = 3,
    backoff: float = 0.5,
    status_forcelist: Tuple[int, ...] = (429, 500, 502, 503, 504),
) -> requests.Session:
    """Create a :class:`requests.Session` with automatic retries.

    Retries are applied to ``HEAD``, ``GET`` and ``OPTIONS`` requests that
    return one of the status codes in *status_forcelist*.
    """
    session = requests.Session()
    retry = Retry(
        total=retries,
        read=retries,
        connect=retries,
        status=retries,
        backoff_factor=backoff,
        status_forcelist=status_forcelist,
        allowed_methods=frozenset(["HEAD", "GET", "OPTIONS"]),
        raise_on_status=False,
    )
    adapter = HTTPAdapter(max_retries=retry, pool_connections=10, pool_maxsize=10)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session


def parse_basic_auth(basic: Optional[str]) -> Optional[Tuple[str, str]]:
    """Split a ``user:password`` string into a ``(user, password)`` tuple.

    Returns ``None`` when *basic* is falsy or does not contain ``:``.
    """
    if not basic:
        return None
    if ":" not in basic:
        return None
    user, pwd = basic.split(":", 1)
    return (user, pwd)


def headers_with_auth(
    bearer: Optional[str] = None,
    *,
    content_type: Optional[str] = None,
    accept: Optional[str] = None,
    user_agent: str = "evvo-backend/1.0",
) -> Dict[str, str]:
    """Build a headers dict with optional Bearer token and content headers.

    Both ``rdkstackportal`` (which only sets ``User-Agent`` + ``Bearer``)
    and ``rdkanalyticsportal`` (which also sets ``Content-Type`` and
    ``Accept``) can use this single helper.
    """
    headers: Dict[str, str] = {"User-Agent": user_agent}
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}"
    if content_type:
        headers["Content-Type"] = content_type
    if accept:
        headers["Accept"] = accept
    return headers
