import json
import secrets
from typing import Any

from app.utils.task_coordination import get_redis_client


SSO_CODE_PREFIX = "clearticket:sso"
SSO_CODE_TTL_SECONDS = 60


def store_sso_code(handoff: dict[str, str | int]) -> str:
    """
    Store a short-lived, one-time SSO handoff containing the upstream access token.
    """
    client = get_redis_client()

    code = secrets.token_urlsafe(32)
    key = f"{SSO_CODE_PREFIX}:{code}"

    stored = client.set(
        key,
        json.dumps(handoff),
        ex=SSO_CODE_TTL_SECONDS,
        nx=True,
    )
    if not stored:
        raise RuntimeError("Unable to store one-time SSO handoff")

    return code


def consume_sso_code(code: str) -> dict[str, Any] | None:
    """
    Atomically consume a one-time SSO handoff code.

    Returns the handoff data if the code is valid.
    Returns None if the code is missing, expired, or already consumed.
    """
    client = get_redis_client()
    key = f"{SSO_CODE_PREFIX}:{code}"
    value = client.getdel(key)
    if value is None:
        return None

    try:
        handoff = json.loads(value)
    except (TypeError, ValueError):
        return None

    if (
        not isinstance(handoff, dict)
        or not isinstance(handoff.get("identifier"), str)
        or not isinstance(handoff.get("access_token"), str)
        or not handoff["access_token"]
        or not isinstance(handoff.get("expires_in"), int)
        or handoff["expires_in"] <= 0
    ):
        return None

    return handoff