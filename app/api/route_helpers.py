"""Shared helpers for API route handlers.

The ``safe_route`` decorator eliminates the repetitive
``try / PermissionError → 403 / raise_if_upstream_error / Exception → 500``
boilerplate that was copy-pasted across every lifecycle endpoint.
"""

from __future__ import annotations

import functools
import logging
from typing import Any, Callable, Optional

from fastapi import HTTPException

from app.utils.upstream_errors import raise_if_upstream_error

logger = logging.getLogger(__name__)


def safe_route(
    *,
    route_name: Optional[str] = None,
) -> Callable:
    """Decorator that wraps a FastAPI route handler with standard error handling.

    Usage::

        @router.post("/foo/start")
        @safe_route(route_name="foo_start")
        async def api_foo_start(...):
            result = await some_analyzer(...)
            return SomeResponseModel.model_validate(result)

    The decorator catches:

    * ``PermissionError`` → HTTP 403
    * ``HTTPException`` — re-raised as-is (so inner 409/404 logic still works)
    * Any ``UpstreamError`` subclass — re-raised via ``raise_if_upstream_error``
    * Generic ``Exception`` → HTTP 500 with ``"Internal Server Error"``
    """

    def decorator(fn: Callable) -> Callable:
        label = route_name or fn.__name__

        @functools.wraps(fn)
        async def wrapper(*args: Any, **kwargs: Any) -> Any:
            try:
                return await fn(*args, **kwargs)
            except PermissionError as e:
                raise HTTPException(status_code=403, detail=str(e))
            except HTTPException:
                raise
            except Exception as e:
                raise_if_upstream_error(e)
                logger.error("Error in %s: %s", label, e, exc_info=True)
                raise HTTPException(status_code=500, detail="Internal Server Error")

        return wrapper

    return decorator
