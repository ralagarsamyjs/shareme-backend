"""
Shared helper for preserving upstream HTTP errors so FastAPI's global
exception handlers (in main.py) can convert them to 504 responses.

Usage:
    from app.utils.upstream_errors import raise_if_upstream_error

    except Exception as e:
        raise_if_upstream_error(e)
        logger.error("...")
        # fall through to your normal error handling
"""

import requests


def raise_if_upstream_error(exc: Exception) -> None:
    """Re-raise *exc* if it is a requests timeout or connection error.

    Call this as the very first line of every broad ``except Exception``
    block that wraps external HTTP calls.  This lets the upstream error
    propagate untouched so that FastAPI's global exception handlers can
    return a proper 504 instead of a generic 500.
    """
    if isinstance(exc, (requests.exceptions.Timeout, requests.exceptions.ConnectionError)):
        raise exc
