"""Shared user-context helpers used across analyzers and workers."""

from __future__ import annotations

from typing import TYPE_CHECKING, Optional

if TYPE_CHECKING:
    from app.models.user import userInfo


def require_owner_identifier_from_user(current_user: Optional["userInfo"]) -> str:
    """Like :func:`owner_identifier_from_user` but raises ``PermissionError``
    when the user or their identifier is absent.  Use this in code paths that
    require an authenticated user (the caller should already have checked
    ``current_user is None``, but this adds a hard type-safe guarantee).
    """
    value = owner_identifier_from_user(current_user)
    if value is None:
        raise PermissionError("Authenticated user with a valid identifier is required.")
    return value


def owner_identifier_from_user(current_user: Optional["userInfo"]) -> Optional[str]:
    """Extract a string owner identifier from a :class:`userInfo`, safely.

    Returns ``None`` when *current_user* is ``None`` or has no ``identifier``
    attribute, preventing ``AttributeError`` in code that does
    ``str(current_user.identifier)`` without a guard.
    """
    if current_user is None or getattr(current_user, "identifier", None) is None:
        return None
    return str(current_user.identifier)
