from __future__ import annotations

import re
from pathlib import Path
from typing import Optional, Union


PathLike = Union[str, Path]
_USER_SCOPE_DIR = "users"
_SAFE_COMPONENT_RE = re.compile(r"[^A-Za-z0-9._-]+")


def sanitize_owner_identifier(owner_identifier: Optional[str]) -> Optional[str]:
    if owner_identifier is None:
        return None
    cleaned = _SAFE_COMPONENT_RE.sub("_", owner_identifier.strip().lower()).strip("._-")
    return cleaned or "anonymous"


def get_user_scoped_root(base_path: PathLike, owner_identifier: Optional[str]) -> Path:
    base = Path(base_path)
    safe_owner = sanitize_owner_identifier(owner_identifier)
    if safe_owner is None:
        return base
    return base / _USER_SCOPE_DIR / safe_owner


def get_user_scoped_identifier_path(
    base_path: PathLike,
    identifier: str,
    owner_identifier: Optional[str],
) -> Path:
    return get_user_scoped_root(base_path, owner_identifier) / str(identifier)


def resolve_identifier_path(
    base_path: PathLike,
    identifier: str,
    owner_identifier: Optional[str],
) -> Path:
    """Always returns the user-scoped path.  No legacy fallback."""
    return get_user_scoped_identifier_path(base_path, identifier, owner_identifier)
