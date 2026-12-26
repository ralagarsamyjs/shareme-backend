from __future__ import annotations

import hashlib
import time
import uuid
from contextlib import contextmanager
from functools import lru_cache
from pathlib import Path
from typing import Callable, Iterator, Optional, cast

from redis import Redis
from redis.exceptions import LockError

from app.config import get_settings


KEY_PREFIX = "clearticket:rdkjenkins"
TASK_METADATA_TTL_SECONDS = 7 * 24 * 60 * 60
WAIT_STEP_SECONDS = 1.0
WAIT_PROGRESS_INTERVAL_SECONDS = 5.0


def _redis_url() -> str:
    settings = get_settings()
    return settings.celery_backend_url or settings.celery_broker_url or "redis://localhost:6379/0"


@lru_cache()
def get_redis_client() -> Redis:
    return Redis.from_url(_redis_url(), decode_responses=True)


def _path_hash(output_path: Path) -> str:
    return hashlib.sha256(str(output_path).encode("utf-8")).hexdigest()


def _task_metadata_key(task_id: str) -> str:
    return f"{KEY_PREFIX}:task:{task_id}"


def task_metadata_owner_key(task_id: str, owner_identifier: str) -> str:
    owner_hash = hashlib.sha256(owner_identifier.encode("utf-8")).hexdigest()
    return f"{KEY_PREFIX}:task_owner:{owner_hash}:{task_id}"


def task_owner_index_key(task_id: str) -> str:
    return f"{KEY_PREFIX}:task_owner_index:{task_id}"


def _download_lock_key(artifact_kind: str, output_path: Path) -> str:
    return f"{KEY_PREFIX}:lock:{artifact_kind}:{_path_hash(output_path)}"


def _active_download_key(artifact_kind: str, output_path: Path) -> str:
    return f"{KEY_PREFIX}:active:{artifact_kind}:{_path_hash(output_path)}"


def _download_lock_timeout_seconds() -> int:
    settings = get_settings()
    return max(int(settings.celery_task_time_limit) + 60, 600)


def redis_get_text(client: Redis, key: str) -> Optional[str]:
    value = client.get(key)
    if value is None:
        return None
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="ignore")
    if isinstance(value, str):
        return value
    return str(value)


def remember_task_metadata(
    task_id: str,
    owner_identifier: str,
    artifact_kind: str,
) -> None:
    client = get_redis_client()
    owner_index = task_owner_index_key(task_id)
    claimed = client.set(owner_index, owner_identifier, nx=True, ex=TASK_METADATA_TTL_SECONDS)
    if not claimed:
        existing_owner = redis_get_text(client, owner_index)
        if existing_owner is not None and existing_owner != owner_identifier:
            raise PermissionError("Task ID is already bound to another user.")
        client.expire(owner_index, TASK_METADATA_TTL_SECONDS)

    metadata = {
        "task_id": task_id,
        "owner_identifier": owner_identifier,
        "artifact_kind": artifact_kind,
        "download_active": "0",
    }

    # Keep owner binding warm while task metadata is active.
    client.expire(owner_index, TASK_METADATA_TTL_SECONDS)
    client.hset(task_metadata_owner_key(task_id, owner_identifier), mapping=metadata)
    client.expire(task_metadata_owner_key(task_id, owner_identifier), TASK_METADATA_TTL_SECONDS)


def get_task_metadata(task_id: str) -> dict[str, str]:
    client = get_redis_client()
    owner_identifier = redis_get_text(client, task_owner_index_key(task_id))
    if owner_identifier:
        raw = cast(dict, client.hgetall(task_metadata_owner_key(task_id, owner_identifier)))
        metadata = {str(key): str(value) for key, value in raw.items()}
        if metadata:
            return metadata

    # Legacy fallback for pre-owner-scoped in-flight tasks.
    raw = cast(dict, client.hgetall(_task_metadata_key(task_id)))
    return {str(key): str(value) for key, value in raw.items()}


def get_task_metadata_for_owner(task_id: str, owner_identifier: str) -> dict[str, str]:
    client = get_redis_client()
    owner_raw = cast(dict, client.hgetall(task_metadata_owner_key(task_id, owner_identifier)))
    owner_metadata = {str(key): str(value) for key, value in owner_raw.items()}
    if owner_metadata:
        return owner_metadata

    owner_index = redis_get_text(client, task_owner_index_key(task_id))
    if owner_index is not None and owner_index != owner_identifier:
        return {}

    metadata = get_task_metadata(task_id)
    if metadata.get("owner_identifier") == owner_identifier:
        return metadata
    return {}


def require_task_owner(task_id: str, owner_identifier: str) -> dict[str, str]:
    owner_index = redis_get_text(get_redis_client(), task_owner_index_key(task_id))
    if owner_index is not None and owner_index != owner_identifier:
        raise PermissionError("Task does not belong to the current user.")

    metadata = get_task_metadata_for_owner(task_id, owner_identifier)
    if not metadata:
        raise PermissionError("Task ownership metadata was not found for this task.")
    if metadata.get("owner_identifier") != owner_identifier:
        raise PermissionError("Task does not belong to the current user.")
    return metadata


def delete_task_metadata(task_id: str) -> None:
    client = get_redis_client()
    metadata = get_task_metadata(task_id)
    owner_identifier = metadata.get("owner_identifier")
    keys_to_delete = [task_owner_index_key(task_id), _task_metadata_key(task_id)]
    if owner_identifier:
        keys_to_delete.append(task_metadata_owner_key(task_id, owner_identifier))
    client.delete(*keys_to_delete)


def set_task_download_active(task_id: str, is_active: bool) -> None:
    client = get_redis_client()
    metadata = get_task_metadata(task_id)
    owner_identifier = metadata.get("owner_identifier")

    # Maintain legacy key only if it already exists for backward compatibility.
    legacy_key = _task_metadata_key(task_id)
    if client.exists(legacy_key):
        client.hset(legacy_key, "download_active", "1" if is_active else "0")
        client.expire(legacy_key, TASK_METADATA_TTL_SECONDS)

    if owner_identifier:
        owner_key = task_metadata_owner_key(task_id, owner_identifier)
        client.hset(owner_key, "download_active", "1" if is_active else "0")
        client.expire(owner_key, TASK_METADATA_TTL_SECONDS)
        client.expire(task_owner_index_key(task_id), TASK_METADATA_TTL_SECONDS)


def release_active_download_owner(task_owner: str, artifact_kind: str, output_path: Path) -> None:
    client = get_redis_client()
    active_key = _active_download_key(artifact_kind, output_path)
    current_owner = redis_get_text(client, active_key)
    if current_owner == task_owner:
        client.delete(active_key)


@contextmanager
def coordinated_artifact_access(
    artifact_kind: str,
    output_path: Path,
    owner_token: Optional[str],
    task_id: Optional[str] = None,
    progress_callback: Optional[Callable[[str, str, int], None]] = None,
    progress_pct: int = 15,
) -> Iterator[str]:
    client = get_redis_client()
    resolved_owner = owner_token or f"sync:{uuid.uuid4()}"
    lock_timeout = _download_lock_timeout_seconds()
    lock = client.lock(_download_lock_key(artifact_kind, output_path), timeout=lock_timeout, blocking=False)
    waited_seconds = 0.0
    last_progress_notice_at = -WAIT_PROGRESS_INTERVAL_SECONDS

    while not lock.acquire(blocking=False):
        if waited_seconds >= lock_timeout:
            raise TimeoutError(f"Timed out waiting for coordinated {artifact_kind} access for {output_path.name}")
        if progress_callback is not None and waited_seconds - last_progress_notice_at >= WAIT_PROGRESS_INTERVAL_SECONDS:
            progress_callback(
                "waiting_for_existing_download",
                f"Waiting for an existing {artifact_kind.replace('_', ' ')} request for {output_path.name} to finish",
                progress_pct,
            )
            last_progress_notice_at = waited_seconds
        time.sleep(WAIT_STEP_SECONDS)
        waited_seconds += WAIT_STEP_SECONDS

    active_key = _active_download_key(artifact_kind, output_path)
    client.set(active_key, resolved_owner, ex=lock_timeout)
    if task_id is not None:
        set_task_download_active(task_id, True)

    try:
        yield resolved_owner
    except Exception:
        raise
    finally:
        if task_id is not None:
            set_task_download_active(task_id, False)
        release_active_download_owner(resolved_owner, artifact_kind, output_path)
        try:
            lock.release()
        except LockError:
            pass


def cleanup_partial_artifact_if_owner(
    task_id: str,
    artifact_kind: str,
    output_path: Path,
) -> Optional[Path]:
    metadata = get_task_metadata(task_id)
    if metadata.get("download_active") != "1":
        return None

    client = get_redis_client()
    active_key = _active_download_key(artifact_kind, output_path)
    current_owner = redis_get_text(client, active_key)
    if current_owner not in {None, task_id}:
        return None

    part_file = output_path.with_suffix(output_path.suffix + ".part")
    if not part_file.exists():
        set_task_download_active(task_id, False)
        if current_owner == task_id:
            client.delete(active_key)
        return None

    part_file.unlink()
    set_task_download_active(task_id, False)
    if current_owner == task_id:
        client.delete(active_key)
    return part_file