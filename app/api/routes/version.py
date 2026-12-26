from pathlib import Path

from fastapi import APIRouter

import logging
logger = logging.getLogger(__name__)

router = APIRouter(tags=["Version"])

_VERSION_FILE = Path(__file__).parents[3] / "version.txt"


def _read_version() -> str:
    try:
        return _VERSION_FILE.read_text(encoding="utf-8").strip()
    except OSError:
        logger.warning("version.txt not found at %s", _VERSION_FILE)
        return "unknown"


@router.get(
    "",
    summary="Get backend version",
    description="Return the current backend version read from version.txt.",
)
def api_version():
    logger.info("api_version called")
    return {"version": _read_version()}
