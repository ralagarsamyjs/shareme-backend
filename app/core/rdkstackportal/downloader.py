from dataclasses import dataclass
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Any, Dict, List, Optional, Tuple, Union
from contextlib import contextmanager
from urllib.parse import urlencode, urljoin, urlsplit
from requests.adapters import HTTPAdapter
from urllib3.util import Retry
from tqdm import tqdm
import errno, json, tarfile, zlib, os, requests, re, subprocess, shutil, sys, tempfile
try:
    import fcntl as fcntl
except ImportError:
    fcntl = None  # type: ignore[assignment]  # Windows — locking is best-effort
import hashlib
from typing import List, Dict, Any, Optional, Tuple, Union, Literal
from subprocess import run, PIPE
from app.config import get_settings
import platform
try:
    import resource
except Exception:
    resource = None

from app.core.rdkstackportal.dmpjson_handler import dmpjsonHandler, threadInfo
from app.core.rdkstackportal.dmptxt_handler import dmptxtHandler
from app.core.github.downloader import downloader_get_rootfs_manifest_details_from_file
from app.utils.github_helpers import parse_manifest_for_component

from app.models.user import userInfo
from app.utils.incident_paths import get_user_scoped_identifier_path, resolve_identifier_path

import logging
logger = logging.getLogger(__name__)


Kind = Literal["crash", "stack", "json"]
EU_DEVICES = {
                    # streaming device
                    "SKXI11ADS", 
                    "SKXI11AIS", 
                    "SKXI11ANS", 
                    "SKXI11AENSOIT", 
                    "SKXI11AEISODE", 
                    "SKXI11AEISODE",    #
                    "SKXI11BED",        #XIONE UK DHRUV(BCOM)
                    # panels
                    "SKTL11AEI",
                    "SKTL11MEIIT",
                    "SKTL11MEIIT",
                    "SKLB11MEI",        # SKY CELLO
                    "SKTL21MEI",        # LLAMA G2 UK
                    "SKTL21MEI"         # LLAMA G2 IT
            }
NA_DEVICES = {
                    # streaming device
                    "WNXi11AEI",        # WNC Xione RTK (Flex2)
                    "COESST11AEI",      # ES1
                    "COESST11BEI",      # ES1-B                    
                    "SCXI11AIC",        # Sercomm Xione Realtek
                    "SCXI11BEI",        # Sercomm Xione Broadcom(Flex-1.0/X1)
                    "WNXI11AEI",        # WNC Xione RTK (Flex-1.0/X1) 
                    "TX061AEI",         # Technicolor Xi6
                    "AX061AEI",         # Arris Xi6
                    
                    # panels
                    "HSTP11MWR",       # Hisense-43
                    "HSTP11MWRFX50",   # Hisense-50
                    "HSTP12MWR",       # Hisense-V2
                    "ELTE11MWR",       # Element- Teone
                    "PITU11MWR",       # Pioneer-UHD
                    "XUSHTC11MWR",     # Apache-2k
                    "XUSPTC11MWR",     # Apache-4k
                    "XUSHTB11MWR",     # Pioneer-V2-2k
                    "XUSMTC11MEIT",    # AElement MTC
            }

_HEX_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]+$")

# Type alias used in function signatures / variables below
ThreadId = Union[str, int]

# ----------------------------
# HTTP session with retries (shared)
# ----------------------------
from app.core.shared.http_client import (
    build_session as _shared_build_session,
    parse_basic_auth as _shared_parse_basic_auth,
    headers_with_auth as _shared_headers_with_auth,
)

def downloader_build_session(
    retries: int = 3,
    backoff: float = 0.5,
    status_forcelist: Tuple[int, ...] = (429, 500, 502, 503, 504),
) -> requests.Session:
    return _shared_build_session(retries=retries, backoff=backoff, status_forcelist=status_forcelist)


def downloader_parse_basic_auth(basic: Optional[str]) -> Optional[Tuple[str, str]]:
    return _shared_parse_basic_auth(basic)


def downloader_headers_with_auth(bearer: Optional[str]) -> Dict[str, str]:
    return _shared_headers_with_auth(bearer, user_agent="log-fetcher/3.1")

def downloader_headers_for_url(
    url: str,
    config: "PortalConfig",
    na_headers: Dict[str, str],
    eu_authtoken: Optional[str],
) -> Dict[str, str]:
    url_host = urlsplit(url).hostname
    eu_hosts = {
        urlsplit(config.eu_endpoint).hostname,
        urlsplit(config.eu_base_url).hostname,
    }
    if url_host and url_host in eu_hosts:
        if not eu_authtoken:
            raise ValueError("EU bearer token is required for EU downloads")
        return downloader_headers_with_auth(eu_authtoken)
    return na_headers

def downloader_select_primary_thread_id(raw: Dict[str, Any],
                              prefer_thread_id: Optional[ThreadId] = None
                              ) -> Optional[ThreadId]:
    """
    Primary thread selection policy:
      1) If prefer_thread_id is provided and exists in 'threads', return it.
      2) Else, return the '0-th index' of the threads object:
         - dict: first key by insertion order
         - list: index 0
      3) If no threads, return None.
    """
    threads = (raw or {}).get("threads")
    if threads is None:
        return None

    # 1) Honor explicit preferred thread id/index.
    if prefer_thread_id is not None:
        if isinstance(threads, dict):
            key = str(prefer_thread_id)
            if key in threads:
                return key
        elif isinstance(threads, list):
            try:
                idx = int(prefer_thread_id)
                if 0 <= idx < len(threads):
                    return idx
            except (TypeError, ValueError):
                pass  # ignore invalid hint and fall through

    # 2) Default to "0-th index"
    if isinstance(threads, dict):
        # first key by insertion order (Python 3.7+ keeps JSON order on loads)
        try:
            return next(iter(threads.keys()))
        except StopIteration:
            return None
    elif isinstance(threads, list):
        return 0 if threads else None

    return None


def downloader_normalize_stackwalk(tinfo: Dict[str, Any]) -> List[Dict[str, Any]]:
    """
    Normalize a thread's stack into a list of frames:
    [{functionName, appName, sourceCode, sourceLine}, ...]
    """
    frames: List[Dict[str, Any]] = []
    sw = (tinfo or {}).get("stackWalk")
    if isinstance(sw, list):
        for fr in sw:
            frames.append({
                "functionName": str((fr or {}).get("functionName") or "").strip(),
                "moduleName": (fr or {}).get("moduleName"),
                "sourceCode": (fr or {}).get("sourceCode"),
                "sourceLine": (fr or {}).get("sourceLine"),
            })
    return frames


def downloader_frame_has_symbol(fn: str, src: Optional[str], line: Optional[Any]) -> bool:
    """
    'Good' symbol heuristic for a single frame:
      - functionName is non-empty AND not '??' AND not a pure hex address; and
      - (optional) has typical C/C++ symbol traits OR has a source file + line.
    """
    if not fn:
        return False
    if fn == "??" or _HEX_ADDR_RE.match(fn):
        return False

    # Strong hints of valid symbolization
    has_cpp_shape = ("::" in fn) or ("(" in fn and ")" in fn)
    has_src = bool((src or "").strip()) and str(line or "").strip() != ""
    return has_cpp_shape or has_src


def downloader_parse_callstack_string(callstack: List[str]) -> List[Dict[str, Any]]:
    """
    Convert a callstack string (frames separated by ',', fields by '|')
    into a list of dicts for symbol analysis.
    """
    frames = []
    if not callstack:
        return frames
    for frame_str in callstack:
        parts = frame_str.strip().split('|')
        # Expect at least 7 fields: thread_id, frame_index, library, function_name, source_file, source_line, address
        if len(parts) >= 7:
            frames.append({
                "thread_id": parts[0],
                "frame_index": parts[1],
                "moduleName": parts[2],
                "functionName": parts[3],
                "sourceCode": parts[4],
                "sourceLine": parts[5],
                "address": parts[6],
            })
        else:
            # Fallback: fill what we can
            frames.append({
                "thread_id": parts[0] if len(parts) > 0 else None,
                "frame_index": parts[1] if len(parts) > 1 else None,
                "moduleName": parts[2] if len(parts) > 2 else None,
                "functionName": parts[3] if len(parts) > 3 else None,
                "sourceCode": parts[4] if len(parts) > 4 else None,
                "sourceLine": parts[5] if len(parts) > 5 else None,
                "address": parts[6] if len(parts) > 6 else None,
            })
    logger.info(f"Parsed {len(frames)} frames from callstack string.")
    for i, fr in enumerate(frames[:5]):  # print first 5 frames for debugging
        logger.debug(f"Frame {i}: {fr}")
    return frames


def downloader_compute_symbol_quality_from_threads(raw: Dict[str, Any],
                                        prefer_thread_id: Optional[str] = None
                                       ) -> Dict[str, Any]:
    """
    Analyze symbol quality using the primary thread's stack.
    Returns:
      {
        "primary_thread": "<id or None>",
        "frame_count": <int>,
        "empty_fn_in_primary": <bool>,    # your early-fail rule
        "good_frames": <int>,
        "score": <float>,                 # ratio of good frames
        "needs_symbols": <bool>           # decision flag
      }
    """
    threads = (raw or {}).get("threads")
    if not isinstance(threads, dict) or not threads:
        # No thread data; fall back to "not enough info" -> needs_symbols=True
        return {
            "primary_thread": None,
            "frame_count": 0,
            "empty_fn_in_primary": True,
            "good_frames": 0,
            "score": 0.0,
            "needs_symbols": True,
        }

    tid = downloader_select_primary_thread_id(raw, prefer_thread_id)
    tinfo = threads.get(tid, {}) if tid is not None else {}
    frames = downloader_normalize_stackwalk(tinfo)

    if not frames:
        return {
            "primary_thread": tid,
            "frame_count": 0,
            "empty_fn_in_primary": True,
            "good_frames": 0,
            "score": 0.0,
            "needs_symbols": True,
        }

    #  compute a quality score
    good = 0
    for fr in frames:
        fn   = (fr.get("functionName") or "").strip()
        src  = fr.get("sourceCode")
        line = fr.get("sourceLine")
        if downloader_frame_has_symbol(fn, src, line):
            good += 1

    frame_count = len(frames)
    score = good / max(1, frame_count)
    logger.info(f"Computed symbol quality score: {score} ({good}/{frame_count} good frames)")

    # Decision: need symbols if score is weak or too few 'good' frames near the top
    needs_symbols = (score < 0.40) or (good < 3)
    logger.info(f"Symbol quality analysis decision: needs_symbols={needs_symbols}")
    return {
        "primary_thread": tid,
        "frame_count": frame_count,
        "empty_fn_in_primary": False,
        "good_frames": good,
        "score": round(score, 3),
        "needs_symbols": needs_symbols,
    }


def downloader_extract_crashed_thread(file_type: str, content_type: str, dmp_txt: str) -> List[str]|None:
    if file_type == "txt":
        return dmptxtHandler().handler_extract_crashed_thread(content_type, dmp_txt)

def downloader_extract_other_threads(file_type: str, content_type: str, dmp_txt: str) -> Dict[str, Any] | None:
    if file_type == "txt":
        handler = dmptxtHandler()

        if content_type == "registers":
            return handler.handlerParseRegisterData(dmp_txt)

        return handler.handler_parse_dmp_data(dmp_txt) 
    return None


def downloader_extract_crashed_thread_callstack_from_raw(raw: Dict[str, Any]) -> List[threadInfo]:
    return dmpjsonHandler().handler_extract_crashed_threads(raw)


def downloader_extract_impacted_components_from_txt(file_type: str, content_type: str, stack_txt: str) -> Dict[str, List[Dict[str, Any]]]:
    seen_components = set()
    combined_components = {}
    if file_type == "txt":
        crashed_thread =  dmptxtHandler().handler_extract_crashed_thread_components(content_type, stack_txt)
        if crashed_thread:
            crashed_thread_components = crashed_thread.keys()
            for comp in crashed_thread_components:
                if comp not in seen_components:
                    seen_components.add(comp)
                    combined_components[comp] = crashed_thread[comp]            
        # other_threads = dmptxtHandler().handler_extract_other_threads_components(content_type, stack_txt)
        # if other_threads:
        #     other_threads_components = other_threads.keys()
        #     for comp in other_threads_components:
        #         if comp not in seen_components:
        #             seen_components.add(comp)
        #             combined_components[comp] = other_threads[comp]
        logger.info(f"Extracted impacted components: {list(combined_components.keys())}")
        return combined_components
    return {}


def downloader_extract_threads_from_raw(raw: Dict[str, Any]) -> List[threadInfo]:
    return dmpjsonHandler().handler_extract_crashed_threads(raw)



def downloader_norm_str(v: Any) -> Optional[str]:
    if v is None:
        return None
    s = str(v).strip()
    return s or None

def is_hex(s: str) -> bool:
    return bool(re.fullmatch(r"[0-9A-Fa-f]+", s))


def downloader_add_unique(out_list: List[Dict[str, str]], seen: set, lib: Optional[str], syms: Optional[str]) -> None:
    """
    Append a normalized entry if at least one of (lib, syms) is present and unique.
    """

    lib_n  = downloader_norm_str(lib)
    syms_n = downloader_norm_str(syms)
    # Normalize syms to uppercase hex if it looks hex-like
    if syms_n and  is_hex(syms_n):
        syms_n = syms_n.upper()

    if not lib_n and not syms_n:
        return
    key: Tuple[Optional[str], Optional[str]] = (lib_n, syms_n)
    if key in seen:
        return
    seen.add(key)
    out_list.append({"library": lib_n or "", "syms": syms_n or ""})


def downloader_extract_modules_from_raw(raw: Dict[str, Any]) -> List[Dict[str, str]]:
    """
    Extract modules from the raw payload.
    Modules priority:
      1) attributes.modules[] if present
      2) unique appName values from threads.*.stackWalk[].appName
    """
    out: List[Dict[str, str]] = []
    seen = set()

    if not isinstance(raw, dict):
        return out

    modules_obj = (raw or {}).get("modules", {}) or {}
    if isinstance(modules_obj, dict):
        module_detail = modules_obj.get("moduleDetail")
        if isinstance(module_detail, list):
            for m in module_detail:
                if not isinstance(m, dict):
                    logger.warning("moduleDetail entry not dict, skipping")
                    continue
    
                lib  = downloader_norm_str(m.get("library"))
                syms = downloader_norm_str(m.get("syms"))
                # If 'library' missing, try common alternates
                if not lib:
                    # some payloads use 'application' or 'binary'
                    lib = downloader_norm_str(m.get("application")) or downloader_norm_str(m.get("binary"))
                downloader_add_unique(out, seen, lib, syms)
    else:
        logger.warning("modules_obj is not dict")
    return out


def downloader_write_modules_json(modules: List[Dict[str, str]], modules_file:str, modules_path: Path) -> str:
    """
    Write a modules JSON with some helpful metadata so downstream jobs
    can fetch debug rootfs and generate symbols.
    """
    modules_file_fullpath = Path(modules_path) / modules_file

    doc = {
        "modules":   modules,
    }
    with open(modules_file_fullpath, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2, ensure_ascii=False)
    logger.info(f"Modules JSON written to {modules_file_fullpath}")
    return str(modules_file_fullpath)


def downloader_extract_modules_from_text(dmp_txt_file: str, dumps_path:Path) -> List[dict]:
    """
    Parse module lines from minidump text and return as a list of dicts.
    Each module line starts with 'Module|'.
    """
    modules = []
    if not dmp_txt_file or not dumps_path:
        logger.warning("No dmp_txt_file or dumps_path provided for module extraction.")
        return modules
    
    dmp_txt_file_fullpath = Path(dumps_path) / dmp_txt_file
    for line in dmp_txt_file_fullpath.read_text().splitlines():
        if line.startswith("Module|"):
            parts = line.strip().split("|")
            # Example: Module|WPEFramework||WPEFramework|0CA3C53530E824E6EA980488E45F75A10|0x00010000|0x00098fff|1
            if len(parts) == 8:
                modules.append({
                    "application": parts[1],
                    "binary": parts[2],
                    "library": parts[3],
                    "syms": parts[4],
                    "memory_start": parts[5],
                    "memory_end": parts[6],
                    "loaded_flag": parts[7],
                })
            else:
                logger.warning(f"Unexpected module line format: {line}")  # Debug print for unexpected format
        elif len(modules) > 0 and not line.startswith("Module|"):
            logger.info("End of Module lines, break the loop")
            break  # Assuming module lines are contiguous, break when we reach a non-module line after starting to collect modules
    logger.info(f"number of modules loaded: {len(modules)}")
    return modules


def get_image_type(imagename: str) -> str:
    # Extract image type from imagename, e.g., "DEV" from "XUSHTC11MWR_DEV_rel-12613_20260120064608_8.5.1.0B1-dbg.rootfs.tar.gz"
    parts = imagename.split("_")
    if len(parts) < 2:
        return "unknown"
    # Scan all parts for the type
    for part in parts:
        base = part.split(".")[0]
        if base in ("DEV", "DEV-signed"):
            logger.info("Extracted image type from imagename: %s", base)
            return "dbg"
        elif base in ("PROD", "PROD-signed"):
            logger.info("Extracted image type from imagename: %s", base)
            return "prod"
        elif base in ("PRODLOG", "PRODLOG-signed"):
            logger.info("Extracted image type from imagename: %s", base)
            return "prodlog"
    logger.info("Extracted image type from imagename: unknown")
    return "unknown"


def downloader_get_rootfs_details_from_file(filename: str) -> Dict[str, Any]:
    # Extract imagename from filename, e.g. "XUSHTC11MWR_DEV_rel-12613_20260120064608_8.5.1.0B1-dbg.rootfs.tar.gz" → "XUSHTC11MWR_DEV_rel-12613_20260120064608_8.5.1.0B1"
    if not filename.endswith("-dbg.rootfs.tar.gz"):
        logger.warning("Filename does not match expected debug rootfs pattern: %s", filename)
        imagename = filename.rsplit(".rootfs.tar.gz", 1)[0]
    else:
        imagename = filename.rsplit("-dbg.rootfs.tar.gz", 1)[0]

    config = PortalConfig.from_settings()
    image_type = get_image_type(imagename)

    if config.rootfs_path is None:
        logger.error("Rootfs path is not configured in settings.")
        raise ValueError("Rootfs path is not configured in settings.")

    rootfs_path = Path(config.rootfs_path) / f"{imagename}" / f"{image_type}"

    return {
        "imagename": imagename,
        "image_type": image_type,
        "rootfs_file": filename,
        "rootfs_path": rootfs_path,
    }

# ----------------------------
# Parser for server response
# ----------------------------
def downloader_parse_server_response(
        payload: dict, 
        artifact_base: Optional[str],
        emit_modules_path: Optional[str] = None,
        processname: Optional[str] = None,
        imagename: Optional[str] = None) -> Dict[str, Any]:
    
    """
    Given the JSON payload, extract status/message + items with absolute URLs.

    The payload is expected to contain:
      - status: int or str
      - message: str
      - data: list of objects, each having 'attributes' with paths
        (crashPath, stackPath, jsonPath, fileName)

    If artifact_base is provided, relative paths are resolved against it.
    If a path is already absolute (http/https), it is kept as-is.
    """
    status = payload.get("status")
    message = payload.get("message")
    data = payload.get("data")
    if not isinstance(data, list):
        data = []

    
    def get_endpoint(kind: str) -> str:
        if kind == "crash":
            return "downloadCrash?filePath="
        elif kind == "json" or kind == "stack":
            return "downloadCrashJSON?filePath="
        else:
            return "downloadCrashStack"


    def make_abs(path_or_url: Optional[str], kind: Kind) -> Optional[str]:
        if not path_or_url:
            return None
        if path_or_url.startswith("http://") or path_or_url.startswith("https://"):
            return path_or_url
        if artifact_base:
           # Choose endpoint
            endpoint_name = get_endpoint(kind)

            # <base>/<endpoint>
            endpoint = urljoin(artifact_base.rstrip("/") + "/", endpoint_name)
            # Append ?filePath=<urlencoded relative path>
            # qs = urlencode({"filePath": path_or_url})
            return f"{endpoint}{path_or_url}"
        
        # No base provided; return as-is (caller may reject relative URLs)
        return path_or_url

    items: List[Dict[str, Any]] = []
    for obj in data:
        raw = obj or {}
        attrs = raw.get("attributes", {}) or {}
        
        modules_file = None
        uuid       = raw.get("uuid")
        id         = (raw.get("_id") or {}).get("$oid")
        classifier = raw.get("classifier")
        timestamp  = raw.get("timestamp")
        rdk_type   = raw.get("rdk_type") or raw.get("rdkType")
        fingerprint = raw.get("fingerprint") or attrs.get("fingerprint")

        # check whether the same fingerprint already exists in the items list to avoid duplicates
        if len(items) > 0 and fingerprint and any(fingerprint == item.get("fingerprint") for item in items):
            logger.warning(f"Duplicate fingerprint found, skipping item with id={id}, uuid={uuid}")
            continue

        mac        = attrs.get("mac")
        model      = attrs.get("model")
        appName    = attrs.get("appName") or attrs.get("application")
        crash_path = attrs.get("crashPath")
        stack_path = attrs.get("stackPath")
        json_path  = attrs.get("jsonPath")
        file_name  = attrs.get("fileName")
        image_name = attrs.get("imageName")

        # check whether the dump is for given image name
        # if imagename and image_name and imagename != image_name:
        #     logger.warning(f"Image name mismatch, skipping item with id={id}, uuid={uuid}, image_name={image_name}")
        #     continue

        # check whether the dump is for given process name
        if processname and appName and processname != appName:
            logger.warning(f"Process name mismatch, skipping item with id={id}, uuid={uuid}, appName={appName}")
            continue

        # missing appName is a common issue; we can still process but log it
        if not appName:
            logger.warning(f"Missing appName, skipping item with id={id}, uuid={uuid}")
            continue

        # ---- threads extraction ----        
        threads = downloader_extract_threads_from_raw(raw)
        # ---- module extraction ----        
        modules = downloader_extract_modules_from_raw(raw)
        # ---- callstack scoring ----
        logger.info(f"Analyzing symbol quality for item fingerprint={fingerprint}, processname={appName}")
        symbol_info = downloader_compute_symbol_quality_from_threads(raw)
        logger.info(f"Symbol quality info: {symbol_info}")

        # ---- crashed thread callstack ----
        crashed_thread_callstack = downloader_extract_crashed_thread_callstack_from_raw(raw)

        # store the modules.json (one file per item)
        if emit_modules_path:
            os.makedirs(emit_modules_path, exist_ok=True)
            modules_file = f"{uuid}_modules.json"
            downloader_write_modules_json(modules, modules_file, modules_path=Path(emit_modules_path))

        item = {
            "id": id,
            "uuid": uuid,
            "classifier": classifier,
            "timestamp": timestamp,
            "rdk_type": rdk_type,
            "fingerprint": fingerprint,
            "model": model,
            "mac": mac,
            "appName": appName,
            "imageName": image_name,
            "fileName": file_name,
            "crashPath": crash_path,
            "stackPath": stack_path,
            "jsonPath": json_path,
            "crashUrl": make_abs(crash_path, "crash"),
            "stackUrl": make_abs(stack_path, "stack"),
            "jsonUrl": make_abs(json_path, "json"),
            "threads": threads,
            "modules": modules,
            "modulesFile": modules_file,
            "symbolAnalysis": symbol_info,
            "crashedThreadCallstack": crashed_thread_callstack,
            # "raw": raw,
        }
        items.append(item)
    return {"status": status, "message": message,"items": items}


# ----------------------------
# Download rootfs helper
# ----------------------------

def downloader_download_debug_rootfs(image_name: str, template_url: str, out_dir: Path) -> Path:
    url = template_url.format(imageName=image_name)
    out_dir.mkdir(parents=True, exist_ok=True)
    tar_path = out_dir / f"{image_name}.tar.gz"
    with requests.get(url, stream=True, timeout=120) as r:
        r.raise_for_status()
        with open(tar_path, "wb") as f:
            for chunk in r.iter_content(1024 * 1024):
                if chunk: f.write(chunk)
    # extract
    rootfs_dir = out_dir / image_name
    rootfs_dir.mkdir(exist_ok=True)
    with tarfile.open(tar_path, "r:gz") as t:
        t.extractall(path=rootfs_dir)
    return rootfs_dir


def downloader_symbolize_with_addr2line(mod_so_path: Path, address: str, sysroot: Path) -> str:
    # Example: resolve one address; adjust toolchain path as needed
    env = os.environ.copy()
    env["LD_LIBRARY_PATH"] = str(sysroot / "lib") + ":" + str(sysroot / "usr/lib")
    # You may prefer llvm-symbolizer; here we show GNU addr2line as a placeholder.
    res = run(["addr2line", "-e", str(mod_so_path), "-f", "-C", address],
              stdout=PIPE, stderr=PIPE, text=True, env=env)
    return res.stdout.strip()


def _which_tool(default_name: str, env_var: str) -> Optional[str]:
    """Return absolute path for a tool, consulting ENV var first, then PATH."""
    explicit = os.environ.get(env_var)
    if explicit:
        return explicit
    return shutil.which(default_name)

def execute(cmd: List[str], **popen_kwargs) -> subprocess.CompletedProcess:
    """Run a command with helpful errors."""
    try:
        return subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=True,
            **popen_kwargs,
        )
    except subprocess.CalledProcessError as e:
        raise RuntimeError(
            f"Command failed: {' '.join(cmd)}\n"
            f"Exit: {e.returncode}\n"
            f"STDOUT:\n{e.stdout}\n"
            f"STDERR:\n{e.stderr}"
        )

# -------- Rootfs / binary discovery --------
def downloader_candidate_paths_in_rootfs(lib: str, rootfs_dir: Path) -> List[Path]:
    """
    Given a library path/name from the module list, return likely locations
    inside the rootfs. We try:
      1) exact path under rootfs if lib is absolute (rootfs_dir / lib.lstrip('/'))
      2) exact basename search across rootfs
    """
    candidates: List[Path] = []
    if not lib:
        return candidates

    rootfs_dir = Path(rootfs_dir)

    # If absolute path was recorded at runtime, try mapping it into the rootfs.
    if lib.startswith(os.sep):
        p = rootfs_dir / lib.lstrip(os.sep)
        if p.exists():
            candidates.append(p)

    # Fallback: search by basename across rootfs
    basename = os.path.basename(lib)
    if basename:
        # exact basename match first
        for p in rootfs_dir.rglob(basename):
            if p.is_file():
                candidates.append(p)

        # If nothing found, try relaxed matching (e.g., libxyz.so.*)
        if not candidates and (basename.endswith(".so") or ".so." in basename):
            stem = basename.split(".so")[0]
            for p in rootfs_dir.rglob(f"{stem}.so*"):
                if p.is_file():
                    candidates.append(p)

    # Deduplicate while preserving order
    seen = set()
    unique = []
    for c in candidates:
        if c not in seen:
            unique.append(c)
            seen.add(c)
    return unique

# -------- Debug file preference via Build ID --------

_BUILD_ID_RE = re.compile(r"Build ID:\s*([0-9a-fA-F]+)")

def downloader_read_build_id(elf_path: Path) -> Optional[str]:
    """Return hex build-id via `readelf -n`, or None if unavailable."""
    readelf = shutil.which("readelf")
    if not readelf:
        return None
    try:
        cp = execute([readelf, "-n", str(elf_path)])
    except Exception:
        return None

    m = _BUILD_ID_RE.search(cp.stdout)
    return m.group(1).lower() if m else None

def downloader_find_split_debug_by_build_id(rootfs_dir: Path, build_id: str) -> Optional[Path]:
    """
    Locate a split debug file by build-id in the conventional path:
      usr/lib/debug/.build-id/xx/yyyyyy.debug
    """
    if not build_id or len(build_id) < 3:
        return None
    prefix = build_id[:2]
    rest = build_id[2:]
    candidate = (
        Path(rootfs_dir)
        / "usr"
        / "lib"
        / "debug"
        / ".build-id"
        / prefix
        / f"{rest}.debug"
    )
    return candidate if candidate.exists() else None

def downloader_prefer_debug_file(binary: Path, rootfs_dir: Path) -> Path:
    """
    For ELF binaries, prefer a corresponding split debug file if available.
    If none, return the original binary.
    """
    build_id = downloader_read_build_id(binary)
    if not build_id:
        return binary
    dbg = downloader_find_split_debug_by_build_id(rootfs_dir, build_id)
    return dbg if dbg else binary

# -------- dump_syms and symbol store --------

_MODULE_LINE_RE = re.compile(
    r"^MODULE\s+\S+\s+\S+\s+([0-9A-Fa-f]+)\s+(.+)$"
)
# Standard line looks like: MODULE Linux x86_64 ABCDEF1234567890ABCDEF12345678901 module_name


def downloader_dump_syms_to_store(binary: Path, symbol_store: Path, dump_syms_bin: str) -> Optional[Path]:
    """
    Run dump_syms on `binary`, parse MODULE line for debug_id and module_name,
    and place the .sym file into the Breakpad store:
      <symbol_store>/<module_name>/<debug_id>/<module_name>.sym

    Returns path to the written .sym file or None on failure.
    """
    try:
        cp = execute([dump_syms_bin, str(binary)])
    except Exception as e:
        logger.warning(f"dump_syms failed for {binary}: {e}")
        return None

    stdout = cp.stdout
    module_line = None
    for line in stdout.splitlines():
        if line.startswith("MODULE "):
            module_line = line
            break

    if not module_line:
        logger.warning(f"No MODULE line produced by dump_syms for {binary}")
        return None

    m = _MODULE_LINE_RE.match(module_line)
    if not m:
        logger.warning(f"Could not parse MODULE line: {module_line}")
        return None

    debug_id = m.group(1).upper()
    module_name = m.group(2)

    # Some dump_syms produce a full path in module field; take basename.
    module_name = os.path.basename(module_name)

    out_dir = Path(symbol_store) / module_name / debug_id
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / f"{module_name}.sym"

    try:
        out_path.write_text(stdout, encoding="utf-8")
    except Exception as e:
        logger.warning(f"Failed writing sym file {out_path}: {e}")
        return None

    # Copy the binary alongside the .sym file so that addr2line can locate it
    # when resolving addresses from dmp txt files.
    binary_copy = out_dir / binary.name
    if not binary_copy.exists():
        try:
            shutil.copy2(str(binary), str(binary_copy))
            logger.info(f"Binary copied for addr2line: {binary.name} -> {binary_copy}")
        except Exception as e:
            logger.warning(f"Failed copying binary {binary} to {binary_copy}: {e}")

    logger.info(f"Symbols: {module_name} [{debug_id}] -> {out_path}")
    return out_path


def downloader_addr2line_minidump(dmp_txt_file: str, dumps_path: Path, symbol_store: Path, callstack_path: Path, addr2line_bin: str) -> dict|None:
    """
    Resolve addresses in a minidump text file using addr2line.

    Reads pipe-delimited frame lines for all threads from dmp_txt_file:
      thread_id|frame_idx|module|function|source_file|source_line|address

    For each module, locates the corresponding binary in symbol_store and invokes
    addr2line one address at a time to resolve symbols.
    Reads and writes callstack records in streaming mode to reduce memory pressure.

    Returns a dict with keys: dmp_file, stack_file, stack_path, error_message.
    """
    dmp_txt_file_fillpath = Path(dumps_path) / dmp_txt_file
    if not dmp_txt_file_fillpath.exists():
        logger.error("dmp_txt_file not found: %s", dmp_txt_file_fillpath)
        return {
            "dmp_file": dmp_txt_file,
            "stack_file": "",
            "stack_path": str(callstack_path),
            "error_message": f"dmp_txt_file not found: {dmp_txt_file_fillpath}",
        }

    if not addr2line_bin or not (os.path.isfile(addr2line_bin) or shutil.which(addr2line_bin)):
        logger.error("addr2line binary not found: %s", addr2line_bin)
        return {
            "dmp_file": dmp_txt_file,
            "stack_file": "",
            "stack_path": str(callstack_path),
            "error_message": f"addr2line binary not found: {addr2line_bin}",
        }

    header_prefixes = ("OS|", "CPU|", "GPU|", "Crash|", "Module|")
    # Resolve addresses per module one-by-one while streaming input and output
    # to avoid loading large callstack files into memory.
    # addr2line -f -C output: 2 lines per address — function name, then source_file:line.
    addr2line_timeout_seconds_value = os.environ.get("MINIDUMP_ADDR2LINE_TIMEOUT_SECONDS", "20")
    try:
        addr2line_timeout_seconds = max(1.0, float(addr2line_timeout_seconds_value))
    except (TypeError, ValueError):
        addr2line_timeout_seconds = 20.0

    addr2line_max_vmem_mb_value = os.environ.get("MINIDUMP_ADDR2LINE_MAX_VMEM_MB", "256")
    try:
        addr2line_max_vmem_mb = max(0, int(addr2line_max_vmem_mb_value))
    except (TypeError, ValueError):
        addr2line_max_vmem_mb = 256

    addr2line_preexec_fn = None
    resource_module = resource
    if resource_module is not None and addr2line_max_vmem_mb > 0:
        def set_addr2line_limits() -> None:
            max_bytes = addr2line_max_vmem_mb * 1024 * 1024
            resource_module.setrlimit(resource_module.RLIMIT_AS, (max_bytes, max_bytes))

        addr2line_preexec_fn = set_addr2line_limits
    module_binary_cache: Dict[str, Optional[Path]] = {}
    module_address_count: Dict[str, int] = {}
    module_address_seen: Dict[str, set[str]] = {}
    resolved_cache: Dict[Tuple[str, str], Dict[str, str]] = {}

    # First pass: collect unique address counts per module for progress logs.
    with open(dmp_txt_file_fillpath, "r", encoding="utf-8", errors="replace") as input_file:
        for raw_line in input_file:
            line = raw_line.strip()
            if not line or line.startswith(header_prefixes) or "|" not in line:
                continue
            if re.match(r"^Thread\s+\d+", line, re.IGNORECASE):
                continue

            parts = line.split("|")
            if len(parts) < 7:
                continue

            tid_raw = parts[0].strip()
            if not tid_raw.lstrip("-").isdigit():
                continue

            module = parts[2].strip()
            function = parts[3].strip()
            address = parts[6].strip()
            already_resolved = (
                function
                and function != "??"
                and not _HEX_ADDR_RE.match(function)
            )
            if not module or not address or not address.startswith("0x") or already_resolved:
                continue

            module_seen = module_address_seen.setdefault(module, set())
            if address not in module_seen:
                module_seen.add(address)
                module_address_count[module] = module_address_count.get(module, 0) + 1

    # Write resolved frames in the same pipe-delimited format used by minidump_stackwalk -m.
    stem = Path(dmp_txt_file).stem
    callstack_file = callstack_path / f"{stem}.stack.txt"
    frames_written = 0
    module_progress_count: Dict[str, int] = {}

    try:
        with open(dmp_txt_file_fillpath, "r", encoding="utf-8", errors="replace") as input_file, open(callstack_file, "w", encoding="utf-8") as output_file:
            for raw_line in input_file:
                line = raw_line.strip()
                if not line:
                    continue
                if line.startswith(header_prefixes):
                    # Preserve original metadata/context lines for downstream LLM analysis.
                    output_file.write(raw_line.rstrip("\n") + "\n")
                    continue
                if "|" not in line:
                    continue
                if re.match(r"^Thread\s+\d+", line, re.IGNORECASE):
                    continue

                parts = line.split("|")
                if len(parts) < 7:
                    continue

                tid_raw = parts[0].strip()
                if not tid_raw.lstrip("-").isdigit():
                    continue

                tid = parts[0].strip()
                frame_idx = parts[1].strip()
                module = parts[2].strip()
                function = parts[3].strip()
                source_file = parts[4].strip()
                source_line = parts[5].strip()
                address = parts[6].strip()

                already_resolved = (
                    function
                    and function != "??"
                    and not _HEX_ADDR_RE.match(function)
                )
                should_resolve = bool(module and address and address.startswith("0x") and not already_resolved)

                if should_resolve:
                    cache_key = (module, address)
                    cached = resolved_cache.get(cache_key)
                    if cached is None:
                        if module not in module_binary_cache:
                            so_candidates = downloader_candidate_paths_in_rootfs(module, symbol_store)
                            module_binary_cache[module] = so_candidates[0] if so_candidates else None
                            if not module_binary_cache[module]:
                                logger.warning("No binary found for module '%s' in symbol_store %s", module, symbol_store)

                        so_path = module_binary_cache.get(module)
                        if so_path:
                            module_progress_count[module] = module_progress_count.get(module, 0) + 1
                            progress_index = module_progress_count[module]
                            progress_total = module_address_count.get(module, progress_index)
                            cmd = [addr2line_bin, "-e", str(so_path), "-f", "-C", address]
                            logger.info(
                                "Running addr2line for module '%s' address %d/%d: %s",
                                module,
                                progress_index,
                                progress_total,
                                address,
                            )
                            try:
                                cp = subprocess.run(
                                    cmd,
                                    stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE,
                                    text=True,
                                    timeout=addr2line_timeout_seconds,
                                    preexec_fn=addr2line_preexec_fn,
                                )
                            except subprocess.TimeoutExpired:
                                logger.warning(
                                    "addr2line timed out for module '%s' after %.1fs on address %s",
                                    module,
                                    addr2line_timeout_seconds,
                                    address,
                                )
                                resolved_cache[cache_key] = {"function": "", "source_file": "", "source_line": ""}
                                cached = resolved_cache[cache_key]
                            except Exception as exc:
                                logger.warning("addr2line failed for module '%s': %s", module, exc)
                                resolved_cache[cache_key] = {"function": "", "source_file": "", "source_line": ""}
                                cached = resolved_cache[cache_key]
                            else:
                                if cp.returncode != 0 and not cp.stdout.strip():
                                    logger.warning(
                                        "addr2line exited with %d for module '%s' (stderr: %s)",
                                        cp.returncode,
                                        module,
                                        (cp.stderr or "").strip(),
                                    )
                                    resolved_cache[cache_key] = {"function": "", "source_file": "", "source_line": ""}
                                    cached = resolved_cache[cache_key]
                                else:
                                    output_lines = cp.stdout.splitlines()
                                    if len(output_lines) < 2:
                                        logger.warning(
                                            "addr2line output shorter than expected for module '%s' address %s: got %d lines, expected 2",
                                            module,
                                            address,
                                            len(output_lines),
                                        )
                                        resolved_cache[cache_key] = {"function": "", "source_file": "", "source_line": ""}
                                        cached = resolved_cache[cache_key]
                                    else:
                                        func_out = output_lines[0].strip()
                                        src_out = output_lines[1].strip()

                                        resolved_func = func_out if func_out not in ("??", "") else ""
                                        if ":" in src_out:
                                            src_file, src_line_raw = src_out.rsplit(":", 1)
                                            resolved_src = src_file if src_file not in ("??",) else ""
                                            resolved_line = src_line_raw if src_line_raw not in ("0", "?") else ""
                                        else:
                                            resolved_src = src_out if src_out not in ("??", "??:0") else ""
                                            resolved_line = ""

                                        resolved_cache[cache_key] = {
                                            "function": resolved_func,
                                            "source_file": resolved_src,
                                            "source_line": resolved_line,
                                        }
                                        cached = resolved_cache[cache_key]
                        else:
                            cached = {"function": "", "source_file": "", "source_line": ""}
                            resolved_cache[cache_key] = cached

                    if cached.get("function"):
                        function = str(cached["function"])
                    if cached.get("source_file"):
                        source_file = str(cached["source_file"])
                    if cached.get("source_line"):
                        source_line = str(cached["source_line"])

                output_file.write(f"{tid}|{frame_idx}|{module}|{function}|{source_file}|{source_line}|{address}\n")
                frames_written += 1

        if frames_written == 0:
            logger.warning("No frame lines found in %s", dmp_txt_file_fillpath)
            return {
                "dmp_file": dmp_txt_file,
                "stack_file": "",
                "stack_path": str(callstack_path),
                "error_message": "No frame lines found in dmp_txt_file",
            }

        logger.info("addr2line resolved callstack written to %s (%d frames)", callstack_file, frames_written)
    except Exception as exc:
        logger.error("Failed to write callstack file %s: %s", callstack_file, exc)
        return {
            "dmp_file": dmp_txt_file,
            "stack_file": "",
            "stack_path": str(callstack_path),
            "error_message": str(exc),
        }

    return {
        "dmp_file": dmp_txt_file,
        "stack_file": callstack_file.name,
        "stack_path": str(callstack_path),
        "error_message": None,
    }


def downloader_stackwalk_minidump(dmp_file: Path, symbol_store: Path, callstack_path: Path, stackwalk_bin: str) -> dict|None:
    """
    Run minidump_stackwalk for a given .dmp file.

    Two passes are performed:
      1) Machine-readable (-m): pipe-delimited frame lines → <stem>.stack.txt
         Used downstream by downloader_parse_callstack_string.
      2) Human-readable (no -m): full output including per-thread register state
         → <stem>.registers.txt
    """
    callstack_file_fullpath = callstack_path / f"{dmp_file.stem}.stack.txt"
    register_file_fullpath  = callstack_path / f"{dmp_file.stem}.registers.txt"

    logger.info(f"Running stackwalk on {dmp_file} with symbol store {symbol_store}")

    # Pass 1 — machine-readable pipe-delimited frames
    machine_variants = [
        [stackwalk_bin, "-m", str(dmp_file), str(symbol_store)],
    ]
    # Pass 2 — human-readable output that includes register values per frame
    register_variants = [
        [stackwalk_bin, str(dmp_file), str(symbol_store)],
    ]

    machine_output: str | None = None
    last_err: Exception | None = None
    for cmd in machine_variants:
        try:
            cp = execute(cmd)
            machine_output = cp.stdout
            break
        except Exception as e:
            last_err = e

    if machine_output is None:
        err_text = str(last_err) if last_err else "minidump_stackwalk failed"
        logger.warning(f"Stackwalk (machine) failed for {dmp_file}: {err_text}")
        return {
            "dmp_file": dmp_file.name,
            "stack_file": "",
            "stack_path": str(callstack_path),
            "register_file": None,
            "error_message": err_text,
        }

    callstack_file_fullpath.write_text(machine_output, encoding="utf-8")
    logger.info(f"Stackwalk (machine): {dmp_file.name} -> {callstack_file_fullpath.name}")

    # Pass 2 — registers (best-effort; non-fatal if it fails)
    register_file: str | None = None
    for cmd in register_variants:
        try:
            cp = execute(cmd)
            register_file_fullpath.write_text(cp.stdout, encoding="utf-8")
            register_file = register_file_fullpath.name
            logger.info(f"Stackwalk (registers): {dmp_file.name} -> {register_file_fullpath.name}")
            break
        except Exception as e:
            logger.debug(f"Stackwalk (registers) variant failed: {e}")

    return {
        "dmp_file": dmp_file.name,
        "stack_file": callstack_file_fullpath.name,
        "stack_path": str(callstack_path),
        "register_file": register_file,
        "error_message": None,
    }

def downloader_resolve_symbols_with_modules(modules_file: Optional[str], config) -> dict|None:
    """
    1) Reads modules_file (JSON) with `modules: [{ "library": <str>, ... }]`
    2) Locates each library within `rootfs_dir`
    3) Generates .sym for each using dump_syms into a Breakpad symbol store
    4) Runs minidump_stackwalk for every .dmp in `dmpfile_dir` using that store
    """
    if not modules_file or not os.path.isfile(modules_file):
        logger.warning("No modules file to resolve symbols.")
        return None

    dump_syms_bin = os.environ.get("DUMP_SYMS", config.dump_syms_bin)
    stackwalk_bin = os.environ.get("MINIDUMP_STACKWALK", config.minidump_stackwalk_bin)

    if not dump_syms_bin:
        logger.error("ERROR: 'dump_syms' not found. Install Breakpad tools or set $DUMP_SYMS.")
        return None
    if not stackwalk_bin:
        logger.error("ERROR: 'minidump_stackwalk' not found. Install Breakpad tools or set $MINIDUMP_STACKWALK.")
        return None

    if not config.rootfs_path or not config.incident_id or not config.dumps_path:
        logger.error("ERROR: rootfs_path, incident_id, and dumps_path must be configured.")
        return None
    
    # RDKEMW-12328/rootfs/dbg/
    rootfs_dir = Path(config.rootfs_path) / config.incident_id /config.imagename / "rootfs"
    tmp_rootfs_dir = rootfs_dir / "dbg"
    tmp_rootfs_dir.mkdir(exist_ok=True)
    
    dmpfile_dir = Path(config.dumps_path)

    callstack_path = rootfs_dir / "callstacks"
    callstack_path.mkdir(exist_ok=True)

    symbol_store = rootfs_dir / "symbols"
    symbol_store.mkdir(parents=True, exist_ok=True)

    with open(modules_file, "r", encoding="utf-8") as f:
        mod_data = json.load(f)

    modules = mod_data.get("modules", [])
    logger.info(f"Found {len(modules)} module(s). Generating symbols...")

    generated = 0
    seen_pairs = set()  # (module_basename, candidate_path) to avoid duplicates

    for mod in modules:
        lib = mod.get("library")
        if not lib:
            continue

        # Find plausible file(s) for this library under the rootfs
        candidates = downloader_candidate_paths_in_rootfs(lib, tmp_rootfs_dir)
        if not candidates:
            logger.warning(f"Not found in rootfs: {lib}")
            continue

        for cand in candidates:
            key = (os.path.basename(lib), str(cand))
            if key in seen_pairs:
                continue
            seen_pairs.add(key)

            # Prefer split debug file if available
            target = downloader_prefer_debug_file(cand, tmp_rootfs_dir)
            if target != cand:
                logger.info(f"Using split debug file for {cand.name}: {target}")

            sym_path = downloader_dump_syms_to_store(target, symbol_store, dump_syms_bin)
            if sym_path:
                generated += 1
                break  # one good symbol file per module is enough

    logger.info(f"Symbol generation completed. Created {generated} symbol file(s).")
    # extract minidumps and run stackwalk
    logger.info("Running minidump stackwalk...")
    if not dmpfile_dir.exists():
        raise NotADirectoryError(f"Not a directory: {dmpfile_dir}")

    tgz_files = sorted(dmpfile_dir.glob("*.tgz"))

    if len(tgz_files) == 0:
        raise FileNotFoundError(f"No .tgz file found under: {dmpfile_dir}")

    dmpfile = tgz_files[0]

    with tempfile.TemporaryDirectory(prefix="dmps_extracted_", dir=str(dmpfile_dir)) as temp_dmp_dir:
        tm_dmpfile_dir = Path(temp_dmp_dir)
        with tarfile.open(dmpfile, mode="r:*") as t:
            t.extractall(path=tm_dmpfile_dir)

        # Process minidump in the directory
        dump = sorted(tm_dmpfile_dir.glob("*.dmp"))
        if not dump:
            logger.warning(f"No .dmp files found in {tm_dmpfile_dir}")
            return None

        logger.info(f"Running stackwalk on {len(dump)} dump(s)...")
        callstack_details = downloader_stackwalk_minidump(dump[0], symbol_store, callstack_path, stackwalk_bin)

    logger.info("Callstack generation completed.")
    return callstack_details

# ----------------------------
# Download helpers
# ----------------------------
def downloader_stream_download(session: requests.Session, headers: Optional[dict], url: str, out_path: Path, timeout: float, verify) -> Path:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with session.get(url, headers=headers, stream=True, timeout=timeout, verify=verify) as r:
        r.raise_for_status()
        total = int(r.headers.get("Content-Length", 0))
        tmp = out_path.with_suffix(out_path.suffix + ".part")
        try:
            with open(tmp, "wb") as f, tqdm(
                total=total if total > 0 else None,
                unit="B", unit_scale=True,
                desc=f"Downloading {out_path.name}",
                leave=False
            ) as pbar:
                for chunk in r.iter_content(1024 * 1024):
                    if not chunk:
                        continue
                    f.write(chunk)
                    pbar.update(len(chunk))
        except Exception:
            try:
                tmp.unlink(missing_ok=True)
            except Exception:
                pass
            raise
        tmp.replace(out_path)
    return out_path


def downloader_safe_filename(candidate: Optional[str], fallback_from_url: Optional[str]) -> str:
    if candidate:
        return candidate.split("/")[-1]
    if fallback_from_url:
        return fallback_from_url.rstrip("/").split("/")[-1]
    return "log.tgz"


# ----------------------------
# Filtering
# ----------------------------
def downloader_filter_items(items: List[Dict[str, Any]], classifier: Optional[str], mac: Optional[str], model: Optional[str]) -> List[Dict[str, Any]]:
    def ok(item):
        if classifier and (str(item.get("classifier") or "").lower() != classifier.lower()):
            return False
        if mac and (str(item.get("mac") or "").lower() != mac.lower()):
            return False
        if model and (str(item.get("model") or "").lower() != model.lower()):
            return False
        return True
    return [it for it in items if ok(it)]


def downloader_is_elf_file(file_path: Path) -> bool:
    if not file_path.is_file():
        return False
    try:
        with open(file_path, "rb") as handle:
            return handle.read(4) == b"\x7fELF"
    except Exception:
        return False


def downloader_collect_rootfs_elf_candidates(rootfs_dir: Path) -> List[Path]:
    """Collect ELF binaries/libraries from common rootfs locations."""
    scan_roots = [
        rootfs_dir / "lib",
        rootfs_dir / "usr/lib",
        rootfs_dir / "usr/local/lib",
        rootfs_dir / "bin",
        rootfs_dir / "sbin",
        rootfs_dir / "usr/bin",
        rootfs_dir / "usr/sbin",
        rootfs_dir / "opt",
    ]

    candidates: List[Path] = []
    seen_paths = set()

    for scan_root in scan_roots:
        if not scan_root.exists():
            continue
        for path in scan_root.rglob("*"):
            if not path.is_file():
                continue
            resolved = str(path.resolve())
            if resolved in seen_paths:
                continue
            seen_paths.add(resolved)
            if downloader_is_elf_file(path):
                candidates.append(path)

    return candidates

#-----------------------------------------------------------------------
#           internal methods
#-----------------------------------------------------------------------

def downloader_write_symbols_marker(
    marker_dir: Path,
    *,
    symbols_generated: bool,
    symbols_count: int,
    stack_file: Optional[str],
    register_file: Optional[str],
    status: str = "completed",
    error_message: Optional[str] = None,
    extra: Optional[Dict[str, Any]] = None,
) -> Optional[Path]:
    """
    Write a JSON marker file to *marker_dir* recording the outcome of symbol
    generation and stackwalk.

    File path: <marker_dir>/symbols_status.json

    Schema::

        {
          "timestamp":         "<ISO-8601 UTC>",
          "status":            "pending" | "completed" | "failed",
          "symbols_generated": true | false,
          "symbols_count":     <int>,
          "stack_file":        "<filename>" | null,
          "stack_resolved":    true | false,
          "register_file":     "<filename>" | null,
          "error_message":     "<str>" | null,
          ... (any extra keys passed via *extra*)
        }

    Written once at upload time with status="pending", then updated to
    "completed"/"failed" when symbol generation and stackwalk finish.
    """
    try:
        marker_dir = Path(marker_dir)
        marker_dir.mkdir(parents=True, exist_ok=True)
        marker_path = marker_dir / "symbols_status.json"

        doc: Dict[str, Any] = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "status": status,
            "symbols_generated": symbols_generated,
            "symbols_count": symbols_count,
            "stack_file": stack_file,
            "stack_resolved": bool(stack_file),
            "register_file": register_file,
            "error_message": error_message,
        }
        if extra:
            doc.update(extra)

        with open(marker_path, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, indent=2, ensure_ascii=False)

        logger.info("Symbols marker written to %s (status=%s)", marker_path, status)
        return marker_path
    except Exception as exc:
        logger.warning("Failed to write symbols marker to %s: %s", marker_dir, exc)
        return None


def downloader_read_symbols_marker(marker_dir: Path) -> Optional[Dict[str, Any]]:
    """Read and return the symbols_status.json marker from *marker_dir*, or None if absent/unreadable."""
    try:
        marker_path = Path(marker_dir) / "symbols_status.json"
        if not marker_path.is_file():
            return None
        with open(marker_path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception as exc:
        logger.warning("Failed to read symbols marker from %s: %s", marker_dir, exc)
        return None


def downloader_generate_symbols(
                            modules_file: str,
                            modules_path: Path,
                            rootfs_path: Path) -> Optional[Path]:
    """
    1) Reads modules_file (JSON) with `modules: [{ "library": <str>, ... }]`
    2) Locates each library within `rootfs_dir`
    3) Generates .sym for each using dump_syms into a Breakpad symbol store
    4) Runs minidump_stackwalk for every .dmp in `dmpfile_dir` using that store
    """
    config = PortalConfig.from_settings()

    modules_file_fullpath = Path(modules_path) / modules_file
    modules: List[Dict[str, Any]] = []
    if modules_file and modules_file_fullpath.is_file():
        try:
            with open(modules_file_fullpath, "r", encoding="utf-8") as f:
                mod_data = json.load(f)
            loaded_modules = mod_data.get("modules", []) if isinstance(mod_data, dict) else []
            modules = loaded_modules if isinstance(loaded_modules, list) else []
        except Exception as exc:
            logger.warning(f"Failed to parse modules file {modules_file_fullpath}: {exc}")
            modules = []
    else:
        logger.warning("No modules file found; falling back to rootfs-wide symbol generation.")

    dump_syms_bin = os.environ.get("DUMP_SYMS", config.dump_syms_bin)
    stackwalk_bin = os.environ.get("MINIDUMP_STACKWALK", config.minidump_stackwalk_bin)

    if not dump_syms_bin:
        logger.error("ERROR: 'dump_syms' not found. Install Breakpad tools or set $DUMP_SYMS.")
        return None
    if not stackwalk_bin:
        logger.error("ERROR: 'minidump_stackwalk' not found. Install Breakpad tools or set $MINIDUMP_STACKWALK.")
        return None

    if not rootfs_path or not modules_path:
        logger.error("ERROR: rootfs_path and modules_path must be configured.")
        return None
    
    rootfs_dir = Path(rootfs_path)    

    symbol_store = modules_path / "symbols"
    symbol_store.mkdir(parents=True, exist_ok=True)

    marker = downloader_read_symbols_marker(modules_path)
    marker_status = (marker or {}).get("status")
    if marker_status == "completed" and (marker or {}).get("symbols_generated"):
        logger.info("Marker indicates symbols already generated; reusing symbol store: %s", symbol_store)
        if modules:
            return symbol_store
        logger.info("Modules list is empty; will continue rootfs-wide generation to enrich symbol store.")
    else:
        logger.info("No completed marker found (status=%s); proceeding with symbol generation.", marker_status)

    logger.info(f"Found {len(modules)} module(s) in modules file.")

    generated = 0
    seen_pairs = set()  # (module_basename, candidate_path) to avoid duplicates

    if modules:
        logger.info("Generating symbols using module list from modules file.")
        for mod in modules:
            if not isinstance(mod, dict):
                continue

            lib = mod.get("library")
            if not lib:
                continue

            # Find plausible file(s) for this library under the rootfs
            candidates = downloader_candidate_paths_in_rootfs(lib, rootfs_dir)
            if not candidates:
                logger.warning(f"Not found in rootfs: {lib}")
                continue

            for cand in candidates:
                key = (os.path.basename(lib), str(cand))
                if key in seen_pairs:
                    continue
                seen_pairs.add(key)

                # Prefer split debug file if available
                target = downloader_prefer_debug_file(cand, rootfs_dir)
                if target != cand:
                    logger.info(f"Using split debug file for {cand.name}: {target}")

                sym_path = downloader_dump_syms_to_store(target, symbol_store, dump_syms_bin)
                if sym_path:
                    generated += 1
                    break  # one good symbol file per module is enough
    else:
        logger.info("Modules file is empty or unavailable; generating symbols for all ELF modules in rootfs.")
        candidates = downloader_collect_rootfs_elf_candidates(rootfs_dir)
        logger.info(f"Discovered {len(candidates)} ELF candidate(s) under rootfs.")

        for cand in candidates:
            key = (cand.name, str(cand))
            if key in seen_pairs:
                continue
            seen_pairs.add(key)

            target = downloader_prefer_debug_file(cand, rootfs_dir)
            if target != cand:
                logger.info(f"Using split debug file for {cand.name}: {target}")

            sym_path = downloader_dump_syms_to_store(target, symbol_store, dump_syms_bin)
            if sym_path:
                generated += 1

    logger.info(f"Symbol generation completed. Created {generated} symbol file(s).")
    symbols_after_generation = list(symbol_store.rglob("*.sym"))
    result_store = symbol_store if symbols_after_generation else None

    downloader_write_symbols_marker(
        modules_path,
        status="completed" if result_store else "failed",
        symbols_generated=bool(result_store),
        symbols_count=len(symbols_after_generation),
        stack_file=None,
        register_file=None,
        extra={"symbol_store": str(symbol_store)},
    )
    return result_store


def downloader_resolve_symbols_dmp(
                            dmp_file: str,
                            dmp_dir: Path,
                            symbol_store: Path) -> dict|None:
    
    logger.info("Running minidump stackwalk...")
    config = PortalConfig.from_settings()
    if config.minidump_stackwalk_bin is None:
        logger.error("ERROR: 'minidump_stackwalk' binary path not configured. Set MINIDUMP_STACKWALK env var or configure in settings.")
        return None
    
    # get the stackwalk binary path
    stackwalk_bin = os.environ.get("MINIDUMP_STACKWALK", config.minidump_stackwalk_bin)

    # get the callstack output path
    callstack_path = dmp_dir / "callstacks"
    callstack_path.mkdir(exist_ok=True)

    marker = downloader_read_symbols_marker(dmp_dir)
    marker_stack = (marker or {}).get("stack_file")
    marker_status = (marker or {}).get("status")
    if marker_status == "completed" and marker_stack:
        stack_full = callstack_path / marker_stack
        if stack_full.is_file():
            logger.info("Marker reports completed stackwalk; reusing %s", marker_stack)
            return {
                "dmp_file": dmp_file,
                "stack_file": marker_stack,
                "stack_path": str(callstack_path),
            }
        logger.warning("Marker says stack_file=%s but file not found; re-running stackwalk.", marker_stack)

    # validate the dmp file
    dmp_file_fullpath = dmp_dir / dmp_file
    if not dmp_file_fullpath.exists() or not dmp_file_fullpath.is_file():
        extracted_dmp_path = dmp_dir / "extracted"
        extracted_matches = list(extracted_dmp_path.rglob(dmp_file)) if extracted_dmp_path.exists() else []
        if extracted_matches:
            dmp_file_fullpath = extracted_matches[0]
    if not dmp_file_fullpath.exists() or not dmp_file_fullpath.is_file():
        logger.error(f"No .dmp file found at: {dmp_file_fullpath}")
        return None

    if stackwalk_bin is None:
        logger.error("ERROR: 'minidump_stackwalk' binary path not found. Set MINIDUMP_STACKWALK env var or configure in settings.")
        return None

    callstack_details = downloader_stackwalk_minidump(dmp_file_fullpath, symbol_store, callstack_path, stackwalk_bin)

    logger.info("Callstack generation completed.")

    if callstack_details:
        sym_files = list(symbol_store.rglob("*.sym")) if symbol_store.exists() else []
        downloader_write_symbols_marker(
            dmp_dir,
            status="completed" if not callstack_details.get("error_message") else "failed",
            symbols_generated=bool(sym_files),
            symbols_count=len(sym_files),
            stack_file=callstack_details.get("stack_file") or None,
            register_file=callstack_details.get("register_file"),
            error_message=callstack_details.get("error_message"),
            extra={"symbol_store": str(symbol_store)},
        )
    return callstack_details


def downloader_probe_addr2line_bin(candidate: str) -> Optional[str]:
    """Return *candidate* if it runs successfully, else the system addr2line, else None.

    A binary copied from another machine may exist on disk but fail at runtime
    because it is dynamically linked against a shared library (e.g.
    libbfd-2.42-system.so) not present in the current environment.  Running
    with --version catches that before every address resolution call.
    Works transparently on both x86_64 and aarch64: on aarch64 the bundled
    binary passes the probe and is returned unchanged.
    """
    for path in [candidate, shutil.which("addr2line")]:
        if not path:
            continue
        if not os.path.isfile(path) and not shutil.which(path):
            continue
        try:
            cp = subprocess.run(
                [path, "--version"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=5,
            )
            if cp.returncode == 0:
                if path != candidate:
                    logger.warning(
                        "Configured addr2line '%s' failed probe (likely missing shared library) "
                        "-- falling back to system binary '%s'",
                        candidate,
                        path,
                    )
                return path
            logger.warning(
                "addr2line probe failed for '%s' (exit %d, stderr: %s)",
                path,
                cp.returncode,
                (cp.stderr or b"").decode(errors="replace").strip(),
            )
        except Exception as exc:
            logger.warning("addr2line probe error for '%s': %s", path, exc)
    return None


def downloader_resolve_symbols_txt(
                            dmp_txt_file: str,
                            dumps_dir: Path,
                            symbol_store: Path) -> dict|None:
    
    logger.info("Running minidump addr2line...")
    config = PortalConfig.from_settings()
    if config.minidump_addr2line_bin is None:
        logger.error("ERROR: 'minidump_addr2line' binary path not configured. Set MINIDUMP_ADDR2LINE env var or configure in settings.")
        return None
    
    # Resolve the binary, falling back to the system addr2line if the configured
    # one has a missing shared-library dependency (exit 127 / libbfd not found).
    configured_bin = os.environ.get("MINIDUMP_ADDR2LINE", config.minidump_addr2line_bin)
    addr2line_bin = downloader_probe_addr2line_bin(configured_bin)
    if addr2line_bin is None:
        logger.error(
            "No working addr2line binary found. Configured path: %s. "
            "Rebuild the Docker image (the Dockerfile copies /usr/bin/addr2line) "
            "or set MINIDUMP_ADDR2LINE to a statically linked binary.",
            configured_bin,
        )
        return None
    logger.info("Using addr2line binary: %s", addr2line_bin)

    # get the callstack output path
    callstack_path = dumps_dir / "callstacks"
    callstack_path.mkdir(exist_ok=True)

    marker = downloader_read_symbols_marker(dumps_dir)
    marker_stack = (marker or {}).get("stack_file")
    marker_status = (marker or {}).get("status")
    if marker_status == "completed" and marker_stack:
        stack_full = callstack_path / marker_stack
        if stack_full.is_file():
            logger.info("Marker reports completed addr2line; reusing %s", marker_stack)
            return {
                "dmp_file": dmp_txt_file,
                "stack_file": marker_stack,
                "stack_path": str(callstack_path),
            }
        logger.warning("Marker says stack_file=%s but file not found; re-running addr2line.", marker_stack)

    # validate the dmp file
    dmp_txt_file_fullpath = dumps_dir / dmp_txt_file
    if not dmp_txt_file_fullpath.exists() or not dmp_txt_file_fullpath.is_file():
        logger.error(f"No .txt file found at: {dmp_txt_file_fullpath}")
        return None

    callstack_details = downloader_addr2line_minidump(dmp_txt_file, dumps_dir, symbol_store, callstack_path, addr2line_bin)

    logger.info("Callstack generation completed.")

    if callstack_details:
        sym_files = list(symbol_store.rglob("*.sym")) if symbol_store.exists() else []
        downloader_write_symbols_marker(
            dumps_dir,
            status="completed" if not callstack_details.get("error_message") else "failed",
            symbols_generated=bool(sym_files),
            symbols_count=len(sym_files),
            stack_file=callstack_details.get("stack_file") or None,
            register_file=None,
            error_message=callstack_details.get("error_message"),
            extra={"symbol_store": str(symbol_store)},
        )
    return callstack_details

# image name SKXI11ADS_DEV_rel-10223_20260319174822_2.16.9.9B2
def downloader_get_region_from_imagename(imagename: str) -> str | None:
    """
    Extract region from imagename if it follows a pattern like:
    <model>_<version>_<region>_PROD
    """
    if not imagename:
        return None
    model_name = imagename.split("_")[0]
    if model_name in EU_DEVICES:
        return "EU"
    elif model_name in NA_DEVICES:
        return "NA"
    return None

def downloader_generate_dump_identifier(dump_file_name: str) -> str|None:
    """
    Generate a unique identifier for a dump file based on its name.
    sample dump file name: mac1C2FA2269742_dat2026-03-09-17-55-43_boxTC_modXUSHTB11MWR_WPEFramework_e9fa3b99-e8ca-422e-37e68587-4ecc70c6.dmp
    This function extracts the base name without extension to use as an identifier.
    """
    if not dump_file_name:
        return None
    identifier = dump_file_name.split("_")[-1]
    logger.info(f"Generated identifier '{identifier}' from dump file name '{dump_file_name}'")
    return identifier

def downloader_move_dumps(source_path: Path, dmp_path: Path) -> bool:
    """
    Move dump files from source_path to dmp_path.
    Returns True if successful, False otherwise.
    """
    try:
        dmp_path.mkdir(parents=True, exist_ok=True)
        for item in source_path.iterdir():
            if item.is_file() and item.suffix == ".dmp":
                target = dmp_path / item.name
                logger.info(f"Moving {item} to {target}")
                shutil.move(str(item), str(target))
        return True
    except Exception as e:
        logger.error(f"Error moving dump files: {e}")
        return False


def downloader_compute_file_sha256(file_path: Path, chunk_size: int = 1024 * 1024) -> Optional[str]:
    """Return SHA256 hex digest for a file, or None on error."""
    if not file_path.exists() or not file_path.is_file():
        return None
    try:
        hasher = hashlib.sha256()
        with open(file_path, "rb") as f:
            while True:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                hasher.update(chunk)
        return hasher.hexdigest()
    except Exception as exc:
        logger.warning(f"Failed to compute SHA256 for {file_path}: {exc}")
        return None


def downloader_compute_bytes_sha256(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def downloader_purge_directory_contents(dir_path: Path) -> None:
    """Remove all files/subdirectories under dir_path, preserving dir_path itself."""
    if not dir_path.exists() or not dir_path.is_dir():
        return
    for item in dir_path.iterdir():
        try:
            if item.is_dir():
                shutil.rmtree(item)
            else:
                item.unlink(missing_ok=True)
        except Exception as exc:
            logger.warning(f"Failed to remove {item}: {exc}")


def downloader_upload_file_kind(filename: str) -> Optional[str]:
    """Classify uploaded dump artifacts by logical type."""
    if filename.endswith(".dmp.tgz"):
        return "dmp_tgz"
    if filename.endswith(".txt"):
        return "txt"
    if filename.endswith(".json"):
        return "json"
    return None

def downloader_ensure_rootfs_cached(rootfs_file_fullpath: Path, temp_parent: Path) -> Optional[Path]:
    """
    Ensure the rootfs archive is extracted to a shared, per-image cache directory
    and return the path to that directory.

    Layout under temp_parent:
        {archive_stem}/       <- shared extracted rootfs (read by all users)
        {archive_stem}.ready  <- sentinel written only after successful extraction
        {archive_stem}.lock   <- advisory lock serializing concurrent first-extractions

    Strategy:
      - Fast path: sentinel exists + cache dir present → return immediately, no lock.
      - Slow path: acquire an exclusive flock, re-check, extract, write sentinel,
        release lock.  All subsequent users skip straight to the fast path.

    Space: one extracted copy per unique rootfs image regardless of how many users
    trigger the same image concurrently.
    """
    archive_stem = rootfs_file_fullpath.stem
    cache_dir = temp_parent / archive_stem
    ready_sentinel = temp_parent / f"{archive_stem}.ready"
    lock_path = temp_parent / f"{archive_stem}.lock"

    # Fast path — cache already populated, no locking needed.
    if ready_sentinel.exists() and cache_dir.is_dir():
        logger.info("Rootfs cache hit for %s — reusing %s", rootfs_file_fullpath.name, cache_dir)
        return cache_dir

    # Slow path — first extraction or previous attempt failed.
    temp_parent.mkdir(parents=True, exist_ok=True)
    lock_fh = None
    try:
        lock_fh = open(lock_path, "w")
    except OSError as exc:
        logger.warning("Could not open lock file %s: %s — proceeding without lock", lock_path, exc)

    try:
        if lock_fh is not None and fcntl is not None:
            logger.info("Waiting for extraction lock: %s", lock_path)
            fcntl.flock(lock_fh, fcntl.LOCK_EX)
            logger.info("Acquired extraction lock for %s", rootfs_file_fullpath.name)

        # Re-check inside lock — a concurrent worker may have finished while we waited.
        if ready_sentinel.exists() and cache_dir.is_dir():
            logger.info("Rootfs cache populated by concurrent worker: %s", cache_dir)
            return cache_dir

        # Remove any stale partial directory from a previous failed extraction.
        if cache_dir.exists():
            logger.warning("Removing incomplete rootfs cache directory: %s", cache_dir)
            shutil.rmtree(cache_dir, ignore_errors=True)
        cache_dir.mkdir(parents=True, exist_ok=True)

        space_err = downloader_validate_extract_free_space(rootfs_file_fullpath, cache_dir)
        if space_err:
            logger.error(space_err)
            shutil.rmtree(cache_dir, ignore_errors=True)
            return None

        logger.info("Extracting rootfs archive %s to shared cache %s ...", rootfs_file_fullpath, cache_dir)
        extract_err = downloader_extract_archive_safely(rootfs_file_fullpath, cache_dir)
        if extract_err:
            logger.error(extract_err)
            shutil.rmtree(cache_dir, ignore_errors=True)
            return None

        if not any(cache_dir.rglob("*")):
            logger.error("No files found after extracting %s", rootfs_file_fullpath)
            shutil.rmtree(cache_dir, ignore_errors=True)
            return None

        # Write sentinel last — only a fully extracted cache gets this marker.
        ready_sentinel.touch()
        logger.info("Rootfs extraction complete; shared cache ready at: %s", cache_dir)
        return cache_dir

    finally:
        if lock_fh is not None:
            if fcntl is not None:
                try:
                    fcntl.flock(lock_fh, fcntl.LOCK_UN)
                except Exception:
                    pass
            lock_fh.close()


@contextmanager
def downloader_extract_rootfs_from_archive(rootfs_file: str, rootfs_path: Path):
    """
    Yield the path to the extracted rootfs using a shared per-image cache.

    The first caller for a given rootfs image extracts it once; every subsequent
    caller — including concurrent ones for the same image — reuses that single
    cached copy.  No per-user copies are created, so disk usage scales with the
    number of distinct images rather than with the number of users.

    Yields the extracted directory Path, or None on failure.
    """
    rootfs_file_fullpath = Path(rootfs_path, rootfs_file)
    if not rootfs_file_fullpath.exists() or not rootfs_file_fullpath.is_file():
        logger.error("Rootfs archive not found: %s", rootfs_file_fullpath)
        yield None
        return

    rootfs_archive_err = downloader_validate_archive(rootfs_file_fullpath)
    if rootfs_archive_err:
        logger.error("Invalid rootfs archive: %s", rootfs_archive_err)
        yield None
        return

    config = PortalConfig.from_settings()
    preferred_tmp = Path(config.rootfs_temp_path) if config.rootfs_temp_path else None
    fallback_tmp = Path(tempfile.gettempdir())
    try:
        if preferred_tmp:
            preferred_tmp.mkdir(parents=True, exist_ok=True)
            temp_parent = preferred_tmp
        else:
            temp_parent = fallback_tmp
    except Exception as exc:
        logger.warning("Could not use preferred temp directory %s: %s", preferred_tmp, exc)
        temp_parent = fallback_tmp

    logger.info("Using temp parent directory for rootfs extraction: %s", temp_parent)

    cache_dir = downloader_ensure_rootfs_cached(rootfs_file_fullpath, temp_parent)
    yield cache_dir

#-----------------------------------------------------------------------
#           exposed methods
#-----------------------------------------------------------------------

def downloader_get_callstacks_details(callstack_path: Path) -> List[Dict[str, Any]]:
    logger.info(f"Getting callstacks details from path: {callstack_path}")
    callstack_files = list(Path(callstack_path).rglob("*.stack.txt"))
    details = []
    for cs_file in callstack_files:
        details.append({
            "callstack_file": cs_file.name,
            "callstack_path": callstack_path,
        })
    return details



def downloader_get_dmp_details(dmp_path:Path) -> Dict[str, Any]:
    logger.info(f"Getting dump details from -dmptar file: {dmp_path}")
    # Find files
    extracted_dmp_files = list(Path(dmp_path).rglob("*.dmp"))
    extracted_version_files = list(Path(dmp_path).rglob("version.txt"))
    extracted_core_log_files = list(Path(dmp_path).rglob("core_log.txt"))
    extracted_process_logs = []
    # f7cb28829242e265d6459912b23f89cafe531fa7_macEC937D3EC1AE_dat2026-03-14-23-57-10_boxXI6_modTX061AEI_wpeframework.log
    # f7cb28829242e265d6459912b23f89cafe531fa7_macEC937D3EC1AE_dat2026-03-14-23-40-27_boxXI6_modTX061AEI_applications.log
    # the process name can vary, so we look for any .log file that contains "wpeframework" in its name
    # split the filename by "_" and look for the part that contains "wpeframework" to confirm it's the correct log file
    extracted_logs = list(Path(dmp_path).rglob("*.log"))
    for log_file in extracted_logs:
        # parts = log_file.name.split("_")
        # process_crashed_log = parts[len(parts)-1] if len(parts) > 1 else ""
        log_file_name = Path(log_file).name
        log_file_path = Path(log_file).parent
        extracted_process_logs.append({
            # "process_crashed_log": process_crashed_log,
            "log_file_name": log_file_name,
            "log_file_path": log_file_path
        })

    # Read version.txt and extract FW_Class
    fw_class = None
    jenkins_job = None
    jenkins_build_number = None
    branch = None
    if extracted_version_files:
        version_file_fullpath = extracted_version_files[0]
        logger.info(f"Extracted version file: {version_file_fullpath}")
        version_info = version_file_fullpath.read_text(encoding="utf-8")
        # Extract FW_Class using regex or line search
        extracted_fw_class = re.search(r"FW_CLASS\s*[:=]\s*(\S+)", version_info)
        if extracted_fw_class:
            fw_class = extracted_fw_class.group(1)
            logger.info(f"Extracted FW_Class: {fw_class}")

        extracted_jenkins_job = re.search(r"JENKINS_JOB\s*[:=]\s*(\S+)", version_info)
        if extracted_jenkins_job:
            jenkins_job = extracted_jenkins_job.group(1)
            logger.info(f"Extracted JENKINS_JOB: {jenkins_job}")

        extracted_jenkins_build_number = re.search(r"JENKINS_BUILD_NUMBER\s*[:=]\s*(\S+)", version_info)
        if extracted_jenkins_build_number:
            jenkins_build_number = extracted_jenkins_build_number.group(1)
            logger.info(f"Extracted JENKINS_BUILD_NUMBER: {jenkins_build_number}")
        extracted_branch = re.search(r"BRANCH\s*[:=]\s*(\S+)", version_info)
        if extracted_branch:
            branch = extracted_branch.group(1)
            logger.info(f"Extracted BRANCH: {branch}")
    # Read core_log.txt and extract process name and crash timestamp
    process_crashed = None
    crash_timestamp = None
    process_crashed_id = None
    thread_id = None
    crash_classifier = None

    if extracted_core_log_files:
        core_log_file_fullpath = extracted_core_log_files[0]
        logger.info(f"Extracted core log file: {core_log_file_fullpath}")
        core_log_info = core_log_file_fullpath.read_text(encoding="utf-8")
        # 2026-03-11T11:13:02.239Z process crashed = WPEWebProcess
        # 2026-03-11T11:13:02.263Z signal causing dump = 8
        # 2026-03-11T11:13:02.276Z time of dump = 1773227581
        # 2026-03-11T11:13:02.290Z Process ID = 39
        # 2026-03-11T11:13:02.303Z Thread ID within process = 39

        # extract process crashed name if available
        process_crashed_match = re.search(r"process crashed\s*[=:]\s*(\S+)", core_log_info, re.IGNORECASE)
        if process_crashed_match:
            process_crashed = process_crashed_match.group(1)
            logger.info(f"Extracted process crashed: {process_crashed}")  
        else:
            logger.info("Could not extract process crashed information from core log.")
        
        # extract crash timestamp if available
        ts_match = re.search(r"time of dump =\s*[=:]?\s*(\d+)", core_log_info)
        if ts_match:
            crash_timestamp = ts_match.group(1)
            logger.info(f"Extracted crash timestamp: {crash_timestamp}")
        else:
            # try to extract timestamp from the log line if time of dump is not available
            ts_line_match = re.search(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+Z).+process crashed", core_log_info, re.IGNORECASE)
            if ts_line_match:
                crash_timestamp = ts_line_match.group(1)
                logger.info(f"Extracted crash timestamp from log line: {crash_timestamp}")
                # convert the timestamp to epoch time if it's in ISO format
                try:
                    dt = datetime.strptime(crash_timestamp, "%Y-%m-%dT%H:%M:%S.%fZ")
                    crash_timestamp = int(dt.timestamp())
                    logger.info(f"Converted crash timestamp to epoch time: {crash_timestamp}")
                except ValueError:
                    logger.info("Could not convert crash timestamp to epoch time.")
            else:
                logger.info("Could not extract crash timestamp from core log.")
        # extract process crashed ID if available
        process_crashed_id_match = re.search(r"Process ID\s*[=:]?\s*(\d+)", core_log_info, re.IGNORECASE)
        if process_crashed_id_match:
            process_crashed_id = process_crashed_id_match.group(1)
            logger.info(f"Extracted process crashed ID: {process_crashed_id}")
        else:
            logger.info("Could not extract process crashed ID from core log.")

        # extract thread ID if available
        thread_id_match = re.search(r"Thread ID within process\s*[=:]?\s*(\d+)", core_log_info, re.IGNORECASE)
        if thread_id_match:
            thread_id = thread_id_match.group(1)
            logger.info(f"Extracted thread ID: {thread_id}")
        else:            
            logger.info("Could not extract thread ID from core log.")

        # extract crash classifier if available
        crash_classifier_match = re.search(r"signal causing dump\s*[=:]?\s*(\d+)", core_log_info, re.IGNORECASE)
        if crash_classifier_match:
            crash_classifier = crash_classifier_match.group(1)
            logger.info(f"Extracted crash classifier: {crash_classifier}")
        else:
            logger.info("Could not extract crash classifier from core log.")

    results = {
        "dmp_file": extracted_dmp_files[0].name if extracted_dmp_files else None,
        "dmp_path": extracted_dmp_files[0].parent if extracted_dmp_files else None,
        "fw_class": fw_class,
        "process_crashed": process_crashed,
        "process_crashed_logs": extracted_process_logs,
        "crash_timestamp": crash_timestamp,
        "process_crashed_id": process_crashed_id,
        "thread_id": thread_id,
        "crash_classifier": crash_classifier,
    }
    return results


def downloader_validate_archive(path: Path) -> Optional[str]:
    """Return an error string if *path* is not a readable tar archive, else None."""
    if not path.exists():
        logger.error("Archive not found: %s", path)
        return f"Archive not found: {path}"
    size = path.stat().st_size
    if size == 0:
        logger.error("Archive is empty (0 bytes): %s", path)
        return f"Archive is empty (0 bytes): {path}"
    try:
        # Use tarfile.open(mode="r:*") rather than tarfile.is_tarfile().
        # is_tarfile() only checks the first header block and returns False for
        # many valid GNU/PAX-format archives used in RDK rootfs builds.
        # tarfile.open() is the same code path that extractall() will use later.
        with tarfile.open(str(path), mode="r:*") as tf:
            tf.next()  # probe the first entry header only; no data is extracted
    except Exception as exc:
        logger.error("File is not a valid tar archive (size=%d bytes): %s — %s", size, path, exc)
        return (
            f"File is not a valid tar archive (size={size} bytes): {path}. "
            "This usually means the download failed or returned an HTML error page."
        )
    return None


def downloader_format_bytes(num_bytes: int) -> str:
    value = float(num_bytes)
    units = ["B", "KB", "MB", "GB", "TB"]
    for unit in units:
        if value < 1024.0 or unit == units[-1]:
            return f"{value:.1f}{unit}"
        value /= 1024.0
    return f"{num_bytes}B"


def downloader_validate_extract_free_space(
    archive_path: Path,
    destination_dir: Path,
    reserve_bytes: int = 256 * 1024 * 1024,
    safety_ratio: float = 1.10,
) -> Optional[str]:
    """Return an error message when free disk space is insufficient for extraction."""
    try:
        destination_dir.mkdir(parents=True, exist_ok=True)
        usage = shutil.disk_usage(destination_dir)
        free_bytes = int(usage.free)
    except Exception as exc:
        logger.warning("Could not check disk usage for %s: %s", destination_dir, exc)
        return None

    try:
        with tarfile.open(archive_path, mode="r:*") as tf:
            estimated_extract_bytes = sum(m.size for m in tf.getmembers() if m.isfile())
    except Exception as exc:
        logger.warning("Could not estimate extraction size for %s: %s", archive_path, exc)
        return None

    required_bytes = int((estimated_extract_bytes * safety_ratio) + reserve_bytes)
    if free_bytes >= required_bytes:
        logger.info(
            "Disk-space precheck passed for %s: free=%s required=%s (estimated payload=%s)",
            archive_path,
            downloader_format_bytes(free_bytes),
            downloader_format_bytes(required_bytes),
            downloader_format_bytes(estimated_extract_bytes),
        )
        return None

    return (
        f"Insufficient disk space to extract {archive_path.name} into {destination_dir}. "
        f"Free={downloader_format_bytes(free_bytes)}, "
        f"required~={downloader_format_bytes(required_bytes)} "
        f"(payload estimate={downloader_format_bytes(estimated_extract_bytes)})."
    )


def downloader_extract_archive_safely(archive_path: Path, destination_dir: Path) -> Optional[str]:
    """Extract tar archive members safely and return an error message on failure."""
    destination_dir.mkdir(parents=True, exist_ok=True)
    destination_root = destination_dir.resolve()
    extracted_count = 0

    # 4 MiB copy buffer — improves throughput on network-backed storage (e.g. EFS).
    COPY_BUF = 4 * 1024 * 1024

    try:
        with tarfile.open(archive_path, mode="r:*") as tar_handle:
            # Iterate via tar_handle directly (uses next() internally) instead of
            # getmembers().  getmembers() pre-scans the *entire* gzip stream to
            # build a list before extraction starts — on a 5+ GB archive that
            # causes a multi-minute "hang" with no visible progress.
            for member in tar_handle:
                raw_name = member.name or ""
                safe_name = raw_name.lstrip("/\\")

                if not safe_name:
                    logger.warning("Skipping tar member with empty path: %r", raw_name)
                    continue

                normalized_path = PurePosixPath(safe_name)
                if ".." in normalized_path.parts:
                    logger.warning("Skipping unsafe tar member path: %r", raw_name)
                    continue

                target_path = (destination_dir / Path(*normalized_path.parts)).resolve()
                try:
                    target_path.relative_to(destination_root)
                except ValueError:
                    logger.warning("Skipping tar member outside destination: %r", raw_name)
                    continue

                if member.issym() or member.islnk():
                    link_name = member.linkname or ""
                    link_path = PurePosixPath(link_name)
                    if link_name.startswith(("/", "\\")) or ".." in link_path.parts:
                        logger.warning("Skipping unsafe tar link member: %r -> %r", raw_name, link_name)
                        continue

                if member.isdir():
                    target_path.mkdir(parents=True, exist_ok=True)
                    extracted_count += 1
                    continue

                if not member.isfile():
                    logger.info("Skipping unsupported tar member type: %r", raw_name)
                    continue

                target_path.parent.mkdir(parents=True, exist_ok=True)
                member_stream = tar_handle.extractfile(member)
                if member_stream is None:
                    logger.warning("Skipping unreadable tar member: %r", raw_name)
                    continue

                with member_stream:
                    with open(target_path, "wb") as destination_file:
                        shutil.copyfileobj(member_stream, destination_file, length=COPY_BUF)

                try:
                    os.chmod(target_path, member.mode & 0o777)
                except Exception:
                    logger.debug("Could not apply mode for extracted member: %s", target_path)

                extracted_count += 1
                if extracted_count % 500 == 0:
                    logger.info("Extraction progress: %d members extracted from %s", extracted_count, archive_path.name)

        logger.info("Safely extracted %s members from %s into %s", extracted_count, archive_path, destination_dir)
        return None

    except PermissionError as exc:
        return f"Permission denied while extracting {archive_path.name}: {exc}"
    except OSError as exc:
        if exc.errno == errno.ENOSPC:
            return f"Insufficient disk space while extracting {archive_path.name}: {exc}"
        return f"OS error while extracting {archive_path.name}: {exc}"
    except tarfile.ReadError as exc:
        return f"Invalid or corrupt tar archive {archive_path.name}: {exc}"
    except Exception as exc:
        return f"Unexpected extraction error for {archive_path.name}: {exc}"


async def portal_downloader_get_impacted_components(
        identifier:str,
        dmp_txt_file:str,
        dumps_path:Path,
        owner_identifier: Optional[str] = None,
    ) -> Dict[str, Any]|None:
    logger.info(f"Getting impacted sources for dump identifier: {identifier} using dmp text file: {dmp_txt_file} in path: {dumps_path}")

    # first check resolved callstack file for the dump and extract the impacted components from there
    dumps_details = portal_downloader_get_dumps_details(dumps_path)
    if not dumps_details:
        logger.error(f"Could not get dump details from path: {dumps_path}")
        return None

    impacted_components_path = dumps_path

    callstacks_details = dumps_details.get("callstacks_details", [])
    if callstacks_details:
        callstack_file = callstacks_details[0].get("callstack_file")
        callstack_path = callstacks_details[0].get("callstack_path")
        if callstack_file and callstack_path:
            dumps_path = callstack_path
            dmp_txt_file = callstack_file
            logger.info(f"Using callstack file {dmp_txt_file} in path {dumps_path} for extracting impacted components for identifier: {identifier}")
        else:
            logger.warning(f"Callstack details are incomplete: {callstacks_details[0]}. Falling back to using dmp text file for extracting impacted components for identifier: {identifier}")
    
    dmp_txt_file_fullpath = Path(dumps_path, dmp_txt_file)
    if not dmp_txt_file_fullpath.is_file():
        logger.error(f"DMP text file not found at expected location: {dmp_txt_file_fullpath}")
        return None

    stack_txt = dmp_txt_file_fullpath.read_text(encoding="utf-8")
    file_type = "txt"
    content_type = "original"

    logger.info(f"Extracting impacted components from dmp text length={len(stack_txt)} for identifier: {identifier}")

    impacted_components = downloader_extract_impacted_components_from_txt(file_type, content_type, stack_txt)
    if not impacted_components:
        logger.error(f"No impacted components extracted from dmp text file: {dmp_txt_file_fullpath}")
        return None

    logger.info(f"Extracted impacted components for identifier={identifier}: {list(impacted_components.keys())}")

    # Derive the manifest filename from imageName in the uploaded .json dump file
    resolved_manifest_file = None
    if not resolved_manifest_file:
        dmp_json_file = dumps_details.get("dmp_json_file")
        if dmp_json_file:
            try:
                dmp_json_path = Path(impacted_components_path) / dmp_json_file
                with open(dmp_json_path, "r", encoding="utf-8") as f:
                    raw = json.load(f)
                image_name = (
                    raw.get("imageName")
                    or raw.get("image_name")
                    or (raw.get("attributes") or {}).get("imageName")
                )
                if image_name:
                    resolved_manifest_file = f"{image_name}.rootfs.manifest"
                    logger.info(
                        "Derived manifest filename from dump JSON for identifier=%s: %s",
                        identifier, resolved_manifest_file,
                    )
            except Exception as exc:
                logger.debug(
                    "Could not read imageName from dump JSON for identifier=%s: %s",
                    identifier, exc,
                )

    # Filter out components not present in the rootfs manifest (if manifest is known)
    if resolved_manifest_file:
        try:
            manifest_details = downloader_get_rootfs_manifest_details_from_file(resolved_manifest_file)
            manifest_file = manifest_details["rootfs_manifest_file"]
            manifest_path = manifest_details["rootfs_manifest_path"]
            filtered_components: Dict[str, Any] = {}
            for comp_name, frames in impacted_components.items():
                manifest_info = parse_manifest_for_component(manifest_file, manifest_path, comp_name)
                if manifest_info:
                    filtered_components[comp_name] = frames
                    logger.info(f"Keeping component '{comp_name}' for identifier={identifier} - found in rootfs manifest")
                else:
                    logger.info(
                        "Omitting component '%s' for identifier=%s - not found in rootfs manifest",
                        comp_name, identifier,
                    )
            logger.info(
                "Manifest filter: kept %d/%d components for identifier=%s",
                len(filtered_components), len(impacted_components), identifier,
            )
            impacted_components = filtered_components
        except Exception as exc:
            logger.warning(
                "Could not apply manifest filter for identifier=%s (manifest=%s): %s",
                identifier, resolved_manifest_file, exc,
            )

    # Persist to JSON alongside the dump files for future reference
    components_filename = "impacted_components.json"
    components_file_fullpath = Path(impacted_components_path) / components_filename
    try:
        with open(components_file_fullpath, "w", encoding="utf-8") as f:
            json.dump({"identifier": identifier, "components": impacted_components}, f, indent=2, ensure_ascii=False)
        logger.info(f"Impacted components written to {components_file_fullpath}")
    except Exception as exc:
        logger.warning(f"Could not persist impacted components to file: {exc}")
        components_filename = None

    return {"components": impacted_components, "components_file": components_filename}


async def portal_downloader_extract_callstack_from_dmp_txt(
                                        dmp_txt_file:str,
                                        dmp_path:Path,
                                    ) -> List[str]|None:

    logger.info(f"Extracting callstack from dmp text file: {dmp_txt_file} in path: {dmp_path}")
    dmp_txt_file_fullpath = Path(dmp_path, dmp_txt_file)
    if dmp_txt_file_fullpath.is_file():
        data = dmp_txt_file_fullpath.read_text()
        callstack = downloader_extract_crashed_thread("txt", "callstack", data)
        if not callstack:
            logger.error(f"No callstack extracted from dmp text file: {dmp_txt_file_fullpath}")
            return None
        return callstack
    else:
        logger.error(f"DMP text file not found at expected location: {dmp_txt_file_fullpath}")
        return None


async def portal_downloader_extract_modules_from_dmp_txt(
                                        dmp_txt_file:str,
                                        dmp_path:Path,
                                    ) -> List[dict]|None:

    logger.info(f"Extracting modules from dmp text file: {dmp_txt_file} in path: {dmp_path}")
    dmp_txt_file_fullpath = Path(dmp_path, dmp_txt_file)
    if dmp_txt_file_fullpath.is_file():
        modules = downloader_extract_modules_from_text(dmp_txt_file, dmp_path)
        if not modules:
            logger.error(f"No modules extracted from dmp text file: {dmp_txt_file_fullpath}")
            return None
        return modules
    else:
        logger.error(f"DMP text file not found at expected location: {dmp_txt_file_fullpath}")
        return None

async def portal_downloader_write_modules_json(
                                        modules: List[Dict[str, Any]],
                                        modules_file:str,
                                        modules_path:Path
                                    ) -> Path|None:
    logger.info(f"Writing modules.json file: {modules_file} to path: {modules_path}")
    if not modules:
        logger.error("No modules data provided to write to JSON.")
        return None
    modules_file_fullpath = Path(modules_path, modules_file)
    try:
        with open(modules_file_fullpath, "w", encoding="utf-8") as f:
            json.dump(modules, f, indent=2, ensure_ascii=False)
        logger.info(f"Modules JSON written successfully at: {modules_file_fullpath}")
        return modules_file_fullpath
    except Exception as exc:
        logger.error(f"Failed to write modules JSON file at {modules_file_fullpath}: {exc}")
        return None

async def portal_downloader_extract_dmp_tar(
                                        dmp_tar_file:str,
                                        dmp_path:Path,
                                    ) -> Path | None:

    logger.info(f"Extracting dumps with -dmptar file: {dmp_tar_file} dmp_path: {dmp_path}")
    dmp_tar_file_fullpath = Path(dmp_path, dmp_tar_file)
    if dmp_tar_file_fullpath.is_file():
        #extract the tgz file in extracted directory and 
        # get the details of the .dmp file and callstack file if available
        # temp_dir = tempfile.mkdtemp(prefix="dmp_details_")
        extracted_dmp_path = dmp_path / "extracted"
        os.makedirs(extracted_dmp_path, exist_ok=True)
        # verify whether the tar file is already extracted by checking the 
        # existence of the extracted directory and its contents
        if extracted_dmp_path.exists():
            existing_items = list(extracted_dmp_path.glob("*"))
            if existing_items:
                logger.info(f"Extracted directory already exists with contents for {dmp_tar_file_fullpath}: {[item.name for item in existing_items]}")
                return extracted_dmp_path
        with tarfile.open(dmp_tar_file_fullpath, mode="r:*") as t:
            for member in t.getmembers():
                if member.isfile():
                    # Get just the filename, ignoring any internal paths
                    member.name = os.path.basename(member.name) 
                    t.extract(member, path=extracted_dmp_path)
        return extracted_dmp_path
    return None



async def portal_downloader_get_crashes(
        authtoken: str, 
        mac: str, 
        startDateTime: str, 
        endDateTime: str,
        eu_authtoken: Optional[str] = None,
    ) -> Dict[str, Any]:

    logger.info(f"Getting crashes with filters - MAC: {mac}, Start: {startDateTime}, End: {endDateTime}")
    config = PortalConfig.from_settings()
    session = downloader_build_session(retries=config.retries)
    auth = downloader_parse_basic_auth(config.basic)

    if authtoken:
        config.bearer = authtoken
    headers = downloader_headers_with_auth(config.bearer)

    params = {}
    if mac:
        params["mac"] = mac
    if startDateTime:
        params["startDateTime"] = startDateTime
    if endDateTime:
        params["endDateTime"] = endDateTime

    # EU uses its own OAuth token; NA keeps the caller-supplied bearer.
    regional_endpoints = (
        ("NA", config.na_endpoint, config.na_base_url),
        ("EU", config.eu_endpoint, config.eu_base_url),
    )
    combined_items: List[Dict[str, Any]] = []
    seen_fingerprints = set()
    regional_messages: List[str] = []
    regional_errors: List[str] = []

    def fetch_region(region: str, portal_endpoint: str, portal_base_url: str) -> Dict[str, Any]:
        if not portal_endpoint or not portal_base_url:
            raise ValueError("endpoint and artifact base URL must be configured")

        logger.info(f"Fetching {region} index from {portal_endpoint} with params: {params}")
        if region == "EU" and not eu_authtoken:
            raise ValueError("EU bearer token is required for EU crash lookups")
        region_headers = (
            downloader_headers_with_auth(eu_authtoken)
            if region == "EU"
            else headers
        )
        response = session.get(
            portal_endpoint,
            params=params,
            headers=region_headers,
            auth=auth,
            timeout=config.timeout,
            verify=config.verify,
            proxies=config.proxies,
        )
        response.raise_for_status()

        content_type = (response.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if content_type not in (
            "application/json",
            "text/json",
            "application/problem+json",
            "application/vnd.api+json",
            "application/hal+json",
        ):
            logger.warning(
                f"{region} non-JSON response: status={response.status_code}, final_url={response.url}, "
                f"redirects={[r.url for r in response.history]}, body={response.text[:500]!r}"
            )
            raise ValueError(
                f"expected JSON, got Content-Type={content_type or 'unknown'} "
                f"(HTTP {response.status_code}, url={response.url})"
            )

        payload = response.json()
        if config.save_metadata:
            save_metadata_path = Path(config.save_metadata)
            save_metadata_path.mkdir(parents=True, exist_ok=True)
            with open(save_metadata_path / f"index_response_{region.lower()}.json", "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2, ensure_ascii=False)

        crashes = downloader_parse_server_response(
            payload,
            artifact_base=portal_base_url,
            emit_modules_path=config.emit_modules_path,
        )
        status = crashes["status"]
        message = crashes["message"]
        logger.info(f"{region} status={status}; message={message}; items={len(crashes['items'])}")

        okish = (
            isinstance(status, int) and 200 <= status < 300
        ) or (
            isinstance(status, str) and status.strip().lower() in ("ok", "success", "succeeded")
        )
        if not okish:
            raise ValueError(f"portal returned status {status}: {message}")
        return crashes

    # One unreachable or misbehaving region must not hide results from the other.
    for region, portal_endpoint, portal_base_url in regional_endpoints:
        try:
            crashes = fetch_region(region, portal_endpoint, portal_base_url)
        except (requests.exceptions.RequestException, ValueError) as e:
            logger.warning(f"RDKStack {region} lookup failed: {e}")
            regional_errors.append(f"{region}: {e}")
            continue

        message = crashes["message"]
        regional_messages.append(f"{region}: {message}" if message else region)
        for item in crashes["items"]:
            fingerprint = item.get("fingerprint")
            if fingerprint and fingerprint in seen_fingerprints:
                continue
            if fingerprint:
                seen_fingerprints.add(fingerprint)
            combined_items.append(item)

    if not regional_messages:
        return {
            "status": 502,
            "message": "All RDKStack regions failed: " + "; ".join(regional_errors),
            "items": [],
        }

    if regional_errors:
        regional_messages.append("Unavailable regions - " + "; ".join(regional_errors))
    return {
        "status": 200,
        "message": "; ".join(regional_messages),
        "items": combined_items,
    }


def portal_downloader_get_dumps(
                                authtoken: str, 
                                mac: str, 
                                startDateTime: str, 
                                endDateTime: str, 
                                imagename: str, 
                                processname: str,
                                eu_authtoken: Optional[str] = None,
                            ) -> Optional[Path]:
    
    config = PortalConfig.from_settings()
    session = downloader_build_session(retries=config.retries)
    auth = downloader_parse_basic_auth(config.basic)
    isSymbols_resolved = False
    if authtoken:
        config.bearer = authtoken
    headers = downloader_headers_with_auth(config.bearer)
    if mac:
        config.mac = mac
    if processname:
        config.application = processname
    if imagename:
        config.imagename = imagename

    params = {}
    if mac:
        params["mac"] = mac
    if startDateTime:
        params["startDateTime"] = startDateTime
    if endDateTime:
        params["endDateTime"] = endDateTime

    # find out the rdkstack portal region from imagename
    region = downloader_get_region_from_imagename(imagename)
    if region == "EU":
        logger.info("Detected EU region from imagename.")
        config.portal_endpoint = config.eu_endpoint
        config.portal_base_url = config.eu_base_url
        portal_endpoint = config.eu_endpoint
        portal_base_url = config.eu_base_url
        if not eu_authtoken:
            raise ValueError("EU bearer token is required for EU dump lookups")
        headers = downloader_headers_with_auth(eu_authtoken)
    elif region == "NA":
        logger.info("Detected NA region from imagename.")
        config.portal_endpoint = config.na_endpoint
        config.portal_base_url = config.na_base_url
        portal_endpoint = config.na_endpoint
        portal_base_url = config.na_base_url
    else:
        logger.warning("Could not detect region from imagename. Defaulting to global endpoint.")
        return 

    # 1) Call the index endpoint
    logger.info(f"Fetching index from {portal_endpoint} with params: {params}")
    r = session.get(portal_endpoint, params=params, headers=headers, auth=auth, timeout=config.timeout, verify=config.verify, proxies=config.proxies)
    r.raise_for_status()

    ct = (r.headers.get("Content-Type") or "").split(";")[0].strip().lower()
    if ct not in ("application/json", "text/json", "application/problem+json", "application/vnd.api+json", "application/hal+json"):
        raise SystemExit(f"Expected JSON at index_url, got Content-Type={ct or 'unknown'}")

    payload = r.json()
    if config.save_metadata:
        logger.info("Saving metadata to %s", config.save_metadata)
        save_metadata_path = Path(config.save_metadata)
        save_metadata_path.mkdir(parents=True, exist_ok=True)
        with open(save_metadata_path / "index_response.json", "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2, ensure_ascii=False)

    # 2) Parse status/message/data
    parsed = downloader_parse_server_response(payload, artifact_base=portal_base_url, emit_modules_path=config.emit_modules_path)
    if not isinstance(parsed, list):
        raise SystemExit("Parsed response is not a list of items.")
    status = 200
    message = "OK"
    items = parsed

    # Accept numeric OK (2xx) or string OK-ish (success/ok)
    okish = False
    if isinstance(status, int) and 200 <= status < 300:
        okish = True
    if isinstance(status, str) and status.strip().lower() in ("ok", "success", "succeeded"):
        okish = True

    if config.debug:
        logger.debug(f"[debug] status={status}; message={message}; items={len(items)}")

    if not okish:
        logger.warning(f"Non-success status from server: {status} - {message}")
        raise SystemExit("Non-success status from server")

    # 3) Filter
    items = downloader_filter_items(items, classifier=config.classifier, mac=config.mac, model=config.model)
    if not items:
        raise SystemExit("No items after filtering.")

    # 4) Pick which to download
    selected = items if config.all else items[: max(1, config.max_items)]
    if not config.dumps_path:
        raise SystemExit("ERROR: dumps_path must be configured.")
    out_dir = Path(config.dumps_path)
    out_dir.mkdir(parents=True, exist_ok=True)

    if config.debug: logger.debug(f"[debug] Downloading {len(selected)} item(s) to {out_dir}")

    last_stack_file = None
    isSymbols_resolved = False
    for idx, it in enumerate(selected, start=1):
        # ...existing code...
        # verify whether requested process is crashed and matching with image and timestamp
        timestamp: Optional[Any] = it.get("timestamp")
        if config.debug:
            logger.debug(f"[debug] item#{idx} timestamp={timestamp}")
        item_imagename: Optional[str] = it.get("imageName")
        if config.debug:
            logger.debug(f"[debug] item#{idx} imageName={item_imagename}")
        item_application: Optional[str] = it.get("appName")
        if config.debug:
            logger.debug(f"[debug] item#{idx} application={item_application}")
        if config.application:   
            if item_application == config.application:
                if config.imagename:
                    if item_imagename != config.imagename:
                        logger.info(f"Item {idx}: Skipping non-matching image name '{item_imagename}' for application '{item_application}'.")
                        continue
            else:
                logger.info(f"Item {idx}: Skipping non-matching application '{item_application}'.")
                continue
        symbol_info = it.get("symbolAnalysis", {})
        needs_symbols = symbol_info.get("needs_symbols", False)
        if config.debug:
            logger.debug(f"[debug] item#{idx} symbolAnalysis={symbol_info}")
        if needs_symbols:
            modules_file = it.get("modulesFile")
            if modules_file:
                logger.info(f"Item {idx}: Symbols needed; see modules file at {modules_file}")
            else:
                logger.info(f"Item {idx}: Symbols needed; no modules file available.")
            crash_url = it.get("crashUrl")
            if not crash_url:
                cp = it.get("crashPath")
                if cp and not config.portal_base_url:
                    raise SystemExit(f"Item {idx}: crashPath is relative ('{cp}'). Supply --artifact-base.")
                logger.info(f"Item {idx}: No crashUrl; skipping.")
                continue
            crash_name = downloader_safe_filename(it.get("fileName"), crash_url)
            tgz_path = out_dir / crash_name
            if config.debug:
                logger.debug(f"[debug] item#{idx} uuid={it.get('uuid')} classifier={it.get('classifier')} model={it.get('model')} mac={it.get('mac')}")
                logger.debug(f"[debug] crashUrl={crash_url}")
            downloader_stream_download(session, headers, crash_url, tgz_path, timeout=config.timeout, verify=not config.verify)
            logger.info(f"Saved: {tgz_path}")
            callstack_details = downloader_resolve_symbols_with_modules(modules_file, config)
            last_stack_file = callstack_details.get("stack_file") if callstack_details else None
            isSymbols_resolved = True
        stack_url = it.get("stackUrl")
        json_url  = it.get("jsonUrl")
        if config.include_stack and stack_url:
            stack_name = Path(stack_url).name or "stack.txt"
            downloader_stream_download(session, headers, stack_url, out_dir / stack_name, timeout=config.timeout, verify=not config.verify)
            logger.info(f"Saved: {out_dir / stack_name}")
            last_stack_file = out_dir / stack_name
            isSymbols_resolved = True
        if config.include_json and json_url:
            json_name = Path(json_url).name or "stack.json"
            downloader_stream_download(session, headers, json_url, out_dir / json_name, timeout=config.timeout, verify=not config.verify)
            logger.info(f"Saved: {out_dir / json_name}")
            isSymbols_resolved = True
    logger.info("Done.")
    if isSymbols_resolved and last_stack_file:
        logger.info("Symbols were resolved successfully.")
        return last_stack_file
    else:
        logger.info("No symbols were resolved.")
        return None


async def portal_downloader_download_dumps(
                                        authtoken: str,
                                        identifier: str,
                                        dmp_txt_url:str,
                                        dmp_json_url:str,
                                        dmp_tar_url:str,
                                        owner_identifier: Optional[str] = None,
                                        eu_authtoken: Optional[str] = None,
                                    ) -> Optional[Path]:

    logger.info(f"Downloading dumps with URLs -dmptar file: {dmp_tar_url} -dmptxt file: {dmp_txt_url} -dmpjson file: {dmp_json_url}")
    config = PortalConfig.from_settings()
    session = downloader_build_session(retries=config.retries)
    if authtoken:
        config.bearer = authtoken
    headers = downloader_headers_with_auth(config.bearer)
    if config.identifier_path:
        dumps_path = get_user_scoped_identifier_path(
            config.identifier_path,
            identifier,
            owner_identifier,
        ) / "minidumps" / "dumps"
        os.makedirs(dumps_path, exist_ok=True)
    else:
        logger.warning("No identifier_path configured, using current directory for dumps.")
        return None
    
    # download dmp tar file 
    if dmp_tar_url:
        dmp_tar_filename = Path(dmp_tar_url).name
        logger.info(f"Downloading dump archive to: {dumps_path / dmp_tar_filename}")
        dmp_tar_filename_fullpath = dumps_path / dmp_tar_filename
        if dmp_tar_filename_fullpath.is_file():
            logger.info(f"File already exists, skipping download: {dmp_tar_filename_fullpath}")
        else:            
            download_headers = downloader_headers_for_url(dmp_tar_url, config, headers, eu_authtoken)
            downloader_stream_download(session, download_headers, dmp_tar_url, dmp_tar_filename_fullpath, timeout=config.timeout, verify=not config.verify)
            logger.info(f"Saved: {dmp_tar_filename_fullpath}")
    # download dmp text file 
    if dmp_txt_url:
        dmp_txt_filename = Path(dmp_txt_url).name
        logger.info(f"Downloading dump text file to: {dumps_path / dmp_txt_filename}")
        if (dumps_path / dmp_txt_filename).is_file():
            logger.info(f"File already exists, skipping download: {dumps_path / dmp_txt_filename}")
        else:
            download_headers = downloader_headers_for_url(dmp_txt_url, config, headers, eu_authtoken)
            downloader_stream_download(session, download_headers, dmp_txt_url, dumps_path / dmp_txt_filename, timeout=config.timeout, verify=not config.verify)
            logger.info(f"Saved: {dumps_path / dmp_txt_filename}")
    # download dmp json file
    if dmp_json_url:
        dmp_json_filename = Path(dmp_json_url).name
        logger.info(f"Downloading dump json file to: {dumps_path / dmp_json_filename}")
        if (dumps_path / dmp_json_filename).is_file():
            logger.info(f"File already exists, skipping download: {dumps_path / dmp_json_filename}")
        else:
            download_headers = downloader_headers_for_url(dmp_json_url, config, headers, eu_authtoken)
            downloader_stream_download(session, download_headers, dmp_json_url, dumps_path / dmp_json_filename, timeout=config.timeout, verify=not config.verify)
            logger.info(f"Saved: {dumps_path / dmp_json_filename}")
    return dumps_path



def portal_downloader_upload_dumps(
        identifier: Optional[str], 
        dump_id: Optional[str], 
        filename: str, 
        content: bytes, 
    metadata: Optional[dict] = None,
    owner_identifier: Optional[str] = None) -> Path | None:
    logger.info(f"Uploading dumps with filename: {filename} for identifier: {identifier} dump_id: {dump_id}")
    config = PortalConfig.from_settings()
    if not config.identifier_path:
        logger.error("ERROR: identifier_path must be configured to upload files.")
        return None
    path_identifier = identifier if identifier else dump_id if dump_id else "unknown"
    upload_path = get_user_scoped_identifier_path(
        config.identifier_path,
        str(path_identifier),
        owner_identifier,
    ) / "minidumps" / "dumps"
    upload_path.mkdir(parents=True, exist_ok=True)
    logger.info(f"Uploading dumps for location: {upload_path}")

    try:        
        incoming_kind = downloader_upload_file_kind(filename)
        if incoming_kind is None:
            logger.error(f"Unsupported file type for upload: {filename}. Only .txt, .json, and .dmp.tgz are supported.")
            return None

        upload_file_fullpath = upload_path / filename
        incoming_hash = downloader_compute_bytes_sha256(content)

        existing_same_kind: List[Path] = []
        for existing in upload_path.iterdir():
            if existing.is_file() and downloader_upload_file_kind(existing.name) == incoming_kind:
                existing_same_kind.append(existing)

        # Cache hit: exact file exists with same content.
        if upload_file_fullpath.is_file():
            existing_hash = downloader_compute_file_sha256(upload_file_fullpath)
            if existing_hash and existing_hash == incoming_hash:
                logger.info(f"File already exists with same content, reusing cache: {upload_file_fullpath}")
                return upload_path

        # Cache hit: same-kind artifact exists with same content under a different filename.
        for existing in existing_same_kind:
            existing_hash = downloader_compute_file_sha256(existing)
            if existing_hash and existing_hash == incoming_hash:
                logger.info(f"Equivalent {incoming_kind} file already present, reusing cache: {existing}")
                return upload_path

        # Changed upload for same incident: clear old artifacts and use only new files.
        if existing_same_kind:
            logger.info(
                f"Detected changed {incoming_kind} upload for identifier={path_identifier}; "
                "clearing existing incident dump artifacts before writing new file."
            )
            downloader_purge_directory_contents(upload_path)

        with open(upload_file_fullpath, "wb") as f:
            f.write(content)
        logger.info(f"Uploaded file {filename} to {upload_file_fullpath}")

        # Write initial marker so the status is always present from the moment
        # files arrive, even if symbol generation hasn't run yet.
        downloader_write_symbols_marker(
            upload_path,
            status="pending",
            symbols_generated=False,
            symbols_count=0,
            stack_file=None,
            register_file=None,
            extra={"uploaded_file": filename},
        )
        return upload_path
    except Exception as e:
        logger.error(f"Error uploading file {filename}: {e}")
    return None





def portal_downloader_get_symbol_quality(callstack_info: List[str]) -> Dict[str, Any]:
    """
    Analyze the callstack info to determine symbol quality.
    This is a placeholder function; you can implement your own heuristics here.
    For example, you might check for presence of function names, source files, etc.
    """

    frames: List[Dict[str, Any]] = []
    frames = downloader_parse_callstack_string(callstack_info)
    if not frames:
            return {
                "frame_count": 0,
                "empty_fn_in_primary": True,
                "good_frames": 0,
                "score": 0.0,
                "needs_symbols": True,
            }

    # --- Your strict rule: if ANY frame in primary thread has empty functionName -> needs_symbols ---
    empty_fn_in_primary = any((fr.get("functionName") or "").strip() == "" for fr in frames)
    logger.info(f"Empty function name in primary thread: {empty_fn_in_primary}")
    if empty_fn_in_primary:
        return {
            "frame_count": len(frames),
            "empty_fn_in_primary": True,
            "good_frames": 0,      # we can still compute, but decision is already True
            "score": 0.0,
            "needs_symbols": True,
        }

    # Otherwise compute a quality score
    logger.info("Computing symbol quality score...")
    good = 0
    for fr in frames:
        fn   = (fr.get("functionName") or "").strip()
        src  = fr.get("sourceCode")
        line = fr.get("sourceLine")
        if downloader_frame_has_symbol(fn, src, line):
            good += 1

    frame_count = len(frames)
    score = good / max(1, frame_count)
    logger.info(f"Computed symbol quality score: {score} ({good}/{frame_count} good frames)")
    # Decision: need symbols if score is weak or too few 'good' frames near the top
    needs_symbols = (score < 0.40) or (good < 3)
    logger.info(f"Symbol quality analysis decision: needs_symbols={needs_symbols}")

    return {
        "frame_count": frame_count,
        "empty_fn_in_primary": False,
        "good_frames": good,
        "score": round(score, 3),
        "needs_symbols": needs_symbols,
    }


def portal_downloader_run_stackwalk_on_dmp_tgz(
        identifier: str,
        dumps_path: Path,
        dmp_tar_file: str,
) -> Dict[str, Any]:
    """
    Extract the .dmp file from a .dmp.tgz archive and run minidump_stackwalk on it
    (human-readable mode, without a symbol store pipe-delimited). Returns the 
    generated txt content and a symbol-quality

    Returns a dict with keys:
        status, message, txt_content, txt_filename, callstack, symbols_resolved, error
    """
    config = PortalConfig.from_settings()
    stackwalk_bin = os.environ.get("MINIDUMP_STACKWALK", config.minidump_stackwalk_bin)
    if not stackwalk_bin:
        return {
            "status": "failed",
            "message": "minidump_stackwalk binary is not configured",
            "txt_content": None,
            "txt_filename": None,
            "callstack": None,
            "symbols_resolved": None,
            "error": "MINIDUMP_STACKWALK not set",
        }

    dmp_tar_path = dumps_path / dmp_tar_file
    if not dmp_tar_path.is_file():
        return {
            "status": "failed",
            "message": f"DMP archive not found: {dmp_tar_file}",
            "txt_content": None,
            "txt_filename": None,
            "symbols_resolved": None,
            "error": f"File not found: {dmp_tar_path}",
        }

    tmp_dir = Path(tempfile.mkdtemp(prefix=f"stackwalk_{identifier}_"))
    try:
        # --- Extract .dmp from archive ---
        with tarfile.open(dmp_tar_path, mode="r:*") as tf:
            dmp_members = [m for m in tf.getmembers() if m.isfile() and m.name.endswith(".dmp")]
            if not dmp_members:
                return {
                    "status": "failed",
                    "message": "No .dmp file found inside the archive",
                    "txt_content": None,
                    "txt_filename": None,
                    "symbols_resolved": None,
                    "error": "Archive contains no .dmp member",
                }
            # Extract only the first .dmp
            member = dmp_members[0]
            member.name = os.path.basename(member.name)
            tf.extract(member, path=tmp_dir)

        dmp_file = tmp_dir / member.name
        empty_symbol_store = tmp_dir / "symbols"
        empty_symbol_store.mkdir(exist_ok=True)
        callstack_dir = tmp_dir / "callstacks"
        callstack_dir.mkdir(exist_ok=True)

        # --- Run stackwalk ---
        result = downloader_stackwalk_minidump(dmp_file, empty_symbol_store, callstack_dir, stackwalk_bin)
        if result is None or result.get("error_message"):
            err = (result or {}).get("error_message", "stackwalk returned no output")
            return {
                "status": "failed",
                "message": "minidump_stackwalk failed",
                "txt_content": None,
                "txt_filename": None,
                "symbols_resolved": None,
                "error": err,
            }

        # --- Read machine-readable output (stack.txt, pipe-delimited) ---
        callstack_lines: Optional[List[str]] = None
        txt_content: Optional[str] = None
        txt_filename: Optional[str] = None
        stack_file = result.get("stack_file")
        if stack_file:
            stack_path_full = callstack_dir / stack_file
            if stack_path_full.is_file():
                txt_content = stack_path_full.read_text(encoding="utf-8", errors="replace")
                callstack_lines = txt_content.splitlines()

                # Persist as <base_name>.txt in dumps_path so portal_downloader_get_dumps_details
                # Skip if a .txt file already exists — the user uploaded one and we must not overwrite it.
                base_name = Path(stack_file).stem.replace(".stack", "")
                persisted_txt_name = base_name + ".txt"
                persisted_txt_path = dumps_path / persisted_txt_name
                existing_txt_files = list(dumps_path.glob("*.txt"))
                if existing_txt_files:
                    txt_filename = existing_txt_files[0].name
                    logger.info(f"Skipping stackwalk txt , uploaded txt file already exists: {existing_txt_files[0]}")
                else:
                    try:
                        persisted_txt_path.write_text(txt_content, encoding="utf-8")
                        txt_filename = persisted_txt_name
                        logger.info(f"Persisted pipe-delimited stackwalk txt to: {persisted_txt_path}")
                    except Exception as _write_exc:
                        logger.warning(f"Could not persist stackwalk txt to {persisted_txt_path}: {_write_exc}")

        # --- Persist registers.txt to dumps_path/callstacks/ ---
        register_file = result.get("register_file")
        if register_file:
            register_path_full = callstack_dir / register_file
            if register_path_full.is_file():
                callstacks_persist_dir = dumps_path / "callstacks"
                callstacks_persist_dir.mkdir(exist_ok=True)
                persisted_register_path = callstacks_persist_dir / register_file
                if persisted_register_path.is_file():
                    logger.info(f"Register file already exists (from symbol-resolved run), skipping overwrite: {persisted_register_path.name}")
                else:
                    try:
                        shutil.copy2(register_path_full, persisted_register_path)
                        logger.info(f"Persisted registers file to: {persisted_register_path}")
                    except Exception as exc:
                        logger.warning(f"Could not persist registers file to {persisted_register_path}: {exc}")

        # --- Symbol quality ---
        symbols_resolved: Optional[bool] = None
        if callstack_lines:
            quality = portal_downloader_get_symbol_quality(callstack_lines)
            symbols_resolved = not quality.get("needs_symbols", True)

        return {
            "status": "success",
            "message": "Stackwalk completed",
            "txt_content": txt_content,
            "txt_filename": txt_filename,
            "callstack": callstack_lines,
            "symbols_resolved": symbols_resolved,
            "error": None,
        }
    except Exception as exc:
        logger.exception(f"portal_downloader_run_stackwalk_on_dmp_tgz failed for {identifier}: {exc}")
        return {
            "status": "failed",
            "message": "Unexpected error during stackwalk",
            "txt_content": None,
            "txt_filename": None,
            "symbols_resolved": None,
            "error": str(exc),
        }
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


async def portal_downloader_generate_symbols(
        dmp_txt_file: str,
        dumps_path: Path,
        rootfs_file: str,
        current_user: Optional[userInfo]) -> Path | None:
    logger.info(f"Generating symbols with dmp_txt_file={dmp_txt_file}, rootfs_file={rootfs_file}")
    if not rootfs_file or not dumps_path:
        logger.error("DMP text file and rootfs file must be provided to generate symbols.")
        return None

    symbol_store = Path(dumps_path) / "symbols"

    marker = downloader_read_symbols_marker(dumps_path)
    if (marker or {}).get("status") == "completed" and (marker or {}).get("symbols_generated"):
        logger.info("Marker indicates symbols already generated; reusing symbol store: %s", symbol_store)
        return symbol_store

    config = PortalConfig.from_settings()

    if config.rootfs_path is None:
        logger.error("Rootfs path must be configured to generate symbols.")
        return None
    
    rootfs_details = downloader_get_rootfs_details_from_file(rootfs_file)
    rootfs_path = rootfs_details.get("rootfs_path") if rootfs_details else None
    if not rootfs_path:
        logger.error("Could not determine rootfs path from rootfs file details.")
        return None

    with downloader_extract_rootfs_from_archive(rootfs_file, rootfs_path) as extracted_rootfs_path:
        if not extracted_rootfs_path:
            logger.error("Failed to extract rootfs, cannot generate symbols.")
            return None

        modules = downloader_extract_modules_from_text(dmp_txt_file, dumps_path)
        if not modules:
            logger.warning("No modules extracted from dmp text file; writing empty modules list and falling back to rootfs-wide symbol generation.")
            modules = []

        modules_file = "modules.json"
        updated_modules_file_fullpath = downloader_write_modules_json(modules, modules_file, modules_path=dumps_path)
        if updated_modules_file_fullpath is None:
            logger.error("Failed to write modules.json, cannot generate symbols.")
            return None

        return downloader_generate_symbols(modules_file, dumps_path, extracted_rootfs_path)


async def portal_downloader_resolve_symbols(
        identifier: str,
        symbols_path: Path,
        owner_identifier: Optional[str] = None) -> dict | None:
    logger.info(f"Resolving symbols with symbols_path={symbols_path}")
    dumps_details = portal_downloader_dumps_details(identifier, owner_identifier=owner_identifier)
    if not dumps_details:
        logger.error(f"Could not get dump details for identifier: {identifier}")
        return None

    raw_dumps_path = dumps_details.get("dumps_path")
    if not raw_dumps_path:
        logger.error(f"Invalid dumps path for identifier: {identifier}")
        return None
    dumps_path = Path(raw_dumps_path)

    extracted_dmp_details = dumps_details.get("extracted_dmp_details")
    dmp_txt_file = dumps_details.get("dmp_txt_file")
    dmp_tar_file = dumps_details.get("dmp_tar_file")

    if dmp_tar_file is not None:
        dmp_file = None

        if not extracted_dmp_details:
            logger.error(f"dmp file is not yet extracted from tar for identifier: {identifier}")
            logger.info(f"Processing archive file: {dmp_tar_file}")
            extracted_dmp_path = dumps_path /"extracted"
            if extracted_dmp_path.exists():
                shutil.rmtree(extracted_dmp_path)
            os.makedirs(extracted_dmp_path, exist_ok=True)

            dmp_tar_file_fullpath = dumps_path / dmp_tar_file
            logger.info(f"Extracting dmp archive from: {dmp_tar_file_fullpath}")
            archive_err = downloader_validate_archive(dmp_tar_file_fullpath)
            if archive_err:
                logger.error(f"Invalid dmp archive: {archive_err}")
                return {
                    "status": "failed",
                    "message": "Failed to resolve symbols for the minidump.",
                    "dmp_file": "",
                    "stack_file": "",
                    "stack_path": None,
                }
            space_err = downloader_validate_extract_free_space(dmp_tar_file_fullpath, extracted_dmp_path)
            if space_err:
                logger.error(space_err)
                return {
                    "status": "failed",
                    "message": space_err,
                    "dmp_file": "",
                    "stack_file": "",
                    "stack_path": None,
                }
            logger.info(f"Extracting dmp archive {dmp_tar_file_fullpath} to {extracted_dmp_path}")
            extract_err = downloader_extract_archive_safely(dmp_tar_file_fullpath, extracted_dmp_path)
            if extract_err:
                logger.error(extract_err)
                return {
                    "status": "failed",
                    "message": extract_err,
                    "dmp_file": "",
                    "stack_file": "",
                    "stack_path": None,
                }
            
            # list the extracted files for debugging
            extracted_files = list(extracted_dmp_path.rglob("*"))
            logger.info(f"Extracted files from archive: {[str(f.relative_to(extracted_dmp_path)) for f in extracted_files if f.is_file()]}")

            # Find the .dmp file in the extracted contents        
            extracted_dmp_files = list(extracted_dmp_path.rglob("*.dmp"))
            if not extracted_dmp_files:
                logger.error(f"No .dmp files found in the archive: {dmp_tar_file}")
                return {
                    "status": "failed",
                    "message": "Failed to resolve symbols for the minidump.",
                    "dmp_file": "",
                    "stack_file": "",
                    "stack_path": None,
                }
            
            dmp_file = extracted_dmp_files[0].name
        else:
            extracted_dmp_file_name = extracted_dmp_details.get("dmp_file")
            if extracted_dmp_file_name:
                dmp_file = str(extracted_dmp_file_name)

        if not dmp_file:
            logger.error(f"Could not determine dmp file name for identifier: {identifier}")
            return {
                "status": "failed",
                "message": "Could not determine dmp file name from archive or extracted details.",
                "dmp_file": "",
                "stack_file": "",
                "stack_path": None,
            }

        callsatck_detail = downloader_resolve_symbols_dmp(
                                                dmp_file,
                                                dumps_path,
                                                symbols_path)
        stackwalk_error = None if not callsatck_detail else callsatck_detail.get("error_message")
        if not callsatck_detail or stackwalk_error:
            detailed_error = stackwalk_error or "Failed to resolve symbols for the minidump."
            logger.error(detailed_error)
            return {
                "status": "failed",
                "message": detailed_error,
                "dmp_file": dmp_file,
                "stack_file": "",
                "stack_path": None,
            }
        return {
            "status": "success",
            "message": "Symbol resolution completed.",
            "dmp_file": dmp_file,
            "stack_file": callsatck_detail.get("stack_file") or "",
            "stack_path": str(callsatck_detail.get("stack_path") or ""),
        }

    elif dmp_txt_file:
        logger.info("resolving symbols using txt file")
        callsatck_detail = downloader_resolve_symbols_txt(
                                                dmp_txt_file,
                                                dumps_path,
                                                symbols_path)
        stackwalk_error = None if not callsatck_detail else callsatck_detail.get("error_message")
        if not callsatck_detail or stackwalk_error:
            detailed_error = stackwalk_error or "Failed to resolve symbols for the minidump."
            logger.error(detailed_error)
            return {
                "status": "failed",
                "message": detailed_error,
                "dmp_file": dmp_txt_file,
                "stack_file": "",
                "stack_path": None,
            }
        return {
            "status": "success",
            "message": "Symbol resolution completed.",
            "dmp_file": dmp_txt_file,
            "stack_file": callsatck_detail.get("stack_file") or "",
            "stack_path": str(callsatck_detail.get("stack_path") or ""),
        }

    logger.error(f"No extracted .dmp file or txt file for identifier: {identifier}")
    return {
        "status": "failed",
        "message": "missing dmp or txt file in dumps directory",
        "dmp_file": "",
        "stack_file": "",
        "stack_path": None,
    }


async def portal_downloader_dmp_resolve_symbols(
        dumps_path: Path,
        dmp_txt_file: Optional[str],
        dmp_json_file: Optional[str],
        dmp_tar_file: Optional[str],
        modules_file: Optional[str],
        downloaded_rootfs_file:str,
        downloaded_rootfs_path: Path)-> Dict[str, Any]:

    logger.info(f"Resolving symbols for minidump files: text file: {dmp_txt_file}, json file: {dmp_json_file}, tar.gz file: {dmp_tar_file} with rootfs path: {downloaded_rootfs_path}")
    if not dmp_tar_file and not dmp_txt_file and not dmp_json_file:
        logger.error("No minidump file name provided.")
        return {
            "status": "failed",
            "message": "No minidump file name provided.",
            "dmp_file": None,
            "dmp_path": str(dumps_path),
            "dmp_txt_file_resolved": None,
        }
    config = PortalConfig.from_settings()
    dmp_file_name = None
    extracted_dmp_path = None
    if dmp_tar_file and dmp_tar_file.endswith(".dmp.tgz"):
        logger.info(f"Processing archive file: {dmp_tar_file}")
        extracted_dmp_path = dumps_path /"extracted"
        dmp_tar_file_fullpath = dumps_path / dmp_tar_file
        extracted_dmp_files = []
        if extracted_dmp_path.exists():
            extracted_dmp_files = list(extracted_dmp_path.rglob("*.dmp"))
            if extracted_dmp_files:
                logger.info(f"Reusing existing extracted minidump(s) from: {extracted_dmp_path}")
        else:
            os.makedirs(extracted_dmp_path, exist_ok=True)

        if not extracted_dmp_files:
            archive_err = downloader_validate_archive(dmp_tar_file_fullpath)
            if archive_err:
                logger.error(f"Invalid dmp archive: {archive_err}")
                return {
                    "status": "failed",
                    "message": archive_err,
                    "dmp_file": None,
                    "dmp_path": str(dumps_path),
                    "dmp_txt_file_resolved": None,
                }
            space_err = downloader_validate_extract_free_space(dmp_tar_file_fullpath, extracted_dmp_path)
            if space_err:
                logger.error(space_err)
                return {
                    "status": "failed",
                    "message": space_err,
                    "dmp_file": None,
                    "dmp_path": str(dumps_path),
                    "dmp_txt_file_resolved": None,
                }
            extract_err = downloader_extract_archive_safely(dmp_tar_file_fullpath, extracted_dmp_path)
            if extract_err:
                logger.error(extract_err)
                return {
                    "status": "failed",
                    "message": extract_err,
                    "dmp_file": None,
                    "dmp_path": str(dumps_path),
                    "dmp_txt_file_resolved": None,
                }
        # Find the .dmp file in the extracted contents        
        extracted_dmp_files = list(extracted_dmp_path.rglob("*.dmp"))
        if not extracted_dmp_files:
            logger.error(f"No .dmp files found in the archive: {dmp_tar_file}")
            return {
                "status": "failed",
                "message": "No .dmp files found in the archive.",
                "dmp_file": None,
                "dmp_path": str(dumps_path),
                "dmp_txt_file_resolved": None,
            }
        dmp_file_name = extracted_dmp_files[0].name
        dmp_target_path = dumps_path / dmp_file_name
        if dmp_target_path.exists():
            logger.info(f"Minidump already exists, skipping copy: {dmp_target_path}")
        else:
            shutil.copy(str(extracted_dmp_files[0]), str(dmp_target_path))
        logger.info(f"Found minidump in archive: {dmp_file_name}")
    else:
        logger.error(f"Unsupported file type for: {dmp_file_name}")
        return {
            "status": "failed",
            "message": f"Unsupported file type: {dmp_file_name}",
            "dmp_file": dmp_file_name,
            "dmp_path": str(dumps_path),
            "dmp_txt_file_resolved": None,
        }
    
    # At this point, dmp_file should be a valid .dmp file ready for symbol resolution.
    # get the list of modules from the minidump (using minidump_dump or similar) to determine which binaries we need symbols for
    if dmp_txt_file is None:
        logger.error("No dmp_txt_file provided, cannot continue.")
        return {
            "status": "failed",
            "message": "No dmp_txt_file provided.",
            "dmp_file": dmp_file_name,
            "dmp_path": str(dumps_path),
            "dmp_txt_file_resolved": None,
        }
    logger.info(f"Extracted modules from minidump text file is: {modules_file}")

    modules_path = dumps_path
    if not modules_path.exists():
        logger.error(f"Modules directory not found at expected location: {modules_path}")
        return {
            "status": "failed",
            "message": f"Modules directory not found at expected location: {modules_path}",
            "dmp_file": dmp_file_name,
            "dmp_path": str(dumps_path),
            "dmp_txt_file_resolved": None,
        } 
    if modules_file is None:
        logger.error("No modules_file provided, cannot continue.")
        return {
            "status": "failed",
            "message": "No modules_file provided.",
            "dmp_file": dmp_file_name,
            "dmp_path": str(dumps_path),
            "dmp_txt_file_resolved": None,
        }
    symbol_dir = modules_path / "symbols"

    marker = downloader_read_symbols_marker(modules_path)
    if (marker or {}).get("status") == "completed" and (marker or {}).get("symbols_generated"):
        logger.info("Marker indicates symbols already generated; reusing symbol store: %s", symbol_dir)
    else:
        if downloaded_rootfs_file is None:
            logger.error("No downloaded_rootfs_file provided, cannot continue.")
            return {
                "status": "failed",
                "message": "No downloaded_rootfs_file provided.",
                "dmp_file": dmp_file_name,
                "dmp_path": str(dumps_path),
                "dmp_txt_file_resolved": None,
            }

        with downloader_extract_rootfs_from_archive(downloaded_rootfs_file, downloaded_rootfs_path) as extracted_rootfs_path:
            if not extracted_rootfs_path:
                logger.error("Failed to extract rootfs for symbol generation.")
                return {
                    "status": "failed",
                    "message": "Failed to extract rootfs for symbol generation.",
                    "dmp_file": dmp_file_name,
                    "dmp_path": str(dumps_path),
                    "dmp_txt_file_resolved": None,
                }
            logger.info(f"Using temporary extracted rootfs directory: {extracted_rootfs_path}")

            if os.path.exists(modules_file):
                logger.info(f"Modules file found at: {modules_file}")
                symbol_dir = downloader_generate_symbols(modules_file,
                                            modules_path=modules_path,
                                            rootfs_path=Path(extracted_rootfs_path))
                if symbol_dir:
                    logger.info(f"Symbol store generated at: {symbol_dir}")
                else:
                    logger.error("Failed to generate symbol store.")
                    return {
                        "status": "failed",
                        "message": f"Modules file not found at: {modules_file}",
                        "dmp_file": dmp_file_name,
                        "dmp_path": str(dumps_path),
                        "dmp_txt_file_resolved": None,
                    }
            else:
                logger.error(f"Modules file not found at: {modules_file}")
                return {
                    "status": "failed",
                    "message": f"Modules file not found at: {modules_file}",
                    "dmp_file": dmp_file_name,
                    "dmp_path": str(dumps_path),
                    "dmp_txt_file_resolved": None,
                }
    # run minidump_stackwalk with the symbol store to generate callstacks
    dmp_txt_file_resolved = downloader_resolve_symbols_dmp(
                                            dmp_file_name or "",
                                            dumps_path,
                                            symbol_dir)
    return {
        "status": "success",
        "message": "Symbols resolved and callstack generated successfully.",
        "dmp_file": dmp_file_name,
        "dmp_path": str(dumps_path),
        "dmp_txt_file_resolved": str(dmp_txt_file_resolved) if dmp_txt_file_resolved else None,
    }


def portal_downloader_get_dumps_details(dumps_path: Path) -> Dict[str, Any]|None:
    logger.info(f"Getting dumps details from dumps path: {dumps_path}")
    if dumps_path is None:
        logger.error("ERROR: dumps_path must be configured to check downloaded dumps.")
        return None
    if not dumps_path.exists() or not dumps_path.is_dir():
        logger.error(f"ERROR: dumps_path does not exist or is not a directory: {dumps_path}")
        return None
    # read the dumps contents and get the details of the .dmp file and callstack file if available
    dumps_path = Path(dumps_path)  # ensure it's a Path object
    dumps_details = None
    extracted_dmp_details = None
    extracted_folder = None
    callstacks_folder = None
    callstacks_details = None
    dmp_json_file = None
    dmp_txt_file = None
    dmp_tar_file = None
    items = list(dumps_path.iterdir()) 
    for item in items:
        if item.is_file():
            if item.suffix == ".json":
                dmp_json_file = item.name
            if item.suffix == ".txt":
                dmp_txt_file = item.name
            if item.suffix == ".tgz":
                if item.name.endswith(".dmp.tgz"):
                    dmp_tar_file = item.name
        if item.is_dir():
            if item.name == "extracted":
                extracted_folder = item
                logger.info(f"Found extracted folder in dumps path: {extracted_folder}")            
                extracted_dmp_details = downloader_get_dmp_details(extracted_folder)
            if item.name == "callstacks":
                logger.info(f"Found callstacks folder in dumps path: {item}")
                callstacks_folder = item
                callstacks_details = downloader_get_callstacks_details(callstacks_folder)
    if len(items) > 0:
        dumps_details = {
            "dumps_path": dumps_path,
            "dmp_json_file": dmp_json_file,
            "dmp_txt_file": dmp_txt_file,
            "dmp_tar_file": dmp_tar_file,
            "extracted_dmp_details": extracted_dmp_details,
            "callstacks_details": callstacks_details,
        }
    return dumps_details


def portal_downloader_dumps_details(identifier: str, owner_identifier: Optional[str] = None) -> Dict[str, Any] | None:
    logger.info(f"Getting dumps details for identifier: {identifier}")
    config = PortalConfig.from_settings()
    if not config.identifier_path:
        logger.error("ERROR: identifier_path must be configured to check downloaded dumps.")
        return None

    dumps_path = resolve_identifier_path(
        config.identifier_path,
        identifier,
        owner_identifier,
    ) / "minidumps" / "dumps"
    result = portal_downloader_get_dumps_details(dumps_path)
    return result


def portal_downloader_copy_dmptxtfile_to_callstacks(identifier: str, dmp_txt_file: str, dmp_path: Path, owner_identifier: Optional[str] = None) -> Path | None:
    logger.info(f"Copying callstack file to callstacks folder for identifier: {identifier} dmp_txt_file: {dmp_txt_file} dmp_path: {dmp_path}")
    config = PortalConfig.from_settings()
    if not config.identifier_path:
        logger.error("ERROR: identifier_path must be configured to move callstack for analysis.")
        return None
    source_file_fullpath = Path(dmp_path, dmp_txt_file)
    if not source_file_fullpath.is_file():
        logger.error(f"Callstack file does not exist for identifier {identifier}: {source_file_fullpath}")
        return None
    destination_path = get_user_scoped_identifier_path(
        config.identifier_path,
        identifier,
        owner_identifier,
    ) / "minidumps" / "callstacks"
    try:
        destination_path.mkdir(parents=True, exist_ok=True)
        resolved_callstack_file = destination_path / source_file_fullpath.name
        if resolved_callstack_file.is_file():
            logger.info(f"Callstack file already exists for identifier {identifier} at {resolved_callstack_file}, skipping copy.")
            return resolved_callstack_file
        shutil.copy2(str(source_file_fullpath), str(destination_path / source_file_fullpath.name))
        logger.info(f"Copied callstack for identifier {identifier} from {source_file_fullpath} to {destination_path}")
        return destination_path / source_file_fullpath.name
    except Exception as e:
        logger.error(f"Error copying to callstacks for identifier {identifier}: {e}")
        return None


def portal_downloader_save_crash_metadata(
    identifier: str,
    crash_timestamp: Optional[str],
    process_name: Optional[str],
    process_crashed_id: Optional[str],
    thread_id: Optional[str],
    crash_classifier: Optional[str],
    owner_identifier: Optional[str] = None,
) -> bool:
    """Persist crash metadata extracted from the DMP archive to crash_metadata.json
    in the root of the incident workspace.

        <identifier_path>/<owner>/<identifier>/crash_metadata.json

    Returns True on success, False on any failure.
    """
    config = PortalConfig.from_settings()
    if not config.identifier_path:
        logger.error("identifier_path not configured; cannot save crash metadata.")
        return False

    base_incidents = resolve_identifier_path(
        config.identifier_path, identifier, owner_identifier
    )
    if not base_incidents.exists():
        logger.error(
            "Workspace not found for identifier %s (owner=%s, path=%s)",
            identifier, owner_identifier, base_incidents,
        )
        return False

    metadata = {
        "identifier": identifier,
        "crash_timestamp": crash_timestamp,
        "process_name": process_name,
        "process_crashed_id": process_crashed_id,
        "thread_id": thread_id,
        "crash_classifier": crash_classifier,
    }
    crash_metadata_path = base_incidents / "crash_metadata.json"
    try:
        crash_metadata_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
        logger.info("crash_metadata.json written to %s", crash_metadata_path)
        return True
    except OSError as exc:
        logger.error("Failed to write crash_metadata.json for %s: %s", identifier, exc)
        return False


def portal_downloader_write_pre_resolved_callstack(
    identifier: str,
    owner_identifier: Optional[str] = None,
) -> Optional[Path]:
    """Write a .pre_resolved.callstack.txt for the crashed thread.

        <identifier_path>/minidumps/callstacks/<stem>.pre_resolved.callstack.txt

    Returns the Path of the written file, or None on any failure.
    """

    config = PortalConfig.from_settings()
    if not config.identifier_path:
        logger.error("identifier_path not configured; cannot write pre-resolved callstack.")
        return None

    dumps_path = resolve_identifier_path(
        config.identifier_path, identifier, owner_identifier
    ) / "minidumps" / "dumps"

    if not dumps_path.exists():
        logger.error("Dumps path does not exist for identifier %s: %s", identifier, dumps_path)
        return None

    callstacks_dir = dumps_path / "callstacks"
    callstacks_dir.mkdir(parents=True, exist_ok=True)

    # ── Prefer .txt (pipe-delimited stackwalk output / uploaded resolved txt) ──
    txt_files = sorted(dumps_path.glob("*.txt"))
    json_files = sorted(dumps_path.glob("*.json"))
    registers_files = sorted(callstacks_dir.glob("*.registers.txt"))

    content: Optional[str] = None
    stack_format: str = "callstack"
    stem: str = identifier
    crash_reason: str = "UNKNOWN"
    crash_address: str = "0x0"
    crashed_tid: str = "0"

    # ── Extract crash metadata from registers file if present ────────────────
    if registers_files:
        try:
            reg_content = registers_files[0].read_text(encoding="utf-8", errors="replace")
            for line in reg_content.splitlines():
                stripped = line.strip()
                # "Crash reason:  SIGSEGV /0xfffffffa"
                if stripped.lower().startswith("crash reason:"):
                    crash_reason = stripped.split(":", 1)[1].strip().split()[0] or "UNKNOWN"
                # "Crash address: 0x1cdf"
                elif stripped.lower().startswith("crash address:"):
                    crash_address = stripped.split(":", 1)[1].strip() or "UNKNOWN"
                # "Thread 6 (crashed)"
                elif re.match(r'^Thread\s+(\d+)\s*\(crashed\)', stripped, re.IGNORECASE):
                    m = re.match(r'^Thread\s+(\d+)', stripped, re.IGNORECASE)
                    if m:
                        crashed_tid = m.group(1)
            logger.info(
                "Extracted crash metadata from registers file: reason=%s address=%s tid=%s",
                crash_reason, crash_address, crashed_tid,
            )
        except OSError as exc:
            logger.warning("Could not read registers file %s: %s", registers_files[0], exc)

    if txt_files:
        source_file = txt_files[0]
        stem = source_file.stem
        try:
            content = source_file.read_text(encoding="utf-8", errors="replace")
            stack_format = "callstack"
            logger.info("Using .txt source for pre-resolved callstack: %s", source_file.name)
        except OSError as exc:
            logger.warning("Could not read txt file %s: %s", source_file, exc)

    if content is None and json_files:
        source_file = json_files[0]
        stem = source_file.stem
        try:
            raw = json.loads(source_file.read_text(encoding="utf-8", errors="replace"))
            # Extract callstack lines from JSON using the existing JSON handler
            threads = dmpjsonHandler().handler_extract_crashed_threads(raw)
            if threads:
                lines = []
                # The first thread returned is the crashed thread; 
                # Add Crash| header so handler_extract_crashed_thread_id() can
                # identify it (Strategy 1) instead of falling back to field[0].
                crashed_tid = str(getattr(threads[0], "thread_id", "0"))
                crash_reason = (raw.get("attributes") or {}).get("crashName") or "UNKNOWN"
                crash_address = (raw.get("attributes") or {}).get("crashAddress") or "UNKNOWN"
                lines.append(f"Crash|{crash_reason}|{crash_address}|{crashed_tid}")
                for t in threads:
                    tid = str(getattr(t, "thread_id", "0"))
                    for i, frame in enumerate(getattr(t, "frames", [])):
                        if isinstance(frame, dict):
                            lines.append(
                                f"{tid}|{i}|{frame.get('appName', frame.get('callStack',''))}|"
                                f"{frame.get('functionName','')}|"
                                f"{frame.get('sourceCode','')}|{frame.get('sourceLine','')}|"
                                f"{frame.get('sourceAddress', frame.get('address',''))}"
                            )
                        else:
                            lines.append(str(frame))
                content = "\n".join(lines)
                stack_format = "callstack"
                logger.info("Using .json source for pre-resolved callstack: %s", source_file.name)
        except Exception as exc:
            logger.warning("Could not parse json file %s: %s", source_file, exc)

    if not content:
        logger.error("No usable source file (.txt or .json) found for identifier %s", identifier)
        return None

    # ── Extract only the crashed thread frames ────────────────────────────────
    crashed_frames = downloader_extract_crashed_thread("txt", stack_format, content)
    if not crashed_frames:
        logger.warning("Could not extract crashed thread from source for identifier %s", identifier)
        return None

    # ── Ensure Crash|<signal>|<address>|<thread> header is at the top ────────
    if not crashed_frames[0].startswith("Crash|"):
        for line in content.splitlines():
            if line.startswith("Crash|"):
                crashed_frames.insert(0, line)
                break
        # If content had no Crash| pipe-line, synthesise one from parsed metadata
        if not crashed_frames[0].startswith("Crash|"):
            crashed_frames.insert(0, f"Crash|{crash_reason}|{crash_address}|{crashed_tid}")
    out_file = callstacks_dir / f"{stem}.pre_resolved.callstack.txt"

    # Idempotent: skip if already written
    if out_file.exists():
        logger.info("Pre-resolved callstack already exists at %s, skipping.", out_file)
        return out_file

    try:
        out_file.write_text("\n".join(crashed_frames), encoding="utf-8")
        logger.info(
            "Wrote pre-resolved crashed-thread callstack (%d frames) to %s",
            len(crashed_frames), out_file,
        )
        return out_file
    except OSError as exc:
        logger.error("Failed to write pre-resolved callstack to %s: %s", out_file, exc)
        return None


def portal_downloader_move_dmptxtfile_to_callstacks(identifier: str, dmp_txt_file: str, dmp_path: Path, owner_identifier: Optional[str] = None) -> Path | None:
    logger.info(f"Moving callstack file to callstacks folder for identifier: {identifier} dmp_txt_file: {dmp_txt_file} dmp_path: {dmp_path}")
    config = PortalConfig.from_settings()
    if not config.identifier_path:
        logger.error("ERROR: identifier_path must be configured to move callstack for analysis.")
        return None
    source_file_fullpath = Path(dmp_path, dmp_txt_file)
    if not source_file_fullpath.is_file():
        logger.error(f"Callstack file does not exist for identifier {identifier}: {source_file_fullpath}")
        return None
    destination_path = get_user_scoped_identifier_path(
        config.identifier_path,
        identifier,
        owner_identifier,
    ) / "minidumps" / "callstacks"
    try:
        destination_path.mkdir(parents=True, exist_ok=True)
        shutil.move(str(source_file_fullpath), str(destination_path / source_file_fullpath.name))
        logger.info(f"Moved callstack for identifier {identifier} from {source_file_fullpath} to {destination_path}")
        return destination_path / source_file_fullpath.name
    except Exception as e:
        logger.error(f"Error moving to callstacks for identifier {identifier}: {e}")
        return None


def portal_downloader_copy_dmp_from_extracted(
                            identifier: str, 
                            dmp_path: Path,
                            owner_identifier: Optional[str] = None) -> Path | None:
    logger.info(f"Copying minidump from extracted path for identifier: {identifier} from {dmp_path}")
    config = PortalConfig.from_settings()
    if not config.identifier_path:
        logger.error("ERROR: identifier_path must be configured to move minidump for analysis.")
        return None
    
    if not dmp_path.exists():
        logger.error(f"dmp_path does not exist: {dmp_path}")
        return None
    
    destination_path = get_user_scoped_identifier_path(
        config.identifier_path,
        identifier,
        owner_identifier,
    ) / "minidumps" / "dumps"
    try:
        destination_path.mkdir(exist_ok=True)
        for item in dmp_path.iterdir():
            shutil.copy2(str(item), str(destination_path / item.name))
        logger.info(f"Copied minidump for identifier {identifier} from {dmp_path} to {destination_path}")
        return destination_path
    except Exception as e:
        logger.error(f"Error copying minidump for identifier {identifier}: {e}")
        return None
    
def portal_downloader_move_dmp_from_extracted(
                            identifier: str, 
                            dmp_path: Path,
                            owner_identifier: Optional[str] = None) -> Path | None:
    logger.info(f"Moving minidump from extracted path for identifier: {identifier} from {dmp_path}")
    config = PortalConfig.from_settings()
    if not config.identifier_path:
        logger.error("ERROR: identifier_path must be configured to move minidump for analysis.")
        return None
    
    if not dmp_path.exists():
        logger.error(f"dmp_path does not exist: {dmp_path}")
        return None
    
    destination_path = get_user_scoped_identifier_path(
        config.identifier_path,
        identifier,
        owner_identifier,
    ) / "minidumps" / "dumps"
    try:
        destination_path.mkdir(exist_ok=True)
        for item in dmp_path.iterdir():
            shutil.move(str(item), str(destination_path / item.name))
        logger.info(f"Moved minidump for identifier {identifier} from {dmp_path} to {destination_path}")
        return destination_path
    except Exception as e:
        logger.error(f"Error moving minidump for identifier {identifier}: {e}")
        return None


def portal_downloader_get_dumps_path(identifier: str, owner_identifier: Optional[str] = None) -> Optional[Path]:
    logger.info(f"Getting dumps path for identifier: {identifier}")
    config = PortalConfig.from_settings()
    if not config.identifier_path:
        logger.error("ERROR: identifier_path must be configured to get identifier path.")
        return None
    source_path = resolve_identifier_path(
        config.identifier_path,
        str(identifier),
        owner_identifier,
    ) / "minidumps" / "dumps"
    if not source_path.exists():
        logger.error(f"Source path for identifier {identifier} does not exist: {source_path}")
        return None
    return source_path


#-----------------------------------------------------------------------
#           module configuration and validation
#-----------------------------------------------------------------------

@dataclass
class PortalConfig:
    # Configuration for Portal API access
    na_endpoint: str
    na_base_url: str
    eu_endpoint: str
    eu_base_url: str
    portal_endpoint: str
    portal_base_url: str
    retries: int = 3
    timeout: float = 60.0
    verify: bool = True
    basic: str = ""
    bearer: str = ""
    proxies: Optional[dict] = None
    save_metadata: Optional[str] = None
    emit_modules_path: Optional[str] = None
    dumps_path: Optional[str] = None
    identifier_path: Optional[str] = None
    rootfs_path: Optional[str] = None
    rootfs_temp_path: Optional[str] = None
    callstacks_path: Optional[str] = None
    incident_id: Optional[str] = None
    dump_syms_bin: Optional[str] = None
    minidump_stackwalk_bin: Optional[str] = None
    minidump_addr2line_bin: Optional[str] = None
    upload_minidump_path: Optional[str] = None
    upload_logs_path: Optional[str] = None

    debug: bool = False

    classifier: Optional[str] = None
    mac: Optional[str] = None
    model: Optional[str] = None
    processname: Optional[str] = None
    application: Optional[str] = None
    imagename: Optional[str] = None

    all: bool = False
    max_items: int = 1

    include_stack: bool = False
    include_json: bool = False

    platform: Optional[str] = None

    @classmethod
    def from_settings(cls) -> "PortalConfig":
        settings = get_settings()
        platform_arch = platform.machine().lower() if platform.machine() else "unknown"
        return cls(
            na_endpoint=str(settings.rdkstack_na_endpoint).rstrip("/"),
            na_base_url=str(settings.rdkstack_na_base_url).rstrip("/"),
            eu_endpoint=str(settings.rdkstack_eu_endpoint).rstrip("/"),
            eu_base_url=str(settings.rdkstack_eu_base_url).rstrip("/"),
            portal_endpoint="", # can be determined dynamically based on imagename
            portal_base_url="", # can be determined dynamically based on imagename
            retries=int(settings.rdkstack_http_retries or 3),
            timeout=float(settings.rdkstack_http_timeout or 60.0),
            verify=not bool(settings.rdkstack_insecure_tls or False),
            basic=str(settings.rdkstack_basic_auth or ""),
            bearer=str(settings.rdkstack_bearer_token or ""),
            proxies=None,
            save_metadata=None if not settings.rdkstack_metadata_path else str(settings.rdkstack_metadata_path),
            emit_modules_path=None if not settings.rdkstack_modules_path else str(settings.rdkstack_modules_path),
            dumps_path = None if not settings.rdkstack_dumps_path else str(settings.rdkstack_dumps_path),
            identifier_path = None if not settings.rdkstack_identifier_dumps_path else str(settings.rdkstack_identifier_dumps_path),
            debug = bool(settings.rdkstack_debug_level == "INFO" or False),
            classifier=None,
            mac=None,
            model=None,
            all=True,
            max_items=1,
            include_stack=False,
            include_json=False,
            processname=None,
            application=None,
            imagename=None,
            dump_syms_bin=None if not settings.rdkstack_tools_path else str(settings.rdkstack_tools_path + f"{platform_arch}/bin/dump_syms"),
            minidump_stackwalk_bin=None if not settings.rdkstack_tools_path else str(settings.rdkstack_tools_path + f"{platform_arch}/bin/minidump_stackwalk"),
            minidump_addr2line_bin=None if not settings.rdkstack_tools_path else str(settings.rdkstack_tools_path + f"{platform_arch}/bin/addr2line"),
            rootfs_path=None if not settings.rdkstack_rootfs_path else str(settings.rdkstack_rootfs_path),
            rootfs_temp_path=None if not settings.rdkstack_rootfs_temp_path else str(settings.rdkstack_rootfs_temp_path),
            callstacks_path=None if not settings.rdkstack_callstacks_path else str(settings.rdkstack_callstacks_path),
            upload_minidump_path=None if not settings.rdkstack_upload_minidump_path else str(settings.rdkstack_upload_minidump_path),
            upload_logs_path=None if not settings.rdkstack_upload_logs_path else str(settings.rdkstack_upload_logs_path),
            platform=platform.system().lower() if platform.system() else None
        )


    def validate(self) -> None:
        if not self.na_endpoint:
            raise ValueError("RDKSTACK_NA_ENDPOINT is required")
        if not self.na_base_url:
            raise ValueError("RDKSTACK_NA_BASE_URL is required")
        if not self.eu_endpoint:
            raise ValueError("RDKSTACK_EU_ENDPOINT is required")
        if not self.eu_base_url:
            raise ValueError("RDKSTACK_EU_BASE_URL is required")
