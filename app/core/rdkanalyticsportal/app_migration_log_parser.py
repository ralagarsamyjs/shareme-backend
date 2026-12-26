from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any


# Regular expressions

LOG_PREFIX_RE = re.compile(
    r"^(?P<timestamp>\d{2}\.\d{2}\.\d{4}_\d{2}:\d{2}:\d{2}):"
    r"\s*[^:]+:\s*(?P<message>.*)$"
)

SETTING_WRITE_RE = re.compile(
    r"SUCCESS:Wrote\s+(?P<name>.+?)\s+with value\s+(?P<value>.*)$"
)

SETTING_SET_RE = re.compile(
    r"SUCCESS:(?P<name>.+?)\s+set with value\s+(?P<value>.*)$"
)

SETTING_NO_VALUE_RE = re.compile(
    r"SUCCESS:Wrote\s+(?P<name>\S+)\s*$"
)

SETTING_READ_ERROR_RE = re.compile(
    r'ERROR:Failed to read\s+(?P<name>.+?),'
    r'\s*error message:\s*"(?P<reason>.*?)"'
)

SETTING_DELETE_SKIPPED_RE = re.compile(
    r"(?P<name>.+?)\s+does not exist,\s*skipping the delete"
)

PROFILE_APP_FOUND_RE = re.compile(
    r"SUCCESS:App\s+(?P<app>.+?)\s+found in\s+apps list"
)

PROFILE_APP_MISSING_RE = re.compile(
    r"ERROR:App\s+(?P<app>.+?)\s+not found in\s+apps list,"
    r"\s*skipping the profile"
)

COOKIE_PROCESSING_RE = re.compile(
    r"Processing\s+(?P<level>account|device)\s+level cookies for\s+"
    r"(?P<app>.+?)\s+with cookiex1id"
)

COOKIE_STAGE_RE = re.compile(
    r"(?:SUCCESS|ERROR):(?P<level>Account|Device) Level CookieJar\s+"
    r"(?P<detail>.+?)(?:\s+for\s+(?P<app>[^\s]+))?$"
)

RETRY_COUNTS_RE = re.compile(
    r"prefDSretryCount\s*:\s*(\d+)\s+"
    r"parentalDSretryCount\s*:\s*(\d+)\s+"
    r"accountProfilesretryCount\s*:\s*(\d+)\s+"
    r"deviceProfilesretryCount\s*:\s*(\d+)\s+"
    r"accountCookiesretryCount\s*:\s*(\d+)\s+"
    r"deviceCookiesretryCount\s*:\s*(\d+)"
)

ADDITIONAL_SETTING_NAMES = {
    "picture/resolution",
    "picture/aspectratio",
    "hdmi/hdmicontrol",
    "network/wifi",
}


# Helper functions

def create_cookie_record(profile_level: str, app: str,) -> dict[str, Any]:
    """Create a sanitized record for one app's cookie processing."""

    return {
        "profile_level": profile_level,
        "app": app,
        "status": "in_progress",
        "stages": {
            "fetched": False,
            "cookies_field_found": False,
            "base64_decoded": False,
            "decrypted": False,
            "trimmed": False,
            "decompressed": False,
            "written_to_database": False,
        },
        "error": None,
    }


def get_cookie_record(records: dict[tuple[str, str], dict[str, Any]], profile_level: str, app: str,) -> dict[str, Any]:
    """Return an existing cookie record or create one."""

    key = (profile_level, app.strip())

    if key not in records:
        records[key] = create_cookie_record(*key)

    return records[key]


def add_setting(bucket: list[dict[str, Any]], name: str, value: str | None,) -> None:
    """Insert or replace a setting, avoiding duplicate entries."""

    bucket[:] = [setting for setting in bucket if setting["name"] != name]

    bucket.append({
        "name": name,
        "value": value,
        "status": "success",
    })


# Main parser
def parse_app_migration_log(file_path: str | Path,) -> dict[str, Any]:
    """
    Parse an appmigration.log file.

    Args:
        file_path:
            Path to the appmigration.log file.

    Returns:
        A JSON-serializable dictionary containing migration details,
        PREFDS settings, parental profiles, cookie-processing statuses,
        retry counters, and final migration status.

    Raises:
        FileNotFoundError:
            The specified file does not exist.
        IsADirectoryError:
            The supplied path points to a directory.
        OSError:
            The file cannot be opened or read.
    """
    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"Migration log file not found: {path}")

    if not path.is_file():
        raise IsADirectoryError(f"Expected a log file, received a directory: {path}")

    # Output structure
    result: dict[str, Any] = {
        "source_file": path.name,
        "mac": None,
        "log_tar_filename": None,

        "migration": {
            "started": False,
            "start_time": None,
            "max_retry_count": None,
            "boot_mode": None,
            "rolling_back_check_seen": False,
            "sat_token_retrieval": "not_seen",
            "device_id_retrieval": "not_seen",
            "account_id_retrieval": "not_seen",
            "schema_version": None,
            "completed": False,
            "completion_time": None,
        },

        "prefds": {
            "fetch_status": "not_seen",
            "successful_settings": [],
            "failed_reads": [],
            "retry_count": None,
        },

        "parentalds": {
            "initial_fetch": {
                "status": "not_seen",
                "http_code": None,
            },
            "retry_count": None,

            "partner_config": {
                "partner_id": None,
                "partner_id_status": "not_seen",
                "partner_id_fetch_status": "not_seen",
                "app_list_path": None,
                "partner_id_in_app_list": None,
            },

            "account_profiles": {
                "fetch_status": "not_seen",
                "apps_found": [],
                "apps_missing": [],
                "summary_seen": False,
                "summary_text": None,
                "retry_count": None,
            },

            "device_profiles": {
                "fetch_status": "not_seen",
                "apps_found": [],
                "apps_missing": [],
                "summary_seen": False,
                "summary_text": None,
                "retry_count": None,
            },

            "summary_seen": False,
            "summary_text": None,
        },

        "cookies": {
            "account_level": [],
            "device_level": [],
            "profile_processing": {
                "account_level": {
                    "status": "not_seen",
                    "log_line": None,
                },
                "device_level": {
                    "status": "not_seen",
                    "log_line": None,
                },
            },
        },

        "additional_settings": [],

        "retry_counts": {
            "prefds": None,
            "parentalds": None,
            "account_profiles": None,
            "device_profiles": None,
            "account_cookies": None,
            "device_cookies": None,
        },

        "component_readiness": "not_seen",
        "warnings": [],

        "parse_summary": {
            "total_lines": 0,
            "recognized_timestamped_lines": 0,
        },
    }

    # Internal parser state. These maps are not returned directly.
    failed_settings: dict[str, dict[str, Any]] = {}

    cookie_records: dict[
        tuple[str, str],
        dict[str, Any],
    ] = {}

    current_profile_section: str | None = None
    last_cookie_key: tuple[str, str] | None = None

    migration = result["migration"]

    # Read and parse the log file

    with path.open("r", encoding="utf-8", errors="replace",) as log_file:

        for raw_line in log_file:

            result["parse_summary"]["total_lines"] += 1
            rawline = raw_line.rstrip("\r\n")
            line = raw_line.rstrip("\r\n")

            if line.lstrip().startswith("writing cookies into sqlite database"):
                continue

            prefix_match = LOG_PREFIX_RE.match(line)

            if not prefix_match:
                continue

            result["parse_summary"]["recognized_timestamped_lines"] += 1

            timestamp = prefix_match.group("timestamp")
            message = prefix_match.group("message").strip()

            # Migration overview
            if "Starting Migration..." in message:
                migration["started"] = True
                migration["start_time"] = timestamp

            match = re.search(r"maxRetryCount set to\s+(\d+)",message,)
            if match:
                migration["max_retry_count"] = int(match.group(1))

            match = re.search(r"Device in\s+([A-Z_]+)",message,)
            if match:
                migration["boot_mode"] = match.group(1)

            if "Checking for Rolling back" in message:
                migration["rolling_back_check_seen"] = True

            # Record retrieval statuses only. Never extract the actual IDs
            # or token values from the log lines.
            retrieval_markers = [
                (
                    "SUCCESS:Retrieved SAT token",
                    "sat_token_retrieval",
                ),
                (
                    "SUCCESS:Retrieved device ID",
                    "device_id_retrieval",
                ),
                (
                    "SUCCESS:Retrieved account ID",
                    "account_id_retrieval",
                ),
            ]

            for marker, field in retrieval_markers:
                if marker in message:
                    migration[field] = "success"

            if message.startswith("ERROR:"):

                if "SAT token" in message:
                    migration["sat_token_retrieval"] = "failed"

                if "device ID" in message:
                    migration["device_id_retrieval"] = "failed"

                if "account ID" in message:
                    migration["account_id_retrieval"] = "failed"

            match = re.search(r"SUCCESS:Schema version set to\s+(\S+)",message,)
            if match:
                migration["schema_version"] = match.group(1)


            # PREFDS fetch status
            if "SUCCESS:prefDS settings fetched" in message:
                result["prefds"]["fetch_status"] = "success"

            # ParentalDS initial fetch
            if "SUCCESS:parentalDS settings not found" in message:

                match = re.search(r"http_code:\s*(\d+)",message,)
                http_code = (int(match.group(1))if match else None)
                result["parentalds"]["initial_fetch"] = {
                    "status": "not_found",
                    "http_code": http_code,
                }
                result["warnings"].append({
                    "code": "PARENTALDS_INITIAL_FETCH_NOT_FOUND",
                    "message": (
                        "Initial parentalDS settings were not found; "
                        "account-level and device-level profile results "
                        "are reported independently."
                    ),
                    "http_code": http_code,
                })

            elif "SUCCESS:parentalDS settings fetched" in message:

                result["parentalds"]["initial_fetch"] = {
                    "status": "success",
                    "http_code": None,
                }

            # Partner config section
            # Partner ID
            if "SUCCESS:Partner ID is" in message:
                match = re.search(r"SUCCESS:Partner ID is\s+(.+)", message)
                if match:
                    result["parentalds"]["partner_config"]["partner_id"] = match.group(1).strip()
                    result["parentalds"]["partner_config"]["partner_id_status"] = "success"

            elif "SUCCESS:Partner ID fetched successfully" in message:
                result["parentalds"]["partner_config"]["partner_id_fetch_status"] = "success"

            # App migration list path
            elif "Reading app list from" in message:
                match = re.search(r"Reading app list from\s+(.+)", message)
                if match:
                    result["parentalds"]["partner_config"]["app_list_path"] = match.group(1).strip()

            # Partner ID exists in app list
            elif "partner_id" in message and "exists in" in message:
                result["parentalds"]["partner_config"]["partner_id_in_app_list"] = True

            # Account-level and device-level profile sections
            if "SUCCESS:Account level profiles fetched" in message:

                current_profile_section = "account_profiles"
                result["parentalds"][current_profile_section]["fetch_status"] = "success"

            elif "SUCCESS:Device level profiles fetched" in message:

                current_profile_section = "device_profiles"
                result["parentalds"][current_profile_section]["fetch_status"] = "success"

            # Account-level profile summary marker
            if "SUCCESS: apps found in account level profiles" in message:
                profile = result["parentalds"]["account_profiles"]
                profile["summary_seen"] = True
                profile["summary_text"] = message

            # Device-level profile summary marker
            if "SUCCESS: apps found in device level profiles" in message:
                profile = result["parentalds"]["device_profiles"]
                profile["summary_seen"] = True
                profile["summary_text"] = message

            # Actual profile-count summary from the log
            match = re.search(r"Number of profiles matched:\s*(\d+)", message)

            if match:
                result["parentalds"]["summary_seen"] = True
                result["parentalds"]["summary_text"] = message

            match = PROFILE_APP_FOUND_RE.search(message)
            if match and current_profile_section:

                app = match.group("app").strip()
                found_apps = result["parentalds"][current_profile_section]["apps_found"]

                if app not in found_apps:
                    found_apps.append(app)

            match = PROFILE_APP_MISSING_RE.search(message)

            if match and current_profile_section:
                app = match.group("app").strip()
                missing_apps = result["parentalds"][current_profile_section]["apps_missing"]

                if app not in missing_apps:
                    missing_apps.append(app)

            # PREFDS setting writes
            match = SETTING_WRITE_RE.search(message) or SETTING_SET_RE.search(message)

            if match:
                name = match.group("name").strip()
                value = match.group("value").strip()

                if name in ADDITIONAL_SETTING_NAMES:
                    add_setting(result["additional_settings"], name,value,)

                else:
                    add_setting(result["prefds"]["successful_settings"], name, value,)

            # Some successful setting messages do not include a value.
            match = SETTING_NO_VALUE_RE.search(message)

            if match:
                name = match.group("name").strip()
                if name in ADDITIONAL_SETTING_NAMES:
                    add_setting(result["additional_settings"], name, None,)

                else:
                    add_setting(result["prefds"]["successful_settings"], name, None,)

            # PREFDS failed reads and skipped deletes
            match = SETTING_READ_ERROR_RE.search(message)

            if match:
                name = match.group("name").strip()
                failed_settings[name] = {
                    "name": name,
                    "reason": match.group("reason").strip(),
                    "delete_skipped": False,
                    "status": "failed_read",
                }

            match = SETTING_DELETE_SKIPPED_RE.search(message)

            if match:
                name = match.group("name").strip()
                if name in failed_settings:
                    failed_settings[name]["delete_skipped"] = True

            # Individual retry counters

            individual_retry_patterns = [
                (
                    r"prefDSretryCount\s*:\s*(\d+)",
                    "prefds",
                ),
                (
                    r"parentalDSretryCount\s*:\s*(\d+)",
                    "parentalds",
                ),
                (
                    r"accountProfilesretryCount\s*:\s*(\d+)",
                    "account_profiles",
                ),
                (
                    r"deviceProfilesretryCount\s*:\s*(\d+)",
                    "device_profiles",
                ),
            ]

            for pattern, counter_name in individual_retry_patterns:

                match = re.search(pattern, message)
                if not match:
                    continue

                count = int(match.group(1))
                result["retry_counts"][counter_name] = count
                if counter_name in ("prefds", "parentalds"):
                    result[counter_name]["retry_count"] = count

                else:
                    result["parentalds"][counter_name]["retry_count"] = count
            # Consolidated final retry counters

            match = RETRY_COUNTS_RE.search(message)

            if match:
                counter_names = [
                    "prefds",
                    "parentalds",
                    "account_profiles",
                    "device_profiles",
                    "account_cookies",
                    "device_cookies",
                ]
                counts = [int(value) for value in match.groups() ]

                for name, count in zip(counter_names, counts):
                    result["retry_counts"][name] = count

                result["prefds"]["retry_count"] = counts[0]
                result["parentalds"]["retry_count"] = counts[1]
                result["parentalds"]["account_profiles"]["retry_count"] = counts[2]
                result["parentalds"]["device_profiles"]["retry_count"] = counts[3]

            # Cookie processing
            match = COOKIE_PROCESSING_RE.search(message)

            if match:
                level = match.group("level").lower()
                app = match.group("app").strip()
                last_cookie_key = (level, app)
                get_cookie_record(cookie_records,level,app,)
                continue

            match = COOKIE_STAGE_RE.search(message)

            if match:
                level = match.group("level").lower()
                detail = match.group("detail").strip().lower()

                # These messages apply to the entire profile, not an individual app.
                if detail in ("processed successfully", "processing failed"):
                    profile_key = f"{level}_level"
                    profile_record = result["cookies"]["profile_processing"][profile_key]
                    profile_record["status"] = "success" if detail == "processed successfully" else "failed"
                    profile_record["log_line"] = rawline
                    continue

                explicit_app = (match.group("app") or "").strip()

                # Prefer the app established by the preceding Processing line.
                # This prevents suffixes such as ", skipping the write" and
                # "into sqlite database" from becoming separate app names.
                if last_cookie_key and last_cookie_key[0] == level:
                    app = last_cookie_key[1]
                else:
                    app = explicit_app

                    # Fallback cleanup for messages containing an app suffix.
                    app = re.sub(r",?\s*skipping the write$", "", app, flags=re.I)
                    app = re.sub(r"\s+into sqlite database$", "", app, flags=re.I)

                if app:
                    record = get_cookie_record(cookie_records, level, app)
                    stages = record["stages"]

                    # Check the full message because "CookieJar" may not be
                    # included in the extracted detail field.
                    if "not found" in detail and "cookiejar" in message.lower():
                        record["status"] = "failed"
                        record["error"] = "cookiejar_not_found"

                    elif "processing failed" in detail:
                        record["status"] = "failed"
                        record["error"] = "processing_failed"

                    elif "cookies field found" in detail:
                        stages["cookies_field_found"] = True

                    elif "base64 decoding done" in detail:
                        stages["base64_decoded"] = True

                    elif "decryption done" in detail:
                        stages["decrypted"] = True

                    elif "cookies trimmed successfully" in detail:
                        stages["trimmed"] = True

                    elif "decompression done" in detail:
                        stages["decompressed"] = True

                    elif "wrote cookies" in detail and "sqlite database" in detail:
                        stages["written_to_database"] = True
                        if record["status"] != "failed":
                            record["status"] = "success"

                    elif "fetched" in detail:
                        stages["fetched"] = True

                continue


            # Component readiness and migration completion

            if "SUCCESS:Component readiness set successfully" in message:
                result["component_readiness"] = "success"

            elif (message.startswith("ERROR:") and "Component readiness" in message):
                result["component_readiness"] = "failed"

            if "App Migration complete" in message:
                migration["completed"] = True
                migration["completion_time"] = timestamp

    # Finalize and organize output

    result["prefds"]["failed_reads"] = sorted(
        failed_settings.values(),
        key=lambda item: item["name"].casefold(),
    )

    for (level, _app), record in cookie_records.items():
        if record["status"] == "in_progress":
            record["status"] = "incomplete"

        output_key = ("account_level" if level == "account" else "device_level")
        result["cookies"][output_key].append(record)

    for profile_key in ("account_profiles", "device_profiles",):
        for list_key in ("apps_found","apps_missing",):
            result["parentalds"][profile_key][list_key].sort(key=str.casefold)

    result["prefds"]["successful_settings"].sort(key=lambda item: item["name"].casefold())
    result["additional_settings"].sort(key=lambda item: item["name"].casefold())

    # for cookie_list in result["cookies"].values():

    #     cookie_list.sort(key=lambda item: item["app"].casefold())

    # Warnings

    if result["parse_summary"]["recognized_timestamped_lines"] == 0:
        result["warnings"].append({
            "code": "NO_RECOGNIZED_LOG_LINES",
            "message": (
                "No timestamped appmigration log lines were recognized. "
                "Check the input file format."
            ),
        })

    if migration["started"] and not migration["completed"]:
        result["warnings"].append({
            "code": "MIGRATION_NOT_MARKED_COMPLETE",
            "message": (
                "The log contains a migration start but no completion marker."
            ),
        })

    # Summary counts for the UI

    account_cookies = result["cookies"]["account_level"]
    device_cookies = result["cookies"]["device_level"]

    result["summary"] = {
        "prefds_settings_succeeded": len(
            result["prefds"]["successful_settings"]
        ),

        "prefds_settings_failed_read": len(
            result["prefds"]["failed_reads"]
        ),

        "account_profile_apps_found": len(
            result["parentalds"]["account_profiles"]["apps_found"]
        ),

        "account_profile_apps_missing": len(
            result["parentalds"]["account_profiles"]["apps_missing"]
        ),

        "device_profile_apps_found": len(
            result["parentalds"]["device_profiles"]["apps_found"]
        ),

        "device_profile_apps_missing": len(
            result["parentalds"]["device_profiles"]["apps_missing"]
        ),

        "account_cookie_apps": len(account_cookies),
        "device_cookie_apps": len(device_cookies),

        "account_cookie_successes": sum(
            item["status"] == "success"
            for item in account_cookies
        ),

        "account_cookie_failures": sum(
            item["status"] == "failed"
            for item in account_cookies
        ),

        "device_cookie_successes": sum(
            item["status"] == "success"
            for item in device_cookies
        ),

        "device_cookie_failures": sum(
            item["status"] == "failed"
            for item in device_cookies
        ),
    }

    return result


def parse_app_migration_log_json(file_path: str | Path, *, indent: int = 2,) -> str:
    """
    Convenience wrapper returning the parser output as a JSON string.
    """

    return json.dumps(
        parse_app_migration_log(file_path),
        indent=indent,
        ensure_ascii=False,
    )