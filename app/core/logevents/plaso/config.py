"""
Configuration mapping parsers to their expected log file patterns.
Supports:
- Simple filename match (e.g., "system.log")
- Rotated logs with numeric suffixes (.1, .2, etc.)
- Timestamped logs (MM-DD-YY-HH-MMAM/PM-basename.log)
"""

PARSER_CONFIG = {
    "wpeframework_log": {
        "base_name": "wpeframework.log",
        "supports_rotation": True,
        "supports_timestamp_prefix": True,
        "supports_minidump_prefix": True,
    },
    "skymessages_log": {
        "base_name": "sky-messages.log",
        "supports_rotation": True,
        "supports_timestamp_prefix": True,
        "supports_minidump_prefix": True,
    },
    "messages_log": {
        "base_name": "messages.txt",
        "supports_rotation": True,
        "supports_timestamp_prefix": True,
        "supports_minidump_prefix": True,
    },
    # ntp.log must be parsed first so that the NTP offset is available during
    # consolidation (Tier 1 of correct_ntp_timestamps).
    "ntp_log": {
        "base_name": "ntp.log",
        "supports_rotation": True,
        "supports_timestamp_prefix": True,
        "supports_minidump_prefix": True,
    },
}
PARSER_WPEFRAMEWORK_CONFIG = {
    "wpeframework_log": {
        "base_name": "wpeframework.log",
        "supports_rotation": True,
        "supports_timestamp_prefix": True,
        "supports_minidump_prefix": True,
    },
    "skymessages_log": {
        "base_name": "sky-messages.log",
        "supports_rotation": True,
        "supports_timestamp_prefix": True,
        "supports_minidump_prefix": True,
    },
    "messages_log": {
        "base_name": "messages.txt",
        "supports_rotation": True,
        "supports_timestamp_prefix": True,
        "supports_minidump_prefix": True,
    },
    "ntp_log": {
        "base_name": "ntp.log",
        "supports_rotation": True,
        "supports_timestamp_prefix": True,
        "supports_minidump_prefix": True,
    },
}
PARSER_WPEWEBKIT_CONFIG = {
    "skymessages_log": {
        "base_name": "sky-messages.log",
        "supports_rotation": True,
        "supports_timestamp_prefix": True,
        "supports_minidump_prefix": True,
    },
    "messages_log": {
        "base_name": "messages.txt",
        "supports_rotation": True,
        "supports_timestamp_prefix": True,
        "supports_minidump_prefix": True,
    },
    "ntp_log": {
        "base_name": "ntp.log",
        "supports_rotation": True,
        "supports_timestamp_prefix": True,
        "supports_minidump_prefix": True,
    },
}