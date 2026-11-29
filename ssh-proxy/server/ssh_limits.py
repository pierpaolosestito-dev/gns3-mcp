"""Hard limits shared by the authenticated SSH proxy request and output paths."""

from __future__ import annotations

import os
import re

MAX_SSH_REQUEST_BODY_BYTES = 1024 * 1024
MAX_SFTP_UPLOAD_BYTES = 4 * 1024 * 1024
MAX_ACTIVE_SFTP_UPLOADS = 2
SFTP_OPERATION_TIMEOUT_SECONDS = 45.0
MAX_NODE_NAME_CHARS = 128
MAX_DEVICE_TYPE_CHARS = 64
MAX_HOST_CHARS = 253
MAX_USERNAME_CHARS = 128
MAX_SECRET_UTF8_BYTES = 4096
MAX_COMMAND_UTF8_BYTES = 16 * 1024
MAX_CONFIG_COMMANDS = 128
MAX_CONFIG_LINE_UTF8_BYTES = 4096
MAX_CONFIG_TOTAL_UTF8_BYTES = 64 * 1024
MAX_EXPECT_PATTERN_CHARS = 256
MAX_SESSION_TIMEOUT_SECONDS = 24 * 60 * 60
MIN_SESSION_TIMEOUT_SECONDS = 60
MAX_READ_TIMEOUT_SECONDS = 900.0
MIN_READ_TIMEOUT_SECONDS = 0.1
MAX_WAIT_TIMEOUT_SECONDS = 120
MAX_LAST_READ_SECONDS = 10.0
MIN_LAST_READ_SECONDS = 0.1
MAX_BUFFER_PAGES = 100
MAX_CONTEXT_LINES = 100
MAX_HISTORY_LIMIT = 100
MAX_HISTORY_SEARCH_CHARS = 256
MAX_CLEANUP_TARGETS = 128
MAX_JOB_OUTPUT_BYTES = 256 * 1024
MAX_BUFFER_RESPONSE_BYTES = 256 * 1024
MAX_RETENTION_SETTING_BYTES = 64 * 1024 * 1024
MIN_RETENTION_SETTING_BYTES = MAX_BUFFER_RESPONSE_BYTES
MAX_PROXY_SESSION_RETENTION_BYTES = 128 * 1024 * 1024
MAX_REGEX_INPUT_BYTES = 1024 * 1024
REGEX_TIME_BUDGET_SECONDS = 0.05


def _bounded_int_env(name: str, default: int, minimum: int, maximum: int) -> int:
    """Parse a resource limit without echoing an untrusted environment value."""
    raw_value = os.environ.get(name)
    if raw_value is None:
        return default
    if not re.fullmatch(r"[0-9]+", raw_value):
        raise RuntimeError(f"{name} must be an integer between {minimum} and {maximum}.")
    value = int(raw_value)
    if not minimum <= value <= maximum:
        raise RuntimeError(f"{name} must be an integer between {minimum} and {maximum}.")
    return value


# Retention settings are measured in UTF-8 bytes and validated once at startup.
MAX_BUFFER_SIZE = _bounded_int_env(
    "MAX_BUFFER_SIZE", 10 * 1024 * 1024, MIN_RETENTION_SETTING_BYTES, MAX_RETENTION_SETTING_BYTES
)
TRIM_BUFFER_SIZE = _bounded_int_env(
    "TRIM_BUFFER_SIZE", 5 * 1024 * 1024, MIN_RETENTION_SETTING_BYTES, MAX_RETENTION_SETTING_BYTES
)
if TRIM_BUFFER_SIZE > MAX_BUFFER_SIZE:
    raise RuntimeError("TRIM_BUFFER_SIZE must not exceed MAX_BUFFER_SIZE.")

MAX_SESSION_JOB_OUTPUT_BYTES = _bounded_int_env(
    "MAX_SESSION_JOB_OUTPUT_BYTES",
    16 * 1024 * 1024,
    MAX_JOB_OUTPUT_BYTES,
    MAX_RETENTION_SETTING_BYTES,
)
MAX_HISTORY_JOBS = _bounded_int_env("MAX_HISTORY_JOBS", 1000, 1, 1000)
MAX_SSH_SESSIONS = _bounded_int_env("MAX_SSH_SESSIONS", 4, 1, 16)
MAX_ACTIVE_SSH_JOBS = _bounded_int_env("MAX_ACTIVE_SSH_JOBS", 4, 1, 16)
SSH_SESSION_SWEEP_INTERVAL_SECONDS = _bounded_int_env(
    "SSH_SESSION_SWEEP_INTERVAL_SECONDS", 60, 5, 3600
)
SSH_SHUTDOWN_DRAIN_TIMEOUT_SECONDS = _bounded_int_env(
    "SSH_SHUTDOWN_DRAIN_TIMEOUT_SECONDS", 30, 1, 900
)

if MAX_SSH_SESSIONS * (MAX_BUFFER_SIZE + MAX_SESSION_JOB_OUTPUT_BYTES) > MAX_PROXY_SESSION_RETENTION_BYTES:
    raise RuntimeError(
        "MAX_SSH_SESSIONS and per-session retention limits exceed the proxy retention budget."
    )

OUTPUT_TRUNCATION_MARKER = "\n[SSH output truncated at 262144 UTF-8 bytes]\n"


def utf8_size(value: str) -> int:
    """Return the encoded size while safely replacing invalid surrogate code points."""
    return len(value.encode("utf-8", errors="replace"))


def truncate_utf8(value: str, max_bytes: int) -> tuple[str, bool]:
    """Return text no larger than max_bytes, with a visible truncation marker."""
    encoded = value.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return encoded.decode("utf-8"), False

    marker = OUTPUT_TRUNCATION_MARKER.encode("utf-8")
    if max_bytes <= len(marker):
        return marker[:max_bytes].decode("utf-8", errors="ignore"), True

    prefix = encoded[: max_bytes - len(marker)].decode("utf-8", errors="ignore")
    return prefix + OUTPUT_TRUNCATION_MARKER, True


def is_safe_netmiko_expect_pattern(pattern: str) -> bool:
    """Accept a conservative pattern subset for Netmiko's non-timeout ``re`` matcher.

    Netmiko 4.x repeatedly matches an accumulating channel buffer. Groups, alternation,
    backreferences, lookarounds, and multiple quantifiers are excluded to avoid the
    common exponential-backtracking forms. A single simple repetition remains useful
    for prompts such as ``[#>]\\s*$`` and ``.*?``.
    """
    if not isinstance(pattern, str) or not pattern or len(pattern) > MAX_EXPECT_PATTERN_CHARS:
        return False
    if any(char in pattern for char in ("\x00", "\r", "\n")):
        return False

    in_character_class = False
    escaped = False
    previous_atom = False
    previous_quantifier = False
    lazy_suffix = False
    quantifier_count = 0

    for char in pattern:
        if escaped:
            if in_character_class:
                if char.isalnum() and char not in "dDsSwW":
                    return False
            elif char.isdigit() or (char.isalpha() and char not in "dDsSwWbBAZ"):
                return False
            escaped = False
            previous_quantifier = False
            lazy_suffix = False
            previous_atom = not (not in_character_class and char in "bBAZ")
            continue

        if char == "\\":
            escaped = True
            previous_atom = False
            previous_quantifier = False
            lazy_suffix = False
            continue

        if in_character_class:
            if char == "]":
                in_character_class = False
                previous_atom = True
                previous_quantifier = False
            continue

        if char == "[":
            in_character_class = True
            previous_atom = False
            previous_quantifier = False
            lazy_suffix = False
        elif char in "()|{}":
            return False
        elif char in "^$":
            previous_atom = False
            previous_quantifier = False
            lazy_suffix = False
        elif char in "*+?":
            if char == "?" and previous_quantifier and not lazy_suffix:
                # Permit Python's non-greedy suffix on the single allowed repetition.
                lazy_suffix = True
                previous_quantifier = False
                continue
            if quantifier_count or not previous_atom:
                return False
            quantifier_count += 1
            previous_atom = False
            previous_quantifier = True
            lazy_suffix = False
        else:
            previous_atom = True
            previous_quantifier = False
            lazy_suffix = False

    if escaped or in_character_class:
        return False
    try:
        re.compile(pattern)
    except re.error:
        return False
    return True
