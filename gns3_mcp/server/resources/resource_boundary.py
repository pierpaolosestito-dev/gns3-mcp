"""Shared input and output limits for MCP resource responses."""

import json
from typing import Any

RESOURCE_URI_MAX_BYTES = 2_048
RESOURCE_ARGUMENT_MAX_CHARS = 128
RESOURCE_ARGUMENT_MAX_BYTES = 512
RESOURCE_OUTPUT_MAX_BYTES = 4 * 1024 * 1024


def utf8_size(value: Any, max_bytes: int | None = None) -> int | None:
    """Return a strict UTF-8 byte length, stopping once an optional limit is crossed."""
    if not isinstance(value, str):
        return None
    size = 0
    for character in value:
        codepoint = ord(character)
        if 0xD800 <= codepoint <= 0xDFFF:
            return None
        if codepoint <= 0x7F:
            size += 1
        elif codepoint <= 0x7FF:
            size += 2
        elif codepoint <= 0xFFFF:
            size += 3
        else:
            size += 4
        if max_bytes is not None and size > max_bytes:
            return size
    return size


def is_valid_resource_uri(value: Any) -> bool:
    if not isinstance(value, str) or not value:
        return False
    size = utf8_size(value, RESOURCE_URI_MAX_BYTES)
    return (
        size is not None
        and size <= RESOURCE_URI_MAX_BYTES
        and not any(ord(character) < 0x20 or ord(character) == 0x7F for character in value)
    )


def is_bounded_resource_argument(value: Any) -> bool:
    if not isinstance(value, str) or not value or len(value) > RESOURCE_ARGUMENT_MAX_CHARS:
        return False
    size = utf8_size(value, RESOURCE_ARGUMENT_MAX_BYTES)
    return (
        size is not None
        and size <= RESOURCE_ARGUMENT_MAX_BYTES
        and not any(ord(character) < 0x20 or ord(character) == 0x7F for character in value)
    )


def resource_error_output(error_code: str, mime_type: str | None = None) -> str:
    """Create a small stable error payload that matches the resource MIME type."""
    if not error_code or not error_code.isascii() or not all(
        character.isalnum() or character == "_" for character in error_code
    ):
        error_code = "resource_error"
    if mime_type == "image/svg+xml":
        return (
            '<svg xmlns="http://www.w3.org/2000/svg" role="img" width="640" height="96" '
            'viewBox="0 0 640 96"><title>GNS3 resource unavailable</title>'
            f"<desc>{error_code}</desc><rect width=\"640\" height=\"96\" fill=\"#f3f4f6\"/>"
            '<text x="16" y="52" fill="#374151" font-family="sans-serif" font-size="18">'
            "GNS3 resource unavailable</text></svg>"
        )
    return json.dumps(
        {"status": "error", "error": error_code},
        ensure_ascii=True,
        separators=(",", ":"),
    )


def bound_resource_output(value: Any, mime_type: str | None = None) -> str:
    """Return a complete resource string or a typed error; never truncate bytes."""
    size = utf8_size(value, RESOURCE_OUTPUT_MAX_BYTES)
    if size is None:
        return resource_error_output("invalid_resource_output", mime_type)
    if size > RESOURCE_OUTPUT_MAX_BYTES:
        return resource_error_output("resource_output_exceeds_limit", mime_type)
    return value
