"""Shared bounds and context-specific escaping for MCP prompt renderers."""

import json
import re
import unicodedata
from typing import Any


MAX_PROMPT_INPUT_CHARS = 256
MAX_PROMPT_INPUT_BYTES = 1024
MAX_PROMPT_OUTPUT_BYTES = 128 * 1024
_MARKDOWN_SPECIALS = frozenset("\\`*_{}[]<>()#+-.!|~")
_PATH_UNSAFE = re.compile(r"[^A-Za-z0-9_-]+")
_WINDOWS_RESERVED_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{number}" for number in range(1, 10)}
    | {f"LPT{number}" for number in range(1, 10)}
)


def validate_prompt_text(value: Any, field: str, *, optional: bool = False) -> str | None:
    """Validate one caller-controlled prompt string without echoing it in errors."""
    if value is None and optional:
        return None
    if not isinstance(value, str):
        raise ValueError(f"Prompt field '{field}' must be a string.")
    if len(value) > MAX_PROMPT_INPUT_CHARS:
        raise ValueError(
            f"Prompt field '{field}' exceeds {MAX_PROMPT_INPUT_CHARS} characters."
        )
    try:
        encoded = value.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        raise ValueError(f"Prompt field '{field}' contains invalid Unicode.") from None
    if len(encoded) > MAX_PROMPT_INPUT_BYTES:
        raise ValueError(
            f"Prompt field '{field}' exceeds {MAX_PROMPT_INPUT_BYTES} UTF-8 bytes."
        )
    if any(unicodedata.category(char) in {"Cc", "Cf", "Zl", "Zp"} for char in value):
        raise ValueError(
            f"Prompt field '{field}' contains control, formatting, or line-separator characters."
        )
    return value


def python_string_literal(value: str) -> str:
    """Return a JSON-quoted string, which is also a valid Python string literal."""
    return json.dumps(value, ensure_ascii=True)


def markdown_text(value: str) -> str:
    """Escape Markdown punctuation before placing caller text in prose or headings."""
    return "".join("\\" + char if char in _MARKDOWN_SPECIALS else char for char in value)


def safe_path_component(value: str, *, fallback: str = "lab") -> str:
    """Reduce a display name to a single portable filename component."""
    component = _PATH_UNSAFE.sub("_", value).strip("._-")
    component = component[:MAX_PROMPT_INPUT_CHARS].rstrip("._-")
    if component.upper() in _WINDOWS_RESERVED_NAMES:
        component = f"_{component}"
    return component or fallback


def bounded_prompt_output(value: str) -> str:
    """Reject prompt output that exceeds the shared UTF-8 response budget."""
    try:
        byte_count = len(value.encode("utf-8", errors="strict"))
    except UnicodeEncodeError:
        raise ValueError("Rendered prompt contains invalid Unicode.") from None
    if byte_count > MAX_PROMPT_OUTPUT_BYTES:
        raise ValueError("Rendered prompt exceeds the 128 KiB output limit.")
    return value
