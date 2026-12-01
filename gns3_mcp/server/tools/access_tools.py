"""Bounded read-only views of the authenticated GNS3 identity and privilege catalog."""

from __future__ import annotations

import asyncio
import json
import re
from datetime import datetime
from typing import TYPE_CHECKING, Any
from uuid import UUID

if TYPE_CHECKING:
    from interfaces import IGns3Client


_IDENTITY_RESPONSE_BYTES = 64 * 1024
_PRIVILEGE_RESPONSE_BYTES = 1024 * 1024
_API_KEY_RESPONSE_BYTES = 1024 * 1024
_PRIVILEGE_LIMIT = 2048
_API_KEY_LIMIT = 2048
_TEXT_LIMIT = 2048
_API_KEY_NAME_LIMIT = 128
_API_KEY_PREFIX_LENGTH = 8
_API_KEY_PREFIX_PATTERN = re.compile(r"^gns3_[0-9a-f]{3}$")
_API_KEY_SECRET_PATTERN = re.compile(r"(?i)(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])")
_DEADLINE_SECONDS = 30.0
_OUTPUT_BYTES = 1024 * 1024
_CONTROL_CHARACTERS = re.compile(r"[\x00-\x1f\x7f]")


def _failure(category: str) -> str:
    return json.dumps(
        {"status": "error", "failure_category": category},
        separators=(",", ":"),
    )


def _within_deadline(deadline: float) -> float:
    remaining = deadline - asyncio.get_running_loop().time()
    if remaining <= 0:
        raise asyncio.TimeoutError
    return remaining


def _bounded_text(value: Any, *, limit: int, optional: bool = False) -> str | None:
    if value is None and optional:
        return None
    if (
        not isinstance(value, str)
        or (not value and not optional)
        or len(value) > limit
        or _CONTROL_CHARACTERS.search(value)
    ):
        raise ValueError("invalid bounded text")
    return value


def _canonical_uuid(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError("invalid UUID")
    parsed = UUID(value)
    canonical = str(parsed)
    if value.lower() != canonical:
        raise ValueError("non-canonical UUID")
    return canonical


def _serialize(payload: dict[str, Any]) -> str:
    result = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
    if len(result.encode("utf-8")) > _OUTPUT_BYTES:
        return _failure("output_limit_exceeded")
    return result


def _read_error_category(error: Exception) -> str:
    if type(error).__name__ == "GNS3ResponseTooLargeError":
        return "response_too_large"
    return "controller_unavailable"


async def access_whoami_impl(gns3: "IGns3Client") -> str:
    """Return only the authenticated user's stable identity and admin flag."""
    deadline = asyncio.get_running_loop().time() + _DEADLINE_SECONDS
    try:
        raw = await asyncio.wait_for(
            gns3.get_current_user(max_response_bytes=_IDENTITY_RESPONSE_BYTES),
            timeout=min(10.0, _within_deadline(deadline)),
        )
    except asyncio.CancelledError:
        raise
    except asyncio.TimeoutError:
        return _failure("deadline_exceeded")
    except Exception as exc:
        return _failure(_read_error_category(exc))

    if not isinstance(raw, dict):
        return _failure("invalid_upstream_response")
    try:
        username = _bounded_text(raw.get("username"), limit=128)
        if username is None:
            raise ValueError("missing username")
        identity = {
            "user_id": _canonical_uuid(raw.get("user_id")),
            "username": username,
            "is_active": raw.get("is_active"),
            "is_superadmin": raw.get("is_superadmin"),
        }
        if type(identity["is_active"]) is not bool or type(identity["is_superadmin"]) is not bool:
            raise ValueError("invalid identity flags")
        if asyncio.get_running_loop().time() > deadline:
            return _failure("deadline_exceeded")
    except (TypeError, ValueError, OverflowError):
        return _failure("invalid_upstream_response")
    return _serialize({"status": "complete", "identity": identity})


async def access_privilege_catalog_impl(gns3: "IGns3Client") -> str:
    """Return the bounded controller privilege definitions, not user grants."""
    deadline = asyncio.get_running_loop().time() + _DEADLINE_SECONDS
    try:
        raw = await asyncio.wait_for(
            gns3.get_privileges(max_response_bytes=_PRIVILEGE_RESPONSE_BYTES),
            timeout=min(20.0, _within_deadline(deadline)),
        )
    except asyncio.CancelledError:
        raise
    except asyncio.TimeoutError:
        return _failure("deadline_exceeded")
    except Exception as exc:
        return _failure(_read_error_category(exc))

    if not isinstance(raw, list) or len(raw) > _PRIVILEGE_LIMIT:
        return _failure("invalid_upstream_response")
    try:
        privileges: list[dict[str, str | None]] = []
        seen_ids: set[str] = set()
        seen_names: set[str] = set()
        for item in raw:
            if not isinstance(item, dict):
                raise ValueError("invalid privilege record")
            privilege_id = _canonical_uuid(item.get("privilege_id"))
            name = _bounded_text(item.get("name"), limit=128)
            if name is None:
                raise ValueError("missing privilege name")
            description = _bounded_text(
                item.get("description"), limit=_TEXT_LIMIT, optional=True
            )
            if privilege_id in seen_ids or name in seen_names:
                raise ValueError("duplicate privilege record")
            seen_ids.add(privilege_id)
            seen_names.add(name)
            privileges.append(
                {
                    "privilege_id": privilege_id,
                    "name": name,
                    "description": description,
                }
            )
        privileges.sort(key=lambda item: (item["name"] or "", item["privilege_id"] or ""))
        if asyncio.get_running_loop().time() > deadline:
            return _failure("deadline_exceeded")
    except (TypeError, ValueError, OverflowError):
        return _failure("invalid_upstream_response")

    return _serialize(
        {
            "status": "complete",
            "scope": "controller_privilege_definitions_not_user_grants",
            "count": len(privileges),
            "privileges": privileges,
            "limits": {
                "response_bytes": _PRIVILEGE_RESPONSE_BYTES,
                "record_limit": _PRIVILEGE_LIMIT,
                "text_characters": _TEXT_LIMIT,
                "deadline_seconds": int(_DEADLINE_SECONDS),
                "output_bytes": _OUTPUT_BYTES,
            },
        }
    )


async def access_api_key_list_impl(gns3: "IGns3Client") -> str:
    """Return bounded, allowlisted metadata for API keys owned by the active user."""
    deadline = asyncio.get_running_loop().time() + _DEADLINE_SECONDS
    try:
        raw = await asyncio.wait_for(
            gns3.get_api_keys(max_response_bytes=_API_KEY_RESPONSE_BYTES),
            timeout=min(20.0, _within_deadline(deadline)),
        )
    except asyncio.CancelledError:
        raise
    except asyncio.TimeoutError:
        return _failure("deadline_exceeded")
    except Exception as exc:
        return _failure(_read_error_category(exc))

    if not isinstance(raw, list) or len(raw) > _API_KEY_LIMIT:
        return _failure("invalid_upstream_response")
    try:
        keys: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        for item in raw:
            if not isinstance(item, dict):
                raise ValueError("invalid API key record")
            key_id = _canonical_uuid(item.get("api_key_id"))
            name = _bounded_text(item.get("name"), limit=_API_KEY_NAME_LIMIT)
            if name is None:
                raise ValueError("missing API key name")
            name = _API_KEY_SECRET_PATTERN.sub("[redacted]", name)
            prefix = item.get("key_prefix")
            if (
                not isinstance(prefix, str)
                or _API_KEY_PREFIX_PATTERN.fullmatch(prefix) is None
            ):
                raise ValueError("invalid API key prefix")
            created_at = _bounded_timestamp(item.get("created_at"), optional=True)
            last_used_at = _bounded_timestamp(item.get("last_used_at"), optional=True)
            revoked = item.get("revoked")
            if type(revoked) is not bool or key_id in seen_ids:
                raise ValueError("invalid or duplicate API key record")
            seen_ids.add(key_id)
            keys.append(
                {
                    "api_key_id": key_id,
                    "name": name,
                    "key_prefix": prefix,
                    "created_at": created_at,
                    "last_used_at": last_used_at,
                    "revoked": revoked,
                }
            )
        keys.sort(key=lambda item: item["api_key_id"])
        if asyncio.get_running_loop().time() > deadline:
            return _failure("deadline_exceeded")
    except (TypeError, ValueError, OverflowError):
        return _failure("invalid_upstream_response")

    return _serialize(
        {
            "status": "complete",
            "scope": "authenticated_user_owned_api_key_metadata",
            "count": len(keys),
            "api_keys": keys,
            "limits": {
                "response_bytes": _API_KEY_RESPONSE_BYTES,
                "record_limit": _API_KEY_LIMIT,
                "name_characters": _API_KEY_NAME_LIMIT,
                "prefix_characters": _API_KEY_PREFIX_LENGTH,
                "deadline_seconds": int(_DEADLINE_SECONDS),
                "output_bytes": _OUTPUT_BYTES,
            },
        }
    )


def _bounded_timestamp(value: Any, *, optional: bool = False) -> str | None:
    if value is None and optional:
        return None
    if not isinstance(value, str) or not value or len(value) > 64 or _CONTROL_CHARACTERS.search(value):
        raise ValueError("invalid timestamp")
    datetime.fromisoformat(value.replace("Z", "+00:00"))
    return value
