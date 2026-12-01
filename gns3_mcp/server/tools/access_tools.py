"""Bounded read-only views of the authenticated GNS3 identity and privilege catalog."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import re
import secrets
import time
from collections import OrderedDict
from datetime import datetime
from threading import Lock
from typing import TYPE_CHECKING, Any
from uuid import UUID

from exceptions import GNS3ApiKeyCreateResponseError
from mutation_policy import MutationPolicyError, ensure_mutations_allowed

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
_API_KEY_BEARER_PATTERN = re.compile(
    r"^gns3_([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})_([0-9a-f]{64})$"
)
_SHA256_PATTERN = re.compile(r"^[0-9a-fA-F]{64}$")
_API_KEY_CREATE_IDENTITY_BYTES = 64 * 1024
_API_KEY_CREATE_IDENTITY_TIMEOUT_SECONDS = 10.0
_API_KEY_CREATE_TIMEOUT_SECONDS = 20.0
_API_KEY_CREATE_PREVIEW_TTL_SECONDS = 300
_MAX_API_KEY_CREATE_PREVIEWS = 128
_DEADLINE_SECONDS = 30.0
_OUTPUT_BYTES = 1024 * 1024
_CONTROL_CHARACTERS = re.compile(r"[\x00-\x1f\x7f]")
_API_KEY_CREATE_PREVIEWS: OrderedDict[
    str, tuple[float, str, str]
] = OrderedDict()
_API_KEY_CREATE_PREVIEW_LOCK = Lock()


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


def _safe_api_key_name(value: Any) -> str | None:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > _API_KEY_NAME_LIMIT
        or value != value.strip()
        or _CONTROL_CHARACTERS.search(value)
        or _API_KEY_SECRET_PATTERN.search(value)
    ):
        return None
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        return None
    return value


def _api_key_create_plan(name: str, owner_id: str, preview_nonce: str) -> dict[str, Any]:
    plan: dict[str, Any] = {
        "action": "create",
        "scope": "authenticated_user_owned_api_key",
        "owner_user_id": owner_id,
        "name": name,
        "preview_nonce": preview_nonce,
        "preview_ttl_seconds": _API_KEY_CREATE_PREVIEW_TTL_SECONDS,
        "effects": ["Create one API key inheriting this user's GNS3 privileges."],
        "secret_delivery": "Full bearer returned once in the confirmed result only.",
    }
    canonical = json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    plan["plan_sha256"] = hashlib.sha256(canonical.encode("utf-8", errors="strict")).hexdigest()
    return plan


def _purge_api_key_create_previews(now: float) -> None:
    expired = [
        fingerprint
        for fingerprint, (expires_at, _owner, _name) in _API_KEY_CREATE_PREVIEWS.items()
        if expires_at <= now
    ]
    for fingerprint in expired:
        _API_KEY_CREATE_PREVIEWS.pop(fingerprint, None)


def _store_api_key_create_preview(plan: dict[str, Any]) -> None:
    fingerprint = plan["plan_sha256"]
    with _API_KEY_CREATE_PREVIEW_LOCK:
        _purge_api_key_create_previews(time.monotonic())
        _API_KEY_CREATE_PREVIEWS[fingerprint] = (
            time.monotonic() + _API_KEY_CREATE_PREVIEW_TTL_SECONDS,
            plan["owner_user_id"],
            plan["name"],
        )
        _API_KEY_CREATE_PREVIEWS.move_to_end(fingerprint)
        while len(_API_KEY_CREATE_PREVIEWS) > _MAX_API_KEY_CREATE_PREVIEWS:
            _API_KEY_CREATE_PREVIEWS.popitem(last=False)


def _get_api_key_create_preview(fingerprint: str) -> dict[str, Any] | None:
    with _API_KEY_CREATE_PREVIEW_LOCK:
        _purge_api_key_create_previews(time.monotonic())
        record = _API_KEY_CREATE_PREVIEWS.get(fingerprint)
        if record is None:
            return None
        return {"plan_sha256": fingerprint, "owner_user_id": record[1], "name": record[2]}


def _consume_api_key_create_preview(fingerprint: str) -> dict[str, Any] | None:
    with _API_KEY_CREATE_PREVIEW_LOCK:
        _purge_api_key_create_previews(time.monotonic())
        record = _API_KEY_CREATE_PREVIEWS.pop(fingerprint, None)
        if record is None:
            return None
        return {"plan_sha256": fingerprint, "owner_user_id": record[1], "name": record[2]}


async def _read_active_api_key_owner(
    gns3: "IGns3Client", deadline: float
) -> tuple[str | None, str | None]:
    try:
        raw = await asyncio.wait_for(
            gns3.get_current_user(max_response_bytes=_API_KEY_CREATE_IDENTITY_BYTES),
            timeout=min(_API_KEY_CREATE_IDENTITY_TIMEOUT_SECONDS, _within_deadline(deadline)),
        )
    except asyncio.CancelledError:
        raise
    except asyncio.TimeoutError:
        return None, "deadline_exceeded"
    except Exception:
        return None, "controller_unavailable"
    if not isinstance(raw, dict) or type(raw.get("is_active")) is not bool:
        return None, "invalid_upstream_response"
    if raw.get("is_active") is not True:
        return None, "inactive_user"
    try:
        owner_id = _canonical_uuid(raw.get("user_id"))
    except (TypeError, ValueError, OverflowError):
        return None, "invalid_upstream_response"
    return owner_id, None


def _validated_api_key_create_response(
    raw: Any, *, requested_name: str
) -> dict[str, Any] | None:
    if not isinstance(raw, dict) or not {
        "api_key_id",
        "api_key",
        "name",
        "key_prefix",
        "created_at",
    }.issubset(raw):
        return None
    try:
        key_id = _canonical_uuid(raw.get("api_key_id"))
        name = _bounded_text(raw.get("name"), limit=_API_KEY_NAME_LIMIT)
        bearer = raw.get("api_key")
        prefix = raw.get("key_prefix")
        created_at = _bounded_timestamp(raw.get("created_at"), optional=True)
    except (TypeError, ValueError, OverflowError):
        return None
    match = _API_KEY_BEARER_PATTERN.fullmatch(bearer) if isinstance(bearer, str) else None
    if (
        name != requested_name
        or match is None
        or match.group(1) != key_id
        or not isinstance(prefix, str)
        or _API_KEY_PREFIX_PATTERN.fullmatch(prefix) is None
        or prefix != bearer[:_API_KEY_PREFIX_LENGTH]
    ):
        return None
    return {
        "api_key_id": key_id,
        "name": name,
        "key_prefix": prefix,
        "created_at": created_at,
        "api_key": bearer,
    }


async def access_api_key_create_impl(
    gns3: "IGns3Client",
    *,
    name: Any,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview and confirm one owner-scoped API key creation, returning its bearer once."""
    safe_name = _safe_api_key_name(name)
    if safe_name is None:
        return _failure("invalid_name")
    if type(confirm) is not bool:
        return _failure("invalid_confirmation")
    if not confirm and expected_plan_sha256 is not None:
        return _failure("invalid_confirmation")
    if confirm and (
        not isinstance(expected_plan_sha256, str)
        or _SHA256_PATTERN.fullmatch(expected_plan_sha256) is None
    ):
        return _failure("invalid_confirmation")

    deadline = asyncio.get_running_loop().time() + _DEADLINE_SECONDS
    owner_id, owner_error = await _read_active_api_key_owner(gns3, deadline)
    if owner_error is not None or owner_id is None:
        return _failure(owner_error or "invalid_upstream_response")
    if not confirm:
        preview_nonce = secrets.token_hex(16)
        plan = _api_key_create_plan(safe_name, owner_id, preview_nonce)
        _store_api_key_create_preview(plan)
        return _serialize({"status": "preview", "plan": plan})

    assert expected_plan_sha256 is not None
    plan = _get_api_key_create_preview(expected_plan_sha256.casefold())
    if plan is None:
        return _failure("preview_missing_or_expired")
    if plan.get("name") != safe_name:
        return _failure("plan_changed")
    if not hmac.compare_digest(expected_plan_sha256.casefold(), plan["plan_sha256"]):
        return _failure("invalid_confirmation")
    if not hmac.compare_digest(owner_id, plan["owner_user_id"]):
        return _failure("plan_changed")
    try:
        ensure_mutations_allowed("GNS3 API key creation")
    except MutationPolicyError:
        return _failure("mutation_blocked")
    except Exception:
        return _failure("policy_unavailable")

    latest_owner_id, owner_error = await _read_active_api_key_owner(gns3, deadline)
    if owner_error is not None or latest_owner_id is None:
        return _failure(owner_error or "invalid_upstream_response")
    if not hmac.compare_digest(latest_owner_id, plan["owner_user_id"]):
        return _failure("plan_changed")

    consumed_plan = _consume_api_key_create_preview(expected_plan_sha256.casefold())
    if consumed_plan is None:
        return _failure("preview_missing_or_expired")
    plan = consumed_plan

    try:
        raw = await asyncio.wait_for(
            gns3.create_api_key(safe_name),
            timeout=min(_API_KEY_CREATE_TIMEOUT_SECONDS, _within_deadline(deadline)),
        )
    except asyncio.CancelledError:
        raise
    except MutationPolicyError:
        return _failure("mutation_blocked")
    except asyncio.TimeoutError:
        return _api_key_create_uncertain(plan["plan_sha256"], "timeout")
    except GNS3ApiKeyCreateResponseError as exc:
        category = exc.failure_category
        allowed_categories = {
            "response_too_large",
            "response_parse_error",
            "request_error",
            "timeout",
            "unexpected_status",
        }
        if category not in allowed_categories:
            category = "request_error"
        return _api_key_create_uncertain(plan["plan_sha256"], category)
    except Exception:
        return _api_key_create_uncertain(plan["plan_sha256"], "request_error")

    created = _validated_api_key_create_response(raw, requested_name=safe_name)
    if created is None:
        return _api_key_create_uncertain(plan["plan_sha256"], "invalid_upstream_response")
    return _serialize(
        {
            "status": "created",
            "plan_sha256": plan["plan_sha256"],
            **created,
        }
    )


def _api_key_create_uncertain(plan_sha256: str, category: str) -> str:
    return _serialize(
        {
            "status": "uncertain",
            "failure_category": category,
            "plan_sha256": plan_sha256,
            "automatic_retry": False,
            "recovery": (
                "Do not repeat create. List this user's API key metadata and identify any newly created key "
                "before deciding whether to revoke or delete it."
            ),
        }
    )


async def access_api_key_impl(
    gns3: "IGns3Client",
    *,
    action: str,
    name: Any = None,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Dispatch the list and confirmed-create actions for current-user API keys."""
    if action == "list":
        if name is not None or confirm is not False or expected_plan_sha256 is not None:
            return _failure("invalid_arguments")
        return await access_api_key_list_impl(gns3)
    if action == "create":
        return await access_api_key_create_impl(
            gns3,
            name=name,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
        )
    return _failure("invalid_action")
