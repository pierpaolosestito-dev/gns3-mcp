"""Bounded GNS3 access views and confirmed user/API-key operations."""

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

from admin_profile import (
    AdminIdentityRequiredError,
    AdminProfileDisabledError,
    require_verified_superadmin,
)
from exceptions import GNS3AccessUserCreateResponseError, GNS3ApiKeyCreateResponseError
from mutation_policy import MutationPolicyError, ensure_mutations_allowed

if TYPE_CHECKING:
    from interfaces import IGns3Client


_IDENTITY_RESPONSE_BYTES = 64 * 1024
_PRIVILEGE_RESPONSE_BYTES = 1024 * 1024
_API_KEY_RESPONSE_BYTES = 1024 * 1024
_USER_RESPONSE_BYTES = 1024 * 1024
_PRIVILEGE_LIMIT = 2048
_API_KEY_LIMIT = 2048
_USER_LIMIT = 2048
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
_API_KEY_MUTATION_DEADLINE_SECONDS = 120.0
_USER_MUTATION_DEADLINE_SECONDS = 120.0
_USER_CREATE_PREVIEW_TTL_SECONDS = 300
_MAX_USER_CREATE_PREVIEWS = 128
_DEADLINE_SECONDS = 30.0
_OUTPUT_BYTES = 1024 * 1024
_CONTROL_CHARACTERS = re.compile(r"[\x00-\x1f\x7f]")
_USER_CREATE_USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_-]{3,128}$")
_USER_CREATE_EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+$")
_USER_CREATE_BINDING_KEY = secrets.token_bytes(32)
_API_KEY_CREATE_PREVIEWS: OrderedDict[
    str, tuple[float, str, str]
] = OrderedDict()
_API_KEY_CREATE_PREVIEW_LOCK = Lock()
_USER_CREATE_PREVIEWS: OrderedDict[
    str, tuple[float, str, str, str | None, str | None, str]
] = OrderedDict()
_USER_CREATE_PREVIEW_LOCK = Lock()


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


def _normalize_access_user(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError("invalid user record")
    username = _bounded_text(raw.get("username"), limit=128, optional=True)
    email = _bounded_text(raw.get("email"), limit=320, optional=True)
    full_name = _bounded_text(raw.get("full_name"), limit=512, optional=True)
    last_login = _bounded_timestamp(raw.get("last_login"), optional=True)
    is_active = raw.get("is_active")
    is_superadmin = raw.get("is_superadmin")
    if type(is_active) is not bool or type(is_superadmin) is not bool:
        raise ValueError("invalid user flags")
    return {
        "user_id": _canonical_uuid(raw.get("user_id")),
        "username": username,
        "is_active": is_active,
        "email": email,
        "full_name": full_name,
        "last_login": last_login,
        "is_superadmin": is_superadmin,
    }


def _safe_user_create_fields(
    username: Any, email: Any, full_name: Any, password: Any
) -> tuple[dict[str, Any] | None, str | None]:
    if not isinstance(username, str) or _USER_CREATE_USERNAME_PATTERN.fullmatch(username) is None:
        return None, "invalid_username"
    if not isinstance(password, str) or not 8 <= len(password) <= 100:
        return None, "invalid_password"
    try:
        password_bytes = password.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        return None, "invalid_password"
    if email is not None:
        if (
            not isinstance(email, str)
            or not email
            or len(email) > 320
            or email != email.strip()
            or _CONTROL_CHARACTERS.search(email)
            or _USER_CREATE_EMAIL_PATTERN.fullmatch(email) is None
        ):
            return None, "invalid_email"
    if full_name is not None and (
        not isinstance(full_name, str)
        or len(full_name) > 512
        or _CONTROL_CHARACTERS.search(full_name)
    ):
        return None, "invalid_profile"
    profile_values = (username, email or "", full_name or "")
    if any(password.casefold() in value.casefold() for value in profile_values):
        return None, "invalid_profile"
    if any(_API_KEY_SECRET_PATTERN.search(value) for value in profile_values[1:]):
        return None, "invalid_profile"
    return {
        "username": username,
        "email": email,
        "full_name": full_name,
        "password_bytes": password_bytes,
    }, None


def _user_create_password_binding(password_bytes: bytes) -> str:
    return hmac.new(
        _USER_CREATE_BINDING_KEY, password_bytes, hashlib.sha256
    ).hexdigest()


def _user_create_plan(
    fields: dict[str, Any], owner_id: str, password_binding: str, nonce: str
) -> dict[str, Any]:
    plan: dict[str, Any] = {
        "action": "create",
        "scope": "controller_user",
        "owner_user_id": owner_id,
        "username": fields["username"],
        "email": fields["email"],
        "full_name": fields["full_name"],
        "preview_nonce": nonce,
        "preview_ttl_seconds": _USER_CREATE_PREVIEW_TTL_SECONDS,
        "password_confirmation": (
            "Re-enter the exact same password when confirming; it is never stored in the plan."
        ),
        "effects": ["Create one active, non-superadmin GNS3 user."],
    }
    hash_payload = {"plan": plan, "password_binding": password_binding}
    canonical = json.dumps(
        hash_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    plan["plan_sha256"] = hashlib.sha256(canonical.encode("utf-8", errors="strict")).hexdigest()
    return plan


def _purge_user_create_previews(now: float) -> None:
    expired = [
        fingerprint
        for fingerprint, (expires_at, *_rest) in _USER_CREATE_PREVIEWS.items()
        if expires_at <= now
    ]
    for fingerprint in expired:
        _USER_CREATE_PREVIEWS.pop(fingerprint, None)


def _store_user_create_preview(plan: dict[str, Any], password_binding: str) -> None:
    fingerprint = plan["plan_sha256"]
    with _USER_CREATE_PREVIEW_LOCK:
        now = time.monotonic()
        _purge_user_create_previews(now)
        _USER_CREATE_PREVIEWS[fingerprint] = (
            now + _USER_CREATE_PREVIEW_TTL_SECONDS,
            plan["owner_user_id"],
            plan["username"],
            plan["email"],
            plan["full_name"],
            password_binding,
        )
        _USER_CREATE_PREVIEWS.move_to_end(fingerprint)
        while len(_USER_CREATE_PREVIEWS) > _MAX_USER_CREATE_PREVIEWS:
            _USER_CREATE_PREVIEWS.popitem(last=False)


def _user_create_preview(fingerprint: str, *, consume: bool = False) -> dict[str, Any] | None:
    with _USER_CREATE_PREVIEW_LOCK:
        _purge_user_create_previews(time.monotonic())
        record = (
            _USER_CREATE_PREVIEWS.pop(fingerprint, None)
            if consume
            else _USER_CREATE_PREVIEWS.get(fingerprint)
        )
        if record is None:
            return None
        return {
            "plan_sha256": fingerprint,
            "owner_user_id": record[1],
            "username": record[2],
            "email": record[3],
            "full_name": record[4],
            "password_binding": record[5],
        }


async def _read_verified_user_admin(
    gns3: "IGns3Client", *, enabled: bool, deadline: float
) -> tuple[str | None, str | None]:
    try:
        await asyncio.wait_for(
            require_verified_superadmin(
                gns3, enabled=enabled, operation="user management"
            ),
            timeout=min(10.0, _within_deadline(deadline)),
        )
        raw = await asyncio.wait_for(
            gns3.get_current_user(max_response_bytes=_IDENTITY_RESPONSE_BYTES),
            timeout=min(10.0, _within_deadline(deadline)),
        )
    except asyncio.CancelledError:
        raise
    except AdminProfileDisabledError:
        return None, "admin_profile_disabled"
    except AdminIdentityRequiredError:
        return None, "superadmin_identity_required"
    except asyncio.TimeoutError:
        return None, "deadline_exceeded"
    except Exception:
        return None, "controller_unavailable"
    if (
        not isinstance(raw, dict)
        or raw.get("is_active") is not True
        or raw.get("is_superadmin") is not True
    ):
        return None, "superadmin_identity_required"
    try:
        return _canonical_uuid(raw.get("user_id")), None
    except (TypeError, ValueError, OverflowError):
        return None, "invalid_upstream_response"


async def _read_access_user_inventory(
    gns3: "IGns3Client", deadline: float
) -> tuple[list[dict[str, Any]] | None, str | None]:
    try:
        raw = await asyncio.wait_for(
            gns3.get_users(max_response_bytes=_USER_RESPONSE_BYTES),
            timeout=min(20.0, _within_deadline(deadline)),
        )
    except asyncio.CancelledError:
        raise
    except asyncio.TimeoutError:
        return None, "deadline_exceeded"
    except Exception as exc:
        return None, _read_error_category(exc)
    if not isinstance(raw, list) or len(raw) > _USER_LIMIT:
        return None, "invalid_upstream_response"
    try:
        users = [_normalize_access_user(item) for item in raw]
        ids = [item["user_id"] for item in users]
        if len(set(ids)) != len(ids):
            return None, "invalid_upstream_response"
        users.sort(key=lambda item: item["user_id"])
    except (TypeError, ValueError, OverflowError):
        return None, "invalid_upstream_response"
    if asyncio.get_running_loop().time() > deadline:
        return None, "deadline_exceeded"
    return users, None


def _user_create_conflict(
    users: list[dict[str, Any]], username: str, email: str | None
) -> bool:
    for user in users:
        existing_username = user.get("username")
        existing_email = user.get("email")
        if existing_username == username:
            return True
        if (
            email is not None
            and isinstance(existing_email, str)
            and existing_email.casefold() == email.casefold()
        ):
            return True
    return False


def _user_matches_create(
    user: dict[str, Any], *, username: str, email: str | None, full_name: str | None
) -> bool:
    observed_email = user.get("email")
    email_matches = (
        observed_email is None
        if email is None
        else isinstance(observed_email, str) and observed_email.casefold() == email.casefold()
    )
    return (
        user.get("username") == username
        and email_matches
        and user.get("full_name") == full_name
        and user.get("is_active") is True
        and user.get("is_superadmin") is False
    )


async def access_user_impl(
    gns3: "IGns3Client",
    *,
    action: str,
    user_id: Any,
    admin_profile_enabled: bool,
    username: Any = None,
    email: Any = None,
    full_name: Any = None,
    password: Any = None,
    confirm: Any = False,
    expected_plan_sha256: Any = None,
) -> str:
    """Read user records or preview/confirm creation of one regular user."""
    if action == "create":
        if user_id is not None:
            return _failure("invalid_arguments")
        return await access_user_create_impl(
            gns3,
            username=username,
            email=email,
            full_name=full_name,
            password=password,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
            admin_profile_enabled=admin_profile_enabled,
        )
    if action not in {"list", "get"}:
        return _failure("invalid_action")
    if (
        username is not None
        or email is not None
        or full_name is not None
        or password is not None
        or confirm is not False
        or expected_plan_sha256 is not None
    ):
        return _failure("invalid_arguments")
    if action == "list" and user_id is not None:
        return _failure("invalid_arguments")
    if action == "get":
        try:
            target_id = _canonical_uuid(user_id)
        except (TypeError, ValueError, OverflowError):
            return _failure("invalid_target")
    else:
        target_id = None

    deadline = asyncio.get_running_loop().time() + _DEADLINE_SECONDS
    try:
        await asyncio.wait_for(
            require_verified_superadmin(
                gns3,
                enabled=admin_profile_enabled,
                operation="user inventory",
            ),
            timeout=min(10.0, _within_deadline(deadline)),
        )
    except asyncio.CancelledError:
        raise
    except AdminProfileDisabledError:
        return _failure("admin_profile_disabled")
    except AdminIdentityRequiredError:
        return _failure("superadmin_identity_required")
    except asyncio.TimeoutError:
        return _failure("deadline_exceeded")
    except Exception:
        return _failure("controller_unavailable")

    try:
        if action == "list":
            raw = await asyncio.wait_for(
                gns3.get_users(max_response_bytes=_USER_RESPONSE_BYTES),
                timeout=min(20.0, _within_deadline(deadline)),
            )
        else:
            raw = await asyncio.wait_for(
                gns3.get_user(
                    target_id or "", max_response_bytes=_USER_RESPONSE_BYTES
                ),
                timeout=min(20.0, _within_deadline(deadline)),
            )
    except asyncio.CancelledError:
        raise
    except asyncio.TimeoutError:
        return _failure("deadline_exceeded")
    except Exception as exc:
        response = getattr(exc, "response", None)
        if action == "get" and getattr(response, "status_code", None) == 404:
            return _failure("user_not_found")
        return _failure(_read_error_category(exc))

    try:
        if action == "list":
            if not isinstance(raw, list) or len(raw) > _USER_LIMIT:
                return _failure("invalid_upstream_response")
            users = [_normalize_access_user(item) for item in raw]
            user_ids = [item["user_id"] for item in users]
            if len(set(user_ids)) != len(user_ids):
                return _failure("invalid_upstream_response")
            users.sort(key=lambda item: item["user_id"])
            if asyncio.get_running_loop().time() > deadline:
                return _failure("deadline_exceeded")
            return _serialize(
                {
                    "status": "complete",
                    "action": "list",
                    "count": len(users),
                    "users": users,
                    "limits": {
                        "response_bytes": _USER_RESPONSE_BYTES,
                        "record_limit": _USER_LIMIT,
                        "username_characters": 128,
                        "email_characters": 320,
                        "full_name_characters": 512,
                        "deadline_seconds": int(_DEADLINE_SECONDS),
                        "output_bytes": _OUTPUT_BYTES,
                    },
                }
            )
        user = _normalize_access_user(raw)
        if user["user_id"] != target_id:
            return _failure("invalid_upstream_response")
        if asyncio.get_running_loop().time() > deadline:
            return _failure("deadline_exceeded")
        return _serialize(
            {
                "status": "complete",
                "action": "get",
                "requested_user_id": target_id,
                "user": user,
                "limits": {
                    "response_bytes": _USER_RESPONSE_BYTES,
                    "record_limit": _USER_LIMIT,
                    "username_characters": 128,
                    "email_characters": 320,
                    "full_name_characters": 512,
                    "deadline_seconds": int(_DEADLINE_SECONDS),
                    "output_bytes": _OUTPUT_BYTES,
                },
            }
        )
    except (TypeError, ValueError, OverflowError):
        return _failure("invalid_upstream_response")


def _access_user_create_uncertain(
    plan_sha256: str,
    category: str,
    *,
    acknowledged: bool,
    readback_status: str,
    observed_user: dict[str, Any] | None = None,
    desired_observed: bool | None = None,
) -> str:
    allowed_categories = {
        "timeout",
        "response_too_large",
        "response_parse_error",
        "request_error",
        "unexpected_status",
        "response_schema_mismatch",
        "invalid_upstream_response",
        "readback_unavailable",
    }
    if category not in allowed_categories:
        category = "request_error"
    if readback_status == "observed" and observed_user is not None:
        safe_user = observed_user
    else:
        safe_user = None
        desired_observed = None
        if readback_status == "observed":
            readback_status = "unknown"
    return _serialize(
        {
            "status": "uncertain",
            "action": "create",
            "plan_sha256": plan_sha256,
            "failure_category": category,
            "controller_acknowledged": acknowledged,
            "readback_status": readback_status,
            "desired_state_observed": desired_observed,
            "observed_user": safe_user,
            "password_verification": "unavailable_secret_not_returned_by_controller",
            "causality_established": False,
            "automatic_retry": False,
            "recovery": (
                "Do not repeat create. Inspect the user inventory and request a fresh preview "
                "before any further change."
            ),
        }
    )


async def _readback_user_create(
    gns3: "IGns3Client",
    *,
    deadline: float,
    user_id: str | None,
    username: str,
    email: str | None,
    full_name: str | None,
) -> tuple[str, dict[str, Any] | None, bool | None]:
    if user_id is not None:
        try:
            raw = await asyncio.wait_for(
                gns3.get_user(user_id, max_response_bytes=_USER_RESPONSE_BYTES),
                timeout=min(20.0, _within_deadline(deadline)),
            )
            observed = _normalize_access_user(raw)
            if observed["user_id"] != user_id:
                return "unknown", None, None
            return (
                "observed",
                observed,
                _user_matches_create(
                    observed, username=username, email=email, full_name=full_name
                ),
            )
        except asyncio.CancelledError:
            raise
        except asyncio.TimeoutError:
            return "unknown", None, None
        except Exception as exc:
            if getattr(getattr(exc, "response", None), "status_code", None) == 404:
                return "not_observed", None, None
            return "unknown", None, None

    users, error = await _read_access_user_inventory(gns3, deadline)
    if error is not None or users is None:
        return "unknown", None, None
    matches = [user for user in users if user.get("username") == username]
    if not matches:
        return "not_observed", None, None
    if len(matches) != 1:
        return "unknown", None, None
    observed = matches[0]
    return (
        "observed",
        observed,
        _user_matches_create(observed, username=username, email=email, full_name=full_name),
    )


async def access_user_create_impl(
    gns3: "IGns3Client",
    *,
    username: Any,
    email: Any,
    full_name: Any,
    password: Any,
    confirm: Any,
    expected_plan_sha256: Any,
    admin_profile_enabled: bool,
) -> str:
    """Preview and create one regular user without storing or returning its password."""
    fields, input_error = _safe_user_create_fields(username, email, full_name, password)
    if input_error is not None or fields is None:
        return _failure(input_error or "invalid_profile")
    if type(confirm) is not bool:
        return _failure("invalid_confirmation")
    if not confirm and expected_plan_sha256 is not None:
        return _failure("invalid_confirmation")
    if confirm and (
        not isinstance(expected_plan_sha256, str)
        or _SHA256_PATTERN.fullmatch(expected_plan_sha256) is None
    ):
        return _failure("invalid_confirmation")

    deadline = asyncio.get_running_loop().time() + _USER_MUTATION_DEADLINE_SECONDS
    owner_id, identity_error = await _read_verified_user_admin(
        gns3, enabled=admin_profile_enabled, deadline=deadline
    )
    if identity_error is not None or owner_id is None:
        return _failure(identity_error or "invalid_upstream_response")
    users, inventory_error = await _read_access_user_inventory(gns3, deadline)
    if inventory_error is not None or users is None:
        return _failure(inventory_error or "invalid_upstream_response")
    if _user_create_conflict(users, fields["username"], fields["email"]):
        return _failure("user_conflict")

    password_binding = _user_create_password_binding(fields["password_bytes"])
    if not confirm:
        plan = _user_create_plan(
            fields, owner_id, password_binding, secrets.token_hex(16)
        )
        _store_user_create_preview(plan, password_binding)
        return _serialize({"status": "preview", "plan": plan})

    fingerprint = expected_plan_sha256.casefold()
    preview = _user_create_preview(fingerprint)
    if preview is None:
        return _failure("preview_missing_or_expired")
    if (
        preview["username"] != fields["username"]
        or preview["email"] != fields["email"]
        or preview["full_name"] != fields["full_name"]
        or not hmac.compare_digest(preview["owner_user_id"], owner_id)
        or not hmac.compare_digest(preview["password_binding"], password_binding)
    ):
        return _failure("plan_changed")
    if not hmac.compare_digest(preview["plan_sha256"], fingerprint):
        return _failure("invalid_confirmation")
    try:
        ensure_mutations_allowed("GNS3 user creation")
    except MutationPolicyError:
        return _failure("mutation_blocked")
    except Exception:
        return _failure("policy_unavailable")

    consumed = _user_create_preview(fingerprint, consume=True)
    if consumed is None:
        return _failure("preview_missing_or_expired")
    if (
        consumed["username"] != fields["username"]
        or consumed["email"] != fields["email"]
        or consumed["full_name"] != fields["full_name"]
        or not hmac.compare_digest(consumed["password_binding"], password_binding)
    ):
        return _failure("plan_changed")

    plan_sha256 = consumed["plan_sha256"]
    try:
        raw_created = await asyncio.wait_for(
            gns3.create_user(
                fields["username"],
                password,
                email=fields["email"],
                full_name=fields["full_name"],
            ),
            timeout=min(20.0, _within_deadline(deadline)),
        )
    except asyncio.CancelledError:
        raise
    except MutationPolicyError:
        return _failure("mutation_blocked")
    except asyncio.TimeoutError:
        status, observed, desired = await _readback_user_create(
            gns3,
            deadline=deadline,
            user_id=None,
            username=fields["username"],
            email=fields["email"],
            full_name=fields["full_name"],
        )
        return _access_user_create_uncertain(
            plan_sha256,
            "timeout",
            acknowledged=False,
            readback_status=status,
            observed_user=observed,
            desired_observed=desired,
        )
    except GNS3AccessUserCreateResponseError as exc:
        if exc.failure_category == "request_rejected" and exc.status_code is not None:
            if 400 <= exc.status_code < 500:
                return _failure("request_rejected")
        category = exc.failure_category
        if category not in {
            "timeout",
            "response_too_large",
            "response_parse_error",
            "request_error",
            "unexpected_status",
            "response_schema_mismatch",
        }:
            category = "request_error"
        status, observed, desired = await _readback_user_create(
            gns3,
            deadline=deadline,
            user_id=None,
            username=fields["username"],
            email=fields["email"],
            full_name=fields["full_name"],
        )
        return _access_user_create_uncertain(
            plan_sha256,
            category,
            acknowledged=exc.status_code == 201,
            readback_status=status,
            observed_user=observed,
            desired_observed=desired,
        )
    except Exception:
        status, observed, desired = await _readback_user_create(
            gns3,
            deadline=deadline,
            user_id=None,
            username=fields["username"],
            email=fields["email"],
            full_name=fields["full_name"],
        )
        return _access_user_create_uncertain(
            plan_sha256,
            "request_error",
            acknowledged=False,
            readback_status=status,
            observed_user=observed,
            desired_observed=desired,
        )

    try:
        created = _normalize_access_user(raw_created)
    except (TypeError, ValueError, OverflowError):
        status, observed, desired = await _readback_user_create(
            gns3,
            deadline=deadline,
            user_id=None,
            username=fields["username"],
            email=fields["email"],
            full_name=fields["full_name"],
        )
        return _access_user_create_uncertain(
            plan_sha256,
            "response_schema_mismatch",
            acknowledged=True,
            readback_status=status,
            observed_user=observed,
            desired_observed=desired,
        )
    if not _user_matches_create(
        created,
        username=fields["username"],
        email=fields["email"],
        full_name=fields["full_name"],
    ):
        status, observed, desired = await _readback_user_create(
            gns3,
            deadline=deadline,
            user_id=created["user_id"],
            username=fields["username"],
            email=fields["email"],
            full_name=fields["full_name"],
        )
        return _access_user_create_uncertain(
            plan_sha256,
            "response_schema_mismatch",
            acknowledged=True,
            readback_status=status,
            observed_user=observed,
            desired_observed=desired,
        )
    readback_status, observed, desired = await _readback_user_create(
        gns3,
        deadline=deadline,
        user_id=created["user_id"],
        username=fields["username"],
        email=fields["email"],
        full_name=fields["full_name"],
    )
    if readback_status != "observed" or observed is None or desired is not True:
        return _access_user_create_uncertain(
            plan_sha256,
            "readback_unavailable" if readback_status == "unknown" else "invalid_upstream_response",
            acknowledged=True,
            readback_status=readback_status,
            observed_user=observed,
            desired_observed=desired,
        )
    return _serialize(
        {
            "status": "created",
            "action": "create",
            "plan_sha256": plan_sha256,
            "user": observed,
            "controller_acknowledged": True,
            "readback_status": "observed",
            "desired_state_observed": True,
            "password_verification": "unavailable_secret_not_returned_by_controller",
            "causality_established": False,
            "automatic_retry": False,
        }
    )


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


def _normalize_api_key_inventory(raw: Any) -> list[dict[str, Any]] | None:
    if not isinstance(raw, list) or len(raw) > _API_KEY_LIMIT:
        return None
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
    except (TypeError, ValueError, OverflowError):
        return None
    return keys


async def _read_api_key_inventory(
    gns3: "IGns3Client", deadline: float
) -> tuple[list[dict[str, Any]] | None, str | None]:
    try:
        raw = await asyncio.wait_for(
            gns3.get_api_keys(max_response_bytes=_API_KEY_RESPONSE_BYTES),
            timeout=min(20.0, _within_deadline(deadline)),
        )
    except asyncio.CancelledError:
        raise
    except asyncio.TimeoutError:
        return None, "deadline_exceeded"
    except Exception as exc:
        return None, _read_error_category(exc)
    keys = _normalize_api_key_inventory(raw)
    if keys is None:
        return None, "invalid_upstream_response"
    if asyncio.get_running_loop().time() > deadline:
        return None, "deadline_exceeded"
    return keys, None


async def access_api_key_list_impl(gns3: "IGns3Client") -> str:
    """Return bounded, allowlisted metadata for API keys owned by the active user."""
    deadline = asyncio.get_running_loop().time() + _DEADLINE_SECONDS
    keys, error = await _read_api_key_inventory(gns3, deadline)
    if error is not None or keys is None:
        return _failure(error or "invalid_upstream_response")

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


def _api_key_lifecycle_plan(
    action: str, owner_id: str, key: dict[str, Any]
) -> dict[str, Any]:
    desired_state = {
        "revoke": "revoked",
        "restore": "active",
        "delete": "deleted",
    }[action]
    planned_change = action == "delete" or key["revoked"] != (action == "revoke")
    effects = {
        "revoke": "Immediately disable this key; it can later be restored.",
        "restore": "Re-enable this previously revoked key.",
        "delete": "Permanently remove this key; this cannot be undone.",
    }[action]
    plan: dict[str, Any] = {
        "action": action,
        "scope": "authenticated_user_owned_api_key",
        "owner_user_id": owner_id,
        "api_key_id": key["api_key_id"],
        "name": key["name"],
        "key_prefix": key["key_prefix"],
        "created_at": key["created_at"],
        "current_revoked": key["revoked"],
        "desired_state": desired_state,
        "planned_change": planned_change,
        "deletion_permanent": action == "delete",
        "conditional_update": "unsupported; GNS3 has no ETag or If-Match for this route",
        "effects": [effects],
    }
    canonical = json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    plan["plan_sha256"] = hashlib.sha256(canonical.encode("utf-8", errors="strict")).hexdigest()
    return plan


async def _read_api_key_mutation_state(
    gns3: "IGns3Client", deadline: float
) -> tuple[str | None, list[dict[str, Any]] | None, str | None]:
    owner_id, owner_error = await _read_active_api_key_owner(gns3, deadline)
    if owner_error is not None or owner_id is None:
        return None, None, owner_error or "invalid_upstream_response"
    keys, inventory_error = await _read_api_key_inventory(gns3, deadline)
    if inventory_error is not None or keys is None:
        return None, None, inventory_error or "invalid_upstream_response"
    return owner_id, keys, None


def _api_key_lifecycle_uncertain(
    plan: dict[str, Any],
    *,
    category: str,
    controller_acknowledged: bool,
    readback_status: str,
    desired_state_observed: bool | None,
) -> str:
    return _serialize(
        {
            "status": "uncertain",
            "action": plan["action"],
            "api_key_id": plan["api_key_id"],
            "plan_sha256": plan["plan_sha256"],
            "failure_category": category,
            "controller_acknowledged": controller_acknowledged,
            "readback_status": readback_status,
            "desired_state_observed": desired_state_observed,
            "causality_established": False,
            "automatic_retry": False,
            "recovery": (
                "Do not retry. Inspect current API key metadata and create a fresh preview "
                "before any further mutation."
            ),
        }
    )


async def access_api_key_mutation_impl(
    gns3: "IGns3Client",
    *,
    action: str,
    api_key_id: Any,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview and confirm one lifecycle action on an exact current-user key."""
    if action not in {"revoke", "restore", "delete"}:
        return _failure("invalid_action")
    if not isinstance(api_key_id, str):
        return _failure("invalid_target")
    try:
        target_id = _canonical_uuid(api_key_id)
    except (TypeError, ValueError, OverflowError):
        return _failure("invalid_target")
    if type(confirm) is not bool:
        return _failure("invalid_confirmation")
    if not confirm and expected_plan_sha256 is not None:
        return _failure("invalid_confirmation")
    if confirm and (
        not isinstance(expected_plan_sha256, str)
        or _SHA256_PATTERN.fullmatch(expected_plan_sha256) is None
    ):
        return _failure("invalid_confirmation")

    deadline = asyncio.get_running_loop().time() + _API_KEY_MUTATION_DEADLINE_SECONDS
    owner_id, keys, state_error = await _read_api_key_mutation_state(gns3, deadline)
    if state_error is not None or owner_id is None or keys is None:
        return _failure(state_error or "invalid_upstream_response")
    selected = next((row for row in keys if row["api_key_id"] == target_id), None)
    if selected is None:
        return _failure("owned_key_not_found")
    plan = _api_key_lifecycle_plan(action, owner_id, selected)
    if not confirm:
        return _serialize({"status": "preview", "plan": plan})

    assert expected_plan_sha256 is not None
    if not hmac.compare_digest(expected_plan_sha256.casefold(), plan["plan_sha256"]):
        return _failure("plan_changed")
    try:
        ensure_mutations_allowed(f"GNS3 API key {action}")
    except MutationPolicyError:
        return _failure("mutation_blocked")
    except Exception:
        return _failure("policy_unavailable")

    latest_owner_id, latest_keys, state_error = await _read_api_key_mutation_state(gns3, deadline)
    if state_error is not None or latest_owner_id is None or latest_keys is None:
        return _failure(state_error or "invalid_upstream_response")
    latest = next((row for row in latest_keys if row["api_key_id"] == target_id), None)
    if latest is None:
        return _failure("plan_changed")
    latest_plan = _api_key_lifecycle_plan(action, latest_owner_id, latest)
    if not hmac.compare_digest(latest_plan["plan_sha256"], plan["plan_sha256"]):
        return _failure("plan_changed")
    if not plan["planned_change"]:
        return _serialize(
            {
                "status": "complete",
                "action": action,
                "api_key_id": target_id,
                "plan_sha256": plan["plan_sha256"],
                "outcome": "already_in_desired_state",
                "desired_state": plan["desired_state"],
                "controller_acknowledged": False,
                "readback_status": "observed",
                "desired_state_observed": True,
                "causality_established": False,
                "automatic_retry": False,
            }
        )

    try:
        request_timeout = min(20.0, _within_deadline(deadline))
    except asyncio.TimeoutError:
        return _failure("deadline_exceeded")
    acknowledged = False
    failure_category = "request_error"
    mutation = {
        "revoke": gns3.revoke_api_key,
        "restore": gns3.restore_api_key,
        "delete": gns3.delete_api_key,
    }[action]
    try:
        await asyncio.wait_for(mutation(target_id), timeout=request_timeout)
        acknowledged = True
    except asyncio.CancelledError:
        raise
    except MutationPolicyError:
        return _failure("mutation_blocked")
    except asyncio.TimeoutError:
        failure_category = "timeout"
    except GNS3ApiKeyMutationError as exc:
        failure_category = exc.failure_category
    except Exception:
        failure_category = "request_error"

    readback_status = "unknown"
    desired_state_observed: bool | None = None
    read_owner_id, read_keys, read_error = await _read_api_key_mutation_state(gns3, deadline)
    if read_error is None and read_owner_id == owner_id and read_keys is not None:
        observed = next((row for row in read_keys if row["api_key_id"] == target_id), None)
        if action == "delete":
            readback_status = "observed"
            desired_state_observed = observed is None
        elif observed is None:
            readback_status = "not_observed"
        else:
            readback_status = "observed"
            desired_state_observed = observed["revoked"] is (action == "revoke")
    if acknowledged and desired_state_observed is True:
        return _serialize(
            {
                "status": "complete",
                "action": action,
                "api_key_id": target_id,
                "plan_sha256": plan["plan_sha256"],
                "outcome": "changed",
                "desired_state": plan["desired_state"],
                "controller_acknowledged": True,
                "readback_status": readback_status,
                "desired_state_observed": True,
                "causality_established": False,
                "automatic_retry": False,
            }
        )
    if acknowledged:
        failure_category = (
            "readback_unavailable"
            if readback_status == "unknown"
            else "desired_state_not_observed"
        )
    return _api_key_lifecycle_uncertain(
        plan,
        category=failure_category,
        controller_acknowledged=acknowledged,
        readback_status=readback_status,
        desired_state_observed=desired_state_observed,
    )


async def access_api_key_impl(
    gns3: "IGns3Client",
    *,
    action: str,
    name: Any = None,
    api_key_id: Any = None,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Dispatch the list and confirmed-create actions for current-user API keys."""
    if action == "list":
        if (
            name is not None
            or api_key_id is not None
            or confirm is not False
            or expected_plan_sha256 is not None
        ):
            return _failure("invalid_arguments")
        return await access_api_key_list_impl(gns3)
    if action == "create":
        if api_key_id is not None:
            return _failure("invalid_arguments")
        return await access_api_key_create_impl(
            gns3,
            name=name,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
        )
    if action in {"revoke", "restore", "delete"}:
        if name is not None:
            return _failure("invalid_arguments")
        return await access_api_key_mutation_impl(
            gns3,
            action=action,
            api_key_id=api_key_id,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
        )
    return _failure("invalid_action")
