"""Bounded GNS3 access views and confirmed user/API-key operations."""

from __future__ import annotations

import asyncio
import copy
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

from pydantic import SecretStr

from admin_profile import (
    AdminIdentityRequiredError,
    AdminProfileDisabledError,
    require_verified_superadmin,
)
from exceptions import (
    GNS3AccessAceDeleteResponseError,
    GNS3AccessGroupDeleteResponseError,
    GNS3AccessGroupCreateResponseError,
    GNS3AccessGroupMembershipResponseError,
    GNS3AccessRoleCreateResponseError,
    GNS3AccessRoleDeleteResponseError,
    GNS3AccessRolePrivilegeMutationError,
    GNS3AccessRoleUpdateResponseError,
    GNS3AccessUserCreateResponseError,
    GNS3AccessUserDeleteResponseError,
    GNS3AccessUserUpdateResponseError,
    GNS3ApiKeyCreateResponseError,
)
from mutation_policy import MutationPolicyError, ensure_mutations_allowed
from operation_receipts import mark_access_role_readback_phase
from tools.access_acl_support import (
    ACCESS_ACL_ENTRY_LIMIT,
    ACCESS_ACL_PATH_LIMIT,
    ACCESS_ACL_RESPONSE_BYTES,
    access_group_acl_snapshot,
    access_role_acl_snapshot,
    read_access_acl_inventory,
)
from tools.access_input_models import AccessUserUpdatePatch

if TYPE_CHECKING:
    from interfaces import IGns3Client


_IDENTITY_RESPONSE_BYTES = 64 * 1024
_PRIVILEGE_RESPONSE_BYTES = 1024 * 1024
_API_KEY_RESPONSE_BYTES = 1024 * 1024
_USER_RESPONSE_BYTES = 1024 * 1024
_GROUP_RESPONSE_BYTES = 1024 * 1024
_ROLE_RESPONSE_BYTES = 1024 * 1024
_PRIVILEGE_LIMIT = 2048
_API_KEY_LIMIT = 2048
_USER_LIMIT = 2048
_GROUP_LIMIT = 2048
_ROLE_LIMIT = 2048
_ROLE_PRIVILEGE_LIMIT = 2048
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
_USER_UPDATE_PREVIEW_TTL_SECONDS = 300
_MAX_USER_UPDATE_PREVIEWS = 128
_USER_DELETE_PREVIEW_TTL_SECONDS = 300
_MAX_USER_DELETE_PREVIEWS = 128
_GROUP_CREATE_PREVIEW_TTL_SECONDS = 300
_MAX_GROUP_CREATE_PREVIEWS = 128
_GROUP_RENAME_PREVIEW_TTL_SECONDS = 300
_MAX_GROUP_RENAME_PREVIEWS = 128
_GROUP_MEMBERSHIP_PREVIEW_TTL_SECONDS = 300
_MAX_GROUP_MEMBERSHIP_PREVIEWS = 128
_GROUP_MUTATION_DEADLINE_SECONDS = 120.0
_ROLE_MUTATION_DEADLINE_SECONDS = 120.0
_ROLE_CREATE_PREVIEW_TTL_SECONDS = 300
_MAX_ROLE_CREATE_PREVIEWS = 128
_ROLE_UPDATE_PREVIEW_TTL_SECONDS = 300
_MAX_ROLE_UPDATE_PREVIEWS = 128
_ROLE_PRIVILEGE_PREVIEW_TTL_SECONDS = 300
_MAX_ROLE_PRIVILEGE_PREVIEWS = 128
_ROLE_DELETE_PREVIEW_TTL_SECONDS = 300
_MAX_ROLE_DELETE_PREVIEWS = 128
_ROLE_DELETE_DEADLINE_SECONDS = 300.0
_ROLE_DELETE_PATH_ACE_LIMIT = 32
_ROLE_DELETE_ACE_SAMPLE_LIMIT = 32
_ROLE_DELETE_CLEANUP_CONCURRENCY = 8
_GROUP_DELETE_PREVIEW_TTL_SECONDS = 300
_MAX_GROUP_DELETE_PREVIEWS = 128
_GROUP_DELETE_DEADLINE_SECONDS = 300.0
_GROUP_DELETE_PATH_ACE_LIMIT = 32
_GROUP_DELETE_CLEANUP_CONCURRENCY = 8
_DEADLINE_SECONDS = 30.0
_OUTPUT_BYTES = 1024 * 1024
_CONTROL_CHARACTERS = re.compile(r"[\x00-\x1f\x7f]")
_USER_CREATE_USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_-]{3,128}$")
_GROUP_CREATE_NAME_PATTERN = re.compile(r"^[A-Za-z0-9_-]{3,128}$")
_GROUP_NAME_LIMIT = 256
_ROLE_NAME_LIMIT = 256
_GROUP_MEMBER_LIMIT = 2048
_GROUP_MEMBER_RESPONSE_BYTES = 1024 * 1024
_USER_CREATE_EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+$")
_USER_CREATE_BINDING_KEY = secrets.token_bytes(32)
_USER_UPDATE_BINDING_KEY = secrets.token_bytes(32)
_API_KEY_CREATE_PREVIEWS: OrderedDict[
    str, tuple[float, str, str]
] = OrderedDict()
_API_KEY_CREATE_PREVIEW_LOCK = Lock()
_USER_CREATE_PREVIEWS: OrderedDict[
    str, tuple[float, str, str, str | None, str | None, str]
] = OrderedDict()
_USER_CREATE_PREVIEW_LOCK = Lock()
_USER_UPDATE_PREVIEWS: OrderedDict[
    str, tuple[float, str, str, dict[str, Any], str, str]
] = OrderedDict()
_USER_UPDATE_PREVIEW_LOCK = Lock()
_USER_DELETE_PREVIEWS: OrderedDict[
    str, tuple[float, str, dict[str, Any], str]
] = OrderedDict()
_USER_DELETE_PREVIEW_LOCK = Lock()
_GROUP_CREATE_PREVIEWS: OrderedDict[str, tuple[float, str, str, str]] = OrderedDict()
_GROUP_CREATE_PREVIEW_LOCK = Lock()
_GROUP_RENAME_PREVIEWS: OrderedDict[
    str, tuple[float, str, dict[str, Any], str, str]
] = OrderedDict()
_GROUP_RENAME_PREVIEW_LOCK = Lock()
_GROUP_MEMBERSHIP_PREVIEWS: OrderedDict[
    str, tuple[float, str, dict[str, Any], str, bool, bool, str]
] = OrderedDict()
_GROUP_MEMBERSHIP_PREVIEW_LOCK = Lock()
_GROUP_DELETE_PREVIEWS: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()
_GROUP_DELETE_PREVIEW_LOCK = Lock()
_ROLE_CREATE_PREVIEWS: OrderedDict[
    str, tuple[float, str, str, str | None, str]
] = OrderedDict()
_ROLE_CREATE_PREVIEW_LOCK = Lock()
_ROLE_UPDATE_PREVIEWS: OrderedDict[
    str, tuple[float, str, dict[str, Any], dict[str, Any], str]
] = OrderedDict()
_ROLE_UPDATE_PREVIEW_LOCK = Lock()
_ROLE_PRIVILEGE_PREVIEWS: OrderedDict[
    str, tuple[float, str, dict[str, Any], dict[str, Any], bool, str, str]
] = OrderedDict()
_ROLE_PRIVILEGE_PREVIEW_LOCK = Lock()
_ROLE_DELETE_PREVIEWS: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()
_ROLE_DELETE_PREVIEW_LOCK = Lock()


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


def _normalize_access_group(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError("invalid group record")
    name = _bounded_text(raw.get("name"), limit=_GROUP_NAME_LIMIT, optional=True)
    is_builtin = raw.get("is_builtin")
    if type(is_builtin) is not bool:
        raise ValueError("invalid group flags")
    return {
        "user_group_id": _canonical_uuid(raw.get("user_group_id")),
        "name": name,
        "is_builtin": is_builtin,
    }


def _normalize_access_privilege(raw: Any) -> dict[str, str | None]:
    if not isinstance(raw, dict):
        raise ValueError("invalid privilege record")
    privilege_id = _canonical_uuid(raw.get("privilege_id"))
    name = _bounded_text(raw.get("name"), limit=128)
    if name is None:
        raise ValueError("missing privilege name")
    description = _bounded_text(
        raw.get("description"), limit=_TEXT_LIMIT, optional=True
    )
    for text in (name, description):
        if text is not None:
            text.encode("utf-8", errors="strict")
    return {
        "privilege_id": privilege_id,
        "name": name,
        "description": description,
    }


def _normalize_access_role(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError("invalid role record")
    role_id = _canonical_uuid(raw.get("role_id"))
    name = _bounded_text(raw.get("name"), limit=_ROLE_NAME_LIMIT, optional=True)
    description = _bounded_text(
        raw.get("description"), limit=_TEXT_LIMIT, optional=True
    )
    is_builtin = raw.get("is_builtin")
    privileges_raw = raw.get("privileges")
    if type(is_builtin) is not bool:
        raise ValueError("invalid role flags")
    if not isinstance(privileges_raw, list) or len(privileges_raw) > _ROLE_PRIVILEGE_LIMIT:
        raise ValueError("invalid role privilege list")
    if name is not None:
        name.encode("utf-8", errors="strict")
    if description is not None:
        description.encode("utf-8", errors="strict")
    privileges = [_normalize_access_privilege(item) for item in privileges_raw]
    privilege_ids = [item["privilege_id"] for item in privileges]
    privilege_names = [item["name"] for item in privileges]
    if (
        len(set(privilege_ids)) != len(privilege_ids)
        or len(set(privilege_names)) != len(privilege_names)
    ):
        raise ValueError("duplicate role privilege assignment")
    privileges.sort(key=lambda item: (item["name"] or "", item["privilege_id"] or ""))
    return {
        "role_id": role_id,
        "name": name,
        "description": description,
        "is_builtin": is_builtin,
        "privileges": privileges,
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


def _group_create_plan(name: str, owner_id: str, nonce: str) -> dict[str, Any]:
    plan: dict[str, Any] = {
        "action": "create",
        "scope": "controller_group",
        "owner_user_id": owner_id,
        "name": name,
        "preview_nonce": nonce,
        "preview_ttl_seconds": _GROUP_CREATE_PREVIEW_TTL_SECONDS,
        "effects": ["Create one non-built-in GNS3 access group."],
    }
    canonical = json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    plan["plan_sha256"] = hashlib.sha256(
        canonical.encode("utf-8", errors="strict")
    ).hexdigest()
    return plan


def _purge_group_create_previews(now: float) -> None:
    expired = [
        fingerprint
        for fingerprint, (expires_at, _owner, _name, _nonce)
        in _GROUP_CREATE_PREVIEWS.items()
        if expires_at <= now
    ]
    for fingerprint in expired:
        _GROUP_CREATE_PREVIEWS.pop(fingerprint, None)


def _store_group_create_preview(plan: dict[str, Any]) -> None:
    fingerprint = plan["plan_sha256"]
    with _GROUP_CREATE_PREVIEW_LOCK:
        now = time.monotonic()
        _purge_group_create_previews(now)
        _GROUP_CREATE_PREVIEWS[fingerprint] = (
            now + _GROUP_CREATE_PREVIEW_TTL_SECONDS,
            plan["owner_user_id"],
            plan["name"],
            plan["preview_nonce"],
        )
        _GROUP_CREATE_PREVIEWS.move_to_end(fingerprint)
        while len(_GROUP_CREATE_PREVIEWS) > _MAX_GROUP_CREATE_PREVIEWS:
            _GROUP_CREATE_PREVIEWS.popitem(last=False)


def _group_create_preview(
    fingerprint: str, *, consume: bool = False
) -> dict[str, Any] | None:
    with _GROUP_CREATE_PREVIEW_LOCK:
        _purge_group_create_previews(time.monotonic())
        record = (
            _GROUP_CREATE_PREVIEWS.pop(fingerprint, None)
            if consume
            else _GROUP_CREATE_PREVIEWS.get(fingerprint)
        )
        if record is None:
            return None
        return {
            "plan_sha256": fingerprint,
            "owner_user_id": record[1],
            "name": record[2],
            "preview_nonce": record[3],
        }


def _group_rename_plan(
    target: dict[str, Any], desired_name: str, owner_id: str, nonce: str
) -> dict[str, Any]:
    plan: dict[str, Any] = {
        "action": "rename",
        "scope": "controller_group",
        "owner_user_id": owner_id,
        "target": dict(target),
        "desired_name": desired_name,
        "preview_nonce": nonce,
        "preview_ttl_seconds": _GROUP_RENAME_PREVIEW_TTL_SECONDS,
        "effects": ["Rename one non-built-in GNS3 access group."],
    }
    canonical = json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    plan["plan_sha256"] = hashlib.sha256(
        canonical.encode("utf-8", errors="strict")
    ).hexdigest()
    return plan


def _purge_group_rename_previews(now: float) -> None:
    expired = [
        fingerprint
        for fingerprint, (expires_at, _owner, _target, _name, _nonce)
        in _GROUP_RENAME_PREVIEWS.items()
        if expires_at <= now
    ]
    for fingerprint in expired:
        _GROUP_RENAME_PREVIEWS.pop(fingerprint, None)


def _store_group_rename_preview(plan: dict[str, Any]) -> None:
    fingerprint = plan["plan_sha256"]
    with _GROUP_RENAME_PREVIEW_LOCK:
        now = time.monotonic()
        _purge_group_rename_previews(now)
        _GROUP_RENAME_PREVIEWS[fingerprint] = (
            now + _GROUP_RENAME_PREVIEW_TTL_SECONDS,
            plan["owner_user_id"],
            dict(plan["target"]),
            plan["desired_name"],
            plan["preview_nonce"],
        )
        _GROUP_RENAME_PREVIEWS.move_to_end(fingerprint)
        while len(_GROUP_RENAME_PREVIEWS) > _MAX_GROUP_RENAME_PREVIEWS:
            _GROUP_RENAME_PREVIEWS.popitem(last=False)


def _group_rename_preview(
    fingerprint: str, *, consume: bool = False
) -> dict[str, Any] | None:
    with _GROUP_RENAME_PREVIEW_LOCK:
        _purge_group_rename_previews(time.monotonic())
        record = (
            _GROUP_RENAME_PREVIEWS.pop(fingerprint, None)
            if consume
            else _GROUP_RENAME_PREVIEWS.get(fingerprint)
        )
        if record is None:
            return None
        return {
            "plan_sha256": fingerprint,
            "owner_user_id": record[1],
            "target": dict(record[2]),
            "desired_name": record[3],
            "preview_nonce": record[4],
        }


def _role_create_plan(
    name: str, description: str | None, owner_id: str, nonce: str
) -> dict[str, Any]:
    plan: dict[str, Any] = {
        "action": "create",
        "scope": "controller_role",
        "owner_user_id": owner_id,
        "name": name,
        "description": description,
        "preview_nonce": nonce,
        "preview_ttl_seconds": _ROLE_CREATE_PREVIEW_TTL_SECONDS,
        "effects": ["Create one non-built-in GNS3 access role without privileges."],
    }
    canonical = json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    plan["plan_sha256"] = hashlib.sha256(
        canonical.encode("utf-8", errors="strict")
    ).hexdigest()
    return plan


def _purge_role_create_previews(now: float) -> None:
    expired = [
        fingerprint
        for fingerprint, (expires_at, _owner, _name, _description, _nonce)
        in _ROLE_CREATE_PREVIEWS.items()
        if expires_at <= now
    ]
    for fingerprint in expired:
        _ROLE_CREATE_PREVIEWS.pop(fingerprint, None)


def _store_role_create_preview(plan: dict[str, Any]) -> None:
    fingerprint = plan["plan_sha256"]
    with _ROLE_CREATE_PREVIEW_LOCK:
        now = time.monotonic()
        _purge_role_create_previews(now)
        _ROLE_CREATE_PREVIEWS[fingerprint] = (
            now + _ROLE_CREATE_PREVIEW_TTL_SECONDS,
            plan["owner_user_id"],
            plan["name"],
            plan["description"],
            plan["preview_nonce"],
        )
        _ROLE_CREATE_PREVIEWS.move_to_end(fingerprint)
        while len(_ROLE_CREATE_PREVIEWS) > _MAX_ROLE_CREATE_PREVIEWS:
            _ROLE_CREATE_PREVIEWS.popitem(last=False)


def _role_create_preview(
    fingerprint: str, *, consume: bool = False
) -> dict[str, Any] | None:
    with _ROLE_CREATE_PREVIEW_LOCK:
        _purge_role_create_previews(time.monotonic())
        record = (
            _ROLE_CREATE_PREVIEWS.pop(fingerprint, None)
            if consume
            else _ROLE_CREATE_PREVIEWS.get(fingerprint)
        )
        if record is None:
            return None
        return {
            "plan_sha256": fingerprint,
            "owner_user_id": record[1],
            "name": record[2],
            "description": record[3],
            "preview_nonce": record[4],
        }


def _role_update_plan(
    target: dict[str, Any],
    patch: dict[str, Any],
    owner_id: str,
    nonce: str,
) -> dict[str, Any]:
    plan: dict[str, Any] = {
        "action": "update",
        "scope": "controller_role",
        "owner_user_id": owner_id,
        "target": copy.deepcopy(target),
        "patch": copy.deepcopy(patch),
        "preview_nonce": nonce,
        "preview_ttl_seconds": _ROLE_UPDATE_PREVIEW_TTL_SECONDS,
        "effects": ["Update selected metadata on one non-built-in GNS3 access role."],
    }
    canonical = json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    plan["plan_sha256"] = hashlib.sha256(
        canonical.encode("utf-8", errors="strict")
    ).hexdigest()
    return plan


def _purge_role_update_previews(now: float) -> None:
    expired = [
        fingerprint
        for fingerprint, (expires_at, _owner, _target, _patch, _nonce)
        in _ROLE_UPDATE_PREVIEWS.items()
        if expires_at <= now
    ]
    for fingerprint in expired:
        _ROLE_UPDATE_PREVIEWS.pop(fingerprint, None)


def _store_role_update_preview(plan: dict[str, Any]) -> None:
    fingerprint = plan["plan_sha256"]
    with _ROLE_UPDATE_PREVIEW_LOCK:
        now = time.monotonic()
        _purge_role_update_previews(now)
        _ROLE_UPDATE_PREVIEWS[fingerprint] = (
            now + _ROLE_UPDATE_PREVIEW_TTL_SECONDS,
            plan["owner_user_id"],
            copy.deepcopy(plan["target"]),
            copy.deepcopy(plan["patch"]),
            plan["preview_nonce"],
        )
        _ROLE_UPDATE_PREVIEWS.move_to_end(fingerprint)
        while len(_ROLE_UPDATE_PREVIEWS) > _MAX_ROLE_UPDATE_PREVIEWS:
            _ROLE_UPDATE_PREVIEWS.popitem(last=False)


def _role_update_preview(
    fingerprint: str, *, consume: bool = False
) -> dict[str, Any] | None:
    with _ROLE_UPDATE_PREVIEW_LOCK:
        _purge_role_update_previews(time.monotonic())
        record = (
            _ROLE_UPDATE_PREVIEWS.pop(fingerprint, None)
            if consume
            else _ROLE_UPDATE_PREVIEWS.get(fingerprint)
        )
        if record is None:
            return None
        return {
            "plan_sha256": fingerprint,
            "owner_user_id": record[1],
            "target": copy.deepcopy(record[2]),
            "patch": copy.deepcopy(record[3]),
            "preview_nonce": record[4],
        }


def _role_privilege_plan(
    action: str,
    target: dict[str, Any],
    privilege: dict[str, str | None],
    owner_id: str,
    desired_assignment: bool,
    nonce: str,
) -> dict[str, Any]:
    assignment_before = any(
        item["privilege_id"] == privilege["privilege_id"]
        for item in target["privileges"]
    )
    plan: dict[str, Any] = {
        "action": action,
        "scope": "controller_role",
        "owner_user_id": owner_id,
        "target": copy.deepcopy(target),
        "privilege": dict(privilege),
        "assignment_before": assignment_before,
        "desired_assignment": desired_assignment,
        "preview_nonce": nonce,
        "preview_ttl_seconds": _ROLE_PRIVILEGE_PREVIEW_TTL_SECONDS,
        "effects": [
            "Change one role privilege assignment; effective rights are not computed."
        ],
        "access_effect": (
            "Role privilege changes may affect access through ACEs; effective rights are not computed."
        ),
    }
    canonical = json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    plan["plan_sha256"] = hashlib.sha256(
        canonical.encode("utf-8", errors="strict")
    ).hexdigest()
    return plan


def _purge_role_privilege_previews(now: float) -> None:
    expired = [
        fingerprint
        for fingerprint, (expires_at, *_rest)
        in _ROLE_PRIVILEGE_PREVIEWS.items()
        if expires_at <= now
    ]
    for fingerprint in expired:
        _ROLE_PRIVILEGE_PREVIEWS.pop(fingerprint, None)


def _store_role_privilege_preview(plan: dict[str, Any]) -> None:
    fingerprint = plan["plan_sha256"]
    with _ROLE_PRIVILEGE_PREVIEW_LOCK:
        now = time.monotonic()
        _purge_role_privilege_previews(now)
        _ROLE_PRIVILEGE_PREVIEWS[fingerprint] = (
            now + _ROLE_PRIVILEGE_PREVIEW_TTL_SECONDS,
            plan["owner_user_id"],
            copy.deepcopy(plan["target"]),
            dict(plan["privilege"]),
            plan["desired_assignment"],
            plan["preview_nonce"],
            plan["action"],
        )
        _ROLE_PRIVILEGE_PREVIEWS.move_to_end(fingerprint)
        while len(_ROLE_PRIVILEGE_PREVIEWS) > _MAX_ROLE_PRIVILEGE_PREVIEWS:
            _ROLE_PRIVILEGE_PREVIEWS.popitem(last=False)


def _role_privilege_preview(
    fingerprint: str, *, consume: bool = False
) -> dict[str, Any] | None:
    with _ROLE_PRIVILEGE_PREVIEW_LOCK:
        _purge_role_privilege_previews(time.monotonic())
        record = (
            _ROLE_PRIVILEGE_PREVIEWS.pop(fingerprint, None)
            if consume
            else _ROLE_PRIVILEGE_PREVIEWS.get(fingerprint)
        )
        if record is None:
            return None
        return {
            "plan_sha256": fingerprint,
            "owner_user_id": record[1],
            "target": copy.deepcopy(record[2]),
            "privilege": dict(record[3]),
            "desired_assignment": record[4],
            "preview_nonce": record[5],
            "action": record[6],
        }


def _group_membership_plan(
    action: str,
    group: dict[str, Any],
    user_id: str,
    current_member: bool,
    owner_id: str,
    nonce: str,
) -> dict[str, Any]:
    desired_member = action == "add_member"
    effect = (
        "Add one group member; group ACEs may affect access and effective rights are not computed."
        if desired_member
        else "Remove one group member; group ACEs may affect access and effective rights are not computed."
    )
    plan: dict[str, Any] = {
        "action": action,
        "scope": "controller_group_membership",
        "owner_user_id": owner_id,
        "group": dict(group),
        "user_id": user_id,
        "current_member": current_member,
        "desired_member": desired_member,
        "preview_nonce": nonce,
        "preview_ttl_seconds": _GROUP_MEMBERSHIP_PREVIEW_TTL_SECONDS,
        "access_effect": "Group ACEs may affect access; effective rights are not computed.",
        "effects": [effect],
    }
    canonical = json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    plan["plan_sha256"] = hashlib.sha256(
        canonical.encode("utf-8", errors="strict")
    ).hexdigest()
    return plan


def _purge_group_membership_previews(now: float) -> None:
    expired = [
        fingerprint
        for fingerprint, (expires_at, _owner, _group, _user, _current, _desired, _nonce)
        in _GROUP_MEMBERSHIP_PREVIEWS.items()
        if expires_at <= now
    ]
    for fingerprint in expired:
        _GROUP_MEMBERSHIP_PREVIEWS.pop(fingerprint, None)


def _store_group_membership_preview(plan: dict[str, Any]) -> None:
    fingerprint = plan["plan_sha256"]
    with _GROUP_MEMBERSHIP_PREVIEW_LOCK:
        now = time.monotonic()
        _purge_group_membership_previews(now)
        _GROUP_MEMBERSHIP_PREVIEWS[fingerprint] = (
            now + _GROUP_MEMBERSHIP_PREVIEW_TTL_SECONDS,
            plan["owner_user_id"],
            dict(plan["group"]),
            plan["user_id"],
            plan["current_member"],
            plan["desired_member"],
            plan["preview_nonce"],
        )
        _GROUP_MEMBERSHIP_PREVIEWS.move_to_end(fingerprint)
        while len(_GROUP_MEMBERSHIP_PREVIEWS) > _MAX_GROUP_MEMBERSHIP_PREVIEWS:
            _GROUP_MEMBERSHIP_PREVIEWS.popitem(last=False)


def _group_membership_preview(
    fingerprint: str, *, consume: bool = False
) -> dict[str, Any] | None:
    with _GROUP_MEMBERSHIP_PREVIEW_LOCK:
        _purge_group_membership_previews(time.monotonic())
        record = (
            _GROUP_MEMBERSHIP_PREVIEWS.pop(fingerprint, None)
            if consume
            else _GROUP_MEMBERSHIP_PREVIEWS.get(fingerprint)
        )
        if record is None:
            return None
        return {
            "plan_sha256": fingerprint,
            "owner_user_id": record[1],
            "group": dict(record[2]),
            "user_id": record[3],
            "current_member": record[4],
            "desired_member": record[5],
            "preview_nonce": record[6],
        }


def _access_acl_snapshot_sha256(records: list[dict[str, Any]]) -> str:
    canonical = json.dumps(records, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8", errors="strict")).hexdigest()


def _role_delete_plan(
    target: dict[str, Any],
    role_aces: list[dict[str, Any]],
    path_aces: list[dict[str, Any]],
    owner_id: str,
    nonce: str,
) -> dict[str, Any]:
    plan: dict[str, Any] = {
        "action": "delete",
        "scope": "controller_role",
        "owner_user_id": owner_id,
        "target": copy.deepcopy(target),
        "role_ace_count": len(role_aces),
        "role_ace_samples": [
            dict(ace) for ace in role_aces[:_ROLE_DELETE_ACE_SAMPLE_LIMIT]
        ],
        "role_ace_samples_truncated": len(role_aces) > _ROLE_DELETE_ACE_SAMPLE_LIMIT,
        "role_ace_snapshot_sha256": _access_acl_snapshot_sha256(role_aces),
        "path_ace_count": len(path_aces),
        "path_aces": [dict(ace) for ace in path_aces],
        "path_ace_snapshot_sha256": _access_acl_snapshot_sha256(path_aces),
        "preview_nonce": nonce,
        "preview_ttl_seconds": _ROLE_DELETE_PREVIEW_TTL_SECONDS,
        "limits": {
            "acl_response_bytes": ACCESS_ACL_RESPONSE_BYTES,
            "acl_entry_limit": ACCESS_ACL_ENTRY_LIMIT,
            "acl_path_characters": ACCESS_ACL_PATH_LIMIT,
            "role_ace_sample_limit": _ROLE_DELETE_ACE_SAMPLE_LIMIT,
            "path_ace_cleanup_limit": _ROLE_DELETE_PATH_ACE_LIMIT,
            "delete_concurrency": _ROLE_DELETE_CLEANUP_CONCURRENCY,
            "deadline_seconds": int(_ROLE_DELETE_DEADLINE_SECONDS),
            "output_bytes": _OUTPUT_BYTES,
        },
        "effects": [
            "Delete one non-built-in GNS3 role; assigned privileges and role-bound ACEs cascade.",
            "Clean up only preflighted /roles/{uuid} path ACEs by exact ACE ID when unchanged.",
            "Role deletion and path-scope cleanup are separate writes without rollback.",
            "Role and ACE changes may affect access; effective rights are not computed.",
        ],
    }
    canonical = json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    plan["plan_sha256"] = hashlib.sha256(
        canonical.encode("utf-8", errors="strict")
    ).hexdigest()
    return plan


def _purge_role_delete_previews(now: float) -> None:
    expired = [
        fingerprint
        for fingerprint, (expires_at, _record) in _ROLE_DELETE_PREVIEWS.items()
        if expires_at <= now
    ]
    for fingerprint in expired:
        _ROLE_DELETE_PREVIEWS.pop(fingerprint, None)


def _store_role_delete_preview(plan: dict[str, Any]) -> None:
    fingerprint = plan["plan_sha256"]
    record = {
        "owner_user_id": plan["owner_user_id"],
        "target": copy.deepcopy(plan["target"]),
        "role_ace_count": plan["role_ace_count"],
        "role_ace_snapshot_sha256": plan["role_ace_snapshot_sha256"],
        "path_aces": copy.deepcopy(plan["path_aces"]),
        "path_ace_snapshot_sha256": plan["path_ace_snapshot_sha256"],
        "preview_nonce": plan["preview_nonce"],
    }
    with _ROLE_DELETE_PREVIEW_LOCK:
        now = time.monotonic()
        _purge_role_delete_previews(now)
        _ROLE_DELETE_PREVIEWS[fingerprint] = (
            now + _ROLE_DELETE_PREVIEW_TTL_SECONDS,
            record,
        )
        _ROLE_DELETE_PREVIEWS.move_to_end(fingerprint)
        while len(_ROLE_DELETE_PREVIEWS) > _MAX_ROLE_DELETE_PREVIEWS:
            _ROLE_DELETE_PREVIEWS.popitem(last=False)


def _role_delete_preview(
    fingerprint: str, *, consume: bool = False
) -> dict[str, Any] | None:
    with _ROLE_DELETE_PREVIEW_LOCK:
        _purge_role_delete_previews(time.monotonic())
        entry = (
            _ROLE_DELETE_PREVIEWS.pop(fingerprint, None)
            if consume
            else _ROLE_DELETE_PREVIEWS.get(fingerprint)
        )
        if entry is None:
            return None
        return {"plan_sha256": fingerprint, **copy.deepcopy(entry[1])}


def _group_delete_plan(
    target: dict[str, Any],
    member_ids: list[str],
    group_aces: list[dict[str, Any]],
    path_aces: list[dict[str, Any]],
    owner_id: str,
    nonce: str,
) -> dict[str, Any]:
    plan: dict[str, Any] = {
        "action": "delete",
        "scope": "controller_group",
        "owner_user_id": owner_id,
        "target": dict(target),
        "member_count": len(member_ids),
        "members": [{"user_id": member_id} for member_id in member_ids],
        "group_ace_count": len(group_aces),
        "group_ace_samples": [dict(ace) for ace in group_aces[:32]],
        "group_ace_samples_truncated": len(group_aces) > 32,
        "group_ace_snapshot_sha256": _access_acl_snapshot_sha256(group_aces),
        "path_ace_count": len(path_aces),
        "path_aces": [dict(ace) for ace in path_aces],
        "path_ace_snapshot_sha256": _access_acl_snapshot_sha256(path_aces),
        "preview_nonce": nonce,
        "preview_ttl_seconds": _GROUP_DELETE_PREVIEW_TTL_SECONDS,
        "limits": {
            "acl_response_bytes": ACCESS_ACL_RESPONSE_BYTES,
            "acl_entry_limit": ACCESS_ACL_ENTRY_LIMIT,
            "acl_path_characters": ACCESS_ACL_PATH_LIMIT,
            "member_limit": _GROUP_MEMBER_LIMIT,
            "path_ace_cleanup_limit": _GROUP_DELETE_PATH_ACE_LIMIT,
            "delete_concurrency": _GROUP_DELETE_CLEANUP_CONCURRENCY,
            "deadline_seconds": int(_GROUP_DELETE_DEADLINE_SECONDS),
            "output_bytes": _OUTPUT_BYTES,
        },
        "effects": [
            "Delete one non-built-in GNS3 group; memberships and group-bound ACEs cascade.",
            "Attempt best-effort cleanup of preflighted /groups/{uuid} path ACEs by exact ACE ID.",
            "Group deletion and path-scope cleanup are separate writes without rollback.",
            "Membership and ACE changes may affect access; effective rights are not computed.",
        ],
    }
    canonical = json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    plan["plan_sha256"] = hashlib.sha256(
        canonical.encode("utf-8", errors="strict")
    ).hexdigest()
    return plan


def _purge_group_delete_previews(now: float) -> None:
    expired = [
        fingerprint
        for fingerprint, (expires_at, _record) in _GROUP_DELETE_PREVIEWS.items()
        if expires_at <= now
    ]
    for fingerprint in expired:
        _GROUP_DELETE_PREVIEWS.pop(fingerprint, None)


def _store_group_delete_preview(plan: dict[str, Any]) -> None:
    fingerprint = plan["plan_sha256"]
    record = {
        "owner_user_id": plan["owner_user_id"],
        "target": dict(plan["target"]),
        "members": [member["user_id"] for member in plan["members"]],
        "group_ace_count": plan["group_ace_count"],
        "group_ace_snapshot_sha256": plan["group_ace_snapshot_sha256"],
        "path_aces": [dict(ace) for ace in plan["path_aces"]],
        "path_ace_snapshot_sha256": plan["path_ace_snapshot_sha256"],
        "preview_nonce": plan["preview_nonce"],
    }
    with _GROUP_DELETE_PREVIEW_LOCK:
        now = time.monotonic()
        _purge_group_delete_previews(now)
        _GROUP_DELETE_PREVIEWS[fingerprint] = (
            now + _GROUP_DELETE_PREVIEW_TTL_SECONDS,
            record,
        )
        _GROUP_DELETE_PREVIEWS.move_to_end(fingerprint)
        while len(_GROUP_DELETE_PREVIEWS) > _MAX_GROUP_DELETE_PREVIEWS:
            _GROUP_DELETE_PREVIEWS.popitem(last=False)


def _group_delete_preview(
    fingerprint: str, *, consume: bool = False
) -> dict[str, Any] | None:
    with _GROUP_DELETE_PREVIEW_LOCK:
        _purge_group_delete_previews(time.monotonic())
        entry = (
            _GROUP_DELETE_PREVIEWS.pop(fingerprint, None)
            if consume
            else _GROUP_DELETE_PREVIEWS.get(fingerprint)
        )
        if entry is None:
            return None
        return {"plan_sha256": fingerprint, **copy.deepcopy(entry[1])}


async def _read_verified_user_admin(
    gns3: "IGns3Client",
    *,
    enabled: bool,
    deadline: float,
    operation: str = "user management",
) -> tuple[str | None, str | None]:
    try:
        await asyncio.wait_for(
            require_verified_superadmin(
                gns3, enabled=enabled, operation=operation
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


async def _read_access_group_inventory(
    gns3: "IGns3Client", deadline: float
) -> tuple[list[dict[str, Any]] | None, str | None]:
    try:
        raw = await asyncio.wait_for(
            gns3.get_user_groups(max_response_bytes=_GROUP_RESPONSE_BYTES),
            timeout=min(20.0, _within_deadline(deadline)),
        )
    except asyncio.CancelledError:
        raise
    except asyncio.TimeoutError:
        return None, "deadline_exceeded"
    except Exception as exc:
        return None, _read_error_category(exc)
    if not isinstance(raw, list) or len(raw) > _GROUP_LIMIT:
        return None, "invalid_upstream_response"
    try:
        groups = [_normalize_access_group(item) for item in raw]
        ids = [item["user_group_id"] for item in groups]
        names = [item["name"] for item in groups if item["name"] is not None]
        if len(set(ids)) != len(ids) or len(set(names)) != len(names):
            return None, "invalid_upstream_response"
        groups.sort(key=lambda item: item["user_group_id"])
    except (TypeError, ValueError, OverflowError):
        return None, "invalid_upstream_response"
    if asyncio.get_running_loop().time() > deadline:
        return None, "deadline_exceeded"
    return groups, None


async def _read_access_role_inventory(
    gns3: "IGns3Client", deadline: float
) -> tuple[list[dict[str, Any]] | None, str | None]:
    try:
        raw = await asyncio.wait_for(
            gns3.get_roles(max_response_bytes=_ROLE_RESPONSE_BYTES),
            timeout=min(20.0, _within_deadline(deadline)),
        )
    except asyncio.CancelledError:
        raise
    except asyncio.TimeoutError:
        return None, "deadline_exceeded"
    except Exception as exc:
        return None, _read_error_category(exc)
    if not isinstance(raw, list) or len(raw) > _ROLE_LIMIT:
        return None, "invalid_upstream_response"
    try:
        roles = [_normalize_access_role(item) for item in raw]
        ids = [item["role_id"] for item in roles]
        names = [item["name"] for item in roles if item["name"] is not None]
        if len(set(ids)) != len(ids) or len(set(names)) != len(names):
            return None, "invalid_upstream_response"
        roles.sort(key=lambda item: item["role_id"])
    except (TypeError, ValueError, OverflowError, UnicodeEncodeError):
        return None, "invalid_upstream_response"
    if asyncio.get_running_loop().time() > deadline:
        return None, "deadline_exceeded"
    return roles, None


async def _read_access_role_detail(
    gns3: "IGns3Client", role_id: str, deadline: float
) -> tuple[dict[str, Any] | None, str | None]:
    try:
        raw = await asyncio.wait_for(
            gns3.get_role(role_id, max_response_bytes=_ROLE_RESPONSE_BYTES),
            timeout=min(20.0, _within_deadline(deadline)),
        )
    except asyncio.CancelledError:
        raise
    except asyncio.TimeoutError:
        return None, "deadline_exceeded"
    except Exception as exc:
        if getattr(getattr(exc, "response", None), "status_code", None) == 404:
            return None, "role_not_found"
        return None, _read_error_category(exc)
    try:
        role = _normalize_access_role(raw)
    except (TypeError, ValueError, OverflowError, UnicodeEncodeError):
        return None, "invalid_upstream_response"
    if role["role_id"] != role_id:
        return None, "invalid_upstream_response"
    if asyncio.get_running_loop().time() > deadline:
        return None, "deadline_exceeded"
    return role, None


def _normalize_role_patch(raw: Any) -> dict[str, str | None]:
    if not isinstance(raw, dict) or not raw or set(raw) - {"name", "description"}:
        raise ValueError("invalid role patch")
    patch: dict[str, str | None] = {}
    if "name" in raw:
        name = _bounded_text(raw["name"], limit=_ROLE_NAME_LIMIT)
        if name is None:
            raise ValueError("invalid role name")
        name.encode("utf-8", errors="strict")
        patch["name"] = name
    if "description" in raw:
        description = _bounded_text(
            raw["description"], limit=_TEXT_LIMIT, optional=True
        )
        if description is not None:
            description.encode("utf-8", errors="strict")
        patch["description"] = description
    return patch


async def _read_access_group_detail(
    gns3: "IGns3Client", group_id: str, deadline: float
) -> tuple[dict[str, Any] | None, str | None]:
    try:
        raw = await asyncio.wait_for(
            gns3.get_user_group(group_id, max_response_bytes=_GROUP_RESPONSE_BYTES),
            timeout=min(20.0, _within_deadline(deadline)),
        )
    except asyncio.CancelledError:
        raise
    except asyncio.TimeoutError:
        return None, "deadline_exceeded"
    except Exception as exc:
        if getattr(getattr(exc, "response", None), "status_code", None) == 404:
            return None, "group_not_found"
        return None, _read_error_category(exc)
    try:
        group = _normalize_access_group(raw)
        if group["user_group_id"] != group_id:
            return None, "invalid_upstream_response"
    except (TypeError, ValueError, OverflowError):
        return None, "invalid_upstream_response"
    if asyncio.get_running_loop().time() > deadline:
        return None, "deadline_exceeded"
    return group, None


async def _read_access_group_members(
    gns3: "IGns3Client", group_id: str, deadline: float
) -> tuple[dict[str, Any] | None, list[str] | None, str | None]:
    group, group_error = await _read_access_group_detail(gns3, group_id, deadline)
    if group_error is not None or group is None:
        return None, None, group_error or "invalid_upstream_response"
    member_ids, member_error = await _read_access_group_member_ids(
        gns3, group_id, deadline
    )
    if member_error is not None or member_ids is None:
        return None, None, member_error or "invalid_upstream_response"
    return group, member_ids, None


async def _read_access_group_member_ids(
    gns3: "IGns3Client", group_id: str, deadline: float
) -> tuple[list[str] | None, str | None]:
    try:
        raw = await asyncio.wait_for(
            gns3.get_user_group_members(
                group_id, max_response_bytes=_GROUP_MEMBER_RESPONSE_BYTES
            ),
            timeout=min(20.0, _within_deadline(deadline)),
        )
    except asyncio.CancelledError:
        raise
    except asyncio.TimeoutError:
        return None, "deadline_exceeded"
    except Exception as exc:
        if getattr(getattr(exc, "response", None), "status_code", None) == 404:
            return None, "group_not_found"
        return None, _read_error_category(exc)
    if not isinstance(raw, list) or len(raw) > _GROUP_MEMBER_LIMIT:
        return None, "invalid_upstream_response"
    try:
        member_ids = [_canonical_uuid(item.get("user_id")) for item in raw if isinstance(item, dict)]
        if len(member_ids) != len(raw) or len(set(member_ids)) != len(member_ids):
            return None, "invalid_upstream_response"
        member_ids.sort()
    except (TypeError, ValueError, OverflowError):
        return None, "invalid_upstream_response"
    if asyncio.get_running_loop().time() > deadline:
        return None, "deadline_exceeded"
    return member_ids, None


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


def _safe_user_update_patch(
    patch: AccessUserUpdatePatch,
) -> tuple[dict[str, Any] | None, str | None]:
    if not isinstance(patch, AccessUserUpdatePatch):
        return None, "invalid_patch"
    supplied = set(patch.model_fields_set)
    allowed = {"username", "email", "full_name", "is_active", "password"}
    if not supplied <= allowed:
        return None, "invalid_patch"
    if not supplied:
        return None, "empty_patch"

    public: dict[str, Any] = {}
    password: str | None = None
    password_bytes: bytes | None = None
    for field in supplied:
        value = getattr(patch, field)
        if field == "password":
            if not isinstance(value, SecretStr):
                return None, "invalid_password"
            password = value.get_secret_value()
            if not 8 <= len(password) <= 100:
                return None, "invalid_password"
            try:
                password_bytes = password.encode("utf-8", errors="strict")
            except UnicodeEncodeError:
                return None, "invalid_password"
            continue
        if field == "is_active":
            if type(value) is not bool:
                return None, "invalid_patch"
            public[field] = value
            continue
        if value is None:
            public[field] = None
            continue
        if not isinstance(value, str) or _CONTROL_CHARACTERS.search(value):
            return None, "invalid_patch"
        if field == "username" and _USER_CREATE_USERNAME_PATTERN.fullmatch(value) is None:
            return None, "invalid_username"
        if field == "email" and (
            not value
            or len(value) > 320
            or value != value.strip()
            or _USER_CREATE_EMAIL_PATTERN.fullmatch(value) is None
            or _API_KEY_SECRET_PATTERN.search(value)
        ):
            return None, "invalid_email"
        if field == "full_name" and (
            len(value) > 512 or _API_KEY_SECRET_PATTERN.search(value)
        ):
            return None, "invalid_profile"
        public[field] = value

    profile_values = [value for value in public.values() if isinstance(value, str)]
    if password is not None and any(
        password.casefold() in value.casefold() for value in profile_values
    ):
        return None, "invalid_profile"
    return {
        "public": public,
        "password": password,
        "password_bytes": password_bytes,
    }, None


def _user_email_equal(left: Any, right: Any) -> bool:
    if left is None or right is None:
        return left is right
    return isinstance(left, str) and isinstance(right, str) and left.casefold() == right.casefold()


def _prepare_user_update_public(
    users: list[dict[str, Any]],
    target: dict[str, Any],
    submitted: dict[str, Any],
) -> tuple[dict[str, Any] | None, str | None]:
    if target["is_superadmin"] and submitted.get("is_active") is False:
        return None, "protected_target"
    changes: dict[str, Any] = {}
    for field, value in submitted.items():
        current = target.get(field)
        unchanged = (
            _user_email_equal(current, value)
            if field == "email"
            else current == value
        )
        if unchanged:
            continue
        if field in {"username", "email"} and isinstance(value, str):
            for user in users:
                if user["user_id"] == target["user_id"]:
                    continue
                existing = user.get(field)
                collision = (
                    _user_email_equal(existing, value)
                    if field == "email"
                    else existing == value
                )
                if collision:
                    return None, "user_conflict"
        changes[field] = value
    return changes, None


def _user_update_password_binding(password_bytes: bytes | None) -> str:
    if password_bytes is None:
        return "password_not_requested"
    return hmac.new(
        _USER_UPDATE_BINDING_KEY,
        password_bytes,
        hashlib.sha256,
    ).hexdigest()


def _user_update_plan(
    target: dict[str, Any],
    owner_id: str,
    changes: dict[str, Any],
    password_binding: str,
    nonce: str,
) -> dict[str, Any]:
    desired = {
        "username": target["username"],
        "email": target["email"],
        "full_name": target["full_name"],
        "is_active": target["is_active"],
    }
    desired.update(changes)
    changed = {
        field: desired[field] != target[field]
        for field in ("username", "email", "full_name", "is_active")
    }
    password_requested = password_binding != "password_not_requested"
    plan: dict[str, Any] = {
        "action": "update",
        "scope": "controller_user",
        "owner_user_id": owner_id,
        "target": {
            key: target[key]
            for key in (
                "user_id",
                "username",
                "is_active",
                "email",
                "full_name",
                "is_superadmin",
            )
        },
        "desired_username": desired["username"],
        "desired_email": desired["email"],
        "desired_full_name": desired["full_name"],
        "desired_is_active": desired["is_active"],
        "username_changed": changed["username"],
        "email_changed": changed["email"],
        "full_name_changed": changed["full_name"],
        "is_active_changed": changed["is_active"],
        "password_change_requested": password_requested,
        "username_login_effect": (
            "unchanged"
            if not changed["username"]
            else "cleared_username_may_disable_password_login"
            if desired["username"] is None
            else "changed"
        ),
        "password_confirmation": (
            "Re-enter the exact same password when confirming if requested; "
            "it is never stored in the plan."
        ),
        "preview_nonce": nonce,
        "preview_ttl_seconds": _USER_UPDATE_PREVIEW_TTL_SECONDS,
        "conditional_update": "unsupported; GNS3 has no ETag or If-Match for this route",
        "effects": [
            "Update one GNS3 user profile; a password change cannot be verified by read-back."
        ],
    }
    hash_payload = {"plan": plan, "password_binding": password_binding}
    canonical = json.dumps(
        hash_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    plan["plan_sha256"] = hashlib.sha256(canonical.encode("utf-8", errors="strict")).hexdigest()
    return plan


def _purge_user_update_previews(now: float) -> None:
    expired = [
        fingerprint
        for fingerprint, (expires_at, *_rest) in _USER_UPDATE_PREVIEWS.items()
        if expires_at <= now
    ]
    for fingerprint in expired:
        _USER_UPDATE_PREVIEWS.pop(fingerprint, None)


def _store_user_update_preview(
    plan: dict[str, Any], changes: dict[str, Any], password_binding: str
) -> None:
    fingerprint = plan["plan_sha256"]
    with _USER_UPDATE_PREVIEW_LOCK:
        now = time.monotonic()
        _purge_user_update_previews(now)
        _USER_UPDATE_PREVIEWS[fingerprint] = (
            now + _USER_UPDATE_PREVIEW_TTL_SECONDS,
            plan["owner_user_id"],
            plan["target"]["user_id"],
            dict(changes),
            password_binding,
            plan["preview_nonce"],
        )
        _USER_UPDATE_PREVIEWS.move_to_end(fingerprint)
        while len(_USER_UPDATE_PREVIEWS) > _MAX_USER_UPDATE_PREVIEWS:
            _USER_UPDATE_PREVIEWS.popitem(last=False)


def _user_update_preview(fingerprint: str, *, consume: bool = False) -> dict[str, Any] | None:
    with _USER_UPDATE_PREVIEW_LOCK:
        _purge_user_update_previews(time.monotonic())
        record = (
            _USER_UPDATE_PREVIEWS.pop(fingerprint, None)
            if consume
            else _USER_UPDATE_PREVIEWS.get(fingerprint)
        )
        if record is None:
            return None
        return {
            "plan_sha256": fingerprint,
            "owner_user_id": record[1],
            "target_user_id": record[2],
            "changes": dict(record[3]),
            "password_binding": record[4],
            "preview_nonce": record[5],
        }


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


def _user_delete_plan(
    target: dict[str, Any], owner_id: str, nonce: str
) -> dict[str, Any]:
    plan: dict[str, Any] = {
        "action": "delete",
        "scope": "controller_user",
        "owner_user_id": owner_id,
        "target": {
            key: target[key]
            for key in (
                "user_id",
                "username",
                "is_active",
                "email",
                "full_name",
                "is_superadmin",
            )
        },
        "required_privilege": "User.Allocate",
        "membership_cascade": (
            "GNS3 removes direct project membership rows through the user foreign-key cascade."
        ),
        "ace_cascade": "GNS3 removes direct ACE rows through the user foreign-key cascade.",
        "ace_path_cleanup": "GNS3 then explicitly cleans the /users/{user_id} ACE path.",
        "conditional_delete": "unsupported; GNS3 has no ETag or If-Match for this route",
        "preview_nonce": nonce,
        "preview_ttl_seconds": _USER_DELETE_PREVIEW_TTL_SECONDS,
        "effects": ["Permanently delete this user; this action cannot be undone."],
    }
    canonical = json.dumps(
        plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    plan["plan_sha256"] = hashlib.sha256(
        canonical.encode("utf-8", errors="strict")
    ).hexdigest()
    return plan


def _purge_user_delete_previews(now: float) -> None:
    expired = [
        fingerprint
        for fingerprint, (expires_at, *_rest) in _USER_DELETE_PREVIEWS.items()
        if expires_at <= now
    ]
    for fingerprint in expired:
        _USER_DELETE_PREVIEWS.pop(fingerprint, None)


def _store_user_delete_preview(plan: dict[str, Any]) -> None:
    fingerprint = plan["plan_sha256"]
    with _USER_DELETE_PREVIEW_LOCK:
        now = time.monotonic()
        _purge_user_delete_previews(now)
        _USER_DELETE_PREVIEWS[fingerprint] = (
            now + _USER_DELETE_PREVIEW_TTL_SECONDS,
            plan["owner_user_id"],
            dict(plan["target"]),
            plan["preview_nonce"],
        )
        _USER_DELETE_PREVIEWS.move_to_end(fingerprint)
        while len(_USER_DELETE_PREVIEWS) > _MAX_USER_DELETE_PREVIEWS:
            _USER_DELETE_PREVIEWS.popitem(last=False)


def _user_delete_preview(
    fingerprint: str, *, consume: bool = False
) -> dict[str, Any] | None:
    with _USER_DELETE_PREVIEW_LOCK:
        _purge_user_delete_previews(time.monotonic())
        record = (
            _USER_DELETE_PREVIEWS.pop(fingerprint, None)
            if consume
            else _USER_DELETE_PREVIEWS.get(fingerprint)
        )
        if record is None:
            return None
        return {
            "plan_sha256": fingerprint,
            "owner_user_id": record[1],
            "target": dict(record[2]),
            "preview_nonce": record[3],
        }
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
    patch: AccessUserUpdatePatch | None = None,
    confirm: Any = False,
    expected_plan_sha256: Any = None,
) -> str:
    """Read users or preview/confirm one user create, update, or delete."""
    if action == "create":
        if user_id is not None or patch is not None:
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
    if action == "update":
        if (
            username is not None
            or email is not None
            or full_name is not None
            or password is not None
            or patch is None
        ):
            return _failure("invalid_arguments")
        try:
            target_id = _canonical_uuid(user_id)
        except (TypeError, ValueError, OverflowError):
            return _failure("invalid_target")
        return await access_user_update_impl(
            gns3,
            target_user_id=target_id,
            patch=patch,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
            admin_profile_enabled=admin_profile_enabled,
        )
    if action == "delete":
        if (
            username is not None
            or email is not None
            or full_name is not None
            or password is not None
            or patch is not None
        ):
            return _failure("invalid_arguments")
        try:
            target_id = _canonical_uuid(user_id)
        except (TypeError, ValueError, OverflowError):
            return _failure("invalid_target")
        return await access_user_delete_impl(
            gns3,
            target_user_id=target_id,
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
        or patch is not None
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


async def _readback_user_delete(
    gns3: "IGns3Client", *, user_id: str, deadline: float
) -> tuple[str, dict[str, Any] | None]:
    try:
        raw = await asyncio.wait_for(
            gns3.get_user(user_id, max_response_bytes=_USER_RESPONSE_BYTES),
            timeout=min(20.0, _within_deadline(deadline)),
        )
        observed = _normalize_access_user(raw)
        if observed["user_id"] != user_id:
            return "unknown", None
        return "observed", observed
    except asyncio.CancelledError:
        raise
    except asyncio.TimeoutError:
        return "unknown", None
    except Exception as exc:
        if getattr(getattr(exc, "response", None), "status_code", None) == 404:
            return "not_observed", None
        return "unknown", None


def _access_user_delete_uncertain(
    plan: dict[str, Any],
    category: str,
    *,
    acknowledged: bool,
    readback_status: str,
    observed_user: dict[str, Any] | None,
) -> str:
    allowed_categories = {
        "request_rejected",
        "timeout",
        "response_too_large",
        "unexpected_status",
        "request_error",
        "unexpected_response_body",
        "invalid_response_length",
        "unexpected_response_encoding",
        "readback_unavailable",
        "desired_state_not_observed",
        "request_rejected",
    }
    if category not in allowed_categories:
        category = "request_error"
    if readback_status == "observed" and observed_user is not None:
        safe_user = observed_user
        desired_observed: bool | None = False
    elif readback_status == "not_observed":
        safe_user = None
        desired_observed = True
    else:
        safe_user = None
        desired_observed = None
        readback_status = "unknown"
    return _serialize(
        {
            "status": "uncertain",
            "action": "delete",
            "target_user_id": plan["target"]["user_id"],
            "plan_sha256": plan["plan_sha256"],
            "failure_category": category,
            "controller_acknowledged": acknowledged,
            "readback_status": readback_status,
            "desired_state_observed": desired_observed,
            "observed_user": safe_user,
            "causality_established": False,
            "automatic_retry": False,
            "recovery": (
                "Do not retry. Inspect the exact user inventory and request a fresh preview "
                "before any further change."
            ),
        }
    )


async def access_user_delete_impl(
    gns3: "IGns3Client",
    *,
    target_user_id: str,
    confirm: Any,
    expected_plan_sha256: Any,
    admin_profile_enabled: bool,
) -> str:
    """Preview and confirm one exact user deletion without automatic retry."""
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
    target = next((user for user in users if user["user_id"] == target_user_id), None)
    if target is None:
        return _failure("user_not_found")
    if target["is_superadmin"]:
        return _failure("protected_target")

    if not confirm:
        plan = _user_delete_plan(target, owner_id, secrets.token_hex(16))
        _store_user_delete_preview(plan)
        return _serialize({"status": "preview", "plan": plan})

    fingerprint = expected_plan_sha256.casefold()
    preview = _user_delete_preview(fingerprint)
    if preview is None:
        return _failure("preview_missing_or_expired")
    if (
        preview["target"] != target
        or not hmac.compare_digest(preview["owner_user_id"], owner_id)
    ):
        return _failure("plan_changed")
    plan = _user_delete_plan(target, owner_id, preview["preview_nonce"])
    if not hmac.compare_digest(plan["plan_sha256"], fingerprint):
        return _failure("plan_changed")
    try:
        ensure_mutations_allowed("GNS3 user delete")
    except MutationPolicyError:
        return _failure("mutation_blocked")
    except Exception:
        return _failure("policy_unavailable")

    consumed = _user_delete_preview(fingerprint, consume=True)
    if consumed is None:
        return _failure("preview_missing_or_expired")
    if (
        consumed["target"] != target
        or not hmac.compare_digest(consumed["owner_user_id"], owner_id)
        or not hmac.compare_digest(consumed["preview_nonce"], preview["preview_nonce"])
    ):
        return _failure("plan_changed")

    try:
        await asyncio.wait_for(
            gns3.delete_user(target_user_id),
            timeout=min(20.0, _within_deadline(deadline)),
        )
    except asyncio.CancelledError:
        raise
    except MutationPolicyError:
        return _failure("mutation_blocked")
    except asyncio.TimeoutError:
        status, observed = await _readback_user_delete(
            gns3, user_id=target_user_id, deadline=deadline
        )
        return _access_user_delete_uncertain(
            plan,
            "timeout",
            acknowledged=False,
            readback_status=status,
            observed_user=observed,
        )
    except GNS3AccessUserDeleteResponseError as exc:
        if exc.failure_category == "request_rejected":
            if exc.status_code == 404:
                status, observed = await _readback_user_delete(
                    gns3, user_id=target_user_id, deadline=deadline
                )
                return _access_user_delete_uncertain(
                    plan,
                    "request_rejected",
                    acknowledged=False,
                    readback_status=status,
                    observed_user=observed,
                )
            if exc.status_code is not None and 400 <= exc.status_code < 500:
                return _failure("request_rejected")
        category = exc.failure_category
        if category not in {
            "timeout",
            "response_too_large",
            "unexpected_status",
            "request_error",
            "unexpected_response_body",
            "invalid_response_length",
            "unexpected_response_encoding",
        }:
            category = "request_error"
        status, observed = await _readback_user_delete(
            gns3, user_id=target_user_id, deadline=deadline
        )
        return _access_user_delete_uncertain(
            plan,
            category,
            acknowledged=exc.status_code == 204,
            readback_status=status,
            observed_user=observed,
        )
    except Exception:
        status, observed = await _readback_user_delete(
            gns3, user_id=target_user_id, deadline=deadline
        )
        return _access_user_delete_uncertain(
            plan,
            "request_error",
            acknowledged=False,
            readback_status=status,
            observed_user=observed,
        )

    status, observed = await _readback_user_delete(
        gns3, user_id=target_user_id, deadline=deadline
    )
    if status != "not_observed":
        return _access_user_delete_uncertain(
            plan,
            "readback_unavailable" if status == "unknown" else "desired_state_not_observed",
            acknowledged=True,
            readback_status=status,
            observed_user=observed,
        )
    return _serialize(
        {
            "status": "deleted",
            "action": "delete",
            "target_user_id": target_user_id,
            "plan_sha256": plan["plan_sha256"],
            "controller_acknowledged": True,
            "readback_status": "not_observed",
            "desired_state_observed": True,
            "causality_established": False,
            "automatic_retry": False,
        }
    )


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


def _user_update_changed_fields(plan: dict[str, Any]) -> list[str]:
    fields = [
        field
        for field in ("username", "email", "full_name", "is_active")
        if plan[f"{field}_changed"]
    ]
    if plan["password_change_requested"]:
        fields.append("password")
    return fields


def _user_update_matches_readback(
    user: dict[str, Any], plan: dict[str, Any]
) -> bool:
    checks = {
        "username": ("username_changed", "desired_username"),
        "email": ("email_changed", "desired_email"),
        "full_name": ("full_name_changed", "desired_full_name"),
        "is_active": ("is_active_changed", "desired_is_active"),
    }
    for field, (changed_key, desired_key) in checks.items():
        if not plan[changed_key]:
            continue
        observed = user.get(field)
        desired = plan[desired_key]
        if field == "email":
            if not _user_email_equal(observed, desired):
                return False
        elif observed != desired:
            return False
    return True


async def _readback_user_update(
    gns3: "IGns3Client", *, user_id: str, deadline: float
) -> tuple[str, dict[str, Any] | None]:
    try:
        raw = await asyncio.wait_for(
            gns3.get_user(user_id, max_response_bytes=_USER_RESPONSE_BYTES),
            timeout=min(20.0, _within_deadline(deadline)),
        )
        observed = _normalize_access_user(raw)
        if observed["user_id"] != user_id:
            return "unknown", None
        return "observed", observed
    except asyncio.CancelledError:
        raise
    except asyncio.TimeoutError:
        return "unknown", None
    except Exception as exc:
        if getattr(getattr(exc, "response", None), "status_code", None) == 404:
            return "not_observed", None
        return "unknown", None


def _access_user_update_uncertain(
    plan: dict[str, Any],
    category: str,
    *,
    acknowledged: bool,
    readback_status: str,
    observed_user: dict[str, Any] | None,
    desired_observed: bool | None,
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
        "desired_state_not_observed",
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
            "action": "update",
            "plan_sha256": plan["plan_sha256"],
            "changed_fields": _user_update_changed_fields(plan),
            "failure_category": category,
            "controller_acknowledged": acknowledged,
            "readback_status": readback_status,
            "desired_state_observed": desired_observed,
            "observed_user": safe_user,
            "password_verification": (
                "unavailable_secret_not_returned_by_controller"
                if plan["password_change_requested"]
                else "not_requested"
            ),
            "causality_established": False,
            "automatic_retry": False,
            "recovery": (
                "Do not retry. Inspect the exact user record and request a fresh preview "
                "before any further change."
            ),
        }
    )


async def access_user_update_impl(
    gns3: "IGns3Client",
    *,
    target_user_id: str,
    patch: AccessUserUpdatePatch,
    confirm: Any,
    expected_plan_sha256: Any,
    admin_profile_enabled: bool,
) -> str:
    """Preview and confirm one exact partial user update without storing its password."""
    safe_patch, input_error = _safe_user_update_patch(patch)
    if input_error is not None or safe_patch is None:
        return _failure(input_error or "invalid_patch")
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
    target = next((user for user in users if user["user_id"] == target_user_id), None)
    if target is None:
        return _failure("user_not_found")

    password = safe_patch["password"]
    if password is not None and any(
        password.casefold() in str(target.get(field) or "").casefold()
        for field in ("username", "email", "full_name")
    ):
        return _failure("invalid_profile")
    changes, changes_error = _prepare_user_update_public(
        users, target, safe_patch["public"]
    )
    if changes_error is not None or changes is None:
        return _failure(changes_error or "invalid_patch")
    if not changes and password is None:
        return _failure("empty_patch")

    password_binding = _user_update_password_binding(safe_patch["password_bytes"])
    if not confirm:
        plan = _user_update_plan(
            target, owner_id, changes, password_binding, secrets.token_hex(16)
        )
        _store_user_update_preview(plan, changes, password_binding)
        return _serialize({"status": "preview", "plan": plan})

    fingerprint = expected_plan_sha256.casefold()
    preview = _user_update_preview(fingerprint)
    if preview is None:
        return _failure("preview_missing_or_expired")
    if (
        preview["target_user_id"] != target_user_id
        or preview["changes"] != changes
        or not hmac.compare_digest(preview["owner_user_id"], owner_id)
        or not hmac.compare_digest(preview["password_binding"], password_binding)
    ):
        return _failure("plan_changed")
    plan = _user_update_plan(
        target, owner_id, changes, password_binding, preview["preview_nonce"]
    )
    if not hmac.compare_digest(plan["plan_sha256"], fingerprint):
        return _failure("plan_changed")
    try:
        ensure_mutations_allowed("GNS3 user update")
    except MutationPolicyError:
        return _failure("mutation_blocked")
    except Exception:
        return _failure("policy_unavailable")

    consumed = _user_update_preview(fingerprint, consume=True)
    if consumed is None:
        return _failure("preview_missing_or_expired")
    if (
        consumed["target_user_id"] != target_user_id
        or consumed["changes"] != changes
        or not hmac.compare_digest(consumed["password_binding"], password_binding)
    ):
        return _failure("plan_changed")
    updates = dict(consumed["changes"])
    if password is not None:
        updates["password"] = password

    async def uncertain(category: str, acknowledged: bool) -> str:
        status, observed = await _readback_user_update(
            gns3, user_id=target_user_id, deadline=deadline
        )
        desired = (
            _user_update_matches_readback(observed, plan)
            if status == "observed" and observed is not None
            else None
        )
        if category == "readback_unavailable":
            category = (
                "readback_unavailable"
                if status == "unknown"
                else "desired_state_not_observed"
            )
        return _access_user_update_uncertain(
            plan,
            category,
            acknowledged=acknowledged,
            readback_status=status,
            observed_user=observed,
            desired_observed=desired,
        )

    try:
        raw_updated = await asyncio.wait_for(
            gns3.update_user(target_user_id, updates),
            timeout=min(20.0, _within_deadline(deadline)),
        )
    except asyncio.CancelledError:
        raise
    except MutationPolicyError:
        return _failure("mutation_blocked")
    except asyncio.TimeoutError:
        return await uncertain("timeout", False)
    except GNS3AccessUserUpdateResponseError as exc:
        if exc.failure_category == "request_rejected" and exc.status_code is not None:
            if exc.status_code == 404:
                return _failure("user_not_found")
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
        return await uncertain(category, exc.status_code == 200)
    except Exception:
        return await uncertain("request_error", False)

    try:
        acknowledged_user = _normalize_access_user(raw_updated)
        if acknowledged_user["user_id"] != target_user_id:
            raise ValueError("updated user ID did not match the requested ID")
    except (TypeError, ValueError, OverflowError):
        return await uncertain("response_schema_mismatch", True)
    status, observed = await _readback_user_update(
        gns3, user_id=target_user_id, deadline=deadline
    )
    if status != "observed" or observed is None:
        return _access_user_update_uncertain(
            plan,
            "readback_unavailable" if status == "unknown" else "desired_state_not_observed",
            acknowledged=True,
            readback_status=status,
            observed_user=observed,
            desired_observed=None,
        )
    if not _user_update_matches_readback(observed, plan):
        return _access_user_update_uncertain(
            plan,
            "desired_state_not_observed",
            acknowledged=True,
            readback_status="observed",
            observed_user=observed,
            desired_observed=False,
        )
    return _serialize(
        {
            "status": "updated",
            "action": "update",
            "plan_sha256": plan["plan_sha256"],
            "changed_fields": _user_update_changed_fields(plan),
            "user": observed,
            "controller_acknowledged": True,
            "readback_status": "observed",
            "desired_state_observed": True,
            "password_verification": (
                "unavailable_secret_not_returned_by_controller"
                if plan["password_change_requested"]
                else "not_requested"
            ),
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


async def _read_access_privilege_catalog(
    gns3: "IGns3Client", deadline: float
) -> tuple[list[dict[str, str | None]] | None, str | None]:
    try:
        raw = await asyncio.wait_for(
            gns3.get_privileges(max_response_bytes=_PRIVILEGE_RESPONSE_BYTES),
            timeout=min(20.0, _within_deadline(deadline)),
        )
    except asyncio.CancelledError:
        raise
    except asyncio.TimeoutError:
        return None, "deadline_exceeded"
    except Exception as exc:
        return None, _read_error_category(exc)
    if not isinstance(raw, list) or len(raw) > _PRIVILEGE_LIMIT:
        return None, "invalid_upstream_response"
    try:
        privileges = [_normalize_access_privilege(item) for item in raw]
        privilege_ids = [item["privilege_id"] for item in privileges]
        privilege_names = [item["name"] for item in privileges]
        if (
            len(set(privilege_ids)) != len(privilege_ids)
            or len(set(privilege_names)) != len(privilege_names)
        ):
            return None, "invalid_upstream_response"
        privileges.sort(key=lambda item: (item["name"] or "", item["privilege_id"] or ""))
        if asyncio.get_running_loop().time() > deadline:
            return None, "deadline_exceeded"
    except (TypeError, ValueError, OverflowError, UnicodeEncodeError):
        return None, "invalid_upstream_response"
    return privileges, None


async def access_privilege_catalog_impl(gns3: "IGns3Client") -> str:
    """Return the bounded controller privilege definitions, not user grants."""
    deadline = asyncio.get_running_loop().time() + _DEADLINE_SECONDS
    privileges, error = await _read_access_privilege_catalog(gns3, deadline)
    if error is not None or privileges is None:
        return _failure(error or "invalid_upstream_response")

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


async def access_role_impl(
    gns3: "IGns3Client",
    *,
    action: str,
    role_id: Any,
    privilege_id: Any = None,
    admin_profile_enabled: bool,
    name: Any = None,
    description: Any = None,
    patch: Any = None,
    confirm: Any = False,
    expected_plan_sha256: Any = None,
) -> str:
    """Dispatch bounded role reads and confirmed role mutations."""
    if action == "delete":
        if (
            privilege_id is not None
            or name is not None
            or description is not None
            or patch is not None
        ):
            return _failure("invalid_arguments")
        return await access_role_delete_impl(
            gns3,
            target_role_id=role_id,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
            admin_profile_enabled=admin_profile_enabled,
        )
    if action in {"grant_privilege", "revoke_privilege"}:
        if name is not None or description is not None or patch is not None:
            return _failure("invalid_arguments")
        return await access_role_privilege_impl(
            gns3,
            action=action,
            target_role_id=role_id,
            privilege_id=privilege_id,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
            admin_profile_enabled=admin_profile_enabled,
        )
    if action == "create":
        if role_id is not None or patch is not None or privilege_id is not None:
            return _failure("invalid_arguments")
        return await access_role_create_impl(
            gns3,
            name=name,
            description=description,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
            admin_profile_enabled=admin_profile_enabled,
        )
    if action == "update":
        if name is not None or description is not None or privilege_id is not None:
            return _failure("invalid_arguments")
        return await access_role_update_impl(
            gns3,
            target_role_id=role_id,
            patch=patch,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
            admin_profile_enabled=admin_profile_enabled,
        )
    if action not in {"list", "get"}:
        return _failure("invalid_action")
    if (
        name is not None
        or description is not None
        or patch is not None
        or privilege_id is not None
        or confirm is not False
        or expected_plan_sha256 is not None
    ):
        return _failure("invalid_arguments")
    if action == "list":
        if role_id is not None:
            return _failure("invalid_arguments")
        target_id = None
    else:
        try:
            target_id = _canonical_uuid(role_id)
        except (TypeError, ValueError, OverflowError):
            return _failure("invalid_target")

    deadline = asyncio.get_running_loop().time() + _DEADLINE_SECONDS
    try:
        await asyncio.wait_for(
            require_verified_superadmin(
                gns3,
                enabled=admin_profile_enabled,
                operation="role inventory",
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
                gns3.get_roles(max_response_bytes=_ROLE_RESPONSE_BYTES),
                timeout=min(20.0, _within_deadline(deadline)),
            )
        else:
            raw = await asyncio.wait_for(
                gns3.get_role(
                    target_id or "", max_response_bytes=_ROLE_RESPONSE_BYTES
                ),
                timeout=min(20.0, _within_deadline(deadline)),
            )
    except asyncio.CancelledError:
        raise
    except asyncio.TimeoutError:
        return _failure("deadline_exceeded")
    except Exception as exc:
        if action == "get" and getattr(
            getattr(exc, "response", None), "status_code", None
        ) == 404:
            return _failure("role_not_found")
        return _failure(_read_error_category(exc))

    limits = {
        "response_bytes": _ROLE_RESPONSE_BYTES,
        "record_limit": _ROLE_LIMIT,
        "role_name_characters": _ROLE_NAME_LIMIT,
        "privilege_limit_per_role": _ROLE_PRIVILEGE_LIMIT,
        "text_characters": _TEXT_LIMIT,
        "deadline_seconds": int(_DEADLINE_SECONDS),
        "output_bytes": _OUTPUT_BYTES,
    }
    try:
        if action == "list":
            if not isinstance(raw, list) or len(raw) > _ROLE_LIMIT:
                return _failure("invalid_upstream_response")
            roles = [_normalize_access_role(item) for item in raw]
            role_ids = [item["role_id"] for item in roles]
            role_names = [item["name"] for item in roles if item["name"] is not None]
            if (
                len(set(role_ids)) != len(role_ids)
                or len(set(role_names)) != len(role_names)
            ):
                return _failure("invalid_upstream_response")
            roles.sort(key=lambda item: item["role_id"])
            if asyncio.get_running_loop().time() > deadline:
                return _failure("deadline_exceeded")
            return _serialize(
                {
                    "status": "complete",
                    "action": "list",
                    "count": len(roles),
                    "roles": roles,
                    "limits": limits,
                }
            )

        role = _normalize_access_role(raw)
        if role["role_id"] != target_id:
            return _failure("invalid_upstream_response")
        if asyncio.get_running_loop().time() > deadline:
            return _failure("deadline_exceeded")
        return _serialize(
            {
                "status": "complete",
                "action": "get",
                "requested_role_id": target_id,
                "role": role,
                "limits": limits,
            }
        )
    except (TypeError, ValueError, OverflowError, UnicodeEncodeError):
        return _failure("invalid_upstream_response")


def _access_role_create_uncertain(
    plan: dict[str, Any],
    category: str,
    *,
    acknowledged: bool,
    readback_status: str,
    observed_role: dict[str, Any] | None,
    desired_observed: bool | None,
) -> str:
    allowed_categories = {
        "request_rejected",
        "timeout",
        "response_too_large",
        "response_parse_error",
        "request_error",
        "unexpected_status",
        "response_schema_mismatch",
        "invalid_upstream_response",
        "readback_unavailable",
        "desired_state_not_observed",
    }
    if category not in allowed_categories:
        category = "request_error"
    if readback_status == "observed" and observed_role is not None:
        safe_role = observed_role
    else:
        safe_role = None
        desired_observed = None
        if readback_status == "observed":
            readback_status = "unknown"
    return _serialize(
        {
            "status": "uncertain",
            "action": "create",
            "name": plan["name"],
            "description": plan["description"],
            "plan_sha256": plan["plan_sha256"],
            "failure_category": category,
            "controller_acknowledged": acknowledged,
            "readback_status": readback_status,
            "desired_state_observed": desired_observed,
            "observed_role": safe_role,
            "causality_established": False,
            "automatic_retry": False,
            "recovery": (
                "Do not repeat create. Inspect the role inventory and request a fresh preview "
                "before any further change."
            ),
        }
    )


async def _readback_access_role_create(
    gns3: "IGns3Client",
    *,
    role_id: str | None,
    name: str,
    description: str | None,
    deadline: float,
) -> tuple[str, dict[str, Any] | None, bool | None]:
    if role_id is not None:
        role, error = await _read_access_role_detail(gns3, role_id, deadline)
        if role is not None:
            desired = (
                role["name"] == name
                and role["description"] == description
                and role["is_builtin"] is False
                and not role["privileges"]
            )
            return "observed", role, desired
        if error not in {"role_not_found"}:
            return "unknown", None, None

    roles, error = await _read_access_role_inventory(gns3, deadline)
    if error is not None or roles is None:
        return "unknown", None, None
    matches = [role for role in roles if role["name"] == name]
    if not matches:
        return "not_observed", None, None
    if len(matches) != 1:
        return "unknown", None, None
    role = matches[0]
    desired = (
        role["description"] == description
        and role["is_builtin"] is False
        and not role["privileges"]
    )
    return "observed", role, desired


async def access_role_create_impl(
    gns3: "IGns3Client",
    *,
    name: Any,
    description: Any,
    confirm: Any,
    expected_plan_sha256: Any,
    admin_profile_enabled: bool,
) -> str:
    """Preview and create one role with a single bounded POST and read-back."""
    try:
        normalized_name = _bounded_text(name, limit=_ROLE_NAME_LIMIT)
        if normalized_name is None:
            return _failure("invalid_role_name")
        normalized_name.encode("utf-8", errors="strict")
    except (TypeError, ValueError, UnicodeEncodeError):
        return _failure("invalid_role_name")
    try:
        normalized_description = _bounded_text(
            description, limit=_TEXT_LIMIT, optional=True
        )
        if normalized_description is not None:
            normalized_description.encode("utf-8", errors="strict")
    except (TypeError, ValueError, UnicodeEncodeError):
        return _failure("invalid_role_description")
    if type(confirm) is not bool:
        return _failure("invalid_confirmation")
    if not confirm and expected_plan_sha256 is not None:
        return _failure("invalid_confirmation")
    if confirm and (
        not isinstance(expected_plan_sha256, str)
        or _SHA256_PATTERN.fullmatch(expected_plan_sha256) is None
    ):
        return _failure("invalid_confirmation")

    deadline = asyncio.get_running_loop().time() + _ROLE_MUTATION_DEADLINE_SECONDS
    owner_id, identity_error = await _read_verified_user_admin(
        gns3,
        enabled=admin_profile_enabled,
        deadline=deadline,
        operation="role management",
    )
    if identity_error is not None or owner_id is None:
        return _failure(identity_error or "invalid_upstream_response")
    roles, inventory_error = await _read_access_role_inventory(gns3, deadline)
    if inventory_error is not None or roles is None:
        return _failure(inventory_error or "invalid_upstream_response")
    if any(role["name"] == normalized_name for role in roles):
        return _failure("role_conflict")

    if not confirm:
        plan = _role_create_plan(
            normalized_name,
            normalized_description,
            owner_id,
            secrets.token_hex(16),
        )
        _store_role_create_preview(plan)
        return _serialize({"status": "preview", "plan": plan})

    fingerprint = expected_plan_sha256.casefold()
    preview = _role_create_preview(fingerprint)
    if preview is None:
        return _failure("preview_missing_or_expired")
    if (
        preview["name"] != normalized_name
        or preview["description"] != normalized_description
        or not hmac.compare_digest(preview["owner_user_id"], owner_id)
        or not hmac.compare_digest(preview["plan_sha256"], fingerprint)
    ):
        return _failure("plan_changed")
    plan = _role_create_plan(
        normalized_name,
        normalized_description,
        owner_id,
        preview["preview_nonce"],
    )
    if not hmac.compare_digest(plan["plan_sha256"], fingerprint):
        return _failure("plan_changed")
    try:
        ensure_mutations_allowed("GNS3 role creation")
    except MutationPolicyError:
        return _failure("mutation_blocked")
    final_owner, final_identity_error = await _read_verified_user_admin(
        gns3,
        enabled=admin_profile_enabled,
        deadline=deadline,
        operation="role management confirmation",
    )
    if final_identity_error is not None or final_owner is None:
        return _failure(final_identity_error or "invalid_upstream_response")
    if not hmac.compare_digest(final_owner, owner_id):
        return _failure("plan_changed")
    final_roles, final_inventory_error = await _read_access_role_inventory(
        gns3, deadline
    )
    if final_inventory_error is not None or final_roles is None:
        return _failure(final_inventory_error or "invalid_upstream_response")
    if any(role["name"] == normalized_name for role in final_roles):
        return _failure("role_conflict")
    consumed = _role_create_preview(fingerprint, consume=True)
    if consumed is None:
        return _failure("preview_missing_or_expired")
    if (
        consumed["name"] != normalized_name
        or consumed["description"] != normalized_description
        or not hmac.compare_digest(consumed["owner_user_id"], owner_id)
        or not hmac.compare_digest(consumed["preview_nonce"], preview["preview_nonce"])
    ):
        return _failure("plan_changed")

    try:
        raw_created = await asyncio.wait_for(
            gns3.create_role(normalized_name, normalized_description),
            timeout=min(20.0, _within_deadline(deadline)),
        )
    except asyncio.CancelledError:
        raise
    except MutationPolicyError:
        return _failure("mutation_blocked")
    except asyncio.TimeoutError:
        read_status, observed, desired = await _readback_access_role_create(
            gns3,
            role_id=None,
            name=normalized_name,
            description=normalized_description,
            deadline=deadline,
        )
        return _access_role_create_uncertain(
            plan,
            "timeout",
            acknowledged=False,
            readback_status=read_status,
            observed_role=observed,
            desired_observed=desired,
        )
    except GNS3AccessRoleCreateResponseError as exc:
        if exc.failure_category == "request_rejected":
            if exc.status_code == 400:
                return _failure("role_conflict")
            if (
                exc.status_code is not None
                and 400 <= exc.status_code < 500
                and exc.status_code != 409
            ):
                return _failure("request_rejected")
        category = exc.failure_category
        if category == "request_rejected":
            category = "unexpected_status"
        if category not in {
            "timeout",
            "response_too_large",
            "response_parse_error",
            "request_error",
            "unexpected_status",
            "response_schema_mismatch",
        }:
            category = "request_error"
        candidate_id = None
        if exc.status_code == 201:
            # The body was rejected locally after the controller acknowledged POST.
            candidate_id = None
        read_status, observed, desired = await _readback_access_role_create(
            gns3,
            role_id=candidate_id,
            name=normalized_name,
            description=normalized_description,
            deadline=deadline,
        )
        return _access_role_create_uncertain(
            plan,
            category,
            acknowledged=exc.status_code == 201,
            readback_status=read_status,
            observed_role=observed,
            desired_observed=desired,
        )
    except Exception:
        read_status, observed, desired = await _readback_access_role_create(
            gns3,
            role_id=None,
            name=normalized_name,
            description=normalized_description,
            deadline=deadline,
        )
        return _access_role_create_uncertain(
            plan,
            "request_error",
            acknowledged=False,
            readback_status=read_status,
            observed_role=observed,
            desired_observed=desired,
        )

    try:
        created = _normalize_access_role(raw_created)
    except (TypeError, ValueError, OverflowError, UnicodeEncodeError):
        read_status, observed, desired = await _readback_access_role_create(
            gns3,
            role_id=None,
            name=normalized_name,
            description=normalized_description,
            deadline=deadline,
        )
        return _access_role_create_uncertain(
            plan,
            "response_schema_mismatch",
            acknowledged=True,
            readback_status=read_status,
            observed_role=observed,
            desired_observed=desired,
        )
    if (
        created["name"] != normalized_name
        or created["description"] != normalized_description
        or created["is_builtin"]
        or created["privileges"]
    ):
        read_status, observed, desired = await _readback_access_role_create(
            gns3,
            role_id=created["role_id"],
            name=normalized_name,
            description=normalized_description,
            deadline=deadline,
        )
        return _access_role_create_uncertain(
            plan,
            "response_schema_mismatch",
            acknowledged=True,
            readback_status=read_status,
            observed_role=observed,
            desired_observed=desired,
        )
    read_status, observed, desired = await _readback_access_role_create(
        gns3,
        role_id=created["role_id"],
        name=normalized_name,
        description=normalized_description,
        deadline=deadline,
    )
    if read_status != "observed" or observed is None or desired is not True:
        category = (
            "readback_unavailable"
            if read_status == "unknown"
            else "desired_state_not_observed"
        )
        return _access_role_create_uncertain(
            plan,
            category,
            acknowledged=True,
            readback_status=read_status,
            observed_role=observed,
            desired_observed=desired,
        )
    return _serialize(
        {
            "status": "created",
            "action": "create",
            "name": normalized_name,
            "description": normalized_description,
            "plan_sha256": plan["plan_sha256"],
            "role": observed,
            "controller_acknowledged": True,
            "readback_status": "observed",
            "desired_state_observed": True,
            "causality_established": False,
            "automatic_retry": False,
        }
    )


def _access_role_update_noop(
    role: dict[str, Any], patch: dict[str, str | None]
) -> str:
    return _serialize(
        {
            "status": "already_satisfied",
            "action": "update",
            "patch": patch,
            "role": role,
            "controller_acknowledged": False,
            "readback_status": "inventory_observed",
            "desired_state_observed": True,
            "causality_established": False,
            "automatic_retry": False,
        }
    )


def _access_role_update_uncertain(
    plan: dict[str, Any],
    category: str,
    *,
    acknowledged: bool,
    readback_status: str,
    observed_role: dict[str, Any] | None,
    desired_observed: bool | None,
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
        "desired_state_not_observed",
    }
    if category not in allowed_categories:
        category = "request_error"
    if readback_status == "observed" and observed_role is not None:
        safe_role = observed_role
    else:
        safe_role = None
        desired_observed = None
        if readback_status == "observed":
            readback_status = "unknown"
    return _serialize(
        {
            "status": "uncertain",
            "action": "update",
            "target_role_id": plan["target"]["role_id"],
            "patch": plan["patch"],
            "plan_sha256": plan["plan_sha256"],
            "failure_category": category,
            "controller_acknowledged": acknowledged,
            "readback_status": readback_status,
            "desired_state_observed": desired_observed,
            "observed_role": safe_role,
            "causality_established": False,
            "automatic_retry": False,
            "recovery": (
                "Do not repeat update. Inspect the exact role and request a fresh preview "
                "before any further change."
            ),
        }
    )


async def _readback_access_role_update(
    gns3: "IGns3Client",
    *,
    role_id: str,
    patch: dict[str, str | None],
    deadline: float,
) -> tuple[str, dict[str, Any] | None, bool | None]:
    role, error = await _read_access_role_detail(gns3, role_id, deadline)
    if role is None:
        return ("not_observed", None, None) if error == "role_not_found" else ("unknown", None, None)
    desired = (
        role["is_builtin"] is False
        and all(role.get(key) == value for key, value in patch.items())
    )
    return "observed", role, desired


async def access_role_update_impl(
    gns3: "IGns3Client",
    *,
    target_role_id: str,
    patch: Any,
    confirm: Any,
    expected_plan_sha256: Any,
    admin_profile_enabled: bool,
) -> str:
    """Preview and update selected role metadata without retrying ambiguous writes."""
    try:
        canonical_role_id = _canonical_uuid(target_role_id)
    except (TypeError, ValueError, OverflowError):
        return _failure("invalid_target")
    if not isinstance(patch, dict):
        return _failure("invalid_role_patch")
    if not patch:
        return _failure("empty_patch")
    if set(patch) - {"name", "description"}:
        return _failure("invalid_role_patch")
    if "name" in patch:
        name_value = patch["name"]
        if (
            not isinstance(name_value, str)
            or not name_value
            or len(name_value) > _ROLE_NAME_LIMIT
            or _CONTROL_CHARACTERS.search(name_value)
        ):
            return _failure("invalid_role_name")
    if "description" in patch:
        description_value = patch["description"]
        if description_value is not None and (
            not isinstance(description_value, str)
            or len(description_value) > _TEXT_LIMIT
            or _CONTROL_CHARACTERS.search(description_value)
        ):
            return _failure("invalid_role_description")
    try:
        normalized_patch = _normalize_role_patch(patch)
    except (TypeError, ValueError, OverflowError, UnicodeEncodeError):
        return _failure("invalid_role_patch")
    if type(confirm) is not bool:
        return _failure("invalid_confirmation")
    if not confirm and expected_plan_sha256 is not None:
        return _failure("invalid_confirmation")
    if confirm and (
        not isinstance(expected_plan_sha256, str)
        or _SHA256_PATTERN.fullmatch(expected_plan_sha256) is None
    ):
        return _failure("invalid_confirmation")

    deadline = asyncio.get_running_loop().time() + _ROLE_MUTATION_DEADLINE_SECONDS
    owner_id, identity_error = await _read_verified_user_admin(
        gns3,
        enabled=admin_profile_enabled,
        deadline=deadline,
        operation="role management",
    )
    if identity_error is not None or owner_id is None:
        return _failure(identity_error or "invalid_upstream_response")
    roles, inventory_error = await _read_access_role_inventory(gns3, deadline)
    if inventory_error is not None or roles is None:
        return _failure(inventory_error or "invalid_upstream_response")
    target = next(
        (role for role in roles if role["role_id"] == canonical_role_id), None
    )
    if target is None:
        return _failure("role_not_found")
    if target["is_builtin"]:
        return _failure("protected_role")
    if "name" in normalized_patch and any(
        role["role_id"] != canonical_role_id
        and role["name"] == normalized_patch["name"]
        for role in roles
    ):
        return _failure("role_conflict")
    effective_patch = {
        key: value
        for key, value in normalized_patch.items()
        if target[key] != value
    }
    if not effective_patch:
        return _access_role_update_noop(target, normalized_patch)

    if not confirm:
        plan = _role_update_plan(
            target, effective_patch, owner_id, secrets.token_hex(16)
        )
        _store_role_update_preview(plan)
        return _serialize({"status": "preview", "plan": plan})

    fingerprint = expected_plan_sha256.casefold()
    preview = _role_update_preview(fingerprint)
    if preview is None:
        return _failure("preview_missing_or_expired")
    if (
        preview["target"] != target
        or preview["patch"] != effective_patch
        or not hmac.compare_digest(preview["owner_user_id"], owner_id)
        or not hmac.compare_digest(preview["plan_sha256"], fingerprint)
    ):
        return _failure("plan_changed")
    plan = _role_update_plan(
        target, effective_patch, owner_id, preview["preview_nonce"]
    )
    if not hmac.compare_digest(plan["plan_sha256"], fingerprint):
        return _failure("plan_changed")
    try:
        ensure_mutations_allowed("GNS3 role update")
    except MutationPolicyError:
        return _failure("mutation_blocked")
    final_owner, final_identity_error = await _read_verified_user_admin(
        gns3,
        enabled=admin_profile_enabled,
        deadline=deadline,
        operation="role update confirmation",
    )
    if final_identity_error is not None or final_owner is None:
        return _failure(final_identity_error or "invalid_upstream_response")
    if not hmac.compare_digest(final_owner, owner_id):
        return _failure("plan_changed")
    final_roles, final_inventory_error = await _read_access_role_inventory(
        gns3, deadline
    )
    if final_inventory_error is not None or final_roles is None:
        return _failure(final_inventory_error or "invalid_upstream_response")
    final_target = next(
        (role for role in final_roles if role["role_id"] == canonical_role_id),
        None,
    )
    if final_target is None:
        return _failure("role_not_found")
    if final_target["is_builtin"]:
        return _failure("protected_role")
    if "name" in effective_patch and any(
        role["role_id"] != canonical_role_id
        and role["name"] == effective_patch["name"]
        for role in final_roles
    ):
        return _failure("role_conflict")
    final_effective_patch = {
        key: value
        for key, value in effective_patch.items()
        if final_target[key] != value
    }
    if final_target != target or final_effective_patch != effective_patch:
        return _failure("plan_changed")
    consumed = _role_update_preview(fingerprint, consume=True)
    if consumed is None:
        return _failure("preview_missing_or_expired")
    if (
        consumed["target"] != target
        or consumed["patch"] != effective_patch
        or not hmac.compare_digest(consumed["owner_user_id"], owner_id)
        or not hmac.compare_digest(consumed["preview_nonce"], preview["preview_nonce"])
    ):
        return _failure("plan_changed")

    try:
        raw_updated = await asyncio.wait_for(
            gns3.update_role(canonical_role_id, effective_patch),
            timeout=min(20.0, _within_deadline(deadline)),
        )
    except asyncio.CancelledError:
        raise
    except MutationPolicyError:
        return _failure("mutation_blocked")
    except asyncio.TimeoutError:
        read_status, observed, desired = await _readback_access_role_update(
            gns3,
            role_id=canonical_role_id,
            patch=effective_patch,
            deadline=deadline,
        )
        return _access_role_update_uncertain(
            plan,
            "timeout",
            acknowledged=False,
            readback_status=read_status,
            observed_role=observed,
            desired_observed=desired,
        )
    except GNS3AccessRoleUpdateResponseError as exc:
        if exc.failure_category == "request_rejected":
            if exc.status_code == 404:
                return _failure("role_not_found")
            if (
                exc.status_code is not None
                and 400 <= exc.status_code < 500
                and exc.status_code != 409
            ):
                return _failure("request_rejected")
        category = exc.failure_category
        if category == "request_rejected":
            category = "unexpected_status"
        if category not in {
            "timeout",
            "response_too_large",
            "response_parse_error",
            "request_error",
            "unexpected_status",
            "response_schema_mismatch",
        }:
            category = "request_error"
        read_status, observed, desired = await _readback_access_role_update(
            gns3,
            role_id=canonical_role_id,
            patch=effective_patch,
            deadline=deadline,
        )
        return _access_role_update_uncertain(
            plan,
            category,
            acknowledged=exc.status_code == 200,
            readback_status=read_status,
            observed_role=observed,
            desired_observed=desired,
        )
    except Exception:
        read_status, observed, desired = await _readback_access_role_update(
            gns3,
            role_id=canonical_role_id,
            patch=effective_patch,
            deadline=deadline,
        )
        return _access_role_update_uncertain(
            plan,
            "request_error",
            acknowledged=False,
            readback_status=read_status,
            observed_role=observed,
            desired_observed=desired,
        )

    try:
        updated = _normalize_access_role(raw_updated)
    except (TypeError, ValueError, OverflowError, UnicodeEncodeError):
        read_status, observed, desired = await _readback_access_role_update(
            gns3,
            role_id=canonical_role_id,
            patch=effective_patch,
            deadline=deadline,
        )
        return _access_role_update_uncertain(
            plan,
            "response_schema_mismatch",
            acknowledged=True,
            readback_status=read_status,
            observed_role=observed,
            desired_observed=desired,
        )
    if (
        updated["role_id"] != canonical_role_id
        or updated["is_builtin"]
        or any(updated.get(key) != value for key, value in effective_patch.items())
    ):
        read_status, observed, desired = await _readback_access_role_update(
            gns3,
            role_id=canonical_role_id,
            patch=effective_patch,
            deadline=deadline,
        )
        return _access_role_update_uncertain(
            plan,
            "response_schema_mismatch",
            acknowledged=True,
            readback_status=read_status,
            observed_role=observed,
            desired_observed=desired,
        )
    read_status, observed, desired = await _readback_access_role_update(
        gns3,
        role_id=canonical_role_id,
        patch=effective_patch,
        deadline=deadline,
    )
    if read_status != "observed" or observed is None or desired is not True:
        category = (
            "readback_unavailable"
            if read_status == "unknown"
            else "desired_state_not_observed"
        )
        return _access_role_update_uncertain(
            plan,
            category,
            acknowledged=True,
            readback_status=read_status,
            observed_role=observed,
            desired_observed=desired,
        )
    return _serialize(
        {
            "status": "updated",
            "action": "update",
            "target_role_id": canonical_role_id,
            "patch": effective_patch,
            "plan_sha256": plan["plan_sha256"],
            "role": observed,
            "controller_acknowledged": True,
            "readback_status": "observed",
            "desired_state_observed": True,
            "causality_established": False,
            "automatic_retry": False,
        }
    )


def _role_has_privilege(role: dict[str, Any], privilege_id: str) -> bool:
    return any(
        item["privilege_id"] == privilege_id for item in role["privileges"]
    )


def _access_role_privilege_noop(
    action: str,
    role: dict[str, Any],
    privilege: dict[str, str | None],
    desired_assignment: bool,
) -> str:
    return _serialize(
        {
            "status": "already_satisfied",
            "action": action,
            "privilege": privilege,
            "desired_assignment": desired_assignment,
            "role": role,
            "controller_acknowledged": False,
            "readback_status": "detail_observed",
            "desired_state_observed": True,
            "access_effect": (
                "Role privilege changes may affect access through ACEs; effective rights are not computed."
            ),
            "causality_established": False,
            "automatic_retry": False,
        }
    )


def _access_role_privilege_uncertain(
    plan: dict[str, Any],
    category: str,
    *,
    acknowledged: bool,
    readback_status: str,
    observed_role: dict[str, Any] | None,
    observed_assignment: bool | None,
) -> str:
    allowed_categories = {
        "timeout",
        "response_too_large",
        "unexpected_response_encoding",
        "invalid_response_length",
        "request_error",
        "unexpected_status",
        "unexpected_response_body",
        "invalid_upstream_response",
        "readback_unavailable",
        "desired_state_not_observed",
    }
    if category not in allowed_categories:
        category = "request_error"
    if readback_status == "observed" and observed_role is not None:
        safe_role = observed_role
    else:
        safe_role = None
        observed_assignment = None
        if readback_status == "observed":
            readback_status = "unknown"
    return _serialize(
        {
            "status": "uncertain",
            "action": plan["action"],
            "target_role_id": plan["target"]["role_id"],
            "privilege": plan["privilege"],
            "desired_assignment": plan["desired_assignment"],
            "plan_sha256": plan["plan_sha256"],
            "failure_category": category,
            "controller_acknowledged": acknowledged,
            "readback_status": readback_status,
            "observed_assignment": observed_assignment,
            "observed_role": safe_role,
            "access_effect": (
                "Role privilege changes may affect access through ACEs; effective rights are not computed."
            ),
            "causality_established": False,
            "automatic_retry": False,
            "recovery": (
                "Do not repeat the privilege mutation. Inspect the exact role and request a fresh "
                "preview before any further change."
            ),
        }
    )


async def _readback_access_role_privilege(
    gns3: "IGns3Client",
    *,
    role_id: str,
    privilege_id: str,
    deadline: float,
) -> tuple[str, dict[str, Any] | None, bool | None]:
    role, error = await _read_access_role_detail(gns3, role_id, deadline)
    if role is None:
        return ("not_observed", None, None) if error == "role_not_found" else ("unknown", None, None)
    return "observed", role, _role_has_privilege(role, privilege_id)


async def _classify_role_privilege_not_found(
    gns3: "IGns3Client",
    *,
    role_id: str,
    privilege_id: str,
    deadline: float,
) -> str:
    role, role_error = await _read_access_role_detail(gns3, role_id, deadline)
    if role_error == "role_not_found":
        return "role_not_found"
    if role is None:
        return "request_rejected"
    privileges, catalog_error = await _read_access_privilege_catalog(gns3, deadline)
    if privileges is not None and not any(
        item["privilege_id"] == privilege_id for item in privileges
    ):
        return "privilege_not_found"
    if catalog_error == "invalid_upstream_response":
        return catalog_error
    return "request_rejected"


async def access_role_privilege_impl(
    gns3: "IGns3Client",
    *,
    action: str,
    target_role_id: Any,
    privilege_id: Any,
    confirm: Any,
    expected_plan_sha256: Any,
    admin_profile_enabled: bool,
) -> str:
    """Grant/revoke one catalog privilege with built-in protection and read-back."""
    if action not in {"grant_privilege", "revoke_privilege"}:
        return _failure("invalid_action")
    try:
        canonical_role_id = _canonical_uuid(target_role_id)
        canonical_privilege_id = _canonical_uuid(privilege_id)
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

    desired_assignment = action == "grant_privilege"
    deadline = asyncio.get_running_loop().time() + _ROLE_MUTATION_DEADLINE_SECONDS
    owner_id, identity_error = await _read_verified_user_admin(
        gns3,
        enabled=admin_profile_enabled,
        deadline=deadline,
        operation="role privilege management",
    )
    if identity_error is not None or owner_id is None:
        return _failure(identity_error or "invalid_upstream_response")
    target, role_error = await _read_access_role_detail(
        gns3, canonical_role_id, deadline
    )
    if target is None:
        return _failure(role_error or "invalid_upstream_response")
    if target["is_builtin"]:
        return _failure("protected_role")
    privileges, catalog_error = await _read_access_privilege_catalog(
        gns3, deadline
    )
    if catalog_error is not None or privileges is None:
        return _failure(catalog_error or "invalid_upstream_response")
    privilege = next(
        (
            item
            for item in privileges
            if item["privilege_id"] == canonical_privilege_id
        ),
        None,
    )
    if privilege is None:
        return _failure("privilege_not_found")
    assigned_privilege = next(
        (
            item
            for item in target["privileges"]
            if item["privilege_id"] == canonical_privilege_id
        ),
        None,
    )
    if assigned_privilege is not None and assigned_privilege != privilege:
        return _failure("invalid_upstream_response")
    assignment_before = assigned_privilege is not None
    if assignment_before == desired_assignment:
        return _access_role_privilege_noop(
            action, target, privilege, desired_assignment
        )

    if not confirm:
        plan = _role_privilege_plan(
            action,
            target,
            privilege,
            owner_id,
            desired_assignment,
            secrets.token_hex(16),
        )
        _store_role_privilege_preview(plan)
        return _serialize({"status": "preview", "plan": plan})

    fingerprint = expected_plan_sha256.casefold()
    preview = _role_privilege_preview(fingerprint)
    if preview is None:
        return _failure("preview_missing_or_expired")
    if (
        preview["action"] != action
        or preview["target"] != target
        or preview["privilege"] != privilege
        or preview["desired_assignment"] != desired_assignment
        or not hmac.compare_digest(preview["owner_user_id"], owner_id)
        or not hmac.compare_digest(preview["plan_sha256"], fingerprint)
    ):
        return _failure("plan_changed")
    plan = _role_privilege_plan(
        action,
        target,
        privilege,
        owner_id,
        desired_assignment,
        preview["preview_nonce"],
    )
    if not hmac.compare_digest(plan["plan_sha256"], fingerprint):
        return _failure("plan_changed")
    try:
        ensure_mutations_allowed("GNS3 role privilege assignment")
    except MutationPolicyError:
        return _failure("mutation_blocked")
    final_owner, final_identity_error = await _read_verified_user_admin(
        gns3,
        enabled=admin_profile_enabled,
        deadline=deadline,
        operation="role privilege confirmation",
    )
    if final_identity_error is not None or final_owner is None:
        return _failure(final_identity_error or "invalid_upstream_response")
    if not hmac.compare_digest(final_owner, owner_id):
        return _failure("plan_changed")
    final_target, final_role_error = await _read_access_role_detail(
        gns3, canonical_role_id, deadline
    )
    if final_target is None:
        return _failure(final_role_error or "invalid_upstream_response")
    if final_target["is_builtin"]:
        return _failure("protected_role")
    final_privileges, final_catalog_error = await _read_access_privilege_catalog(
        gns3, deadline
    )
    if final_catalog_error is not None or final_privileges is None:
        return _failure(final_catalog_error or "invalid_upstream_response")
    final_privilege = next(
        (
            item
            for item in final_privileges
            if item["privilege_id"] == canonical_privilege_id
        ),
        None,
    )
    if final_privilege is None:
        return _failure("privilege_not_found")
    if (
        final_target != target
        or final_privilege != privilege
        or _role_has_privilege(final_target, canonical_privilege_id)
        == desired_assignment
    ):
        return _failure("plan_changed")
    consumed = _role_privilege_preview(fingerprint, consume=True)
    if consumed is None:
        return _failure("preview_missing_or_expired")
    if (
        consumed["action"] != action
        or consumed["target"] != target
        or consumed["privilege"] != privilege
        or consumed["desired_assignment"] != desired_assignment
        or not hmac.compare_digest(consumed["owner_user_id"], owner_id)
        or not hmac.compare_digest(consumed["preview_nonce"], preview["preview_nonce"])
    ):
        return _failure("plan_changed")

    try:
        mutation = (
            gns3.add_role_privilege(canonical_role_id, canonical_privilege_id)
            if desired_assignment
            else gns3.remove_role_privilege(canonical_role_id, canonical_privilege_id)
        )
        await asyncio.wait_for(
            mutation,
            timeout=min(20.0, _within_deadline(deadline)),
        )
    except asyncio.CancelledError:
        raise
    except MutationPolicyError:
        return _failure("mutation_blocked")
    except asyncio.TimeoutError:
        read_status, observed, observed_assignment = await _readback_access_role_privilege(
            gns3,
            role_id=canonical_role_id,
            privilege_id=canonical_privilege_id,
            deadline=deadline,
        )
        return _access_role_privilege_uncertain(
            plan,
            "timeout",
            acknowledged=False,
            readback_status=read_status,
            observed_role=observed,
            observed_assignment=observed_assignment,
        )
    except GNS3AccessRolePrivilegeMutationError as exc:
        if exc.failure_category == "request_rejected":
            if exc.status_code == 404:
                category = await _classify_role_privilege_not_found(
                    gns3,
                    role_id=canonical_role_id,
                    privilege_id=canonical_privilege_id,
                    deadline=deadline,
                )
                return _failure(category)
            if (
                exc.status_code is not None
                and 400 <= exc.status_code < 500
                and exc.status_code != 409
            ):
                return _failure("request_rejected")
        category = exc.failure_category
        if category in {"request_rejected", "unexpected_status"}:
            category = "unexpected_status"
        read_status, observed, observed_assignment = await _readback_access_role_privilege(
            gns3,
            role_id=canonical_role_id,
            privilege_id=canonical_privilege_id,
            deadline=deadline,
        )
        return _access_role_privilege_uncertain(
            plan,
            category,
            acknowledged=exc.status_code == 204,
            readback_status=read_status,
            observed_role=observed,
            observed_assignment=observed_assignment,
        )
    except Exception:
        read_status, observed, observed_assignment = await _readback_access_role_privilege(
            gns3,
            role_id=canonical_role_id,
            privilege_id=canonical_privilege_id,
            deadline=deadline,
        )
        return _access_role_privilege_uncertain(
            plan,
            "request_error",
            acknowledged=False,
            readback_status=read_status,
            observed_role=observed,
            observed_assignment=observed_assignment,
        )

    read_status, observed, observed_assignment = await _readback_access_role_privilege(
        gns3,
        role_id=canonical_role_id,
        privilege_id=canonical_privilege_id,
        deadline=deadline,
    )
    if (
        read_status != "observed"
        or observed is None
        or observed_assignment is not desired_assignment
    ):
        category = (
            "readback_unavailable"
            if read_status == "unknown"
            else "desired_state_not_observed"
        )
        return _access_role_privilege_uncertain(
            plan,
            category,
            acknowledged=True,
            readback_status=read_status,
            observed_role=observed,
            observed_assignment=observed_assignment,
        )
    return _serialize(
        {
            "status": "updated",
            "action": action,
            "target_role_id": canonical_role_id,
            "privilege": privilege,
            "desired_assignment": desired_assignment,
            "plan_sha256": plan["plan_sha256"],
            "role": observed,
            "controller_acknowledged": True,
            "readback_status": "observed",
            "desired_state_observed": True,
            "access_effect": (
                "Role privilege changes may affect access through ACEs; effective rights are not computed."
            ),
            "causality_established": False,
            "automatic_retry": False,
        }
    )


def _access_group_create_uncertain(
    plan: dict[str, Any],
    category: str,
    *,
    acknowledged: bool,
    readback_status: str,
    observed_group: dict[str, Any] | None,
    desired_observed: bool | None,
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
        "desired_state_not_observed",
    }
    if category not in allowed_categories:
        category = "request_error"
    if readback_status == "observed" and observed_group is not None:
        safe_group = observed_group
    else:
        safe_group = None
        desired_observed = None
        if readback_status == "observed":
            readback_status = "unknown"
    return _serialize(
        {
            "status": "uncertain",
            "action": "create",
            "name": plan["name"],
            "plan_sha256": plan["plan_sha256"],
            "failure_category": category,
            "controller_acknowledged": acknowledged,
            "readback_status": readback_status,
            "desired_state_observed": desired_observed,
            "observed_group": safe_group,
            "causality_established": False,
            "automatic_retry": False,
            "recovery": (
                "Do not repeat create. Inspect the group inventory and request a fresh preview "
                "before any further change."
            ),
        }
    )


async def _readback_access_group_create(
    gns3: "IGns3Client",
    *,
    deadline: float,
    group_id: str | None,
    name: str,
) -> tuple[str, dict[str, Any] | None, bool | None]:
    if group_id is not None:
        try:
            raw = await asyncio.wait_for(
                gns3.get_user_group(
                    group_id, max_response_bytes=_GROUP_RESPONSE_BYTES
                ),
                timeout=min(20.0, _within_deadline(deadline)),
            )
            observed = _normalize_access_group(raw)
            if observed["user_group_id"] != group_id:
                return "unknown", None, None
            desired = observed["name"] == name and observed["is_builtin"] is False
            return "observed", observed, desired
        except asyncio.CancelledError:
            raise
        except asyncio.TimeoutError:
            return "unknown", None, None
        except Exception as exc:
            if getattr(getattr(exc, "response", None), "status_code", None) == 404:
                return "not_observed", None, None
            return "unknown", None, None

    groups, error = await _read_access_group_inventory(gns3, deadline)
    if error is not None or groups is None:
        return "unknown", None, None
    matches = [group for group in groups if group["name"] == name]
    if not matches:
        return "not_observed", None, None
    if len(matches) != 1:
        return "unknown", None, None
    observed = matches[0]
    return (
        "observed",
        observed,
        observed["is_builtin"] is False,
    )


async def _read_access_role_delete_snapshot(
    gns3: "IGns3Client", role_id: str, deadline: float
) -> tuple[
    dict[str, Any] | None,
    list[dict[str, Any]] | None,
    list[dict[str, Any]] | None,
    str | None,
]:
    role, role_error = await _read_access_role_detail(gns3, role_id, deadline)
    if role is None:
        return None, None, None, role_error or "invalid_upstream_response"
    if role["is_builtin"]:
        return role, None, None, "protected_role"
    aces, acl_error = await read_access_acl_inventory(gns3, deadline)
    if acl_error is not None or aces is None:
        return role, None, None, acl_error or "invalid_upstream_response"
    role_aces, path_aces = access_role_acl_snapshot(aces, role_id)
    if len(path_aces) > _ROLE_DELETE_PATH_ACE_LIMIT:
        return role, role_aces, path_aces, "role_delete_cleanup_limit_exceeded"
    return role, role_aces, path_aces, None


async def _readback_access_role_delete(
    gns3: "IGns3Client",
    *,
    role_id: str,
    planned_path_aces: list[dict[str, Any]],
    deadline: float,
) -> dict[str, Any]:
    role, role_error = await _read_access_role_detail(gns3, role_id, deadline)
    if role_error == "role_not_found":
        role_deleted: bool | None = True
    elif role is not None:
        role_deleted = False
    else:
        role_deleted = None

    aces, acl_error = await read_access_acl_inventory(gns3, deadline)
    role_aces: list[dict[str, Any]] | None = None
    path_aces: list[dict[str, Any]] | None = None
    planned_absent_count: int | None = None
    unplanned_path_count: int | None = None
    changed_path_ids: set[str] | None = None
    if aces is not None and acl_error is None:
        role_aces, path_aces = access_role_acl_snapshot(aces, role_id)
        planned_by_id = {ace["ace_id"]: ace for ace in planned_path_aces}
        observed_by_id = {ace["ace_id"]: ace for ace in path_aces}
        planned_absent_count = sum(
            ace_id not in observed_by_id for ace_id in planned_by_id
        )
        changed_path_ids = {
            ace_id
            for ace_id, ace in observed_by_id.items()
            if ace_id in planned_by_id and ace != planned_by_id[ace_id]
        }
        unplanned_path_count = sum(
            ace_id not in planned_by_id for ace_id in observed_by_id
        )

    role_known = role_deleted is not None
    acl_known = acl_error is None and role_aces is not None and path_aces is not None
    if role_known and acl_known:
        readback_status = "observed"
    elif role_known or acl_known:
        readback_status = "partial"
    else:
        readback_status = "unknown"
    return {
        "readback_status": readback_status,
        "role_deleted": role_deleted,
        "role_ace_count": len(role_aces) if acl_known else None,
        "path_ace_count": len(path_aces) if acl_known else None,
        "planned_path_ace_absent_count": planned_absent_count if acl_known else None,
        "unplanned_path_ace_count": unplanned_path_count if acl_known else None,
        "changed_path_ids": changed_path_ids if acl_known else None,
        "role_aces": role_aces,
        "path_aces": path_aces,
    }


def _access_role_delete_uncertain(
    plan: dict[str, Any],
    category: str,
    *,
    acknowledged: bool,
    state: dict[str, Any],
) -> str:
    allowed_categories = {
        "request_rejected",
        "timeout",
        "response_too_large",
        "unexpected_status",
        "request_error",
        "unexpected_response_body",
        "invalid_response_length",
        "unexpected_response_encoding",
        "response_schema_mismatch",
        "readback_unavailable",
        "desired_state_not_observed",
    }
    if category not in allowed_categories:
        category = "request_error"
    role_deleted = state["role_deleted"]
    if state["readback_status"] == "unknown":
        role_deleted = None
    return _serialize(
        {
            "status": "uncertain",
            "action": "delete",
            "target": plan["target"],
            "plan_sha256": plan["plan_sha256"],
            "failure_category": category,
            "controller_acknowledged": acknowledged,
            "readback_status": state["readback_status"],
            "role_deleted": role_deleted,
            "role_ace_count_before": plan["role_ace_count"],
            "role_ace_remaining_count": state["role_ace_count"],
            "path_ace_count_before": plan["path_ace_count"],
            "path_ace_remaining_count": state["path_ace_count"],
            "causality_established": False,
            "automatic_retry": False,
            "recovery": (
                "Do not repeat role deletion. Inspect the exact role and ACL inventory, "
                "then request a fresh preview before any further change."
            ),
        }
    )


def _access_role_delete_partial(
    plan: dict[str, Any],
    state: dict[str, Any],
    reasons: list[str],
    *,
    acknowledged: bool,
) -> str:
    allowed_reasons = {
        "role_ace_remains",
        "path_ace_changed",
        "path_ace_delete_failed",
        "unplanned_path_ace_observed",
        "deadline_exceeded",
        "readback_incomplete",
    }
    safe_reasons = list(dict.fromkeys(reason for reason in reasons if reason in allowed_reasons))
    if not safe_reasons:
        safe_reasons = ["readback_incomplete"]
    return _serialize(
        {
            "status": "partial",
            "action": "delete",
            "target": plan["target"],
            "plan_sha256": plan["plan_sha256"],
            "partial_reasons": safe_reasons,
            "controller_acknowledged": acknowledged,
            "role_deleted": True,
            "readback_status": state["readback_status"],
            "role_ace_count_before": plan["role_ace_count"],
            "role_ace_remaining_count": state["role_ace_count"],
            "path_ace_count_before": plan["path_ace_count"],
            "path_ace_absent_after_count": state[
                "planned_path_ace_absent_count"
            ],
            "path_ace_remaining_count": state["path_ace_count"],
            "unplanned_path_ace_remaining_count": state[
                "unplanned_path_ace_count"
            ],
            "causality_established": False,
            "automatic_retry": False,
            "recovery": (
                "Do not repeat role deletion. Inspect the exact role and ACL inventory, "
                "then request a fresh preview before any further change."
            ),
        }
    )


async def access_role_delete_impl(
    gns3: "IGns3Client",
    *,
    target_role_id: Any,
    confirm: Any,
    expected_plan_sha256: Any,
    admin_profile_enabled: bool,
) -> str:
    """Preview and delete one non-built-in role, then reconcile exact path ACE cleanup."""
    try:
        role_id = _canonical_uuid(target_role_id)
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

    deadline = asyncio.get_running_loop().time() + _ROLE_DELETE_DEADLINE_SECONDS
    owner_id, identity_error = await _read_verified_user_admin(
        gns3,
        enabled=admin_profile_enabled,
        deadline=deadline,
        operation="role deletion",
    )
    if identity_error is not None or owner_id is None:
        return _failure(identity_error or "invalid_upstream_response")

    target, role_aces, path_aces, snapshot_error = (
        await _read_access_role_delete_snapshot(gns3, role_id, deadline)
    )
    if snapshot_error is not None:
        return _failure(snapshot_error)
    if target is None or role_aces is None or path_aces is None:
        return _failure("invalid_upstream_response")

    if not confirm:
        plan = _role_delete_plan(
            target,
            role_aces,
            path_aces,
            owner_id,
            secrets.token_hex(16),
        )
        preview_output = _serialize({"status": "preview", "plan": plan})
        if preview_output == _failure("output_limit_exceeded"):
            return preview_output
        _store_role_delete_preview(plan)
        return preview_output

    fingerprint = expected_plan_sha256.casefold()
    preview = _role_delete_preview(fingerprint)
    if preview is None:
        return _failure("preview_missing_or_expired")
    plan = _role_delete_plan(
        target,
        role_aces,
        path_aces,
        owner_id,
        preview["preview_nonce"],
    )
    if (
        not hmac.compare_digest(preview["owner_user_id"], owner_id)
        or preview["target"] != target
        or preview["role_ace_count"] != len(role_aces)
        or preview["role_ace_snapshot_sha256"] != plan["role_ace_snapshot_sha256"]
        or preview["path_aces"] != path_aces
        or preview["path_ace_snapshot_sha256"] != plan["path_ace_snapshot_sha256"]
        or not hmac.compare_digest(preview["plan_sha256"], fingerprint)
        or not hmac.compare_digest(plan["plan_sha256"], fingerprint)
    ):
        return _failure("plan_changed")
    try:
        ensure_mutations_allowed("GNS3 role deletion")
    except MutationPolicyError:
        return _failure("mutation_blocked")
    except Exception:
        return _failure("policy_unavailable")

    final_owner, final_identity_error = await _read_verified_user_admin(
        gns3,
        enabled=admin_profile_enabled,
        deadline=deadline,
        operation="role deletion confirmation",
    )
    if final_identity_error is not None or final_owner is None:
        return _failure(final_identity_error or "invalid_upstream_response")
    if not hmac.compare_digest(final_owner, owner_id):
        return _failure("plan_changed")
    final_target, final_role_aces, final_path_aces, final_error = (
        await _read_access_role_delete_snapshot(gns3, role_id, deadline)
    )
    if (
        final_error is not None
        or final_target is None
        or final_role_aces is None
        or final_path_aces is None
    ):
        return _failure(final_error or "invalid_upstream_response")
    final_plan = _role_delete_plan(
        final_target,
        final_role_aces,
        final_path_aces,
        owner_id,
        preview["preview_nonce"],
    )
    if not hmac.compare_digest(final_plan["plan_sha256"], fingerprint):
        return _failure("plan_changed")

    consumed = _role_delete_preview(fingerprint, consume=True)
    if consumed is None:
        return _failure("preview_missing_or_expired")
    if (
        consumed["target"] != target
        or consumed["role_ace_count"] != len(role_aces)
        or consumed["role_ace_snapshot_sha256"] != plan["role_ace_snapshot_sha256"]
        or consumed["path_aces"] != path_aces
        or consumed["path_ace_snapshot_sha256"] != plan["path_ace_snapshot_sha256"]
        or not hmac.compare_digest(consumed["owner_user_id"], owner_id)
        or not hmac.compare_digest(consumed["preview_nonce"], preview["preview_nonce"])
    ):
        return _failure("plan_changed")

    acknowledged = False
    write_error = "request_error"
    try:
        await asyncio.wait_for(
            gns3.delete_role(role_id),
            timeout=min(20.0, _within_deadline(deadline)),
        )
        acknowledged = True
        write_error = ""
    except asyncio.CancelledError:
        raise
    except MutationPolicyError:
        return _failure("mutation_blocked")
    except asyncio.TimeoutError:
        write_error = "timeout"
    except GNS3AccessRoleDeleteResponseError as exc:
        if exc.failure_category == "request_rejected":
            if exc.status_code == 403:
                return _failure("protected_role")
            if exc.status_code != 404 and exc.status_code is not None:
                return _failure("request_rejected")
        acknowledged = exc.status_code == 204
        write_error = exc.failure_category
    except Exception:
        write_error = "request_error"

    mark_access_role_readback_phase()
    state = await _readback_access_role_delete(
        gns3,
        role_id=role_id,
        planned_path_aces=path_aces,
        deadline=deadline,
    )
    if state["role_deleted"] is not True:
        category = (
            "readback_unavailable"
            if state["role_deleted"] is None
            else "desired_state_not_observed"
        )
        if write_error:
            category = write_error
        return _access_role_delete_uncertain(
            plan, category, acknowledged=acknowledged, state=state
        )
    if state["path_aces"] is None:
        if acknowledged:
            return _access_role_delete_partial(
                plan, state, ["readback_incomplete"], acknowledged=True
            )
        return _access_role_delete_uncertain(
            plan,
            write_error or "readback_unavailable",
            acknowledged=False,
            state=state,
        )

    planned_by_id = {ace["ace_id"]: ace for ace in path_aces}
    observed_by_id = {ace["ace_id"]: ace for ace in state["path_aces"]}
    cleanup_ids = [
        ace_id
        for ace_id, planned_ace in planned_by_id.items()
        if observed_by_id.get(ace_id) == planned_ace
    ]
    semaphore = asyncio.Semaphore(_ROLE_DELETE_CLEANUP_CONCURRENCY)

    async def delete_path_ace(ace_id: str) -> None:
        try:
            async with semaphore:
                await asyncio.wait_for(
                    gns3.delete_ace(ace_id),
                    timeout=min(20.0, _within_deadline(deadline)),
                )
        except asyncio.CancelledError:
            raise
        except Exception:
            return

    if cleanup_ids:
        await asyncio.gather(*(delete_path_ace(ace_id) for ace_id in cleanup_ids))

    mark_access_role_readback_phase()
    final_state = await _readback_access_role_delete(
        gns3,
        role_id=role_id,
        planned_path_aces=path_aces,
        deadline=deadline,
    )
    if final_state["role_deleted"] is not True:
        category = (
            "readback_unavailable"
            if final_state["role_deleted"] is None
            else "desired_state_not_observed"
        )
        return _access_role_delete_uncertain(
            plan,
            write_error or category,
            acknowledged=acknowledged,
            state=final_state,
        )
    if final_state["path_aces"] is None:
        if acknowledged:
            return _access_role_delete_partial(
                plan, final_state, ["readback_incomplete"], acknowledged=True
            )
        return _access_role_delete_uncertain(
            plan,
            write_error or "readback_unavailable",
            acknowledged=False,
            state=final_state,
        )

    final_by_id = {ace["ace_id"]: ace for ace in final_state["path_aces"]}
    changed_ids = {
        ace_id
        for ace_id, ace in final_by_id.items()
        if ace_id in planned_by_id and ace != planned_by_id[ace_id]
    }
    same_path_remaining = any(
        ace_id in planned_by_id and final_by_id[ace_id] == planned_by_id[ace_id]
        for ace_id in final_by_id
    )
    reasons: list[str] = []
    if final_state["role_ace_count"]:
        reasons.append("role_ace_remains")
    if changed_ids:
        reasons.append("path_ace_changed")
    if same_path_remaining:
        reasons.append("path_ace_delete_failed")
    if final_state["unplanned_path_ace_count"]:
        reasons.append("unplanned_path_ace_observed")
    if final_state["readback_status"] != "observed":
        reasons.append("readback_incomplete")
    if asyncio.get_running_loop().time() >= deadline:
        reasons.append("deadline_exceeded")
    if reasons:
        return _access_role_delete_partial(
            plan, final_state, reasons, acknowledged=acknowledged
        )
    if not acknowledged:
        return _access_role_delete_uncertain(
            plan,
            write_error or "desired_state_not_observed",
            acknowledged=False,
            state=final_state,
        )
    return _serialize(
        {
            "status": "deleted",
            "action": "delete",
            "target": plan["target"],
            "plan_sha256": plan["plan_sha256"],
            "role_ace_count_before": plan["role_ace_count"],
            "role_ace_remaining_count": 0,
            "path_ace_count_before": plan["path_ace_count"],
            "path_ace_absent_after_count": plan["path_ace_count"],
            "path_ace_remaining_count": 0,
            "unplanned_path_ace_remaining_count": 0,
            "controller_acknowledged": True,
            "readback_status": "observed",
            "causality_established": False,
            "automatic_retry": False,
        }
    )


async def access_group_create_impl(
    gns3: "IGns3Client",
    *,
    name: Any,
    confirm: Any,
    expected_plan_sha256: Any,
    admin_profile_enabled: bool,
) -> str:
    """Preview and create one bounded non-built-in group without automatic retry."""
    if (
        not isinstance(name, str)
        or _GROUP_CREATE_NAME_PATTERN.fullmatch(name) is None
    ):
        return _failure("invalid_group_name")
    if type(confirm) is not bool:
        return _failure("invalid_confirmation")
    if not confirm and expected_plan_sha256 is not None:
        return _failure("invalid_confirmation")
    if confirm and (
        not isinstance(expected_plan_sha256, str)
        or _SHA256_PATTERN.fullmatch(expected_plan_sha256) is None
    ):
        return _failure("invalid_confirmation")

    deadline = asyncio.get_running_loop().time() + _GROUP_MUTATION_DEADLINE_SECONDS
    owner_id, identity_error = await _read_verified_user_admin(
        gns3,
        enabled=admin_profile_enabled,
        deadline=deadline,
        operation="group management",
    )
    if identity_error is not None or owner_id is None:
        return _failure(identity_error or "invalid_upstream_response")
    groups, inventory_error = await _read_access_group_inventory(gns3, deadline)
    if inventory_error is not None or groups is None:
        return _failure(inventory_error or "invalid_upstream_response")
    if any(group["name"] == name for group in groups):
        return _failure("group_conflict")

    if not confirm:
        plan = _group_create_plan(name, owner_id, secrets.token_hex(16))
        _store_group_create_preview(plan)
        return _serialize({"status": "preview", "plan": plan})

    fingerprint = expected_plan_sha256.casefold()
    preview = _group_create_preview(fingerprint)
    if preview is None:
        return _failure("preview_missing_or_expired")
    if (
        preview["name"] != name
        or not hmac.compare_digest(preview["owner_user_id"], owner_id)
        or not hmac.compare_digest(preview["plan_sha256"], fingerprint)
    ):
        return _failure("plan_changed")
    plan = _group_create_plan(name, owner_id, preview["preview_nonce"])
    if not hmac.compare_digest(plan["plan_sha256"], fingerprint):
        return _failure("plan_changed")
    try:
        ensure_mutations_allowed("GNS3 group creation")
    except MutationPolicyError:
        return _failure("mutation_blocked")
    except Exception:
        return _failure("policy_unavailable")

    final_owner_id, final_identity_error = await _read_verified_user_admin(
        gns3,
        enabled=admin_profile_enabled,
        deadline=deadline,
        operation="group management",
    )
    if final_identity_error is not None or final_owner_id is None:
        return _failure(final_identity_error or "invalid_upstream_response")
    if not hmac.compare_digest(final_owner_id, owner_id):
        return _failure("plan_changed")
    final_groups, final_inventory_error = await _read_access_group_inventory(
        gns3, deadline
    )
    if final_inventory_error is not None or final_groups is None:
        return _failure(final_inventory_error or "invalid_upstream_response")
    if any(group["name"] == name for group in final_groups):
        return _failure("group_conflict")

    consumed = _group_create_preview(fingerprint, consume=True)
    if consumed is None:
        return _failure("preview_missing_or_expired")
    if (
        consumed["name"] != name
        or not hmac.compare_digest(consumed["owner_user_id"], owner_id)
        or not hmac.compare_digest(consumed["preview_nonce"], preview["preview_nonce"])
    ):
        return _failure("plan_changed")

    try:
        raw_created = await asyncio.wait_for(
            gns3.create_user_group(name),
            timeout=min(20.0, _within_deadline(deadline)),
        )
    except asyncio.CancelledError:
        raise
    except MutationPolicyError:
        return _failure("mutation_blocked")
    except asyncio.TimeoutError:
        status, observed, desired = await _readback_access_group_create(
            gns3, deadline=deadline, group_id=None, name=name
        )
        return _access_group_create_uncertain(
            plan,
            "timeout",
            acknowledged=False,
            readback_status=status,
            observed_group=observed,
            desired_observed=desired,
        )
    except GNS3AccessGroupCreateResponseError as exc:
        if exc.failure_category == "request_rejected":
            if exc.status_code is not None and 400 <= exc.status_code < 500:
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
        status, observed, desired = await _readback_access_group_create(
            gns3, deadline=deadline, group_id=None, name=name
        )
        return _access_group_create_uncertain(
            plan,
            category,
            acknowledged=exc.status_code == 201,
            readback_status=status,
            observed_group=observed,
            desired_observed=desired,
        )
    except Exception:
        status, observed, desired = await _readback_access_group_create(
            gns3, deadline=deadline, group_id=None, name=name
        )
        return _access_group_create_uncertain(
            plan,
            "request_error",
            acknowledged=False,
            readback_status=status,
            observed_group=observed,
            desired_observed=desired,
        )

    try:
        created = _normalize_access_group(raw_created)
    except (TypeError, ValueError, OverflowError):
        status, observed, desired = await _readback_access_group_create(
            gns3, deadline=deadline, group_id=None, name=name
        )
        return _access_group_create_uncertain(
            plan,
            "response_schema_mismatch",
            acknowledged=True,
            readback_status=status,
            observed_group=observed,
            desired_observed=desired,
        )
    if created["name"] != name or created["is_builtin"]:
        status, observed, desired = await _readback_access_group_create(
            gns3,
            deadline=deadline,
            group_id=created["user_group_id"],
            name=name,
        )
        return _access_group_create_uncertain(
            plan,
            "response_schema_mismatch",
            acknowledged=True,
            readback_status=status,
            observed_group=observed,
            desired_observed=desired,
        )
    readback_status, observed, desired = await _readback_access_group_create(
        gns3,
        deadline=deadline,
        group_id=created["user_group_id"],
        name=name,
    )
    if readback_status != "observed" or observed is None or desired is not True:
        category = (
            "readback_unavailable"
            if readback_status == "unknown"
            else "desired_state_not_observed"
        )
        return _access_group_create_uncertain(
            plan,
            category,
            acknowledged=True,
            readback_status=readback_status,
            observed_group=observed,
            desired_observed=desired,
        )
    return _serialize(
        {
            "status": "created",
            "action": "create",
            "name": name,
            "plan_sha256": plan["plan_sha256"],
            "group": observed,
            "controller_acknowledged": True,
            "readback_status": "observed",
            "desired_state_observed": True,
            "causality_established": False,
            "automatic_retry": False,
        }
    )


def _access_group_rename_noop(group: dict[str, Any], desired_name: str) -> str:
    return _serialize(
        {
            "status": "already_satisfied",
            "action": "rename",
            "desired_name": desired_name,
            "group": group,
            "controller_acknowledged": False,
            "readback_status": "inventory_observed",
            "desired_state_observed": True,
            "causality_established": False,
            "automatic_retry": False,
        }
    )


def _access_group_rename_uncertain(
    plan: dict[str, Any],
    category: str,
    *,
    acknowledged: bool,
    readback_status: str,
    observed_group: dict[str, Any] | None,
    desired_observed: bool | None,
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
        "desired_state_not_observed",
    }
    if category not in allowed_categories:
        category = "request_error"
    if readback_status == "observed" and observed_group is not None:
        safe_group = observed_group
    else:
        safe_group = None
        desired_observed = None
        if readback_status == "observed":
            readback_status = "unknown"
    return _serialize(
        {
            "status": "uncertain",
            "action": "rename",
            "target_group_id": plan["target"]["user_group_id"],
            "desired_name": plan["desired_name"],
            "plan_sha256": plan["plan_sha256"],
            "failure_category": category,
            "controller_acknowledged": acknowledged,
            "readback_status": readback_status,
            "desired_state_observed": desired_observed,
            "observed_group": safe_group,
            "causality_established": False,
            "automatic_retry": False,
            "recovery": (
                "Do not repeat rename. Inspect the exact group and request a fresh preview "
                "before any further change."
            ),
        }
    )


async def _readback_access_group_rename(
    gns3: "IGns3Client", *, group_id: str, desired_name: str, deadline: float
) -> tuple[str, dict[str, Any] | None, bool | None]:
    try:
        raw = await asyncio.wait_for(
            gns3.get_user_group(group_id, max_response_bytes=_GROUP_RESPONSE_BYTES),
            timeout=min(20.0, _within_deadline(deadline)),
        )
        observed = _normalize_access_group(raw)
        if observed["user_group_id"] != group_id:
            return "unknown", None, None
        desired = observed["name"] == desired_name and observed["is_builtin"] is False
        return "observed", observed, desired
    except asyncio.CancelledError:
        raise
    except asyncio.TimeoutError:
        return "unknown", None, None
    except Exception as exc:
        if getattr(getattr(exc, "response", None), "status_code", None) == 404:
            return "not_observed", None, None
        return "unknown", None, None


async def access_group_rename_impl(
    gns3: "IGns3Client",
    *,
    target_group_id: str,
    desired_name: Any,
    confirm: Any,
    expected_plan_sha256: Any,
    admin_profile_enabled: bool,
) -> str:
    """Preview and rename one non-built-in group without automatic retry."""
    if (
        not isinstance(desired_name, str)
        or _GROUP_CREATE_NAME_PATTERN.fullmatch(desired_name) is None
    ):
        return _failure("invalid_group_name")
    if type(confirm) is not bool:
        return _failure("invalid_confirmation")
    if not confirm and expected_plan_sha256 is not None:
        return _failure("invalid_confirmation")
    if confirm and (
        not isinstance(expected_plan_sha256, str)
        or _SHA256_PATTERN.fullmatch(expected_plan_sha256) is None
    ):
        return _failure("invalid_confirmation")

    deadline = asyncio.get_running_loop().time() + _GROUP_MUTATION_DEADLINE_SECONDS
    owner_id, identity_error = await _read_verified_user_admin(
        gns3,
        enabled=admin_profile_enabled,
        deadline=deadline,
        operation="group management",
    )
    if identity_error is not None or owner_id is None:
        return _failure(identity_error or "invalid_upstream_response")
    groups, inventory_error = await _read_access_group_inventory(gns3, deadline)
    if inventory_error is not None or groups is None:
        return _failure(inventory_error or "invalid_upstream_response")
    target = next(
        (group for group in groups if group["user_group_id"] == target_group_id),
        None,
    )
    if target is None:
        return _failure("group_not_found")
    if target["is_builtin"]:
        return _failure("protected_group")
    if any(
        group["user_group_id"] != target_group_id and group["name"] == desired_name
        for group in groups
    ):
        return _failure("group_conflict")
    if target["name"] == desired_name:
        return _access_group_rename_noop(target, desired_name)

    if not confirm:
        plan = _group_rename_plan(
            target, desired_name, owner_id, secrets.token_hex(16)
        )
        _store_group_rename_preview(plan)
        return _serialize({"status": "preview", "plan": plan})

    fingerprint = expected_plan_sha256.casefold()
    preview = _group_rename_preview(fingerprint)
    if preview is None:
        return _failure("preview_missing_or_expired")
    if (
        preview["target"] != target
        or preview["desired_name"] != desired_name
        or not hmac.compare_digest(preview["owner_user_id"], owner_id)
        or not hmac.compare_digest(preview["plan_sha256"], fingerprint)
    ):
        return _failure("plan_changed")
    plan = _group_rename_plan(
        target, desired_name, owner_id, preview["preview_nonce"]
    )
    if not hmac.compare_digest(plan["plan_sha256"], fingerprint):
        return _failure("plan_changed")
    try:
        ensure_mutations_allowed("GNS3 group rename")
    except MutationPolicyError:
        return _failure("mutation_blocked")
    except Exception:
        return _failure("policy_unavailable")

    final_owner_id, final_identity_error = await _read_verified_user_admin(
        gns3,
        enabled=admin_profile_enabled,
        deadline=deadline,
        operation="group management",
    )
    if final_identity_error is not None or final_owner_id is None:
        return _failure(final_identity_error or "invalid_upstream_response")
    if not hmac.compare_digest(final_owner_id, owner_id):
        return _failure("plan_changed")
    final_groups, final_inventory_error = await _read_access_group_inventory(
        gns3, deadline
    )
    if final_inventory_error is not None or final_groups is None:
        return _failure(final_inventory_error or "invalid_upstream_response")
    final_target = next(
        (group for group in final_groups if group["user_group_id"] == target_group_id),
        None,
    )
    if final_target is None:
        return _failure("group_not_found")
    if final_target["is_builtin"]:
        return _failure("protected_group")
    if final_target != target:
        return _failure("plan_changed")
    if any(
        group["user_group_id"] != target_group_id
        and group["name"] == desired_name
        for group in final_groups
    ):
        return _failure("group_conflict")

    consumed = _group_rename_preview(fingerprint, consume=True)
    if consumed is None:
        return _failure("preview_missing_or_expired")
    if (
        consumed["target"] != target
        or consumed["desired_name"] != desired_name
        or not hmac.compare_digest(consumed["owner_user_id"], owner_id)
        or not hmac.compare_digest(consumed["preview_nonce"], preview["preview_nonce"])
    ):
        return _failure("plan_changed")

    try:
        raw_updated = await asyncio.wait_for(
            gns3.update_user_group(target_group_id, desired_name),
            timeout=min(20.0, _within_deadline(deadline)),
        )
    except asyncio.CancelledError:
        raise
    except MutationPolicyError:
        return _failure("mutation_blocked")
    except asyncio.TimeoutError:
        status, observed, desired = await _readback_access_group_rename(
            gns3,
            group_id=target_group_id,
            desired_name=desired_name,
            deadline=deadline,
        )
        return _access_group_rename_uncertain(
            plan,
            "timeout",
            acknowledged=False,
            readback_status=status,
            observed_group=observed,
            desired_observed=desired,
        )
    except GNS3AccessGroupUpdateResponseError as exc:
        if exc.failure_category == "request_rejected":
            if exc.status_code == 404:
                return _failure("group_not_found")
            if exc.status_code is not None and 400 <= exc.status_code < 500:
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
        status, observed, desired = await _readback_access_group_rename(
            gns3,
            group_id=target_group_id,
            desired_name=desired_name,
            deadline=deadline,
        )
        return _access_group_rename_uncertain(
            plan,
            category,
            acknowledged=exc.status_code == 200,
            readback_status=status,
            observed_group=observed,
            desired_observed=desired,
        )
    except Exception:
        status, observed, desired = await _readback_access_group_rename(
            gns3,
            group_id=target_group_id,
            desired_name=desired_name,
            deadline=deadline,
        )
        return _access_group_rename_uncertain(
            plan,
            "request_error",
            acknowledged=False,
            readback_status=status,
            observed_group=observed,
            desired_observed=desired,
        )

    try:
        updated = _normalize_access_group(raw_updated)
    except (TypeError, ValueError, OverflowError):
        status, observed, desired = await _readback_access_group_rename(
            gns3,
            group_id=target_group_id,
            desired_name=desired_name,
            deadline=deadline,
        )
        return _access_group_rename_uncertain(
            plan,
            "response_schema_mismatch",
            acknowledged=True,
            readback_status=status,
            observed_group=observed,
            desired_observed=desired,
        )
    if (
        updated["user_group_id"] != target_group_id
        or updated["name"] != desired_name
        or updated["is_builtin"]
    ):
        status, observed, desired = await _readback_access_group_rename(
            gns3,
            group_id=target_group_id,
            desired_name=desired_name,
            deadline=deadline,
        )
        return _access_group_rename_uncertain(
            plan,
            "response_schema_mismatch",
            acknowledged=True,
            readback_status=status,
            observed_group=observed,
            desired_observed=desired,
        )
    status, observed, desired = await _readback_access_group_rename(
        gns3,
        group_id=target_group_id,
        desired_name=desired_name,
        deadline=deadline,
    )
    if status != "observed" or observed is None or desired is not True:
        category = (
            "readback_unavailable"
            if status == "unknown"
            else "desired_state_not_observed"
        )
        return _access_group_rename_uncertain(
            plan,
            category,
            acknowledged=True,
            readback_status=status,
            observed_group=observed,
            desired_observed=desired,
        )
    return _serialize(
        {
            "status": "updated",
            "action": "rename",
            "desired_name": desired_name,
            "plan_sha256": plan["plan_sha256"],
            "group": observed,
            "controller_acknowledged": True,
            "readback_status": "observed",
            "desired_state_observed": True,
            "causality_established": False,
            "automatic_retry": False,
        }
    )


def _access_group_membership_noop(
    action: str, group_id: str, user_id: str, member: bool
) -> str:
    return _serialize(
        {
            "status": "already_satisfied",
            "action": action,
            "group_id": group_id,
            "user_id": user_id,
            "member": member,
            "controller_acknowledged": False,
            "readback_status": "inventory_observed",
            "desired_state_observed": True,
            "access_effect": "Group ACEs may affect access; effective rights are not computed.",
            "causality_established": False,
            "automatic_retry": False,
        }
    )


def _access_group_membership_uncertain(
    plan: dict[str, Any],
    category: str,
    *,
    acknowledged: bool,
    readback_status: str,
    observed_member: bool | None,
    desired_observed: bool | None,
) -> str:
    allowed_categories = {
        "timeout",
        "response_too_large",
        "unexpected_status",
        "request_error",
        "unexpected_response_body",
        "invalid_response_length",
        "unexpected_response_encoding",
        "readback_unavailable",
        "desired_state_not_observed",
    }
    if category not in allowed_categories:
        category = "request_error"
    if readback_status != "observed":
        observed_member = None
        desired_observed = None
    elif observed_member is None or desired_observed is None:
        readback_status = "unknown"
        observed_member = None
        desired_observed = None
    return _serialize(
        {
            "status": "uncertain",
            "action": plan["action"],
            "group_id": plan["group"]["user_group_id"],
            "user_id": plan["user_id"],
            "plan_sha256": plan["plan_sha256"],
            "failure_category": category,
            "controller_acknowledged": acknowledged,
            "readback_status": readback_status,
            "observed_member": observed_member,
            "desired_state_observed": desired_observed,
            "access_effect": "Group ACEs may affect access; effective rights are not computed.",
            "causality_established": False,
            "automatic_retry": False,
            "recovery": (
                "Do not repeat membership change. Inspect group membership and request a fresh "
                "preview before any further change."
            ),
        }
    )


async def _readback_access_group_membership(
    gns3: "IGns3Client",
    *,
    group_id: str,
    user_id: str,
    desired_member: bool,
    deadline: float,
) -> tuple[str, bool | None, bool | None]:
    _group, member_ids, error = await _read_access_group_members(
        gns3, group_id, deadline
    )
    if error == "group_not_found":
        return "not_observed", None, None
    if error is not None or member_ids is None:
        return "unknown", None, None
    observed = user_id in member_ids
    return "observed", observed, observed is desired_member


async def access_group_members_impl(
    gns3: "IGns3Client",
    *,
    action: str,
    group_id: str,
    user_id: Any,
    confirm: Any,
    expected_plan_sha256: Any,
    admin_profile_enabled: bool,
) -> str:
    """List exact member IDs or preview/confirm one membership transition."""
    if action not in {"members", "add_member", "remove_member"}:
        return _failure("invalid_action")
    if action == "members":
        if user_id is not None or confirm is not False or expected_plan_sha256 is not None:
            return _failure("invalid_arguments")
    else:
        if type(confirm) is not bool:
            return _failure("invalid_confirmation")
        if not confirm and expected_plan_sha256 is not None:
            return _failure("invalid_confirmation")
        if confirm and (
            not isinstance(expected_plan_sha256, str)
            or _SHA256_PATTERN.fullmatch(expected_plan_sha256) is None
        ):
            return _failure("invalid_confirmation")
        try:
            user_id = _canonical_uuid(user_id)
        except (TypeError, ValueError, OverflowError):
            return _failure("invalid_member")

    mutation = action != "members"
    deadline = asyncio.get_running_loop().time() + (
        _GROUP_MUTATION_DEADLINE_SECONDS if mutation else _DEADLINE_SECONDS
    )
    owner_id, identity_error = await _read_verified_user_admin(
        gns3,
        enabled=admin_profile_enabled,
        deadline=deadline,
        operation="group membership management",
    )
    if identity_error is not None or owner_id is None:
        return _failure(identity_error or "invalid_upstream_response")

    group, member_ids, membership_error = await _read_access_group_members(
        gns3, group_id, deadline
    )
    if membership_error is not None or group is None or member_ids is None:
        return _failure(membership_error or "invalid_upstream_response")
    if action == "members":
        members = [{"user_id": member_id} for member_id in member_ids]
        return _serialize(
            {
                "status": "complete",
                "action": "members",
                "group_id": group_id,
                "count": len(members),
                "members": members,
                "limits": {
                    "response_bytes": _GROUP_MEMBER_RESPONSE_BYTES,
                    "member_limit": _GROUP_MEMBER_LIMIT,
                    "deadline_seconds": int(_DEADLINE_SECONDS),
                    "output_bytes": _OUTPUT_BYTES,
                },
            }
        )

    if group["is_builtin"]:
        return _failure("protected_group")
    users, user_error = await _read_access_user_inventory(gns3, deadline)
    if user_error is not None or users is None:
        return _failure(user_error or "invalid_upstream_response")
    if not any(user["user_id"] == user_id for user in users):
        return _failure("user_not_found")

    current_member = user_id in member_ids
    desired_member = action == "add_member"
    if current_member is desired_member:
        return _access_group_membership_noop(
            action, group_id, user_id, current_member
        )

    if not confirm:
        plan = _group_membership_plan(
            action,
            group,
            user_id,
            current_member,
            owner_id,
            secrets.token_hex(16),
        )
        _store_group_membership_preview(plan)
        return _serialize({"status": "preview", "plan": plan})

    fingerprint = expected_plan_sha256.casefold()
    preview = _group_membership_preview(fingerprint)
    if preview is None:
        return _failure("preview_missing_or_expired")
    if (
        preview["group"] != group
        or preview["user_id"] != user_id
        or preview["current_member"] is not current_member
        or preview["desired_member"] is not desired_member
        or not hmac.compare_digest(preview["owner_user_id"], owner_id)
        or not hmac.compare_digest(preview["plan_sha256"], fingerprint)
    ):
        return _failure("plan_changed")
    plan = _group_membership_plan(
        action, group, user_id, current_member, owner_id, preview["preview_nonce"]
    )
    if not hmac.compare_digest(plan["plan_sha256"], fingerprint):
        return _failure("plan_changed")
    try:
        ensure_mutations_allowed(f"GNS3 group {action}")
    except MutationPolicyError:
        return _failure("mutation_blocked")
    except Exception:
        return _failure("policy_unavailable")

    final_owner_id, final_identity_error = await _read_verified_user_admin(
        gns3,
        enabled=admin_profile_enabled,
        deadline=deadline,
        operation="group membership management",
    )
    if final_identity_error is not None or final_owner_id is None:
        return _failure(final_identity_error or "invalid_upstream_response")
    if not hmac.compare_digest(final_owner_id, owner_id):
        return _failure("plan_changed")
    final_users, final_user_error = await _read_access_user_inventory(gns3, deadline)
    if final_user_error is not None or final_users is None:
        return _failure(final_user_error or "invalid_upstream_response")
    if not any(user["user_id"] == user_id for user in final_users):
        return _failure("user_not_found")
    final_group, final_member_ids, final_membership_error = (
        await _read_access_group_members(gns3, group_id, deadline)
    )
    if final_membership_error is not None or final_group is None or final_member_ids is None:
        return _failure(final_membership_error or "invalid_upstream_response")
    if final_group["is_builtin"]:
        return _failure("protected_group")
    if final_group != group or (user_id in final_member_ids) is not current_member:
        return _failure("plan_changed")

    consumed = _group_membership_preview(fingerprint, consume=True)
    if consumed is None:
        return _failure("preview_missing_or_expired")
    if (
        consumed["group"] != group
        or consumed["user_id"] != user_id
        or consumed["current_member"] is not current_member
        or consumed["desired_member"] is not desired_member
        or not hmac.compare_digest(consumed["owner_user_id"], owner_id)
        or not hmac.compare_digest(consumed["preview_nonce"], preview["preview_nonce"])
    ):
        return _failure("plan_changed")

    try:
        if desired_member:
            await asyncio.wait_for(
                gns3.add_user_group_member(group_id, user_id),
                timeout=min(20.0, _within_deadline(deadline)),
            )
        else:
            await asyncio.wait_for(
                gns3.remove_user_group_member(group_id, user_id),
                timeout=min(20.0, _within_deadline(deadline)),
            )
    except asyncio.CancelledError:
        raise
    except MutationPolicyError:
        return _failure("mutation_blocked")
    except asyncio.TimeoutError:
        status, observed, desired = await _readback_access_group_membership(
            gns3,
            group_id=group_id,
            user_id=user_id,
            desired_member=desired_member,
            deadline=deadline,
        )
        return _access_group_membership_uncertain(
            plan,
            "timeout",
            acknowledged=False,
            readback_status=status,
            observed_member=observed,
            desired_observed=desired,
        )
    except GNS3AccessGroupMembershipResponseError as exc:
        if exc.failure_category == "request_rejected":
            if exc.status_code is not None and 400 <= exc.status_code < 500:
                return _failure("request_rejected")
        category = exc.failure_category
        status, observed, desired = await _readback_access_group_membership(
            gns3,
            group_id=group_id,
            user_id=user_id,
            desired_member=desired_member,
            deadline=deadline,
        )
        return _access_group_membership_uncertain(
            plan,
            category,
            acknowledged=exc.status_code == 204,
            readback_status=status,
            observed_member=observed,
            desired_observed=desired,
        )
    except Exception:
        status, observed, desired = await _readback_access_group_membership(
            gns3,
            group_id=group_id,
            user_id=user_id,
            desired_member=desired_member,
            deadline=deadline,
        )
        return _access_group_membership_uncertain(
            plan,
            "request_error",
            acknowledged=False,
            readback_status=status,
            observed_member=observed,
            desired_observed=desired,
        )

    status, observed, desired = await _readback_access_group_membership(
        gns3,
        group_id=group_id,
        user_id=user_id,
        desired_member=desired_member,
        deadline=deadline,
    )
    if status != "observed" or observed is None or desired is not True:
        category = (
            "readback_unavailable"
            if status == "unknown"
            else "desired_state_not_observed"
        )
        return _access_group_membership_uncertain(
            plan,
            category,
            acknowledged=True,
            readback_status=status,
            observed_member=observed,
            desired_observed=desired,
        )
    return _serialize(
        {
            "status": "updated",
            "action": action,
            "group_id": group_id,
            "user_id": user_id,
            "member": observed,
            "controller_acknowledged": True,
            "readback_status": "observed",
            "desired_state_observed": True,
            "access_effect": "Group ACEs may affect access; effective rights are not computed.",
            "causality_established": False,
            "automatic_retry": False,
        }
    )


async def _read_access_group_delete_snapshot(
    gns3: "IGns3Client", group_id: str, deadline: float
) -> tuple[
    dict[str, Any] | None,
    list[str] | None,
    list[dict[str, Any]] | None,
    list[dict[str, Any]] | None,
    str | None,
]:
    group, member_ids, member_error = await _read_access_group_members(
        gns3, group_id, deadline
    )
    if member_error is not None or group is None or member_ids is None:
        return None, None, None, None, member_error or "invalid_upstream_response"
    aces, acl_error = await read_access_acl_inventory(gns3, deadline)
    if acl_error is not None or aces is None:
        return None, None, None, None, acl_error or "invalid_upstream_response"
    group_aces, path_aces = access_group_acl_snapshot(aces, group_id)
    if len(path_aces) > _GROUP_DELETE_PATH_ACE_LIMIT:
        return None, None, None, None, "group_delete_cleanup_limit_exceeded"
    return group, member_ids, group_aces, path_aces, None


async def _readback_access_group_delete(
    gns3: "IGns3Client",
    *,
    group_id: str,
    planned_path_aces: list[dict[str, Any]],
    deadline: float,
) -> dict[str, Any]:
    group, group_error = await _read_access_group_detail(gns3, group_id, deadline)
    if group_error == "group_not_found":
        group_deleted: bool | None = True
    elif group_error is None and group is not None:
        group_deleted = False
    else:
        group_deleted = None

    member_ids, member_error = await _read_access_group_member_ids(
        gns3, group_id, deadline
    )
    if group_deleted is True and member_error == "group_not_found":
        member_ids = []
        member_error = None

    aces, acl_error = await read_access_acl_inventory(gns3, deadline)
    group_aces: list[dict[str, Any]] | None = None
    path_aces: list[dict[str, Any]] | None = None
    planned_absent_count: int | None = None
    unplanned_path_count: int | None = None
    changed_path_ids: set[str] = set()
    if aces is not None and acl_error is None:
        group_aces, path_aces = access_group_acl_snapshot(aces, group_id)
        planned_by_id = {ace["ace_id"]: ace for ace in planned_path_aces}
        observed_by_id = {ace["ace_id"]: ace for ace in path_aces}
        planned_absent_count = sum(
            ace_id not in observed_by_id for ace_id in planned_by_id
        )
        changed_path_ids = {
            ace_id
            for ace_id, ace in observed_by_id.items()
            if ace_id in planned_by_id and ace != planned_by_id[ace_id]
        }
        unplanned_path_count = sum(
            ace_id not in planned_by_id for ace_id in observed_by_id
        )

    group_known = group_deleted is not None
    members_known = member_error is None and member_ids is not None
    acl_known = acl_error is None and group_aces is not None and path_aces is not None
    if group_known and members_known and acl_known:
        readback_status = "observed"
    elif group_known or members_known or acl_known:
        readback_status = "partial"
    else:
        readback_status = "unknown"
    return {
        "readback_status": readback_status,
        "group_deleted": group_deleted,
        "member_count": len(member_ids) if members_known else None,
        "group_ace_count": len(group_aces) if acl_known else None,
        "path_ace_count": len(path_aces) if acl_known else None,
        "planned_path_ace_absent_count": planned_absent_count if acl_known else None,
        "unplanned_path_ace_count": unplanned_path_count if acl_known else None,
        "changed_path_ids": changed_path_ids if acl_known else None,
        "group_aces": group_aces,
        "path_aces": path_aces,
    }


def _access_group_delete_uncertain(
    plan: dict[str, Any], category: str, *, acknowledged: bool, state: dict[str, Any]
) -> str:
    allowed_categories = {
        "timeout",
        "response_too_large",
        "unexpected_status",
        "request_error",
        "unexpected_response_body",
        "invalid_response_length",
        "unexpected_response_encoding",
        "response_schema_mismatch",
        "readback_unavailable",
        "desired_state_not_observed",
    }
    if category not in allowed_categories:
        category = "request_error"
    readback_status = state["readback_status"]
    group_deleted = state["group_deleted"]
    if readback_status == "unknown":
        group_deleted = None
    return _serialize(
        {
            "status": "uncertain",
            "action": "delete",
            "target": plan["target"],
            "plan_sha256": plan["plan_sha256"],
            "failure_category": category,
            "controller_acknowledged": acknowledged,
            "readback_status": readback_status,
            "group_deleted": group_deleted,
            "member_count_before": plan["member_count"],
            "membership_remaining_count": state["member_count"],
            "group_ace_count_before": plan["group_ace_count"],
            "group_ace_remaining_count": state["group_ace_count"],
            "path_ace_count_before": plan["path_ace_count"],
            "path_ace_remaining_count": state["path_ace_count"],
            "causality_established": False,
            "automatic_retry": False,
            "recovery": (
                "Do not repeat group deletion. Inspect the exact group and ACL inventory, "
                "then request a fresh preview before any further change."
            ),
        }
    )


def _access_group_delete_partial(
    plan: dict[str, Any], state: dict[str, Any], reasons: list[str]
) -> str:
    allowed_reasons = {
        "path_ace_changed",
        "path_ace_delete_failed",
        "unplanned_path_ace_observed",
        "membership_remains",
        "group_ace_remains",
        "deadline_exceeded",
        "readback_incomplete",
    }
    safe_reasons = sorted({reason for reason in reasons if reason in allowed_reasons})
    if not safe_reasons:
        safe_reasons = ["readback_incomplete"]
    return _serialize(
        {
            "status": "partial",
            "action": "delete",
            "target": plan["target"],
            "plan_sha256": plan["plan_sha256"],
            "partial_reasons": safe_reasons,
            "controller_acknowledged": True,
            "group_deleted": True,
            "readback_status": state["readback_status"],
            "member_count_before": plan["member_count"],
            "membership_remaining_count": state["member_count"],
            "group_ace_count_before": plan["group_ace_count"],
            "group_ace_remaining_count": state["group_ace_count"],
            "path_ace_count_before": plan["path_ace_count"],
            "path_ace_remaining_count": state["path_ace_count"],
            "unplanned_path_ace_remaining_count": state["unplanned_path_ace_count"],
            "causality_established": False,
            "automatic_retry": False,
            "recovery": (
                "Do not repeat group deletion. Inspect the group membership and ACL inventory, "
                "then request a fresh preview before any further change."
            ),
        }
    )


async def access_group_delete_impl(
    gns3: "IGns3Client",
    *,
    target_group_id: str,
    confirm: Any,
    expected_plan_sha256: Any,
    admin_profile_enabled: bool,
) -> str:
    """Preview and delete one non-built-in group, then reconcile scoped ACE cleanup."""
    if type(confirm) is not bool:
        return _failure("invalid_confirmation")
    if not confirm and expected_plan_sha256 is not None:
        return _failure("invalid_confirmation")
    if confirm and (
        not isinstance(expected_plan_sha256, str)
        or _SHA256_PATTERN.fullmatch(expected_plan_sha256) is None
    ):
        return _failure("invalid_confirmation")

    deadline = asyncio.get_running_loop().time() + _GROUP_DELETE_DEADLINE_SECONDS
    owner_id, identity_error = await _read_verified_user_admin(
        gns3,
        enabled=admin_profile_enabled,
        deadline=deadline,
        operation="group deletion",
    )
    if identity_error is not None or owner_id is None:
        return _failure(identity_error or "invalid_upstream_response")

    target, member_ids, group_aces, path_aces, snapshot_error = (
        await _read_access_group_delete_snapshot(gns3, target_group_id, deadline)
    )
    if snapshot_error is not None or target is None or member_ids is None or group_aces is None or path_aces is None:
        return _failure(snapshot_error or "invalid_upstream_response")
    if target["is_builtin"]:
        return _failure("protected_group")

    if not confirm:
        plan = _group_delete_plan(
            target,
            member_ids,
            group_aces,
            path_aces,
            owner_id,
            secrets.token_hex(16),
        )
        _store_group_delete_preview(plan)
        return _serialize({"status": "preview", "plan": plan})

    fingerprint = expected_plan_sha256.casefold()
    preview = _group_delete_preview(fingerprint)
    if preview is None:
        return _failure("preview_missing_or_expired")
    plan = _group_delete_plan(
        target,
        member_ids,
        group_aces,
        path_aces,
        owner_id,
        preview["preview_nonce"],
    )
    if (
        not hmac.compare_digest(preview["owner_user_id"], owner_id)
        or preview["target"] != target
        or preview["members"] != member_ids
        or preview["group_ace_count"] != len(group_aces)
        or preview["group_ace_snapshot_sha256"] != plan["group_ace_snapshot_sha256"]
        or preview["path_aces"] != path_aces
        or preview["path_ace_snapshot_sha256"] != plan["path_ace_snapshot_sha256"]
        or not hmac.compare_digest(preview["plan_sha256"], fingerprint)
        or not hmac.compare_digest(plan["plan_sha256"], fingerprint)
    ):
        return _failure("plan_changed")
    try:
        ensure_mutations_allowed("GNS3 group deletion")
    except MutationPolicyError:
        return _failure("mutation_blocked")
    except Exception:
        return _failure("policy_unavailable")

    final_owner_id, final_identity_error = await _read_verified_user_admin(
        gns3,
        enabled=admin_profile_enabled,
        deadline=deadline,
        operation="group deletion",
    )
    if final_identity_error is not None or final_owner_id is None:
        return _failure(final_identity_error or "invalid_upstream_response")
    if not hmac.compare_digest(final_owner_id, owner_id):
        return _failure("plan_changed")
    final_target, final_members, final_group_aces, final_path_aces, final_error = (
        await _read_access_group_delete_snapshot(gns3, target_group_id, deadline)
    )
    if (
        final_error is not None
        or final_target is None
        or final_members is None
        or final_group_aces is None
        or final_path_aces is None
    ):
        return _failure(final_error or "invalid_upstream_response")
    if final_target["is_builtin"]:
        return _failure("protected_group")
    final_plan = _group_delete_plan(
        final_target,
        final_members,
        final_group_aces,
        final_path_aces,
        owner_id,
        preview["preview_nonce"],
    )
    if not hmac.compare_digest(final_plan["plan_sha256"], fingerprint):
        return _failure("plan_changed")

    consumed = _group_delete_preview(fingerprint, consume=True)
    if consumed is None:
        return _failure("preview_missing_or_expired")
    if (
        consumed["target"] != target
        or consumed["members"] != member_ids
        or consumed["group_ace_count"] != len(group_aces)
        or consumed["group_ace_snapshot_sha256"] != plan["group_ace_snapshot_sha256"]
        or consumed["path_aces"] != path_aces
        or consumed["path_ace_snapshot_sha256"] != plan["path_ace_snapshot_sha256"]
        or not hmac.compare_digest(consumed["owner_user_id"], owner_id)
        or not hmac.compare_digest(consumed["preview_nonce"], preview["preview_nonce"])
    ):
        return _failure("plan_changed")

    acknowledged = False
    write_error = "request_error"
    try:
        await asyncio.wait_for(
            gns3.delete_user_group(target_group_id),
            timeout=min(20.0, _within_deadline(deadline)),
        )
        acknowledged = True
        write_error = ""
    except asyncio.CancelledError:
        raise
    except MutationPolicyError:
        return _failure("mutation_blocked")
    except asyncio.TimeoutError:
        write_error = "timeout"
    except GNS3AccessGroupDeleteResponseError as exc:
        if exc.failure_category == "request_rejected":
            if exc.status_code == 403:
                return _failure("protected_group")
            if exc.status_code != 404 and exc.status_code is not None:
                return _failure("request_rejected")
        acknowledged = exc.status_code == 204
        write_error = exc.failure_category
    except Exception:
        write_error = "request_error"

    state = await _readback_access_group_delete(
        gns3,
        group_id=target_group_id,
        planned_path_aces=path_aces,
        deadline=deadline,
    )
    if state["group_deleted"] is not True:
        category = (
            "readback_unavailable"
            if state["group_deleted"] is None
            else "desired_state_not_observed"
        )
        if write_error:
            category = write_error
        return _access_group_delete_uncertain(
            plan, category, acknowledged=acknowledged, state=state
        )
    if state["path_aces"] is None:
        if acknowledged:
            return _access_group_delete_partial(
                plan, state, ["readback_incomplete"]
            )
        return _access_group_delete_uncertain(
            plan,
            write_error or "readback_unavailable",
            acknowledged=False,
            state=state,
        )

    planned_by_id = {ace["ace_id"]: ace for ace in path_aces}
    observed_by_id = {ace["ace_id"]: ace for ace in state["path_aces"]}
    cleanup_ids = [
        ace_id
        for ace_id, planned_ace in planned_by_id.items()
        if ace_id in observed_by_id and observed_by_id[ace_id] == planned_ace
    ]
    semaphore = asyncio.Semaphore(_GROUP_DELETE_CLEANUP_CONCURRENCY)

    async def delete_path_ace(ace_id: str) -> tuple[str, str | None]:
        try:
            async with semaphore:
                await asyncio.wait_for(
                    gns3.delete_ace(ace_id),
                    timeout=min(20.0, _within_deadline(deadline)),
                )
            return ace_id, None
        except asyncio.CancelledError:
            raise
        except GNS3AccessAceDeleteResponseError as exc:
            return ace_id, exc.failure_category
        except asyncio.TimeoutError:
            return ace_id, "timeout"
        except Exception:
            return ace_id, "request_error"

    if cleanup_ids:
        await asyncio.gather(
            *(delete_path_ace(ace_id) for ace_id in cleanup_ids)
        )

    final_acl, final_acl_error = await read_access_acl_inventory(gns3, deadline)
    if final_acl is None or final_acl_error is not None:
        final_state = dict(state)
        final_state["readback_status"] = "partial"
        final_state["group_ace_count"] = None
        final_state["path_ace_count"] = None
        final_state["planned_path_ace_absent_count"] = None
        final_state["unplanned_path_ace_count"] = None
        final_state["changed_path_ids"] = None
        final_state["group_aces"] = None
        final_state["path_aces"] = None
        if acknowledged:
            return _access_group_delete_partial(
                plan, final_state, ["readback_incomplete"]
            )
        return _access_group_delete_uncertain(
            plan,
            write_error or "readback_unavailable",
            acknowledged=False,
            state=final_state,
        )

    final_group_aces, final_path_aces = access_group_acl_snapshot(
        final_acl, target_group_id
    )
    final_by_id = {ace["ace_id"]: ace for ace in final_path_aces}
    changed_ids = {
        ace_id
        for ace_id, ace in final_by_id.items()
        if ace_id in planned_by_id and ace != planned_by_id[ace_id]
    }
    unplanned_count = sum(ace_id not in planned_by_id for ace_id in final_by_id)
    final_state = dict(state)
    final_state.update(
        {
            "readback_status": (
                "observed" if final_state["member_count"] is not None else "partial"
            ),
            "group_ace_count": len(final_group_aces),
            "path_ace_count": len(final_path_aces),
            "planned_path_ace_absent_count": sum(
                ace_id not in final_by_id for ace_id in planned_by_id
            ),
            "unplanned_path_ace_count": unplanned_count,
            "changed_path_ids": changed_ids,
            "group_aces": final_group_aces,
            "path_aces": final_path_aces,
        }
    )
    reasons: list[str] = []
    if final_state["member_count"] is None:
        reasons.append("readback_incomplete")
    elif final_state["member_count"]:
        reasons.append("membership_remains")
    if final_state["group_ace_count"]:
        reasons.append("group_ace_remains")
    if final_state["changed_path_ids"]:
        reasons.append("path_ace_changed")
    same_path_remaining = any(
        ace_id in planned_by_id
        and final_by_id[ace_id] == planned_by_id[ace_id]
        for ace_id in final_by_id
    )
    if same_path_remaining:
        reasons.append("path_ace_delete_failed")
    if final_state["unplanned_path_ace_count"]:
        reasons.append("unplanned_path_ace_observed")
    if final_state["readback_status"] != "observed":
        reasons.append("readback_incomplete")
    if asyncio.get_running_loop().time() >= deadline:
        reasons.append("deadline_exceeded")

    if reasons:
        if acknowledged:
            return _access_group_delete_partial(plan, final_state, reasons)
        return _access_group_delete_uncertain(
            plan,
            write_error or "desired_state_not_observed",
            acknowledged=False,
            state=final_state,
        )
    if not acknowledged:
        return _access_group_delete_uncertain(
            plan,
            write_error or "desired_state_not_observed",
            acknowledged=False,
            state=final_state,
        )
    return _serialize(
        {
            "status": "deleted",
            "action": "delete",
            "target": plan["target"],
            "plan_sha256": plan["plan_sha256"],
            "member_count_before": plan["member_count"],
            "membership_remaining_count": 0,
            "group_ace_count_before": plan["group_ace_count"],
            "group_ace_remaining_count": 0,
            "path_ace_count_before": plan["path_ace_count"],
            "path_ace_absent_after_count": plan["path_ace_count"],
            "path_ace_remaining_count": 0,
            "unplanned_path_ace_remaining_count": 0,
            "controller_acknowledged": True,
            "readback_status": "observed",
            "causality_established": False,
            "automatic_retry": False,
        }
    )


async def access_group_impl(
    gns3: "IGns3Client",
    *,
    action: str,
    group_id: Any,
    admin_profile_enabled: bool,
    name: Any = None,
    user_id: Any = None,
    confirm: Any = False,
    expected_plan_sha256: Any = None,
) -> str:
    """Read groups or preview/confirm creation as a verified controller superadmin."""
    if action == "create":
        if group_id is not None or user_id is not None:
            return _failure("invalid_arguments")
        return await access_group_create_impl(
            gns3,
            name=name,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
            admin_profile_enabled=admin_profile_enabled,
        )
    if action == "rename":
        if user_id is not None:
            return _failure("invalid_arguments")
        try:
            target_id = _canonical_uuid(group_id)
        except (TypeError, ValueError, OverflowError):
            return _failure("invalid_target")
        return await access_group_rename_impl(
            gns3,
            target_group_id=target_id,
            desired_name=name,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
            admin_profile_enabled=admin_profile_enabled,
        )
    if action in {"members", "add_member", "remove_member"}:
        if name is not None:
            return _failure("invalid_arguments")
        try:
            target_id = _canonical_uuid(group_id)
        except (TypeError, ValueError, OverflowError):
            return _failure("invalid_target")
        return await access_group_members_impl(
            gns3,
            action=action,
            group_id=target_id,
            user_id=user_id,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
            admin_profile_enabled=admin_profile_enabled,
        )
    if action == "delete":
        if name is not None or user_id is not None:
            return _failure("invalid_arguments")
        try:
            target_id = _canonical_uuid(group_id)
        except (TypeError, ValueError, OverflowError):
            return _failure("invalid_target")
        return await access_group_delete_impl(
            gns3,
            target_group_id=target_id,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
            admin_profile_enabled=admin_profile_enabled,
        )
    if action not in {"list", "get"}:
        return _failure("invalid_action")
    if (
        name is not None
        or user_id is not None
        or confirm is not False
        or expected_plan_sha256 is not None
    ):
        return _failure("invalid_arguments")
    if action == "list":
        if group_id is not None:
            return _failure("invalid_arguments")
        target_id = None
    else:
        try:
            target_id = _canonical_uuid(group_id)
        except (TypeError, ValueError, OverflowError):
            return _failure("invalid_target")

    deadline = asyncio.get_running_loop().time() + _DEADLINE_SECONDS
    try:
        await asyncio.wait_for(
            require_verified_superadmin(
                gns3,
                enabled=admin_profile_enabled,
                operation="group inventory",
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

    if action == "list":
        groups, error = await _read_access_group_inventory(gns3, deadline)
        if error is not None or groups is None:
            return _failure(error or "invalid_upstream_response")
        return _serialize(
            {
                "status": "complete",
                "action": "list",
                "count": len(groups),
                "groups": groups,
                "limits": {
                    "response_bytes": _GROUP_RESPONSE_BYTES,
                    "record_limit": _GROUP_LIMIT,
                    "name_characters": _GROUP_NAME_LIMIT,
                    "deadline_seconds": int(_DEADLINE_SECONDS),
                    "output_bytes": _OUTPUT_BYTES,
                },
            }
        )

    try:
        raw = await asyncio.wait_for(
            gns3.get_user_group(
                target_id or "", max_response_bytes=_GROUP_RESPONSE_BYTES
            ),
            timeout=min(20.0, _within_deadline(deadline)),
        )
    except asyncio.CancelledError:
        raise
    except asyncio.TimeoutError:
        return _failure("deadline_exceeded")
    except Exception as exc:
        if getattr(getattr(exc, "response", None), "status_code", None) == 404:
            return _failure("group_not_found")
        return _failure(_read_error_category(exc))

    try:
        group = _normalize_access_group(raw)
        if group["user_group_id"] != target_id:
            return _failure("invalid_upstream_response")
    except (TypeError, ValueError, OverflowError):
        return _failure("invalid_upstream_response")
    if asyncio.get_running_loop().time() > deadline:
        return _failure("deadline_exceeded")
    return _serialize(
        {
            "status": "complete",
            "action": "get",
            "requested_group_id": target_id,
            "group": group,
            "limits": {
                "response_bytes": _GROUP_RESPONSE_BYTES,
                "record_limit": _GROUP_LIMIT,
                "name_characters": _GROUP_NAME_LIMIT,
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
