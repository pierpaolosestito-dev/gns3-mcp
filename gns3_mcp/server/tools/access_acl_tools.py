"""Bounded, redacted controller ACL reads and confirmed mutations."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import re
import secrets
import time
from collections import OrderedDict
from threading import Lock
from typing import TYPE_CHECKING, Any

from admin_profile import (
    AdminIdentityRequiredError,
    AdminProfileDisabledError,
    require_verified_superadmin,
)
from exceptions import (
    GNS3AccessAceCreateResponseError,
    GNS3AccessAceDeleteResponseError,
    GNS3AccessAceUpdateResponseError,
)
from mutation_policy import MutationPolicyError, ensure_mutations_allowed
from tools.access_tools import (
    _read_access_group_members,
    _read_access_role_inventory,
    _read_access_user_inventory,
    _read_verified_user_admin,
)
from tools.access_acl_support import (
    ACCESS_ACL_ENTRY_LIMIT,
    ACCESS_ACL_PATH_LIMIT,
    ACCESS_ACL_READ_TIMEOUT_SECONDS,
    ACCESS_ACL_RESPONSE_BYTES,
    canonical_acl_uuid,
    normalize_access_ace,
    read_access_acl_inventory,
)
from tools.resource_pool_tools import _read_pool_snapshot

if TYPE_CHECKING:
    from interfaces import IGns3Client


_ACL_DETAIL_RESPONSE_BYTES = 64 * 1024
_ACL_OUTPUT_BYTES = 1024 * 1024
_ACL_ENDPOINT_TYPES = {
    "root",
    "project",
    "node",
    "link",
    "user",
    "group",
    "role",
    "image",
    "template",
    "pool",
}
_ACL_CREATE_PREVIEW_TTL_SECONDS = 300
_ACL_CREATE_PREVIEW_LIMIT = 128
_ACL_CREATE_DEADLINE_SECONDS = 120.0
_ACL_UPDATE_PREVIEW_TTL_SECONDS = 300
_ACL_UPDATE_PREVIEW_LIMIT = 128
_ACL_UPDATE_DEADLINE_SECONDS = 120.0
_ACL_DELETE_PREVIEW_TTL_SECONDS = 300
_ACL_DELETE_PREVIEW_LIMIT = 128
_ACL_DELETE_DEADLINE_SECONDS = 120.0
_ACL_CREATE_REQUEST_FIELDS = frozenset(
    {"ace_type", "path", "role_id", "user_id", "group_id", "allowed", "propagate"}
)
_ACL_SHA256_PATTERN = re.compile(r"^[0-9a-fA-F]{64}$")
_ACL_CREATE_PREVIEWS: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()
_ACL_CREATE_PREVIEW_LOCK = Lock()
_ACL_UPDATE_PREVIEWS: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()
_ACL_UPDATE_PREVIEW_LOCK = Lock()
_ACL_DELETE_PREVIEWS: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()
_ACL_DELETE_PREVIEW_LOCK = Lock()
_ACL_LIMITS = {
    "response_bytes": ACCESS_ACL_RESPONSE_BYTES,
    "detail_response_bytes": _ACL_DETAIL_RESPONSE_BYTES,
    "record_limit": ACCESS_ACL_ENTRY_LIMIT,
    "path_characters": ACCESS_ACL_PATH_LIMIT,
    "deadline_seconds": 30,
    "output_bytes": _ACL_OUTPUT_BYTES,
}


def _failure(category: str) -> str:
    allowed = {
        "controller_unavailable",
        "response_too_large",
        "deadline_exceeded",
        "invalid_upstream_response",
        "output_limit_exceeded",
        "invalid_arguments",
        "invalid_action",
        "invalid_target",
        "admin_profile_disabled",
        "superadmin_identity_required",
        "request_rejected",
        "ace_not_found",
        "invalid_confirmation",
        "preview_missing_or_expired",
        "plan_changed",
        "mutation_blocked",
        "user_not_found",
        "group_not_found",
        "role_not_found",
        "invalid_patch",
        "empty_patch",
        "ace_duplicate",
    }
    if category not in allowed:
        category = "controller_unavailable"
    return json.dumps(
        {"status": "error", "failure_category": category},
        separators=(",", ":"),
    )


def _serialize(value: dict[str, Any]) -> str:
    try:
        encoded = json.dumps(
            value,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8", errors="strict")
    except (TypeError, ValueError, UnicodeError, OverflowError):
        return _failure("invalid_upstream_response")
    if len(encoded) > _ACL_OUTPUT_BYTES:
        return _failure("output_limit_exceeded")
    return encoded.decode("utf-8")


def _read_error_category(exc: Exception) -> str:
    status_code = getattr(getattr(exc, "response", None), "status_code", None)
    if isinstance(status_code, int) and 400 <= status_code < 500:
        return "request_rejected"
    if type(exc).__name__ == "GNS3ResponseTooLargeError":
        return "response_too_large"
    return "controller_unavailable"


def _normalize_endpoint(raw: Any) -> dict[str, str]:
    if not isinstance(raw, dict):
        raise ValueError("endpoint must be an object")
    endpoint = raw.get("endpoint")
    name = raw.get("name")
    endpoint_type = raw.get("endpoint_type")
    if (
        not isinstance(endpoint, str)
        or not endpoint.startswith("/")
        or len(endpoint) > ACCESS_ACL_PATH_LIMIT
        or any(ord(char) < 32 or ord(char) == 127 for char in endpoint)
        or not isinstance(name, str)
        or len(name) > ACCESS_ACL_PATH_LIMIT
        or any(ord(char) < 32 or ord(char) == 127 for char in name)
        or endpoint_type not in _ACL_ENDPOINT_TYPES
    ):
        raise ValueError("endpoint fields are invalid")
    endpoint.encode("utf-8", errors="strict")
    name.encode("utf-8", errors="strict")
    if (endpoint == "/") != (endpoint_type == "root"):
        raise ValueError("root endpoint is inconsistent")
    return {"endpoint": endpoint, "endpoint_type": endpoint_type}


async def _read_acl_endpoints(
    gns3: "IGns3Client", deadline: float
) -> tuple[list[dict[str, str]] | None, str | None]:
    remaining = deadline - asyncio.get_running_loop().time()
    if remaining <= 0:
        return None, "deadline_exceeded"
    try:
        raw = await asyncio.wait_for(
            gns3.get_acl_endpoints(max_response_bytes=ACCESS_ACL_RESPONSE_BYTES),
            timeout=min(ACCESS_ACL_READ_TIMEOUT_SECONDS, remaining),
        )
    except asyncio.CancelledError:
        raise
    except asyncio.TimeoutError:
        return None, "deadline_exceeded"
    except Exception as exc:
        return None, _read_error_category(exc)
    if not isinstance(raw, list) or len(raw) > ACCESS_ACL_ENTRY_LIMIT:
        return None, "invalid_upstream_response"
    try:
        endpoints = [_normalize_endpoint(item) for item in raw]
        paths = [item["endpoint"] for item in endpoints]
        if len(set(paths)) != len(paths):
            return None, "invalid_upstream_response"

        remaining = deadline - asyncio.get_running_loop().time()
        if remaining <= 0:
            return None, "deadline_exceeded"
        try:
            pools = await asyncio.wait_for(
                _read_pool_snapshot(gns3),
                timeout=min(ACCESS_ACL_READ_TIMEOUT_SECONDS, remaining),
            )
        except asyncio.CancelledError:
            raise
        except asyncio.TimeoutError:
            return None, "deadline_exceeded"
        except (TypeError, ValueError, UnicodeError, OverflowError):
            return None, "invalid_upstream_response"
        except Exception as exc:
            return None, _read_error_category(exc)

        # Rebuild exact pool paths from current inventory; omit broad /pools access.
        pool_endpoints = [
            {
                "endpoint": f"/pools/{pool['resource_pool_id']}",
                "endpoint_type": "pool",
            }
            for pool in pools
        ]
        endpoints = [
            item
            for item in endpoints
            if item["endpoint_type"] != "pool" and item["endpoint"] != "/pools"
        ] + pool_endpoints
        paths = [item["endpoint"] for item in endpoints]
        if len(paths) > ACCESS_ACL_ENTRY_LIMIT:
            return None, "response_too_large"
        if len(set(paths)) != len(paths):
            return None, "invalid_upstream_response"
        endpoints.sort(key=lambda item: (item["endpoint"], item["endpoint_type"]))
        encoded = json.dumps(
            endpoints, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        ).encode("utf-8", errors="strict")
        if len(encoded) > ACCESS_ACL_RESPONSE_BYTES:
            return None, "response_too_large"
    except (TypeError, ValueError, UnicodeError, OverflowError):
        return None, "invalid_upstream_response"
    if asyncio.get_running_loop().time() > deadline:
        return None, "deadline_exceeded"
    return endpoints, None


async def _read_acl_detail(
    gns3: "IGns3Client", ace_id: str, deadline: float
) -> tuple[dict[str, Any] | None, str | None]:
    remaining = deadline - asyncio.get_running_loop().time()
    if remaining <= 0:
        return None, "deadline_exceeded"
    try:
        raw = await asyncio.wait_for(
            gns3.get_ace(ace_id, max_response_bytes=_ACL_DETAIL_RESPONSE_BYTES),
            timeout=min(ACCESS_ACL_READ_TIMEOUT_SECONDS, remaining),
        )
    except asyncio.CancelledError:
        raise
    except asyncio.TimeoutError:
        return None, "deadline_exceeded"
    except Exception as exc:
        if getattr(getattr(exc, "response", None), "status_code", None) == 404:
            return None, "ace_not_found"
        return None, _read_error_category(exc)
    try:
        ace = normalize_access_ace(raw)
    except (TypeError, ValueError, UnicodeError, OverflowError):
        return None, "invalid_upstream_response"
    if ace["ace_id"] != ace_id:
        return None, "invalid_upstream_response"
    if asyncio.get_running_loop().time() > deadline:
        return None, "deadline_exceeded"
    return ace, None


def _normalize_acl_create_target(raw: Any) -> tuple[dict[str, Any] | None, str | None]:
    if not isinstance(raw, dict) or set(raw) != _ACL_CREATE_REQUEST_FIELDS:
        return None, "invalid_arguments"
    ace_type = raw.get("ace_type")
    if not isinstance(ace_type, str) or ace_type not in {"user", "group"}:
        return None, "invalid_arguments"
    path = raw.get("path")
    if (
        not isinstance(path, str)
        or not path.startswith("/")
        or path == "/"
        or len(path) > ACCESS_ACL_PATH_LIMIT
        or any(ord(char) < 32 or ord(char) == 127 for char in path)
    ):
        return None, "invalid_target"
    try:
        path.encode("utf-8", errors="strict")
        role_id = canonical_acl_uuid(raw.get("role_id"))
        user_id = canonical_acl_uuid(raw["user_id"]) if raw["user_id"] is not None else None
        group_id = canonical_acl_uuid(raw["group_id"]) if raw["group_id"] is not None else None
    except (TypeError, ValueError, UnicodeError, OverflowError):
        return None, "invalid_target"
    if (ace_type == "user" and (user_id is None or group_id is not None)) or (
        ace_type == "group" and (group_id is None or user_id is not None)
    ):
        return None, "invalid_target"
    if type(raw.get("allowed")) is not bool or type(raw.get("propagate")) is not bool:
        return None, "invalid_arguments"
    return {
        "ace_type": ace_type,
        "path": path,
        "role_id": role_id,
        "user_id": user_id,
        "group_id": group_id,
        "allowed": raw["allowed"],
        "propagate": raw["propagate"],
    }, None


def _normalize_acl_update_patch(raw: Any) -> tuple[dict[str, Any] | None, str | None]:
    fields = {"ace_type", "path", "role_id", "user_id", "group_id", "allowed", "propagate"}
    if not isinstance(raw, dict) or not raw or not set(raw).issubset(fields):
        return None, "empty_patch" if isinstance(raw, dict) and not raw else "invalid_patch"
    patch: dict[str, Any] = {}
    for key, value in raw.items():
        if key in {"user_id", "group_id", "allowed", "propagate"} and value is None:
            patch[key] = None
            continue
        if value is None:
            return None, "invalid_patch"
        if key == "ace_type":
            if not isinstance(value, str) or value not in {"user", "group"}:
                return None, "invalid_patch"
            patch[key] = value
        elif key == "path":
            if (
                not isinstance(value, str)
                or not value.startswith("/")
                or len(value) > ACCESS_ACL_PATH_LIMIT
                or any(ord(char) < 32 or ord(char) == 127 for char in value)
            ):
                return None, "invalid_patch"
            try:
                value.encode("utf-8", errors="strict")
            except UnicodeError:
                return None, "invalid_patch"
            patch[key] = value
        elif key in {"role_id", "user_id", "group_id"}:
            try:
                patch[key] = canonical_acl_uuid(value)
            except (TypeError, ValueError, UnicodeError, OverflowError):
                return None, "invalid_patch"
        elif key in {"allowed", "propagate"}:
            if type(value) is not bool:
                return None, "invalid_patch"
            patch[key] = value
        else:
            return None, "invalid_patch"
    return patch, None


def _apply_acl_update_patch(
    old_ace: dict[str, Any], patch: dict[str, Any]
) -> tuple[dict[str, Any] | None, str | None]:
    ace_type = patch.get("ace_type", old_ace["ace_type"])
    if ace_type == "user":
        if patch.get("group_id") is not None:
            return None, "invalid_target"
        if "user_id" in patch:
            user_id = patch["user_id"]
        elif old_ace["ace_type"] == "user":
            user_id = old_ace["user_id"]
        else:
            return None, "invalid_target"
        if user_id is None:
            return None, "invalid_target"
        group_id = None
    elif ace_type == "group":
        if patch.get("user_id") is not None:
            return None, "invalid_target"
        if "group_id" in patch:
            group_id = patch["group_id"]
        elif old_ace["ace_type"] == "group":
            group_id = old_ace["group_id"]
        else:
            return None, "invalid_target"
        if group_id is None:
            return None, "invalid_target"
        user_id = None
    else:
        return None, "invalid_target"
    target = {
        "ace_type": ace_type,
        "path": patch.get("path", old_ace["path"]),
        "role_id": patch.get("role_id", old_ace["role_id"]),
        "user_id": user_id,
        "group_id": group_id,
        "allowed": patch.get("allowed", old_ace["allowed"]),
        "propagate": patch.get("propagate", old_ace["propagate"]),
    }
    return target, None


def _acl_target_fields(ace: dict[str, Any]) -> dict[str, Any]:
    return {
        key: ace[key]
        for key in (
            "ace_type",
            "path",
            "role_id",
            "user_id",
            "group_id",
            "allowed",
            "propagate",
        )
    }


def _acl_target_matches(ace: dict[str, Any], target: dict[str, Any]) -> bool:
    return _acl_target_fields(ace) == target


def _canonical_json_sha256(value: Any) -> str:
    encoded = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8", errors="strict")
    return hashlib.sha256(encoded).hexdigest()


async def _read_acl_create_state(
    gns3: "IGns3Client",
    target: dict[str, Any],
    *,
    admin_profile_enabled: bool,
    deadline: float,
) -> tuple[dict[str, Any] | None, str | None]:
    owner_id, identity_error = await _read_verified_user_admin(
        gns3,
        enabled=admin_profile_enabled,
        deadline=deadline,
        operation="ACL management",
    )
    if identity_error is not None or owner_id is None:
        return None, identity_error or "invalid_upstream_response"
    group_member_ids: list[str] | None = None
    if target["ace_type"] == "user":
        principals, error = await _read_access_user_inventory(gns3, deadline)
        principal_key = "user_id"
        principal_id = target["user_id"]
        principal = None
        if error is None and principals is not None:
            principal = next(
                (item for item in principals if item[principal_key] == principal_id), None
            )
    else:
        principal, group_member_ids, error = await _read_access_group_members(
            gns3, target["group_id"], deadline
        )
        if error is None and (principal is None or group_member_ids is None):
            return None, "invalid_upstream_response"
    if principal is None:
        if error is not None:
            return None, error
        return None, "user_not_found" if target["ace_type"] == "user" else "group_not_found"
    if error is not None:
        return None, error
    roles, error = await _read_access_role_inventory(gns3, deadline)
    if error is not None or roles is None:
        return None, error or "invalid_upstream_response"
    role = next((item for item in roles if item["role_id"] == target["role_id"]), None)
    if role is None:
        return None, "role_not_found"
    endpoints, error = await _read_acl_endpoints(gns3, deadline)
    if error is not None or endpoints is None:
        return None, error or "invalid_upstream_response"
    endpoint = next((item for item in endpoints if item["endpoint"] == target["path"]), None)
    if endpoint is None or endpoint["endpoint_type"] == "root":
        return None, "invalid_target"
    aces, error = await read_access_acl_inventory(gns3, deadline)
    if error is not None or aces is None:
        return None, error or "invalid_upstream_response"
    snapshot = {
        "owner_user_id": owner_id,
        "principal": principal,
        "group_member_count": len(group_member_ids) if group_member_ids is not None else None,
        "group_members_sha256": (
            _canonical_json_sha256(group_member_ids) if group_member_ids is not None else None
        ),
        "role": role,
        "endpoint": endpoint,
        "acl_sha256": _canonical_json_sha256(aces),
    }
    return {
        "owner_user_id": owner_id,
        "principal": principal,
        "group_member_count": len(group_member_ids) if group_member_ids is not None else None,
        "group_members_sha256": (
            _canonical_json_sha256(group_member_ids) if group_member_ids is not None else None
        ),
        "role": role,
        "endpoint": endpoint,
        "aces": aces,
        "reference_snapshot_sha256": _canonical_json_sha256(snapshot),
    }, None


async def _read_acl_update_state(
    gns3: "IGns3Client",
    ace_id: str,
    patch: dict[str, Any],
    *,
    admin_profile_enabled: bool,
    deadline: float,
) -> tuple[dict[str, Any] | None, str | None]:
    owner_id, error = await _read_verified_user_admin(
        gns3,
        enabled=admin_profile_enabled,
        deadline=deadline,
        operation="ACL management",
    )
    if error is not None or owner_id is None:
        return None, error or "invalid_upstream_response"
    old_ace, error = await _read_acl_detail(gns3, ace_id, deadline)
    if error is not None or old_ace is None:
        return None, error or "invalid_upstream_response"
    desired, error = _apply_acl_update_patch(old_ace, patch)
    if error is not None or desired is None:
        return None, error or "invalid_target"
    aces, error = await read_access_acl_inventory(gns3, deadline)
    if error is not None or aces is None:
        return None, error or "invalid_upstream_response"
    inventory_ace = next((item for item in aces if item["ace_id"] == ace_id), None)
    if inventory_ace is None:
        return None, "ace_not_found"
    if inventory_ace != old_ace:
        return None, "plan_changed"

    endpoints, error = await _read_acl_endpoints(gns3, deadline)
    if error is not None or endpoints is None:
        return None, error or "invalid_upstream_response"
    endpoint_by_path = {item["endpoint"]: item for item in endpoints}
    new_endpoint = endpoint_by_path.get(desired["path"])
    if new_endpoint is None or new_endpoint["endpoint_type"] == "root":
        return None, "invalid_target"
    old_endpoint = endpoint_by_path.get(old_ace["path"])
    old_endpoint_type = old_endpoint["endpoint_type"] if old_endpoint is not None else "stale"

    roles, error = await _read_access_role_inventory(gns3, deadline)
    if error is not None or roles is None:
        return None, error or "invalid_upstream_response"
    role_by_id = {item["role_id"]: item for item in roles}
    old_role = role_by_id.get(old_ace["role_id"])
    new_role = role_by_id.get(desired["role_id"])
    if old_role is None or new_role is None:
        return None, "role_not_found"

    user_ids = {
        principal_id
        for ace_type, principal_id in (
            (old_ace["ace_type"], old_ace["user_id"] or old_ace["group_id"]),
            (desired["ace_type"], desired["user_id"] or desired["group_id"]),
        )
        if ace_type == "user" and principal_id is not None
    }
    users_by_id: dict[str, dict[str, Any]] = {}
    if user_ids:
        users, error = await _read_access_user_inventory(gns3, deadline)
        if error is not None or users is None:
            return None, error or "invalid_upstream_response"
        users_by_id = {item["user_id"]: item for item in users}
        if any(user_id not in users_by_id for user_id in user_ids):
            return None, "user_not_found"

    group_ids = {
        principal_id
        for ace_type, principal_id in (
            (old_ace["ace_type"], old_ace["group_id"] or old_ace["user_id"]),
            (desired["ace_type"], desired["group_id"] or desired["user_id"]),
        )
        if ace_type == "group" and principal_id is not None
    }
    groups_by_id: dict[str, dict[str, Any]] = {}
    for group_id in sorted(group_ids):
        group, member_ids, error = await _read_access_group_members(gns3, group_id, deadline)
        if error is not None or group is None or member_ids is None:
            return None, error or "invalid_upstream_response"
        groups_by_id[group_id] = {
            "group": group,
            "member_count": len(member_ids),
            "members_sha256": _canonical_json_sha256(member_ids),
        }

    def principal_snapshot(ace: dict[str, Any]) -> dict[str, Any]:
        if ace["ace_type"] == "user":
            return users_by_id[ace["user_id"]]
        group_state = groups_by_id[ace["group_id"]]
        return {
            "group": group_state["group"],
            "member_count": group_state["member_count"],
            "members_sha256": group_state["members_sha256"],
        }

    old_principal = principal_snapshot(old_ace)
    new_principal = principal_snapshot(desired)
    old_group = old_principal if old_ace["ace_type"] == "group" else None
    new_group = new_principal if desired["ace_type"] == "group" else None
    if old_group is not None:
        old_group = {
            **old_group,
            "is_builtin": old_group["group"]["is_builtin"],
        }
    if new_group is not None:
        new_group = {
            **new_group,
            "is_builtin": new_group["group"]["is_builtin"],
        }
    snapshot = {
        "owner_user_id": owner_id,
        "old_ace": old_ace,
        "desired": desired,
        "old_principal": old_principal,
        "new_principal": new_principal,
        "old_role": old_role,
        "new_role": new_role,
        "old_endpoint_type": old_endpoint_type,
        "new_endpoint": new_endpoint,
        "acl_sha256": _canonical_json_sha256(aces),
    }
    return {
        "owner_user_id": owner_id,
        "old_ace": old_ace,
        "desired": desired,
        "old_principal": old_principal,
        "new_principal": new_principal,
        "old_group": old_group,
        "new_group": new_group,
        "old_role": old_role,
        "new_role": new_role,
        "old_endpoint_type": old_endpoint_type,
        "new_endpoint_type": new_endpoint["endpoint_type"],
        "aces": aces,
        "reference_snapshot_sha256": _canonical_json_sha256(snapshot),
    }, None


async def _read_acl_delete_state(
    gns3: "IGns3Client",
    ace_id: str,
    *,
    admin_profile_enabled: bool,
    deadline: float,
) -> tuple[dict[str, Any] | None, str | None]:
    owner_id, error = await _read_verified_user_admin(
        gns3,
        enabled=admin_profile_enabled,
        deadline=deadline,
        operation="ACL management",
    )
    if error is not None or owner_id is None:
        return None, error or "invalid_upstream_response"
    ace, error = await _read_acl_detail(gns3, ace_id, deadline)
    if error is not None or ace is None:
        return None, error or "invalid_upstream_response"
    aces, error = await read_access_acl_inventory(gns3, deadline)
    if error is not None or aces is None:
        return None, error or "invalid_upstream_response"
    inventory_ace = next((item for item in aces if item["ace_id"] == ace_id), None)
    if inventory_ace is None:
        return None, "ace_not_found"
    if inventory_ace != ace:
        return None, "plan_changed"

    endpoints, error = await _read_acl_endpoints(gns3, deadline)
    if error is not None or endpoints is None:
        return None, error or "invalid_upstream_response"
    endpoint = next((item for item in endpoints if item["endpoint"] == ace["path"]), None)
    endpoint_type = endpoint["endpoint_type"] if endpoint is not None else "stale"

    roles, error = await _read_access_role_inventory(gns3, deadline)
    if error is not None or roles is None:
        return None, error or "invalid_upstream_response"
    role = next((item for item in roles if item["role_id"] == ace["role_id"]), None)
    if role is None:
        return None, "role_not_found"

    group_state: dict[str, Any] | None = None
    member_count: int | None = None
    if ace["ace_type"] == "user":
        users, error = await _read_access_user_inventory(gns3, deadline)
        if error is not None or users is None:
            return None, error or "invalid_upstream_response"
        principal = next((item for item in users if item["user_id"] == ace["user_id"]), None)
        if principal is None:
            return None, "user_not_found"
        principal_name = principal["username"]
        principal_active = principal["is_active"]
        principal_is_builtin = None
        membership_snapshot: dict[str, Any] | None = None
    else:
        group, member_ids, error = await _read_access_group_members(
            gns3, ace["group_id"], deadline
        )
        if error is not None or group is None or member_ids is None:
            return None, error or "invalid_upstream_response"
        group_state = group
        member_count = len(member_ids)
        membership_sha256 = _canonical_json_sha256(member_ids)
        principal_name = group["name"]
        principal_active = None
        principal_is_builtin = group["is_builtin"]
        membership_snapshot = {
            "is_builtin": group["is_builtin"],
            "member_count": member_count,
            "members_sha256": membership_sha256,
        }
    snapshot = {
        "owner_user_id": owner_id,
        "ace": ace,
        "principal": principal if ace["ace_type"] == "user" else group_state,
        "membership": membership_snapshot,
        "role": role,
        "endpoint_type": endpoint_type,
        "acl_sha256": _canonical_json_sha256(aces),
    }
    return {
        "owner_user_id": owner_id,
        "ace": ace,
        "principal_name": principal_name,
        "principal_active": principal_active,
        "principal_is_builtin": principal_is_builtin,
        "group_member_count": member_count,
        "role": role,
        "endpoint_type": endpoint_type,
        "aces": aces,
        "reference_snapshot_sha256": _canonical_json_sha256(snapshot),
    }, None


def _access_acl_create_plan(
    target: dict[str, Any], state: dict[str, Any], nonce: str
) -> dict[str, Any]:
    principal = state["principal"]
    role = state["role"]
    if target["ace_type"] == "user":
        principal_name = principal["username"]
        principal_active = principal["is_active"]
        principal_is_builtin = None
    else:
        principal_name = principal["name"]
        principal_active = None
        principal_is_builtin = principal["is_builtin"]
    plan: dict[str, Any] = {
        "action": "create",
        "scope": "controller_access_control_entry",
        "owner_user_id": state["owner_user_id"],
        "target": target,
        "principal_name": principal_name,
        "principal_active": principal_active,
        "principal_is_builtin": principal_is_builtin,
        "group_member_count": state["group_member_count"],
        "role_name": role["name"],
        "role_is_builtin": role["is_builtin"],
        "role_privilege_count": len(role["privileges"]),
        "endpoint_type": state["endpoint"]["endpoint_type"],
        "access_effect": "grant" if target["allowed"] else "deny",
        "propagation_scope": (
            "selected_path_and_descendants" if target["propagate"] else "selected_path_only"
        ),
        "exact_duplicate_count": 0,
        "reference_snapshot_sha256": state["reference_snapshot_sha256"],
        "required_privilege": "ACE.Allocate",
        "mutation_deadline_seconds": int(_ACL_CREATE_DEADLINE_SECONDS),
        "effective_rights_note": (
            "Effective rights are not computed; other ACEs, principal memberships, role privileges, "
            "deny rules, precedence, and propagation can change the result."
        ),
        "preview_nonce": nonce,
        "limits": _ACL_LIMITS,
    }
    plan["plan_sha256"] = _canonical_json_sha256(plan)
    return plan


def _access_acl_update_plan(
    state: dict[str, Any], nonce: str
) -> dict[str, Any]:
    old_ace = state["old_ace"]
    desired = state["desired"]

    def principal_fields(
        ace_type: str, principal: dict[str, Any], group: dict[str, Any] | None
    ) -> tuple[str | None, bool | None, bool | None, int | None]:
        if ace_type == "user":
            return principal.get("username"), principal["is_active"], None, None
        assert group is not None
        return (
            group["group"]["name"],
            None,
            group["is_builtin"],
            group["member_count"],
        )

    old_name, old_active, old_builtin, old_member_count = principal_fields(
        old_ace["ace_type"], state["old_principal"], state["old_group"]
    )
    new_name, new_active, new_builtin, new_member_count = principal_fields(
        desired["ace_type"], state["new_principal"], state["new_group"]
    )
    old_role = state["old_role"]
    new_role = state["new_role"]

    def effect(value: bool | None) -> str:
        return "unspecified" if value is None else "grant" if value else "deny"

    def propagation(value: bool | None) -> str:
        if value is None:
            return "unspecified"
        return "selected_path_and_descendants" if value else "selected_path_only"

    plan: dict[str, Any] = {
        "action": "update",
        "scope": "controller_access_control_entry",
        "owner_user_id": state["owner_user_id"],
        "target_ace_id": old_ace["ace_id"],
        "old_ace": old_ace,
        "desired": desired,
        "old_principal_name": old_name,
        "old_principal_active": old_active,
        "old_principal_is_builtin": old_builtin,
        "old_group_member_count": old_member_count,
        "new_principal_name": new_name,
        "new_principal_active": new_active,
        "new_principal_is_builtin": new_builtin,
        "new_group_member_count": new_member_count,
        "old_role_name": old_role["name"],
        "old_role_is_builtin": old_role["is_builtin"],
        "old_role_privilege_count": len(old_role["privileges"]),
        "new_role_name": new_role["name"],
        "new_role_is_builtin": new_role["is_builtin"],
        "new_role_privilege_count": len(new_role["privileges"]),
        "old_endpoint_type": state["old_endpoint_type"],
        "new_endpoint_type": state["new_endpoint_type"],
        "old_access_effect": effect(old_ace["allowed"]),
        "new_access_effect": effect(desired["allowed"]),
        "old_propagation_scope": propagation(old_ace["propagate"]),
        "new_propagation_scope": propagation(desired["propagate"]),
        "reference_snapshot_sha256": state["reference_snapshot_sha256"],
        "required_privilege": "ACE.Modify",
        "mutation_deadline_seconds": int(_ACL_UPDATE_DEADLINE_SECONDS),
        "effective_rights_note": (
            "Effective rights are not computed; group membership, other ACEs, role privileges, "
            "deny rules, precedence, and propagation can change the result."
        ),
        "preview_nonce": nonce,
        "limits": _ACL_LIMITS,
    }
    plan["plan_sha256"] = _canonical_json_sha256(plan)
    return plan


def _access_acl_delete_plan(state: dict[str, Any], nonce: str) -> dict[str, Any]:
    ace = state["ace"]
    role = state["role"]
    effect = "unspecified" if ace["allowed"] is None else "grant" if ace["allowed"] else "deny"
    if ace["propagate"] is None:
        propagation_scope = "unspecified"
    else:
        propagation_scope = (
            "selected_path_and_descendants" if ace["propagate"] else "selected_path_only"
        )
    plan: dict[str, Any] = {
        "action": "delete",
        "scope": "controller_access_control_entry",
        "owner_user_id": state["owner_user_id"],
        "target_ace_id": ace["ace_id"],
        "ace": ace,
        "principal_name": state["principal_name"],
        "principal_active": state["principal_active"],
        "principal_is_builtin": state["principal_is_builtin"],
        "group_member_count": state["group_member_count"],
        "role_name": role["name"],
        "role_is_builtin": role["is_builtin"],
        "role_privilege_count": len(role["privileges"]),
        "endpoint_type": state["endpoint_type"],
        "access_effect": effect,
        "propagation_scope": propagation_scope,
        "reference_snapshot_sha256": state["reference_snapshot_sha256"],
        "required_privilege": "ACE.Allocate",
        "mutation_deadline_seconds": int(_ACL_DELETE_DEADLINE_SECONDS),
        "effective_rights_note": (
            "Removing this ACE does not compute effective rights; other ACEs, group membership, "
            "role privileges, deny rules, precedence, and propagation can change the result."
        ),
        "preview_nonce": nonce,
        "limits": _ACL_LIMITS,
    }
    plan["plan_sha256"] = _canonical_json_sha256(plan)
    return plan


def _store_acl_create_preview(plan: dict[str, Any]) -> None:
    fingerprint = plan["plan_sha256"]
    cached = {
        "owner_user_id": plan["owner_user_id"],
        "target": plan["target"],
        "reference_snapshot_sha256": plan["reference_snapshot_sha256"],
        "preview_nonce": plan["preview_nonce"],
    }
    expires_at = time.monotonic() + _ACL_CREATE_PREVIEW_TTL_SECONDS
    with _ACL_CREATE_PREVIEW_LOCK:
        for key, (expiry, _value) in list(_ACL_CREATE_PREVIEWS.items()):
            if expiry <= time.monotonic():
                _ACL_CREATE_PREVIEWS.pop(key, None)
        _ACL_CREATE_PREVIEWS[fingerprint] = (expires_at, cached)
        _ACL_CREATE_PREVIEWS.move_to_end(fingerprint)
        while len(_ACL_CREATE_PREVIEWS) > _ACL_CREATE_PREVIEW_LIMIT:
            _ACL_CREATE_PREVIEWS.popitem(last=False)


def _get_acl_create_preview(
    fingerprint: str, *, consume: bool = False
) -> dict[str, Any] | None:
    now = time.monotonic()
    with _ACL_CREATE_PREVIEW_LOCK:
        for key, (expiry, _value) in list(_ACL_CREATE_PREVIEWS.items()):
            if expiry <= now:
                _ACL_CREATE_PREVIEWS.pop(key, None)
        cached = _ACL_CREATE_PREVIEWS.get(fingerprint)
        if cached is None:
            return None
        if consume:
            _ACL_CREATE_PREVIEWS.pop(fingerprint, None)
        return dict(cached[1])


def _store_acl_update_preview(plan: dict[str, Any]) -> None:
    fingerprint = plan["plan_sha256"]
    cached = {
        "owner_user_id": plan["owner_user_id"],
        "target_ace_id": plan["target_ace_id"],
        "old_ace": plan["old_ace"],
        "desired": plan["desired"],
        "reference_snapshot_sha256": plan["reference_snapshot_sha256"],
        "preview_nonce": plan["preview_nonce"],
    }
    expires_at = time.monotonic() + _ACL_UPDATE_PREVIEW_TTL_SECONDS
    with _ACL_UPDATE_PREVIEW_LOCK:
        now = time.monotonic()
        for key, (expiry, _value) in list(_ACL_UPDATE_PREVIEWS.items()):
            if expiry <= now:
                _ACL_UPDATE_PREVIEWS.pop(key, None)
        _ACL_UPDATE_PREVIEWS[fingerprint] = (expires_at, cached)
        _ACL_UPDATE_PREVIEWS.move_to_end(fingerprint)
        while len(_ACL_UPDATE_PREVIEWS) > _ACL_UPDATE_PREVIEW_LIMIT:
            _ACL_UPDATE_PREVIEWS.popitem(last=False)


def _get_acl_update_preview(
    fingerprint: str, *, consume: bool = False
) -> dict[str, Any] | None:
    now = time.monotonic()
    with _ACL_UPDATE_PREVIEW_LOCK:
        for key, (expiry, _value) in list(_ACL_UPDATE_PREVIEWS.items()):
            if expiry <= now:
                _ACL_UPDATE_PREVIEWS.pop(key, None)
        cached = _ACL_UPDATE_PREVIEWS.get(fingerprint)
        if cached is None:
            return None
        if consume:
            _ACL_UPDATE_PREVIEWS.pop(fingerprint, None)
        return dict(cached[1])


def _store_acl_delete_preview(plan: dict[str, Any]) -> None:
    fingerprint = plan["plan_sha256"]
    cached = {
        "owner_user_id": plan["owner_user_id"],
        "target_ace_id": plan["target_ace_id"],
        "ace": plan["ace"],
        "reference_snapshot_sha256": plan["reference_snapshot_sha256"],
        "preview_nonce": plan["preview_nonce"],
    }
    expires_at = time.monotonic() + _ACL_DELETE_PREVIEW_TTL_SECONDS
    with _ACL_DELETE_PREVIEW_LOCK:
        now = time.monotonic()
        for key, (expiry, _value) in list(_ACL_DELETE_PREVIEWS.items()):
            if expiry <= now:
                _ACL_DELETE_PREVIEWS.pop(key, None)
        _ACL_DELETE_PREVIEWS[fingerprint] = (expires_at, cached)
        _ACL_DELETE_PREVIEWS.move_to_end(fingerprint)
        while len(_ACL_DELETE_PREVIEWS) > _ACL_DELETE_PREVIEW_LIMIT:
            _ACL_DELETE_PREVIEWS.popitem(last=False)


def _get_acl_delete_preview(
    fingerprint: str, *, consume: bool = False
) -> dict[str, Any] | None:
    now = time.monotonic()
    with _ACL_DELETE_PREVIEW_LOCK:
        for key, (expiry, _value) in list(_ACL_DELETE_PREVIEWS.items()):
            if expiry <= now:
                _ACL_DELETE_PREVIEWS.pop(key, None)
        cached = _ACL_DELETE_PREVIEWS.get(fingerprint)
        if cached is None:
            return None
        if consume:
            _ACL_DELETE_PREVIEWS.pop(fingerprint, None)
        return dict(cached[1])


def access_acl_confirmation_is_pending(action: str, fingerprint: str | None) -> bool:
    """Return whether a strict action-specific ACL preview is still cached."""
    if (
        not isinstance(action, str)
        or action not in {"create", "update", "delete"}
        or not isinstance(fingerprint, str)
        or _ACL_SHA256_PATTERN.fullmatch(fingerprint) is None
    ):
        return False
    getters = {
        "create": _get_acl_create_preview,
        "update": _get_acl_update_preview,
        "delete": _get_acl_delete_preview,
    }
    return getters[action](fingerprint.casefold()) is not None


def _matching_acl_create_aces(
    aces: list[dict[str, Any]], target: dict[str, Any]
) -> list[dict[str, Any]]:
    return [ace for ace in aces if _acl_target_matches(ace, target)]


def _acl_create_noop(matching: list[dict[str, Any]]) -> str:
    return _serialize(
        {
            "status": "already_satisfied",
            "action": "create",
            "existing_ace": matching[0],
            "matching_entry_count": len(matching),
            "desired_state_observed": True,
            "controller_acknowledged": False,
            "causality_established": False,
            "automatic_retry": False,
        }
    )


def _acl_update_noop(ace: dict[str, Any]) -> str:
    return _serialize(
        {
            "status": "already_satisfied",
            "action": "update",
            "target_ace_id": ace["ace_id"],
            "ace": ace,
            "desired_state_observed": True,
            "controller_acknowledged": False,
            "causality_established": False,
            "automatic_retry": False,
        }
    )


def _acl_delete_noop(ace_id: str) -> str:
    return _serialize(
        {
            "status": "already_absent",
            "action": "delete",
            "target_ace_id": ace_id,
            "desired_state_observed": True,
            "controller_acknowledged": False,
            "causality_established": False,
            "automatic_retry": False,
        }
    )


async def _readback_acl_create(
    gns3: "IGns3Client", target: dict[str, Any], deadline: float
) -> tuple[str, dict[str, Any] | None, bool | None]:
    aces, error = await read_access_acl_inventory(gns3, deadline)
    if error is not None or aces is None:
        return "unknown", None, None
    matching = _matching_acl_create_aces(aces, target)
    if not matching:
        return "not_observed", None, False
    return "observed", matching[0], True


async def _readback_acl_update(
    gns3: "IGns3Client",
    ace_id: str,
    desired: dict[str, Any],
    deadline: float,
) -> tuple[str, dict[str, Any] | None, bool | None]:
    observed, error = await _read_acl_detail(gns3, ace_id, deadline)
    if error == "ace_not_found":
        return "not_observed", None, None
    if error is not None or observed is None:
        return "unknown", None, None
    return "observed", observed, _acl_target_fields(observed) == desired


async def _readback_acl_delete(
    gns3: "IGns3Client", ace_id: str, deadline: float
) -> tuple[str, dict[str, Any] | None, bool | None]:
    observed, error = await _read_acl_detail(gns3, ace_id, deadline)
    if error == "ace_not_found":
        return "absent", None, True
    if error is not None or observed is None:
        return "unknown", None, None
    return "present", observed, False


def _acl_create_uncertain(
    plan: dict[str, Any],
    category: str,
    *,
    acknowledged: bool,
    readback_status: str,
    observed: dict[str, Any] | None,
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
    if readback_status not in {"observed", "not_observed", "unknown"}:
        readback_status = "unknown"
    if readback_status != "observed":
        observed = None
        desired_observed = None
        if category != "readback_unavailable" and readback_status == "not_observed":
            category = "desired_state_not_observed"
        elif category != "readback_unavailable":
            category = "readback_unavailable"
    return _serialize(
        {
            "status": "uncertain",
            "action": "create",
            "plan_sha256": plan["plan_sha256"],
            "failure_category": category,
            "controller_acknowledged": acknowledged,
            "readback_status": readback_status,
            "observed_ace": observed,
            "desired_state_observed": desired_observed,
            "causality_established": False,
            "automatic_retry": False,
            "recovery": (
                "Do not retry. Inspect the current ACL inventory and request a fresh preview "
                "before any further mutation."
            ),
        }
    )


def _acl_update_uncertain(
    plan: dict[str, Any],
    category: str,
    *,
    acknowledged: bool,
    readback_status: str,
    observed: dict[str, Any] | None,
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
    if readback_status not in {"observed", "not_observed", "unknown"}:
        readback_status = "unknown"
    if readback_status != "observed":
        observed = None
        desired_observed = None
        if category != "readback_unavailable" and readback_status == "not_observed":
            category = "desired_state_not_observed"
        elif category != "readback_unavailable":
            category = "readback_unavailable"
    elif desired_observed is not True and category not in {"response_schema_mismatch", "invalid_upstream_response"}:
        category = "desired_state_not_observed"
    return _serialize(
        {
            "status": "uncertain",
            "action": "update",
            "target_ace_id": plan["target_ace_id"],
            "plan_sha256": plan["plan_sha256"],
            "failure_category": category,
            "controller_acknowledged": acknowledged,
            "readback_status": readback_status,
            "observed_ace": observed,
            "desired_state_observed": desired_observed,
            "causality_established": False,
            "automatic_retry": False,
            "recovery": (
                "Do not retry. Inspect this ACE and the current ACL inventory before requesting "
                "a fresh preview."
            ),
        }
    )


def _acl_delete_uncertain(
    plan: dict[str, Any],
    category: str,
    *,
    acknowledged: bool,
    readback_status: str,
    observed: dict[str, Any] | None,
    desired_observed: bool | None,
) -> str:
    allowed_categories = {
        "timeout",
        "response_too_large",
        "unexpected_status",
        "unexpected_response_encoding",
        "invalid_response_length",
        "unexpected_response_body",
        "request_error",
        "response_schema_mismatch",
        "readback_unavailable",
        "desired_state_not_observed",
    }
    if category not in allowed_categories:
        category = "request_error"
    if readback_status not in {"absent", "present", "unknown"}:
        readback_status = "unknown"
    if readback_status == "unknown":
        observed = None
        desired_observed = None
        category = "readback_unavailable"
    elif readback_status == "absent":
        observed = None
        desired_observed = True
    else:
        desired_observed = False
        if category not in {
            "response_schema_mismatch",
            "unexpected_response_body",
            "unexpected_response_encoding",
            "invalid_response_length",
        }:
            category = "desired_state_not_observed"
    return _serialize(
        {
            "status": "uncertain",
            "action": "delete",
            "target_ace_id": plan["target_ace_id"],
            "plan_sha256": plan["plan_sha256"],
            "failure_category": category,
            "controller_acknowledged": acknowledged,
            "readback_status": readback_status,
            "observed_ace": observed,
            "desired_state_observed": desired_observed,
            "causality_established": False,
            "automatic_retry": False,
            "recovery": (
                "Do not retry. Inspect this ACE and the current ACL inventory before requesting "
                "a fresh preview."
            ),
        }
    )


async def access_acl_create_impl(
    gns3: "IGns3Client",
    *,
    ace: Any,
    confirm: Any,
    expected_plan_sha256: Any,
    admin_profile_enabled: bool,
) -> str:
    target, target_error = _normalize_acl_create_target(ace)
    if target_error is not None or target is None:
        return _failure(target_error or "invalid_arguments")
    if type(confirm) is not bool:
        return _failure("invalid_confirmation")
    if not confirm and expected_plan_sha256 is not None:
        return _failure("invalid_confirmation")
    if confirm and (
        not isinstance(expected_plan_sha256, str)
        or _ACL_SHA256_PATTERN.fullmatch(expected_plan_sha256) is None
    ):
        return _failure("invalid_confirmation")
    fingerprint = expected_plan_sha256.casefold() if confirm else None
    deadline = asyncio.get_running_loop().time() + _ACL_CREATE_DEADLINE_SECONDS
    state, error = await _read_acl_create_state(
        gns3,
        target,
        admin_profile_enabled=admin_profile_enabled,
        deadline=deadline,
    )
    if error is not None or state is None:
        return _failure(error or "invalid_upstream_response")
    matching = _matching_acl_create_aces(state["aces"], target)
    if matching:
        if confirm and fingerprint is not None:
            _get_acl_create_preview(fingerprint, consume=True)
        return _acl_create_noop(matching)

    if not confirm:
        plan = _access_acl_create_plan(target, state, secrets.token_hex(16))
        _store_acl_create_preview(plan)
        return _serialize({"status": "preview", "plan": plan})

    preview = _get_acl_create_preview(fingerprint or "")
    if preview is None:
        return _failure("preview_missing_or_expired")
    plan = _access_acl_create_plan(target, state, preview["preview_nonce"])
    if (
        preview["target"] != target
        or preview["owner_user_id"] != state["owner_user_id"]
        or preview["reference_snapshot_sha256"] != state["reference_snapshot_sha256"]
        or not hmac.compare_digest(plan["plan_sha256"], fingerprint or "")
    ):
        return _failure("plan_changed")
    try:
        ensure_mutations_allowed("GNS3 ACL entry creation")
    except MutationPolicyError:
        return _failure("mutation_blocked")

    final_state, final_error = await _read_acl_create_state(
        gns3,
        target,
        admin_profile_enabled=admin_profile_enabled,
        deadline=deadline,
    )
    if final_error is not None or final_state is None:
        return _failure(final_error or "invalid_upstream_response")
    final_matching = _matching_acl_create_aces(final_state["aces"], target)
    if final_matching:
        _get_acl_create_preview(fingerprint or "", consume=True)
        return _acl_create_noop(final_matching)
    final_plan = _access_acl_create_plan(target, final_state, preview["preview_nonce"])
    if not hmac.compare_digest(final_plan["plan_sha256"], fingerprint or ""):
        return _failure("plan_changed")
    remaining = deadline - asyncio.get_running_loop().time()
    if remaining <= 0:
        return _failure("deadline_exceeded")
    consumed = _get_acl_create_preview(fingerprint or "", consume=True)
    if consumed is None or consumed != preview:
        return _failure("preview_missing_or_expired")

    try:
        raw_created = await asyncio.wait_for(
            gns3.create_ace(target),
            timeout=min(20.0, remaining),
        )
    except asyncio.CancelledError:
        raise
    except MutationPolicyError:
        return _failure("mutation_blocked")
    except asyncio.TimeoutError:
        read_status, observed, desired = await _readback_acl_create(gns3, target, deadline)
        return _acl_create_uncertain(
            plan,
            "timeout",
            acknowledged=False,
            readback_status=read_status,
            observed=observed,
            desired_observed=desired,
        )
    except GNS3AccessAceCreateResponseError as exc:
        if exc.failure_category == "request_rejected" and exc.status_code is not None:
            if 400 <= exc.status_code < 500:
                return _failure("request_rejected")
        read_status, observed, desired = await _readback_acl_create(gns3, target, deadline)
        return _acl_create_uncertain(
            plan,
            exc.failure_category,
            acknowledged=exc.status_code == 201,
            readback_status=read_status,
            observed=observed,
            desired_observed=desired,
        )
    except Exception:
        read_status, observed, desired = await _readback_acl_create(gns3, target, deadline)
        return _acl_create_uncertain(
            plan,
            "request_error",
            acknowledged=False,
            readback_status=read_status,
            observed=observed,
            desired_observed=desired,
        )

    try:
        created = normalize_access_ace(raw_created)
    except (TypeError, ValueError, UnicodeError, OverflowError):
        created = None
    if created is None or not _acl_target_matches(created, target):
        read_status, observed, desired = await _readback_acl_create(gns3, target, deadline)
        return _acl_create_uncertain(
            plan,
            "response_schema_mismatch" if created is None else "invalid_upstream_response",
            acknowledged=True,
            readback_status=read_status,
            observed=observed,
            desired_observed=desired,
        )
    readback, read_error = await _read_acl_detail(gns3, created["ace_id"], deadline)
    if read_error is None and readback == created and _acl_target_matches(readback, target):
        return _serialize(
            {
                "status": "created",
                "action": "create",
                "plan_sha256": plan["plan_sha256"],
                "ace": readback,
                "controller_acknowledged": True,
                "readback_status": "observed",
                "desired_state_observed": True,
                "causality_established": False,
                "automatic_retry": False,
            }
        )
    read_status, observed, desired = await _readback_acl_create(gns3, target, deadline)
    return _acl_create_uncertain(
        plan,
        "readback_unavailable" if read_error is not None else "desired_state_not_observed",
        acknowledged=True,
        readback_status=read_status,
        observed=observed,
        desired_observed=desired,
    )


async def access_acl_update_impl(
    gns3: "IGns3Client",
    *,
    ace_id: Any,
    patch: Any,
    confirm: Any,
    expected_plan_sha256: Any,
    admin_profile_enabled: bool,
) -> str:
    try:
        target_id = canonical_acl_uuid(ace_id)
    except (TypeError, ValueError, UnicodeError, OverflowError):
        return _failure("invalid_target")
    normalized_patch, patch_error = _normalize_acl_update_patch(patch)
    if patch_error is not None or normalized_patch is None:
        return _failure(patch_error or "invalid_patch")
    if type(confirm) is not bool:
        return _failure("invalid_confirmation")
    if not confirm and expected_plan_sha256 is not None:
        return _failure("invalid_confirmation")
    if confirm and (
        not isinstance(expected_plan_sha256, str)
        or _ACL_SHA256_PATTERN.fullmatch(expected_plan_sha256) is None
    ):
        return _failure("invalid_confirmation")
    fingerprint = expected_plan_sha256.casefold() if confirm else None
    deadline = asyncio.get_running_loop().time() + _ACL_UPDATE_DEADLINE_SECONDS
    state, error = await _read_acl_update_state(
        gns3,
        target_id,
        normalized_patch,
        admin_profile_enabled=admin_profile_enabled,
        deadline=deadline,
    )
    if error is not None or state is None:
        return _failure(error or "invalid_upstream_response")
    if _acl_target_fields(state["old_ace"]) == state["desired"]:
        if confirm and fingerprint is not None:
            _get_acl_update_preview(fingerprint, consume=True)
        return _acl_update_noop(state["old_ace"])
    duplicates = [
        ace
        for ace in state["aces"]
        if ace["ace_id"] != target_id and _acl_target_fields(ace) == state["desired"]
    ]
    if duplicates:
        return _failure("ace_duplicate")

    if not confirm:
        plan = _access_acl_update_plan(state, secrets.token_hex(16))
        _store_acl_update_preview(plan)
        return _serialize({"status": "preview", "plan": plan})

    preview = _get_acl_update_preview(fingerprint or "")
    if preview is None:
        return _failure("preview_missing_or_expired")
    plan = _access_acl_update_plan(state, preview["preview_nonce"])
    if (
        preview["target_ace_id"] != target_id
        or preview["owner_user_id"] != state["owner_user_id"]
        or preview["old_ace"] != state["old_ace"]
        or preview["desired"] != state["desired"]
        or preview["reference_snapshot_sha256"] != state["reference_snapshot_sha256"]
        or not hmac.compare_digest(plan["plan_sha256"], fingerprint or "")
    ):
        return _failure("plan_changed")
    try:
        ensure_mutations_allowed("GNS3 ACL entry update")
    except MutationPolicyError:
        return _failure("mutation_blocked")

    final_state, final_error = await _read_acl_update_state(
        gns3,
        target_id,
        normalized_patch,
        admin_profile_enabled=admin_profile_enabled,
        deadline=deadline,
    )
    if final_error is not None or final_state is None:
        return _failure(final_error or "invalid_upstream_response")
    if _acl_target_fields(final_state["old_ace"]) == final_state["desired"]:
        _get_acl_update_preview(fingerprint or "", consume=True)
        return _acl_update_noop(final_state["old_ace"])
    final_duplicates = [
        ace
        for ace in final_state["aces"]
        if ace["ace_id"] != target_id and _acl_target_fields(ace) == final_state["desired"]
    ]
    if final_duplicates:
        return _failure("ace_duplicate")
    final_plan = _access_acl_update_plan(final_state, preview["preview_nonce"])
    if not hmac.compare_digest(final_plan["plan_sha256"], fingerprint or ""):
        return _failure("plan_changed")
    remaining = deadline - asyncio.get_running_loop().time()
    if remaining <= 0:
        return _failure("deadline_exceeded")
    consumed = _get_acl_update_preview(fingerprint or "", consume=True)
    if consumed is None or consumed != preview:
        return _failure("preview_missing_or_expired")

    try:
        raw_updated = await asyncio.wait_for(
            gns3.update_ace(target_id, final_state["desired"]),
            timeout=min(20.0, remaining),
        )
    except asyncio.CancelledError:
        raise
    except MutationPolicyError:
        return _failure("mutation_blocked")
    except asyncio.TimeoutError:
        read_status, observed, desired_observed = await _readback_acl_update(
            gns3, target_id, final_state["desired"], deadline
        )
        return _acl_update_uncertain(
            plan,
            "timeout",
            acknowledged=False,
            readback_status=read_status,
            observed=observed,
            desired_observed=desired_observed,
        )
    except GNS3AccessAceUpdateResponseError as exc:
        if exc.failure_category == "request_rejected" and exc.status_code is not None:
            if exc.status_code == 404:
                return _failure("ace_not_found")
            if 400 <= exc.status_code < 500:
                return _failure("request_rejected")
        read_status, observed, desired_observed = await _readback_acl_update(
            gns3, target_id, final_state["desired"], deadline
        )
        return _acl_update_uncertain(
            plan,
            exc.failure_category,
            acknowledged=exc.status_code == 200,
            readback_status=read_status,
            observed=observed,
            desired_observed=desired_observed,
        )
    except Exception:
        read_status, observed, desired_observed = await _readback_acl_update(
            gns3, target_id, final_state["desired"], deadline
        )
        return _acl_update_uncertain(
            plan,
            "request_error",
            acknowledged=False,
            readback_status=read_status,
            observed=observed,
            desired_observed=desired_observed,
        )

    try:
        updated = normalize_access_ace(raw_updated)
    except (TypeError, ValueError, UnicodeError, OverflowError):
        updated = None
    if (
        updated is None
        or updated["ace_id"] != target_id
        or not _acl_target_matches(updated, final_state["desired"])
    ):
        read_status, observed, desired_observed = await _readback_acl_update(
            gns3, target_id, final_state["desired"], deadline
        )
        return _acl_update_uncertain(
            plan,
            "response_schema_mismatch" if updated is None else "invalid_upstream_response",
            acknowledged=True,
            readback_status=read_status,
            observed=observed,
            desired_observed=desired_observed,
        )
    readback, read_error = await _read_acl_detail(gns3, target_id, deadline)
    if (
        read_error is None
        and readback == updated
        and readback is not None
        and _acl_target_matches(readback, final_state["desired"])
    ):
        return _serialize(
            {
                "status": "updated",
                "action": "update",
                "target_ace_id": target_id,
                "plan_sha256": plan["plan_sha256"],
                "ace": readback,
                "controller_acknowledged": True,
                "readback_status": "observed",
                "desired_state_observed": True,
                "causality_established": False,
                "automatic_retry": False,
            }
        )
    read_status, observed, desired_observed = await _readback_acl_update(
        gns3, target_id, final_state["desired"], deadline
    )
    return _acl_update_uncertain(
        plan,
        "readback_unavailable" if read_error is not None else "desired_state_not_observed",
        acknowledged=True,
        readback_status=read_status,
        observed=observed,
        desired_observed=desired_observed,
    )


async def access_acl_delete_impl(
    gns3: "IGns3Client",
    *,
    ace_id: Any,
    confirm: Any,
    expected_plan_sha256: Any,
    admin_profile_enabled: bool,
) -> str:
    try:
        target_id = canonical_acl_uuid(ace_id)
    except (TypeError, ValueError, UnicodeError, OverflowError):
        return _failure("invalid_target")
    if type(confirm) is not bool:
        return _failure("invalid_confirmation")
    if not confirm and expected_plan_sha256 is not None:
        return _failure("invalid_confirmation")
    if confirm and (
        not isinstance(expected_plan_sha256, str)
        or _ACL_SHA256_PATTERN.fullmatch(expected_plan_sha256) is None
    ):
        return _failure("invalid_confirmation")
    fingerprint = expected_plan_sha256.casefold() if confirm else None
    preview = _get_acl_delete_preview(fingerprint or "") if confirm else None
    if confirm and preview is None:
        return _failure("preview_missing_or_expired")
    if preview is not None and preview["target_ace_id"] != target_id:
        return _failure("plan_changed")

    deadline = asyncio.get_running_loop().time() + _ACL_DELETE_DEADLINE_SECONDS
    state, error = await _read_acl_delete_state(
        gns3,
        target_id,
        admin_profile_enabled=admin_profile_enabled,
        deadline=deadline,
    )
    if error is not None or state is None:
        return _failure(error or "invalid_upstream_response")
    if not confirm:
        plan = _access_acl_delete_plan(state, secrets.token_hex(16))
        _store_acl_delete_preview(plan)
        return _serialize({"status": "preview", "plan": plan})

    assert preview is not None
    plan = _access_acl_delete_plan(state, preview["preview_nonce"])
    if (
        preview["owner_user_id"] != state["owner_user_id"]
        or preview["ace"] != state["ace"]
        or preview["reference_snapshot_sha256"] != state["reference_snapshot_sha256"]
        or not hmac.compare_digest(plan["plan_sha256"], fingerprint or "")
    ):
        return _failure("plan_changed")
    try:
        ensure_mutations_allowed("GNS3 ACL entry deletion")
    except MutationPolicyError:
        return _failure("mutation_blocked")

    final_state, final_error = await _read_acl_delete_state(
        gns3,
        target_id,
        admin_profile_enabled=admin_profile_enabled,
        deadline=deadline,
    )
    if final_error is not None or final_state is None:
        return _failure(final_error or "invalid_upstream_response")
    final_plan = _access_acl_delete_plan(final_state, preview["preview_nonce"])
    if not hmac.compare_digest(final_plan["plan_sha256"], fingerprint or ""):
        return _failure("plan_changed")
    remaining = deadline - asyncio.get_running_loop().time()
    if remaining <= 0:
        return _failure("deadline_exceeded")
    consumed = _get_acl_delete_preview(fingerprint or "", consume=True)
    if consumed is None or consumed != preview:
        return _failure("preview_missing_or_expired")

    try:
        await asyncio.wait_for(
            gns3.delete_ace(target_id),
            timeout=min(20.0, remaining),
        )
    except asyncio.CancelledError:
        raise
    except MutationPolicyError:
        return _failure("mutation_blocked")
    except asyncio.TimeoutError:
        read_status, observed, desired_observed = await _readback_acl_delete(
            gns3, target_id, deadline
        )
        return _acl_delete_uncertain(
            plan,
            "timeout",
            acknowledged=False,
            readback_status=read_status,
            observed=observed,
            desired_observed=desired_observed,
        )
    except GNS3AccessAceDeleteResponseError as exc:
        if exc.failure_category == "request_rejected" and exc.status_code is not None:
            if exc.status_code == 404:
                read_status, observed, desired_observed = await _readback_acl_delete(
                    gns3, target_id, deadline
                )
                if read_status == "absent":
                    return _acl_delete_noop(target_id)
                return _acl_delete_uncertain(
                    plan,
                    exc.failure_category,
                    acknowledged=False,
                    readback_status=read_status,
                    observed=observed,
                    desired_observed=desired_observed,
                )
            if 400 <= exc.status_code < 500:
                return _failure("request_rejected")
        read_status, observed, desired_observed = await _readback_acl_delete(
            gns3, target_id, deadline
        )
        return _acl_delete_uncertain(
            plan,
            exc.failure_category,
            acknowledged=exc.status_code == 204,
            readback_status=read_status,
            observed=observed,
            desired_observed=desired_observed,
        )
    except Exception:
        read_status, observed, desired_observed = await _readback_acl_delete(
            gns3, target_id, deadline
        )
        return _acl_delete_uncertain(
            plan,
            "request_error",
            acknowledged=False,
            readback_status=read_status,
            observed=observed,
            desired_observed=desired_observed,
        )

    read_status, observed, desired_observed = await _readback_acl_delete(
        gns3, target_id, deadline
    )
    if read_status == "absent":
        return _serialize(
            {
                "status": "deleted",
                "action": "delete",
                "target_ace_id": target_id,
                "plan_sha256": plan["plan_sha256"],
                "controller_acknowledged": True,
                "readback_status": "absent",
                "desired_state_observed": True,
                "causality_established": False,
                "automatic_retry": False,
            }
        )
    return _acl_delete_uncertain(
        plan,
        "readback_unavailable" if read_status == "unknown" else "desired_state_not_observed",
        acknowledged=True,
        readback_status=read_status,
        observed=observed,
        desired_observed=desired_observed,
    )


async def access_acl_impl(
    gns3: "IGns3Client",
    *,
    action: str,
    ace_id: Any = None,
    admin_profile_enabled: bool,
    ace: Any = None,
    patch: Any = None,
    confirm: Any = False,
    expected_plan_sha256: Any = None,
) -> str:
    """Read ACL endpoints/entries or preview and confirm a strict ACE mutation."""
    if action == "create":
        if ace_id is not None or patch is not None:
            return _failure("invalid_arguments")
        return await access_acl_create_impl(
            gns3,
            ace=ace,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
            admin_profile_enabled=admin_profile_enabled,
        )
    if action == "update":
        if ace is not None:
            return _failure("invalid_arguments")
        return await access_acl_update_impl(
            gns3,
            ace_id=ace_id,
            patch=patch,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
            admin_profile_enabled=admin_profile_enabled,
        )
    if action == "delete":
        if ace is not None or patch is not None:
            return _failure("invalid_arguments")
        return await access_acl_delete_impl(
            gns3,
            ace_id=ace_id,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
            admin_profile_enabled=admin_profile_enabled,
        )
    if action not in {"endpoints", "list", "get"}:
        return _failure("invalid_action")
    if ace is not None or patch is not None or confirm is not False or expected_plan_sha256 is not None:
        return _failure("invalid_arguments")
    if action == "get":
        try:
            target_id = canonical_acl_uuid(ace_id)
        except (TypeError, ValueError, OverflowError):
            return _failure("invalid_target")
    else:
        if ace_id is not None:
            return _failure("invalid_arguments")
        target_id = None

    deadline = asyncio.get_running_loop().time() + 30.0
    try:
        await asyncio.wait_for(
            require_verified_superadmin(
                gns3,
                enabled=admin_profile_enabled,
                operation="ACL inventory",
            ),
            timeout=min(10.0, deadline - asyncio.get_running_loop().time()),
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

    if action == "endpoints":
        endpoints, error = await _read_acl_endpoints(gns3, deadline)
        if error is not None or endpoints is None:
            return _failure(error or "invalid_upstream_response")
        return _serialize(
            {
                "status": "complete",
                "action": "endpoints",
                "count": len(endpoints),
                "endpoints": endpoints,
                "limits": _ACL_LIMITS,
            }
        )
    if action == "list":
        aces, error = await read_access_acl_inventory(gns3, deadline)
        if error is not None or aces is None:
            return _failure(error or "invalid_upstream_response")
        return _serialize(
            {
                "status": "complete",
                "action": "list",
                "count": len(aces),
                "aces": aces,
                "limits": _ACL_LIMITS,
            }
        )

    ace, error = await _read_acl_detail(gns3, target_id or "", deadline)
    if error is not None or ace is None:
        return _failure(error or "invalid_upstream_response")
    return _serialize(
        {
            "status": "complete",
            "action": "get",
            "requested_ace_id": target_id,
            "ace": ace,
            "limits": _ACL_LIMITS,
        }
    )
