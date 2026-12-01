"""Shared bounded readers and projections for controller ACL entries."""

from __future__ import annotations

import asyncio
import json
from typing import TYPE_CHECKING, Any
from uuid import UUID

if TYPE_CHECKING:
    from interfaces import IGns3Client


ACCESS_ACL_RESPONSE_BYTES = 2 * 1024 * 1024
ACCESS_ACL_ENTRY_LIMIT = 10_000
ACCESS_ACL_PATH_LIMIT = 2_048
ACCESS_ACL_READ_TIMEOUT_SECONDS = 20.0


def canonical_acl_uuid(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError("ACL UUID must be text")
    canonical = str(UUID(value))
    if value.casefold() != canonical:
        raise ValueError("ACL UUID must be canonical")
    return canonical


def normalize_access_ace(raw: Any) -> dict[str, Any]:
    """Return only the fields needed to identify and safely reconcile one ACE."""
    if not isinstance(raw, dict):
        raise ValueError("ACL entry must be an object")
    ace_type = raw.get("ace_type")
    if ace_type not in {"user", "group"}:
        raise ValueError("ACL entry type is invalid")
    path = raw.get("path")
    if (
        not isinstance(path, str)
        or not path.startswith("/")
        or len(path) > ACCESS_ACL_PATH_LIMIT
        or any(ord(char) < 32 or ord(char) == 127 for char in path)
    ):
        raise ValueError("ACL path is invalid")
    propagate = raw.get("propagate")
    allowed = raw.get("allowed")
    if propagate is not None and type(propagate) is not bool:
        raise ValueError("ACL propagate flag is invalid")
    if allowed is not None and type(allowed) is not bool:
        raise ValueError("ACL allowed flag is invalid")
    user_id = raw.get("user_id")
    group_id = raw.get("group_id")
    user_id = canonical_acl_uuid(user_id) if user_id is not None else None
    group_id = canonical_acl_uuid(group_id) if group_id is not None else None
    if (ace_type == "user" and (user_id is None or group_id is not None)) or (
        ace_type == "group" and (group_id is None or user_id is not None)
    ):
        raise ValueError("ACL principal does not match the entry type")
    return {
        "ace_id": canonical_acl_uuid(raw.get("ace_id")),
        "ace_type": ace_type,
        "path": path,
        "propagate": propagate,
        "allowed": allowed,
        "user_id": user_id,
        "group_id": group_id,
        "role_id": canonical_acl_uuid(raw.get("role_id")),
    }


async def read_access_acl_inventory(
    gns3: "IGns3Client", deadline: float
) -> tuple[list[dict[str, Any]] | None, str | None]:
    """Read and validate the complete, non-paginated ACL inventory within fixed bounds."""
    try:
        remaining = deadline - asyncio.get_running_loop().time()
        if remaining <= 0:
            return None, "deadline_exceeded"
        raw = await asyncio.wait_for(
            gns3.get_aces(max_response_bytes=ACCESS_ACL_RESPONSE_BYTES),
            timeout=min(ACCESS_ACL_READ_TIMEOUT_SECONDS, remaining),
        )
    except asyncio.CancelledError:
        raise
    except asyncio.TimeoutError:
        return None, "deadline_exceeded"
    except Exception as exc:
        status_code = getattr(getattr(exc, "response", None), "status_code", None)
        if isinstance(status_code, int) and 400 <= status_code < 500:
            return None, "request_rejected"
        if type(exc).__name__ == "GNS3ResponseTooLargeError":
            return None, "response_too_large"
        return None, "controller_unavailable"

    if not isinstance(raw, list) or len(raw) > ACCESS_ACL_ENTRY_LIMIT:
        return None, "invalid_upstream_response"
    try:
        aces = [normalize_access_ace(item) for item in raw]
        ace_ids = [item["ace_id"] for item in aces]
        if len(set(ace_ids)) != len(ace_ids):
            return None, "invalid_upstream_response"
        aces.sort(key=lambda item: item["ace_id"])
        encoded = json.dumps(aces, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        if len(encoded) > ACCESS_ACL_RESPONSE_BYTES:
            return None, "response_too_large"
    except (TypeError, ValueError, UnicodeError, OverflowError):
        return None, "invalid_upstream_response"
    if asyncio.get_running_loop().time() > deadline:
        return None, "deadline_exceeded"
    return aces, None


def is_access_group_path_scope(ace: dict[str, Any], group_id: str) -> bool:
    """Match the group path itself and slash-delimited descendants only."""
    prefix = f"/groups/{canonical_acl_uuid(group_id)}"
    path = ace.get("path")
    return isinstance(path, str) and (path == prefix or path.startswith(f"{prefix}/"))


def access_group_acl_snapshot(
    aces: list[dict[str, Any]], group_id: str
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Select group-bound ACEs and path-scoped ACEs from a normalized inventory."""
    canonical_id = canonical_acl_uuid(group_id)
    group_aces = [ace for ace in aces if ace["group_id"] == canonical_id]
    path_aces = [ace for ace in aces if is_access_group_path_scope(ace, canonical_id)]
    return group_aces, path_aces


def is_access_role_path_scope(ace: dict[str, Any], role_id: str) -> bool:
    """Match a role path and slash-delimited descendants, never a UUID prefix collision."""
    prefix = f"/roles/{canonical_acl_uuid(role_id)}"
    path = ace.get("path")
    return isinstance(path, str) and (path == prefix or path.startswith(f"{prefix}/"))


def access_role_acl_snapshot(
    aces: list[dict[str, Any]], role_id: str
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Select role-bound ACEs and slash-bounded ACEs scoped to the role endpoint."""
    canonical_id = canonical_acl_uuid(role_id)
    role_aces = [ace for ace in aces if ace["role_id"] == canonical_id]
    path_aces = [ace for ace in aces if is_access_role_path_scope(ace, canonical_id)]
    return role_aces, path_aces
