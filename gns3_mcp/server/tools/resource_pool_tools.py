"""Read-only inventory of GNS3 resource pools and their project members."""

import json
from typing import TYPE_CHECKING, Any
from uuid import UUID

from error_utils import create_error_response
from models import ErrorCode, ResourcePoolInfo, ResourcePoolMemberInfo

if TYPE_CHECKING:
    from interfaces import IGns3Client


MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_POOLS = 500
MAX_POOL_MEMBERS = 1000


def _error(message: str, details: str, code: ErrorCode = ErrorCode.GNS3_API_ERROR) -> str:
    return create_error_response(
        error=message,
        error_code=code.value,
        details=details,
        suggested_action=(
            "Check the exact resource pool ID and the controller's Pool.Audit permission. "
            "Use F4 management tools only when their preview and confirmation requirements are met."
        ),
    )


def _canonical_uuid(value: Any, field: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"GNS3 {field} must be a UUID string")
    try:
        return str(UUID(value))
    except (ValueError, AttributeError) as exc:
        raise ValueError(f"GNS3 {field} must be a UUID string") from exc


def _safe_pool(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError("GNS3 resource pool response must be a JSON object")
    pool = ResourcePoolInfo.model_validate(
        {
            "resource_pool_id": _canonical_uuid(raw.get("resource_pool_id"), "resource_pool_id"),
            "name": raw.get("name"),
        }
    )
    return pool.model_dump(mode="json")


def _safe_member(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError("GNS3 resource pool member must be a JSON object")
    member = ResourcePoolMemberInfo.model_validate(
        {
            "resource_id": _canonical_uuid(raw.get("resource_id"), "resource_id"),
            "resource_type": raw.get("resource_type"),
            "name": raw.get("name"),
        }
    )
    return member.model_dump(mode="json", exclude_none=False)


async def resource_pool_inventory_impl(
    gns3: "IGns3Client",
    action: str,
    resource_pool_id: str | None = None,
) -> str:
    """List resource pools or inspect one pool's project membership."""
    if action not in {"list", "get"}:
        return _error("Invalid resource pool inventory action", action, ErrorCode.INVALID_PARAMETER)

    if action == "list":
        if resource_pool_id is not None:
            return _error(
                "Unexpected resource pool ID",
                "The list action accepts no ID; use action='get' for one exact pool.",
                ErrorCode.INVALID_PARAMETER,
            )
        try:
            raw_pools: Any = await gns3.get_resource_pools(max_response_bytes=MAX_RESPONSE_BYTES)
            if not isinstance(raw_pools, list):
                raise ValueError("GNS3 resource pool inventory response must be a JSON array")
            pools = [_safe_pool(item) for item in raw_pools[:MAX_POOLS]]
            return json.dumps(
                {
                    "action": "list",
                    "count": len(pools),
                    "resource_pools": pools,
                    "truncated": len(raw_pools) > MAX_POOLS,
                    "scope_note": (
                        "GNS3 grants this route through Pool.Audit. Pool membership details are returned "
                        "separately by action='get'; project duplication already preserves existing memberships."
                    ),
                },
                indent=2,
                ensure_ascii=False,
            )
        except Exception as exc:
            return _error("Failed to list GNS3 resource pools", str(exc))

    if not isinstance(resource_pool_id, str) or not resource_pool_id.strip():
        return _error(
            "Missing resource pool ID",
            "resource_pool_id is required for action='get'; use the UUID returned by action='list'.",
            ErrorCode.MISSING_PARAMETER,
        )
    try:
        pool_id = _canonical_uuid(resource_pool_id.strip(), "resource_pool_id")
    except ValueError as exc:
        return _error("Invalid resource pool ID", str(exc), ErrorCode.INVALID_PARAMETER)

    try:
        raw_pool: Any = await gns3.get_resource_pool(pool_id, max_response_bytes=MAX_RESPONSE_BYTES)
        pool = _safe_pool(raw_pool)
        raw_members: Any = await gns3.get_pool_resources(pool_id, max_response_bytes=MAX_RESPONSE_BYTES)
        if not isinstance(raw_members, list):
            raise ValueError("GNS3 resource pool members response must be a JSON array")
        members = [_safe_member(item) for item in raw_members[:MAX_POOL_MEMBERS]]
        return json.dumps(
            {
                "action": "get",
                "resource_pool": pool,
                "member_count": len(members),
                "members": members,
                "truncated": len(raw_members) > MAX_POOL_MEMBERS,
                "scope_note": (
                    "GNS3 v3.1 resource pools contain project resources. This inventory does not expose or "
                    "modify ACEs, compute placement, or project topology."
                ),
            },
            indent=2,
            ensure_ascii=False,
        )
    except Exception as exc:
        return _error("Failed to inspect GNS3 resource pool", str(exc))
