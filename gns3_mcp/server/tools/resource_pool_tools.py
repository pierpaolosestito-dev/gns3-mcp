"""Read-only inventory of GNS3 resource pools and their project members."""

import hashlib
import hmac
import json
import re
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit
from uuid import UUID

from error_utils import create_error_response
from models import ErrorCode, ResourcePoolInfo, ResourcePoolMemberInfo
from mutation_policy import MutationPolicyError, ensure_mutations_allowed

if TYPE_CHECKING:
    from interfaces import IGns3Client


MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_POOLS = 500
MAX_POOL_MEMBERS = 1000
MAX_POOL_NAME_LENGTH = 255
_SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")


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


class _PoolNameConflict(Exception):
    def __init__(self, existing_pool: dict[str, Any]):
        self.existing_pool = existing_pool


def _server_label(gns3: "IGns3Client") -> str:
    raw_url = getattr(gns3, "base_url", None)
    if not isinstance(raw_url, str):
        return "configured_controller"
    try:
        parsed = urlsplit(raw_url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return "configured_controller"
        host = parsed.hostname
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        port = f":{parsed.port}" if parsed.port is not None else ""
        return f"{parsed.scheme}://{host}{port}"
    except (ValueError, TypeError):
        return "configured_controller"


async def _read_pool_snapshot(gns3: "IGns3Client") -> list[dict[str, Any]]:
    raw_pools: Any = await gns3.get_resource_pools(max_response_bytes=MAX_RESPONSE_BYTES)
    if not isinstance(raw_pools, list):
        raise ValueError("GNS3 resource pool inventory response must be a JSON array")
    if len(raw_pools) > MAX_POOLS:
        raise ValueError("Resource pool inventory exceeds the complete snapshot limit; no mutation was attempted")
    pools = [_safe_pool(item) for item in raw_pools]
    identifiers = [pool["resource_pool_id"] for pool in pools]
    if len(identifiers) != len(set(identifiers)):
        raise ValueError("GNS3 resource pool inventory contains duplicate UUIDs")
    return sorted(pools, key=lambda item: item["resource_pool_id"])


async def _build_pool_manage_plan(
    gns3: "IGns3Client",
    *,
    action: str,
    name: str,
    resource_pool_id: str | None,
) -> dict[str, Any]:
    pools = await _read_pool_snapshot(gns3)
    target: dict[str, Any] | None = None

    if action == "create":
        collision = next((pool for pool in pools if pool["name"] == name), None)
        if collision is not None:
            raise _PoolNameConflict(collision)
        if len(pools) >= MAX_POOLS:
            raise ValueError("Resource pool count is at the bounded creation limit; no mutation was attempted")
    else:
        assert resource_pool_id is not None
        raw_target: Any = await gns3.get_resource_pool(resource_pool_id, max_response_bytes=MAX_RESPONSE_BYTES)
        target = _safe_pool(raw_target)
        listed_target = next(
            (pool for pool in pools if pool["resource_pool_id"] == resource_pool_id),
            None,
        )
        if listed_target != target:
            raise ValueError("Resource pool list and exact detail are inconsistent; refresh the preview")
        collision = next(
            (
                pool
                for pool in pools
                if pool["resource_pool_id"] != resource_pool_id and pool["name"] == name
            ),
            None,
        )
        if collision is not None:
            raise _PoolNameConflict(collision)

    plan = {
        "controller": _server_label(gns3),
        "action": action,
        "resource_pool_id": resource_pool_id,
        "name_before": target["name"] if target else None,
        "name_after": name,
        "pools_before": pools,
        "no_change": bool(target and target["name"] == name),
        "required_gns3_privilege": "Pool.Allocate" if action == "create" else "Pool.Modify",
        "effects": [
            "Create one resource pool"
            if action == "create"
            else "Rename one resource pool without changing its project membership"
        ],
    }
    canonical = json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    plan["plan_sha256"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return plan


def _pool_manage_preview(plan: dict[str, Any], *, status: str = "preview", message: str | None = None) -> str:
    response = {
        "status": status,
        "dry_run": True,
        "operation": f"resource_pool.{plan['action']}",
        "controller": plan["controller"],
        "target": {
            "resource_pool_id": plan["resource_pool_id"],
            "name_before": plan["name_before"],
            "name_after": plan["name_after"],
            "name_available": True,
        },
        "required_gns3_privilege": plan["required_gns3_privilege"],
        "effects": plan["effects"],
        "caveats": [
            "Pool names are checked case-sensitively against the complete bounded inventory; "
            "GNS3 offers no atomic name reservation.",
            "The rename route has no ETag/If-Match, so another controller client can race after the final recheck.",
            "A timeout after dispatch is never retried automatically; inspect the exact pool before "
            "requesting another change.",
        ],
        "plan_sha256": plan["plan_sha256"],
        "message": message or "No resource pool was changed.",
        "next_action": "Review the target and repeat with confirm=True and this exact plan_sha256.",
    }
    return json.dumps(response, indent=2, ensure_ascii=False)


def _pool_name_conflict(action: str, name: str, existing_pool: dict[str, Any]) -> str:
    return json.dumps(
        {
            "status": "name_conflict",
            "operation": f"resource_pool.{action}",
            "requested_name": name,
            "existing_pool": existing_pool,
            "message": "A resource pool with this exact name already exists; no mutation was attempted.",
        },
        indent=2,
        ensure_ascii=False,
    )


async def _read_pool_after_manage(
    gns3: "IGns3Client", *, action: str, resource_pool_id: str | None, name: str
) -> dict[str, Any] | None:
    if action == "rename":
        assert resource_pool_id is not None
        try:
            raw: Any = await gns3.get_resource_pool(resource_pool_id, max_response_bytes=MAX_RESPONSE_BYTES)
            return _safe_pool(raw)
        except Exception:
            return None

    try:
        pools = await _read_pool_snapshot(gns3)
        matches = [pool for pool in pools if pool["name"] == name]
        return matches[0] if len(matches) == 1 else None
    except Exception:
        return None


async def resource_pool_manage_impl(
    gns3: "IGns3Client",
    *,
    action: str,
    name: str,
    resource_pool_id: str | None = None,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview or confirm resource pool creation/rename with state rechecks."""
    if action not in {"create", "rename"}:
        return _error(
            "Invalid resource pool action",
            "This operation supports only create and rename; use resource_pool_inventory for reads.",
            ErrorCode.INVALID_PARAMETER,
        )
    if type(confirm) is not bool:
        return _error("Invalid confirmation flag", "confirm must be a boolean.", ErrorCode.INVALID_PARAMETER)
    if not isinstance(name, str) or not name.strip() or len(name.strip()) > MAX_POOL_NAME_LENGTH:
        return _error(
            "Invalid resource pool name",
            f"name must contain 1 to {MAX_POOL_NAME_LENGTH} characters after trimming.",
            ErrorCode.INVALID_PARAMETER,
        )
    pool_name = name.strip()
    if any(ord(char) < 32 or ord(char) == 127 for char in pool_name):
        return _error("Invalid resource pool name", "Control characters are not accepted.", ErrorCode.INVALID_PARAMETER)

    pool_id: str | None = None
    if action == "create":
        if resource_pool_id is not None:
            return _error(
                "Unexpected resource pool ID",
                "Create accepts a name only; resource_pool_id is used by rename.",
                ErrorCode.INVALID_PARAMETER,
            )
    else:
        if not isinstance(resource_pool_id, str) or not resource_pool_id.strip():
            return _error(
                "Missing resource pool ID",
                "rename requires the exact resource_pool_id returned by resource_pool_inventory(action='list').",
                ErrorCode.MISSING_PARAMETER,
            )
        try:
            pool_id = _canonical_uuid(resource_pool_id.strip(), "resource_pool_id")
        except ValueError as exc:
            return _error("Invalid resource pool ID", str(exc), ErrorCode.INVALID_PARAMETER)

    if not confirm and expected_plan_sha256 is not None:
        return _error(
            "Unexpected confirmation hash",
            "expected_plan_sha256 is accepted only with confirm=True.",
            ErrorCode.INVALID_PARAMETER,
        )
    if confirm and (
        not isinstance(expected_plan_sha256, str) or _SHA256_RE.fullmatch(expected_plan_sha256) is None
    ):
        return _error(
            "Invalid confirmation hash",
            "expected_plan_sha256 must be a 64-character SHA-256 hex value from the latest preview.",
            ErrorCode.INVALID_PARAMETER,
        )

    try:
        plan = await _build_pool_manage_plan(
            gns3, action=action, name=pool_name, resource_pool_id=pool_id
        )
    except _PoolNameConflict as exc:
        return _pool_name_conflict(action, pool_name, exc.existing_pool)
    except Exception as exc:
        return _error("Failed to prepare resource pool plan", str(exc))

    if plan["no_change"]:
        return _pool_manage_preview(
            plan,
            status="no_change",
            message="The pool already has this exact name; no mutation is needed.",
        )
    if not confirm:
        return _pool_manage_preview(plan)

    if not hmac.compare_digest(expected_plan_sha256.casefold(), plan["plan_sha256"]):
        return _pool_manage_preview(
            plan,
            status="plan_changed",
            message="The resource pool inventory or target name changed since preview; nothing was changed.",
        )

    try:
        ensure_mutations_allowed(f"GNS3 resource pool {action}")
    except MutationPolicyError:
        return _pool_manage_preview(
            plan,
            status="blocked_by_policy",
            message="GNS3_MCP_MUTATION_POLICY=read_only blocked the operation before dispatch.",
        )
    except Exception:
        return _pool_manage_preview(
            plan,
            status="policy_unavailable",
            message="Mutation policy could not be verified; no operation was dispatched.",
        )

    try:
        latest = await _build_pool_manage_plan(
            gns3, action=action, name=pool_name, resource_pool_id=pool_id
        )
    except _PoolNameConflict as exc:
        return _pool_name_conflict(action, pool_name, exc.existing_pool)
    except Exception as exc:
        return _pool_manage_preview(
            plan,
            status="preflight_failed",
            message=f"The final resource pool preflight failed ({type(exc).__name__}); no mutation was dispatched.",
        )
    if not hmac.compare_digest(latest["plan_sha256"], plan["plan_sha256"]):
        return _pool_manage_preview(
            latest,
            status="plan_changed",
            message="The resource pool state changed during the final preflight; no mutation was dispatched.",
        )

    try:
        if action == "create":
            response: Any = await gns3.create_resource_pool(pool_name)
        else:
            assert pool_id is not None
            response = await gns3.update_resource_pool(pool_id, pool_name)
    except MutationPolicyError:
        return _pool_manage_preview(
            plan,
            status="blocked_by_policy",
            message="Mutation policy blocked the request at the client boundary; no request was sent.",
        )
    except Exception as exc:
        observed = await _read_pool_after_manage(
            gns3, action=action, resource_pool_id=pool_id, name=pool_name
        )
        return json.dumps(
            {
                "status": "uncertain",
                "operation": f"resource_pool.{action}",
                "mutation_acknowledged": False,
                "readback_observed": observed,
                "error_type": type(exc).__name__,
                "message": "The request may have reached GNS3; inspect this read-back and do not retry blindly.",
            },
            indent=2,
            ensure_ascii=False,
        )

    try:
        response_pool = _safe_pool(response)
    except Exception:
        response_pool = None
    observed = await _read_pool_after_manage(
        gns3,
        action=action,
        resource_pool_id=(
            pool_id
            if action == "rename"
            else response_pool["resource_pool_id"] if response_pool else None
        ),
        name=pool_name,
    )
    if (
        observed is not None
        and observed["name"] == pool_name
        and (action == "create" or observed["resource_pool_id"] == pool_id)
        and (
            response_pool is None
            or (
                response_pool["resource_pool_id"] == observed["resource_pool_id"]
                and response_pool["name"] == observed["name"]
            )
        )
    ):
        return json.dumps(
            {
                "status": "succeeded",
                "operation": f"resource_pool.{action}",
                "mutation_acknowledged": True,
                "readback_verified": True,
                "resource_pool": observed,
                "message": "GNS3 acknowledged the request and the exact resource pool state was verified by read-back.",
            },
            indent=2,
            ensure_ascii=False,
        )

    return json.dumps(
        {
            "status": "partial",
            "operation": f"resource_pool.{action}",
            "mutation_acknowledged": True,
            "readback_verified": False,
            "resource_pool": observed,
            "response_pool": response_pool,
            "message": (
                "GNS3 acknowledged the request, but the expected resource pool state could not be "
                "verified. Inspect before retrying."
            ),
        },
        indent=2,
        ensure_ascii=False,
    )
