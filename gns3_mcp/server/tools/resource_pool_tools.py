"""Inventory and safely manage GNS3 resource pools and project memberships."""

import asyncio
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
from operation_receipts import mark_controller_resource_mutation_readback
from tools.access_acl_support import ACCESS_ACL_ENTRY_LIMIT, ACCESS_ACL_PATH_LIMIT

if TYPE_CHECKING:
    from interfaces import IGns3Client


MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_INVENTORY_OUTPUT_BYTES = 4 * 1024 * 1024
INVENTORY_READ_DEADLINE_SECONDS = 45
MAX_POOLS = 500
MAX_POOL_MEMBERS = 1000
MAX_POOL_NAME_LENGTH = 255
MAX_MEMBERSHIP_SCAN_POOLS = 64
MAX_MEMBERSHIP_SCAN_TOTAL_MEMBERS = 10000
MAX_MEMBERSHIP_RESPONSE_BYTES = 256 * 1024
MEMBERSHIP_READ_TIMEOUT_SECONDS = 20
MEMBERSHIP_SCAN_TIMEOUT_SECONDS = 90
MEMBERSHIP_READ_CONCURRENCY = 8
MAX_PROJECTS = 10000
MAX_ACL_ENTRIES = ACCESS_ACL_ENTRY_LIMIT
MAX_ACL_PATH_LENGTH = ACCESS_ACL_PATH_LIMIT
MAX_ACL_PATH_SAMPLES = 32
MAX_POOL_DELETE_PREVIEW_MEMBERS = 200
MAX_POOL_DELETE_PROJECT_NAME_LENGTH = 512
_SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")


def _error(message: str, details: str, code: ErrorCode = ErrorCode.GNS3_API_ERROR) -> str:
    return create_error_response(
        error=message,
        error_code=code.value,
        details=details,
        suggested_action=(
            "Check exact pool/project IDs, GNS3 pool/ACE privileges, or verified superadmin identity. "
            "Use pool-management actions only after reviewing the preview and its confirmation hash."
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
        return _error(
            "Invalid resource pool inventory action",
            "action must be 'list' or 'get'.",
            ErrorCode.INVALID_PARAMETER,
        )

    if action == "list":
        if resource_pool_id is not None:
            return _error(
                "Unexpected resource pool ID",
                "The list action accepts no ID; use action='get' for one exact pool.",
                ErrorCode.INVALID_PARAMETER,
            )
        try:
            raw_pools: Any = await asyncio.wait_for(
                gns3.get_resource_pools(max_response_bytes=MAX_RESPONSE_BYTES),
                timeout=INVENTORY_READ_DEADLINE_SECONDS,
            )
            if not isinstance(raw_pools, list):
                raise ValueError("GNS3 resource pool inventory response must be a JSON array")
            pools = [_safe_pool(item) for item in raw_pools[:MAX_POOLS]]
            return _bounded_pool_inventory_json(
                {
                    "action": "list",
                    "scope_note": (
                        "GNS3 grants this route through Pool.Audit. Pool membership details are returned "
                        "separately by action='get'; project duplication already preserves existing memberships."
                    ),
                },
                records=pools,
                total_count=len(raw_pools),
                records_key="resource_pools",
                count_key="count",
                total_key="total_count",
            )
        except Exception as exc:
            return _error(
                "Failed to list GNS3 resource pools",
                f"The bounded controller read failed ({type(exc).__name__}); raw details are omitted.",
            )

    if not isinstance(resource_pool_id, str) or not resource_pool_id.strip():
        return _error(
            "Missing resource pool ID",
            "resource_pool_id is required for action='get'; use the UUID returned by action='list'.",
            ErrorCode.MISSING_PARAMETER,
        )
    try:
        pool_id = _canonical_uuid(resource_pool_id.strip(), "resource_pool_id")
    except ValueError as exc:
        return _error(
            "Invalid resource pool ID",
            "pool_id must be a canonical UUID.",
            ErrorCode.INVALID_PARAMETER,
        )

    try:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + INVENTORY_READ_DEADLINE_SECONDS
        raw_pool: Any = await asyncio.wait_for(
            gns3.get_resource_pool(pool_id, max_response_bytes=MAX_RESPONSE_BYTES),
            timeout=deadline - loop.time(),
        )
        pool = _safe_pool(raw_pool)
        if pool["resource_pool_id"] != pool_id:
            raise ValueError("GNS3 resource pool response ID did not match the requested ID")
        remaining = deadline - loop.time()
        if remaining <= 0:
            raise asyncio.TimeoutError
        raw_members: Any = await asyncio.wait_for(
            gns3.get_pool_resources(pool_id, max_response_bytes=MAX_RESPONSE_BYTES),
            timeout=remaining,
        )
        if not isinstance(raw_members, list):
            raise ValueError("GNS3 resource pool members response must be a JSON array")
        members = [_safe_member(item) for item in raw_members[:MAX_POOL_MEMBERS]]
        return _bounded_pool_inventory_json(
            {
                "action": "get",
                "resource_pool": pool,
                "scope_note": (
                    "GNS3 v3.1 resource pools contain project resources. This inventory does not expose or "
                    "modify ACEs, compute placement, or project topology."
                ),
            },
            records=members,
            total_count=len(raw_members),
            records_key="members",
            count_key="member_count",
            total_key="total_member_count",
        )
    except Exception as exc:
        return _error(
            "Failed to inspect GNS3 resource pool",
            f"The bounded controller read failed ({type(exc).__name__}); raw details are omitted.",
        )


def _bounded_pool_inventory_json(
    fixed: dict[str, Any],
    *,
    records: list[dict[str, Any]],
    total_count: int,
    records_key: str,
    count_key: str,
    total_key: str,
) -> str:
    """Serialize a pool inventory within the output budget and report any omitted rows."""

    def encode(returned_count: int) -> str:
        omitted_count = total_count - returned_count
        payload = {
            **fixed,
            "status": "partial" if omitted_count else "ok",
            count_key: returned_count,
            total_key: total_count,
            "returned_count": returned_count,
            "omitted_count": omitted_count,
            "truncated": omitted_count > 0,
            "output_byte_limit": MAX_INVENTORY_OUTPUT_BYTES,
            records_key: records[:returned_count],
        }
        return json.dumps(payload, separators=(",", ":"), ensure_ascii=True, allow_nan=False)

    complete = encode(len(records))
    if len(complete.encode("utf-8")) <= MAX_INVENTORY_OUTPUT_BYTES:
        return complete

    low, high = 0, len(records) - 1
    best: str | None = None
    while low <= high:
        middle = (low + high) // 2
        candidate = encode(middle)
        if len(candidate.encode("utf-8")) <= MAX_INVENTORY_OUTPUT_BYTES:
            best = candidate
            low = middle + 1
        else:
            high = middle - 1
    if best is not None:
        return best
    return json.dumps({"status": "error", "reason": "resource_pool_output_exceeds_limit"})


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


class _PoolMembershipConflict(Exception):
    def __init__(self, action: str, memberships: list[dict[str, Any]]):
        self.action = action
        self.memberships = memberships


class _PoolDeleteBlocked(Exception):
    def __init__(self, status: str, details: dict[str, Any]):
        self.status = status
        self.details = details


async def _read_pool_membership_snapshot(gns3: "IGns3Client") -> dict[str, Any]:
    """Read a complete bounded membership snapshot across every listed pool."""
    pools = await asyncio.wait_for(
        _read_pool_snapshot(gns3), timeout=MEMBERSHIP_READ_TIMEOUT_SECONDS
    )
    if len(pools) > MAX_MEMBERSHIP_SCAN_POOLS:
        raise ValueError(
            "Complete membership scan exceeds the configured pool limit; no mutation was attempted"
        )

    semaphore = asyncio.Semaphore(MEMBERSHIP_READ_CONCURRENCY)

    async def read_members(pool: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
        async with semaphore:
            raw_members: Any = await asyncio.wait_for(
                gns3.get_pool_resources(
                    pool["resource_pool_id"],
                    max_response_bytes=MAX_MEMBERSHIP_RESPONSE_BYTES,
                ),
                timeout=MEMBERSHIP_READ_TIMEOUT_SECONDS,
            )
        if not isinstance(raw_members, list) or len(raw_members) > MAX_POOL_MEMBERS:
            raise ValueError("A pool membership response is invalid or exceeds its record bound")
        members = [_safe_member(item) for item in raw_members]
        member_ids = [member["resource_id"] for member in members]
        if len(member_ids) != len(set(member_ids)):
            raise ValueError("A pool membership response contains duplicate project IDs")
        return pool["resource_pool_id"], sorted(members, key=lambda item: item["resource_id"])

    try:
        membership_pairs = await asyncio.wait_for(
            asyncio.gather(*(read_members(pool) for pool in pools)),
            timeout=MEMBERSHIP_SCAN_TIMEOUT_SECONDS,
        )
    except asyncio.TimeoutError as exc:
        raise ValueError("Complete pool membership scan exceeded its deadline") from exc

    members_by_pool = {pool_id: members for pool_id, members in membership_pairs}
    total_members = sum(len(members) for members in members_by_pool.values())
    if total_members > MAX_MEMBERSHIP_SCAN_TOTAL_MEMBERS:
        raise ValueError("Complete pool membership scan exceeds its aggregate record bound")

    pools_after = await asyncio.wait_for(
        _read_pool_snapshot(gns3), timeout=MEMBERSHIP_READ_TIMEOUT_SECONDS
    )
    if pools_after != pools:
        raise ValueError("The pool inventory changed during membership scan; refresh the preview")

    snapshot = {
        "pools": pools,
        "members_by_pool": [
            {"resource_pool_id": pool["resource_pool_id"], "members": members_by_pool[pool["resource_pool_id"]]}
            for pool in pools
        ],
    }
    canonical = json.dumps(snapshot, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return {
        **snapshot,
        "pool_count": len(pools),
        "member_count": total_members,
        "snapshot_sha256": hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
    }


async def _read_pool_acl_snapshot(
    gns3: "IGns3Client", resource_pool_id: str
) -> dict[str, Any]:
    raw_aces: Any = await asyncio.wait_for(
        gns3.get_aces(max_response_bytes=MAX_RESPONSE_BYTES),
        timeout=MEMBERSHIP_READ_TIMEOUT_SECONDS,
    )
    if not isinstance(raw_aces, list) or len(raw_aces) > MAX_ACL_ENTRIES:
        raise ValueError("Complete ACL inventory is invalid or exceeds its record bound")

    pool_path = f"/pools/{resource_pool_id}"
    paths: list[str] = []
    matching_paths: list[str] = []
    for raw in raw_aces:
        if not isinstance(raw, dict):
            raise ValueError("ACL inventory contains an invalid record")
        path = raw.get("path")
        if (
            not isinstance(path, str)
            or not path.startswith("/")
            or len(path) > MAX_ACL_PATH_LENGTH
            or any(ord(char) < 32 or ord(char) == 127 for char in path)
        ):
            raise ValueError("ACL inventory contains an invalid path")
        paths.append(path)
        if path == pool_path or path.startswith(pool_path + "/"):
            matching_paths.append(path)

    canonical_paths = json.dumps(sorted(paths), separators=(",", ":"), ensure_ascii=False)
    return {
        "complete": True,
        "entry_count": len(raw_aces),
        "pool_path_entry_count": len(matching_paths),
        "pool_path_entries": sorted(matching_paths)[:MAX_ACL_PATH_SAMPLES],
        "pool_path_entries_truncated": len(matching_paths) > MAX_ACL_PATH_SAMPLES,
        "snapshot_sha256": hashlib.sha256(canonical_paths.encode("utf-8")).hexdigest(),
    }


async def _read_project_inventory(gns3: "IGns3Client") -> dict[str, dict[str, str]]:
    raw_projects: Any = await asyncio.wait_for(
        gns3.get_projects(max_response_bytes=MAX_RESPONSE_BYTES),
        timeout=MEMBERSHIP_READ_TIMEOUT_SECONDS,
    )
    if not isinstance(raw_projects, list) or len(raw_projects) > MAX_PROJECTS:
        raise ValueError("Project inventory is invalid or exceeds its record bound")
    projects: dict[str, dict[str, str]] = {}
    for raw in raw_projects:
        if not isinstance(raw, dict):
            raise ValueError("Project inventory contains an invalid record")
        current_id = _canonical_uuid(raw.get("project_id"), "project_id")
        name = raw.get("name")
        if not isinstance(name, str) or len(name) > 1024:
            raise ValueError("Project inventory contains an invalid name")
        if current_id in projects:
            raise ValueError("Project inventory contains duplicate UUIDs")
        projects[current_id] = {"project_id": current_id, "name": name}
    return projects


async def _read_project_snapshot(gns3: "IGns3Client", project_id: str) -> dict[str, Any]:
    projects = await _read_project_inventory(gns3)
    project = projects.get(project_id)
    if project is None:
        raise ValueError("The exact project is not present in the controller project inventory")
    return project


async def _require_superadmin(gns3: "IGns3Client", *, operation: str) -> None:
    current_user: Any = await asyncio.wait_for(
        gns3.get_current_user(max_response_bytes=64 * 1024),
        timeout=MEMBERSHIP_READ_TIMEOUT_SECONDS,
    )
    if not isinstance(current_user, dict) or current_user.get("is_superadmin") is not True:
        raise ValueError(f"{operation} requires a verified GNS3 superadmin identity")


async def _build_pool_membership_plan(
    gns3: "IGns3Client", *, action: str, resource_pool_id: str, project_id: str
) -> dict[str, Any]:
    if action == "remove_project":
        await _require_superadmin(gns3, operation="Removing the last pool membership")
    snapshot = await _read_pool_membership_snapshot(gns3)
    listed_pool = next(
        (pool for pool in snapshot["pools"] if pool["resource_pool_id"] == resource_pool_id),
        None,
    )
    if listed_pool is None:
        raise ValueError("The exact resource pool is not present in the controller inventory")
    raw_pool: Any = await asyncio.wait_for(
        gns3.get_resource_pool(resource_pool_id, max_response_bytes=MAX_RESPONSE_BYTES),
        timeout=MEMBERSHIP_READ_TIMEOUT_SECONDS,
    )
    pool = _safe_pool(raw_pool)
    if pool != listed_pool:
        raise ValueError("Resource pool list and exact detail are inconsistent; refresh the preview")

    project = await _read_project_snapshot(gns3, project_id)
    members_by_pool = {
        item["resource_pool_id"]: item["members"] for item in snapshot["members_by_pool"]
    }
    memberships = [
        {
            "resource_pool_id": pool_row["resource_pool_id"],
            "pool_name": pool_row["name"],
            "member": member,
        }
        for pool_row in snapshot["pools"]
        for member in members_by_pool[pool_row["resource_pool_id"]]
        if member["resource_id"] == project_id
    ]
    target_memberships = [item for item in memberships if item["resource_pool_id"] == resource_pool_id]
    other_memberships = [item for item in memberships if item["resource_pool_id"] != resource_pool_id]
    if action == "add_project":
        if other_memberships:
            raise _PoolMembershipConflict(action, memberships)
        no_change = bool(target_memberships)
        effects = [
            "Add the existing project to this resource pool",
            "Project files, topology, runtime state and ACEs are not changed",
        ]
        operator_is_superadmin = None
    else:
        if len(memberships) > 1 or other_memberships:
            raise _PoolMembershipConflict(action, memberships)
        if not memberships:
            no_change = True
        elif len(target_memberships) == 1:
            no_change = False
        else:
            raise _PoolMembershipConflict(action, memberships)
        effects = [
            "Remove this project's membership from the selected resource pool",
            "GNS3 deletes the global Resource metadata row; the project and its files are not deleted",
            "Project visibility may change for non-owner users; ACEs are not modified",
        ]
        operator_is_superadmin = True
    plan = {
        "controller": _server_label(gns3),
        "action": action,
        "resource_pool_id": resource_pool_id,
        "pool_name": pool["name"],
        "project": project,
        "current_project_memberships": memberships,
        "membership_scan": {
            "complete": True,
            "pool_count": snapshot["pool_count"],
            "member_count": snapshot["member_count"],
            "snapshot_sha256": snapshot["snapshot_sha256"],
        },
        "operator_is_superadmin": operator_is_superadmin,
        "no_change": no_change,
        "required_gns3_privilege": "Pool.Modify",
        "effects": effects,
    }
    canonical = json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    plan["plan_sha256"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return plan


async def _build_pool_delete_plan(
    gns3: "IGns3Client", *, resource_pool_id: str
) -> dict[str, Any]:
    await _require_superadmin(gns3, operation="Deleting a resource pool")
    snapshot = await _read_pool_membership_snapshot(gns3)
    pool = next(
        (item for item in snapshot["pools"] if item["resource_pool_id"] == resource_pool_id),
        None,
    )
    if pool is None:
        raise ValueError("The exact resource pool is not present in the controller inventory")
    raw_pool: Any = await asyncio.wait_for(
        gns3.get_resource_pool(resource_pool_id, max_response_bytes=MAX_RESPONSE_BYTES),
        timeout=MEMBERSHIP_READ_TIMEOUT_SECONDS,
    )
    exact_pool = _safe_pool(raw_pool)
    if exact_pool != pool:
        raise ValueError("Resource pool list and exact detail are inconsistent; refresh the preview")

    members_by_pool = {
        item["resource_pool_id"]: item["members"] for item in snapshot["members_by_pool"]
    }
    target_members = members_by_pool[resource_pool_id]
    if len(target_members) > MAX_POOL_DELETE_PREVIEW_MEMBERS:
        raise _PoolDeleteBlocked(
            "project_preview_limit",
            {
                "project_count": len(target_members),
                "maximum_project_count": MAX_POOL_DELETE_PREVIEW_MEMBERS,
            },
        )

    acl_scan = await _read_pool_acl_snapshot(gns3, resource_pool_id)
    if acl_scan["pool_path_entry_count"]:
        raise _PoolDeleteBlocked("pool_acl_present", {"acl_scan": acl_scan})

    projects = await _read_project_inventory(gns3)
    membership_pool_ids: dict[str, list[str]] = {}
    for row in snapshot["members_by_pool"]:
        for member in row["members"]:
            membership_pool_ids.setdefault(member["resource_id"], []).append(row["resource_pool_id"])

    missing_project_ids: list[str] = []
    shared_memberships: list[dict[str, Any]] = []
    target_projects: list[dict[str, str]] = []
    for member in target_members:
        project_id = member["resource_id"]
        project = projects.get(project_id)
        if project is None:
            missing_project_ids.append(project_id)
            continue
        if len(project["name"]) > MAX_POOL_DELETE_PROJECT_NAME_LENGTH:
            raise ValueError("A target project name exceeds the preview display bound")
        target_projects.append(project)
        memberships = membership_pool_ids.get(project_id, [])
        if memberships != [resource_pool_id]:
            shared_memberships.append(
                {
                    "project": project,
                    "resource_pool_ids": sorted(memberships),
                }
            )
    if missing_project_ids:
        raise _PoolDeleteBlocked(
            "pool_project_inventory_incomplete",
            {"missing_project_ids": missing_project_ids[:MAX_POOL_DELETE_PREVIEW_MEMBERS]},
        )
    if shared_memberships:
        raise _PoolDeleteBlocked(
            "shared_project_membership",
            {"shared_memberships": shared_memberships[:MAX_POOL_DELETE_PREVIEW_MEMBERS]},
        )
    target_projects.sort(key=lambda item: item["project_id"])

    plan = {
        "controller": _server_label(gns3),
        "action": "delete",
        "resource_pool_id": resource_pool_id,
        "pool": pool,
        "target_projects": target_projects,
        "membership_baseline": snapshot,
        "membership_scan": {
            "complete": True,
            "pool_count": snapshot["pool_count"],
            "member_count": snapshot["member_count"],
            "snapshot_sha256": snapshot["snapshot_sha256"],
        },
        "acl_scan": acl_scan,
        "operator_is_superadmin": True,
        "no_change": False,
        "required_gns3_privilege": "Pool.Allocate",
        "effects": [
            "Delete the selected resource pool and its project membership metadata",
            "GNS3 deletes the global Resource records for the pool members; their projects and files remain",
            "Project visibility may change for users whose access came through this pool",
            "No ACL entry currently targets the pool path; GNS3 also checks the path before deletion",
        ],
    }
    canonical = json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    plan["plan_sha256"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return plan


async def _read_pool_membership_after_change(
    gns3: "IGns3Client", *, action: str, resource_pool_id: str, project_id: str
) -> dict[str, Any] | None:
    try:
        snapshot = await _read_pool_membership_snapshot(gns3)
        project_exists: bool | None = None
        if action == "remove_project":
            await _require_superadmin(gns3, operation="Removing the last pool membership")
            projects = await _read_project_inventory(gns3)
            project_exists = project_id in projects
        pools = {pool["resource_pool_id"]: pool for pool in snapshot["pools"]}
        memberships = [
            {
                "resource_pool_id": row["resource_pool_id"],
                "pool_name": pools[row["resource_pool_id"]]["name"],
                "member": member,
            }
            for row in snapshot["members_by_pool"]
            for member in row["members"]
            if member["resource_id"] == project_id
        ]
        target_member = any(item["resource_pool_id"] == resource_pool_id for item in memberships)
        return {
            "complete": True,
            "pool_count": snapshot["pool_count"],
            "member_count": snapshot["member_count"],
            "snapshot_sha256": snapshot["snapshot_sha256"],
            "project_memberships": memberships,
            "project_exists_verified": project_exists,
            "target_membership_verified": target_member,
            "exclusive_membership_verified": target_member and len(memberships) == 1,
            "membership_absence_verified": not memberships,
        }
    except Exception:
        return None


async def _read_pool_delete_after_change(
    gns3: "IGns3Client", plan: dict[str, Any]
) -> dict[str, Any] | None:
    try:
        await _require_superadmin(gns3, operation="Deleting a resource pool")
        resource_pool_id = plan["resource_pool_id"]
        snapshot = await _read_pool_membership_snapshot(gns3)
        projects = await _read_project_inventory(gns3)
        acl_scan = await _read_pool_acl_snapshot(gns3, resource_pool_id)

        expected_pools = [
            pool
            for pool in plan["membership_baseline"]["pools"]
            if pool["resource_pool_id"] != resource_pool_id
        ]
        expected_memberships = [
            row
            for row in plan["membership_baseline"]["members_by_pool"]
            if row["resource_pool_id"] != resource_pool_id
        ]
        target_project_ids = {project["project_id"] for project in plan["target_projects"]}
        current_target_memberships = [
            {
                "resource_pool_id": row["resource_pool_id"],
                "resource_id": member["resource_id"],
            }
            for row in snapshot["members_by_pool"]
            for member in row["members"]
            if member["resource_id"] in target_project_ids
        ]
        pool_absent = all(pool["resource_pool_id"] != resource_pool_id for pool in snapshot["pools"])
        projects_present = all(project_id in projects for project_id in target_project_ids)
        memberships_absent = not current_target_memberships
        acl_path_clear = acl_scan["pool_path_entry_count"] == 0
        other_pool_state_unchanged = (
            snapshot["pools"] == expected_pools
            and snapshot["members_by_pool"] == expected_memberships
        )
        return {
            "complete": True,
            "pool_count": snapshot["pool_count"],
            "member_count": snapshot["member_count"],
            "membership_snapshot_sha256": snapshot["snapshot_sha256"],
            "acl_scan": acl_scan,
            "pool_absent_verified": pool_absent,
            "projects_present_verified": projects_present,
            "target_memberships_absent_verified": memberships_absent,
            "other_pool_state_unchanged_verified": other_pool_state_unchanged,
            "pool_path_acl_clear_verified": acl_path_clear,
            "remaining_target_memberships": current_target_memberships[:MAX_POOL_DELETE_PREVIEW_MEMBERS],
        }
    except Exception:
        return None


def _pool_delete_blocked(exc: _PoolDeleteBlocked) -> str:
    return json.dumps(
        {
            "status": exc.status,
            "operation": "resource_pool.delete",
            "mutation_attempted": False,
            "details": exc.details,
            "message": "The pool deletion preconditions are not satisfied; no mutation was attempted.",
        },
        indent=2,
        ensure_ascii=False,
    )


def _pool_manage_preview(plan: dict[str, Any], *, status: str = "preview", message: str | None = None) -> str:
    if plan["action"] == "delete":
        target = {
            "resource_pool": plan["pool"],
            "project_count": len(plan["target_projects"]),
            "projects": plan["target_projects"],
        }
        caveats = [
            "Pool deletion requires a verified superadmin and a complete bounded ACL and membership scan.",
            "GNS3 deletes global Resource metadata for the pool's projects; their project files and topology remain.",
            "Projects may become invisible to users whose access came only through this pool.",
            "The server rechecks ACEs, but membership/ACE changes can race with the route; it has no If-Match.",
            "The server commits each global Resource deletion separately; a failed request can leave partial cleanup.",
            "A timeout after dispatch is never retried automatically; inspect pool and project inventories first.",
            f"The preview is limited to {MAX_POOL_DELETE_PREVIEW_MEMBERS} pool members.",
        ]
        membership_scan = plan["membership_scan"]
    elif plan["action"] in {"add_project", "remove_project"}:
        target = {
            "resource_pool_id": plan["resource_pool_id"],
            "pool_name": plan["pool_name"],
            "project": plan["project"],
            "current_project_memberships": plan["current_project_memberships"],
        }
        common_caveats = [
            "The complete cross-pool scan is limited to 64 pools, 10,000 memberships, and 256 KiB per pool response; "
            "a 90-second membership batch deadline applies and incomplete scans block the change.",
        ]
        if plan["action"] == "remove_project":
            caveats = common_caveats + [
                "Removal requires a verified GNS3 superadmin so the post-change project inventory remains complete.",
                "GNS3 deletes the global Resource metadata row but this route does not call "
                "DELETE /projects/{project_id}.",
                "There is no If-Match; another controller client can race after the final "
                "exclusivity check.",
                "A timeout after dispatch is never retried automatically; inspect membership "
                "and project inventory.",
            ]
        else:
            caveats = common_caveats + [
                "GNS3 exposes no If-Match for pool membership; another controller client can race "
                "after the final recheck.",
                "A timeout after dispatch is never retried automatically; inspect "
                "resource_pool_inventory before retrying.",
            ]
        membership_scan = plan["membership_scan"]
    else:
        target = {
            "resource_pool_id": plan["resource_pool_id"],
            "name_before": plan["name_before"],
            "name_after": plan["name_after"],
            "name_available": True,
        }
        caveats = [
            "Pool names are checked case-sensitively against the complete bounded inventory; "
            "GNS3 offers no atomic name reservation.",
            "The rename route has no ETag/If-Match, so another controller client can race after the final recheck.",
            "A timeout after dispatch is never retried automatically; inspect the exact pool before "
            "requesting another change.",
        ]
        membership_scan = None
    response = {
        "status": status,
        "dry_run": True,
        "operation": f"resource_pool.{plan['action']}",
        "controller": plan["controller"],
        "target": target,
        "required_gns3_privilege": plan["required_gns3_privilege"],
        "effects": ["No mutation is required"] if status == "no_change" else plan["effects"],
        "membership_scan": membership_scan,
        "caveats": caveats,
        "plan_sha256": plan["plan_sha256"],
        "message": message or "No resource pool was changed.",
        "next_action": "Review the target and repeat with confirm=True and this exact plan_sha256.",
    }
    if "acl_scan" in plan:
        response["acl_scan"] = plan["acl_scan"]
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


def _pool_membership_conflict(action: str, memberships: list[dict[str, Any]]) -> str:
    return json.dumps(
        {
            "status": "project_membership_conflict",
            "operation": f"resource_pool.{action}",
            "project_memberships": memberships,
            "message": (
                "The project's current pool memberships do not satisfy this action's safe precondition; "
                "no mutation was attempted."
            ),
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
    name: str | None = None,
    resource_pool_id: str | None = None,
    project_id: str | None = None,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview or confirm bounded resource pool and project membership changes."""
    if action not in {"create", "rename", "add_project", "remove_project", "delete"}:
        return _error(
            "Invalid resource pool action",
            "This operation supports create, rename, add_project, remove_project and delete; "
            "use resource_pool_inventory for reads.",
            ErrorCode.INVALID_PARAMETER,
        )
    if type(confirm) is not bool:
        return _error("Invalid confirmation flag", "confirm must be a boolean.", ErrorCode.INVALID_PARAMETER)
    pool_name: str | None = None
    if action in {"create", "rename"}:
        if not isinstance(name, str) or not name.strip() or len(name.strip()) > MAX_POOL_NAME_LENGTH:
            return _error(
                "Invalid resource pool name",
                f"name must contain 1 to {MAX_POOL_NAME_LENGTH} characters after trimming.",
                ErrorCode.INVALID_PARAMETER,
            )
        pool_name = name.strip()
        if any(ord(char) < 32 or ord(char) == 127 for char in pool_name):
            return _error(
                "Invalid resource pool name", "Control characters are not accepted.", ErrorCode.INVALID_PARAMETER
            )
    elif name is not None:
        return _error(
            "Unexpected pool name",
            "Delete accepts resource_pool_id only; membership actions accept resource_pool_id and project_id.",
            ErrorCode.INVALID_PARAMETER,
        )

    pool_id: str | None = None
    target_project_id: str | None = None
    if action == "create":
        if resource_pool_id is not None:
            return _error(
                "Unexpected resource pool ID",
                "Create accepts a name only.",
                ErrorCode.INVALID_PARAMETER,
            )
        if project_id is not None:
            return _error("Unexpected project ID", "Create accepts no project ID.", ErrorCode.INVALID_PARAMETER)
    elif action == "rename":
        if not isinstance(resource_pool_id, str) or not resource_pool_id.strip():
            return _error(
                "Missing resource pool ID",
                "rename requires the exact resource_pool_id returned by resource_pool_inventory(action='list').",
                ErrorCode.MISSING_PARAMETER,
            )
        try:
            pool_id = _canonical_uuid(resource_pool_id.strip(), "resource_pool_id")
        except ValueError as exc:
            return _error(
                "Invalid resource pool ID",
                "pool_id must be a canonical UUID.",
                ErrorCode.INVALID_PARAMETER,
            )
        if project_id is not None:
            return _error("Unexpected project ID", "Rename accepts no project ID.", ErrorCode.INVALID_PARAMETER)
    elif action == "delete":
        if not isinstance(resource_pool_id, str) or not resource_pool_id.strip():
            return _error(
                "Missing resource pool ID",
                "delete requires the exact resource_pool_id returned by resource_pool_inventory(action='list').",
                ErrorCode.MISSING_PARAMETER,
            )
        try:
            pool_id = _canonical_uuid(resource_pool_id.strip(), "resource_pool_id")
        except ValueError as exc:
            return _error(
                "Invalid resource pool ID",
                "pool_id must be a canonical UUID.",
                ErrorCode.INVALID_PARAMETER,
            )
        if project_id is not None:
            return _error("Unexpected project ID", "Delete accepts no project ID.", ErrorCode.INVALID_PARAMETER)
    else:
        if not isinstance(resource_pool_id, str) or not resource_pool_id.strip():
            return _error(
                "Missing resource pool ID",
                "Membership actions require an exact pool UUID from resource_pool_inventory(action='list').",
                ErrorCode.MISSING_PARAMETER,
            )
        if not isinstance(project_id, str) or not project_id.strip():
            return _error(
                "Missing project ID",
                "Membership actions require the exact project UUID from the controller project inventory.",
                ErrorCode.MISSING_PARAMETER,
            )
        try:
            pool_id = _canonical_uuid(resource_pool_id.strip(), "resource_pool_id")
            target_project_id = _canonical_uuid(project_id.strip(), "project_id")
        except ValueError as exc:
            return _error(
                "Invalid membership target ID",
                "The membership target must be a canonical UUID.",
                ErrorCode.INVALID_PARAMETER,
            )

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

    async def build_plan() -> dict[str, Any]:
        if action == "delete":
            assert pool_id is not None
            return await _build_pool_delete_plan(gns3, resource_pool_id=pool_id)
        if action in {"add_project", "remove_project"}:
            assert pool_id is not None and target_project_id is not None
            return await _build_pool_membership_plan(
                gns3, action=action, resource_pool_id=pool_id, project_id=target_project_id
            )
        assert pool_name is not None
        return await _build_pool_manage_plan(
            gns3, action=action, name=pool_name, resource_pool_id=pool_id
        )

    try:
        plan = await build_plan()
    except _PoolNameConflict as exc:
        assert pool_name is not None
        return _pool_name_conflict(action, pool_name, exc.existing_pool)
    except _PoolMembershipConflict as exc:
        return _pool_membership_conflict(exc.action, exc.memberships)
    except _PoolDeleteBlocked as exc:
        return _pool_delete_blocked(exc)
    except Exception as exc:
        return _error(
            "Failed to prepare resource pool plan",
            redacted_exception_summary(exc, label="Resource pool preflight"),
        )

    if plan["no_change"]:
        message = (
            "The project already belongs exclusively to this resource pool; no mutation is needed."
            if action == "add_project"
            else "The project is not currently a member of this resource pool; no mutation is needed."
            if action == "remove_project"
            else "The pool already has this exact name; no mutation is needed."
        )
        return _pool_manage_preview(
            plan,
            status="no_change",
            message=message,
        )
    if not confirm:
        return _pool_manage_preview(plan)

    if not hmac.compare_digest(expected_plan_sha256.casefold(), plan["plan_sha256"]):
        return _pool_manage_preview(
            plan,
            status="plan_changed",
            message="The resource pool or membership snapshot changed since preview; nothing was changed.",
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
        latest = await build_plan()
    except _PoolNameConflict as exc:
        assert pool_name is not None
        return _pool_name_conflict(action, pool_name, exc.existing_pool)
    except _PoolMembershipConflict as exc:
        return _pool_membership_conflict(exc.action, exc.memberships)
    except _PoolDeleteBlocked as exc:
        return _pool_delete_blocked(exc)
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
        if action == "delete":
            assert pool_id is not None
            await gns3.delete_resource_pool(pool_id)
            response: Any = None
        elif action in {"add_project", "remove_project"}:
            assert pool_id is not None and target_project_id is not None
            if action == "add_project":
                await gns3.add_project_to_resource_pool(pool_id, target_project_id)
            else:
                await gns3.remove_project_from_resource_pool(pool_id, target_project_id)
            response: Any = None
        elif action == "create":
            assert pool_name is not None
            response: Any = await gns3.create_resource_pool(pool_name)
        else:
            assert pool_id is not None
            assert pool_name is not None
            response = await gns3.update_resource_pool(pool_id, pool_name)
    except MutationPolicyError:
        return _pool_manage_preview(
            plan,
            status="blocked_by_policy",
            message="Mutation policy blocked the request at the client boundary; no request was sent.",
        )
    except Exception as exc:
        mark_controller_resource_mutation_readback(f"resource_pool_{action}")
        if action == "delete":
            observed = await _read_pool_delete_after_change(gns3, plan)
        elif action in {"add_project", "remove_project"}:
            assert pool_id is not None and target_project_id is not None
            observed = await _read_pool_membership_after_change(
                gns3,
                action=action,
                resource_pool_id=pool_id,
                project_id=target_project_id,
            )
        else:
            assert pool_name is not None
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

    mark_controller_resource_mutation_readback(f"resource_pool_{action}")
    if action == "delete":
        observed_delete = await _read_pool_delete_after_change(gns3, plan)
        verified_delete = bool(
            observed_delete
            and observed_delete["pool_absent_verified"]
            and observed_delete["projects_present_verified"]
            and observed_delete["target_memberships_absent_verified"]
            and observed_delete["other_pool_state_unchanged_verified"]
            and observed_delete["pool_path_acl_clear_verified"]
        )
        if verified_delete:
            return json.dumps(
                {
                    "status": "succeeded",
                    "operation": "resource_pool.delete",
                    "mutation_acknowledged": True,
                    "readback_verified": True,
                    "readback": observed_delete,
                    "message": (
                        "The pool is absent, its projects remain, target memberships are gone, "
                        "and other pool state is unchanged."
                    ),
                },
                indent=2,
                ensure_ascii=False,
            )
        return json.dumps(
            {
                "status": "partial",
                "operation": "resource_pool.delete",
                "mutation_acknowledged": True,
                "readback_verified": False,
                "readback": observed_delete,
                "message": (
                    "GNS3 acknowledged pool deletion, but the pool, project, membership, ACL, or "
                    "other-pool postconditions could not all be verified. Inspect before retrying."
                ),
            },
            indent=2,
            ensure_ascii=False,
        )

    if action in {"add_project", "remove_project"}:
        response_pool = None
        assert pool_id is not None and target_project_id is not None
        observed_membership = await _read_pool_membership_after_change(
            gns3,
            action=action,
            resource_pool_id=pool_id,
            project_id=target_project_id,
        )
        if action == "add_project":
            verified = bool(
                observed_membership
                and observed_membership["target_membership_verified"]
                and observed_membership["exclusive_membership_verified"]
            )
        else:
            verified = bool(
                observed_membership
                and observed_membership["membership_absence_verified"]
                and observed_membership["project_exists_verified"] is True
            )
        if verified:
            return json.dumps(
                {
                    "status": "succeeded",
                    "operation": f"resource_pool.{action}",
                    "mutation_acknowledged": True,
                    "readback_verified": True,
                    "readback": observed_membership,
                    "message": (
                        "GNS3 acknowledged the request and the exclusive project membership was verified."
                        if action == "add_project"
                        else (
                            "The membership is absent and the project still exists in the complete "
                            "superadmin inventory."
                        )
                    ),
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
                "readback": observed_membership,
                "message": (
                    "GNS3 acknowledged the request, but the expected membership state "
                    "could not be verified."
                ),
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
