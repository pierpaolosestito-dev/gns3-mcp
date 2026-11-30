"""Project management tools for GNS3 MCP Server

Provides tools for listing, opening, creating, closing and deleting GNS3 projects.
"""

import asyncio
import hashlib
import json
import re
from typing import TYPE_CHECKING, Any, Awaitable, Callable
from uuid import UUID

from exceptions import GNS3ProjectCreateResponseError, GNS3ProjectOpenResponseError
from error_utils import (
    create_error_response,
    project_not_found_error,
    redacted_exception_summary,
)
from models import ErrorCode, ProjectInfo, is_safe_project_name
from mutation_policy import MutationPolicyError, ensure_mutations_allowed
from tools.node_tools import _http_error_detail
from tools.resource_pool_tools import (
    MAX_RESPONSE_BYTES,
    MEMBERSHIP_READ_TIMEOUT_SECONDS,
    _read_pool_membership_snapshot,
    _require_superadmin,
    _server_label,
    _safe_pool,
)

if TYPE_CHECKING:
    from interfaces import IGns3Client

_PROJECT_STATS_INVENTORY_MAX_BYTES = 8 * 1024 * 1024
_PROJECT_STATS_INVENTORY_MAX_RECORDS = 5_000
_PROJECT_STATS_DEADLINE_SECONDS = 45.0
_PROJECT_CREATE_POOL_MAX_RECORDS = 10_000


async def _project_status_from_bounded_inventory(
    gns3: "IGns3Client", project_id: str
) -> str:
    projects = await gns3.get_projects(
        max_response_bytes=_PROJECT_STATS_INVENTORY_MAX_BYTES
    )
    if (
        not isinstance(projects, list)
        or len(projects) > _PROJECT_STATS_INVENTORY_MAX_RECORDS
        or any(not isinstance(project, dict) for project in projects)
    ):
        raise ValueError("GNS3 project inventory is invalid or exceeds its bounds")
    matches = [project for project in projects if project.get("project_id") == project_id]
    if not matches:
        return "not_found"
    if len(matches) != 1:
        raise ValueError("GNS3 project inventory contains duplicate project IDs")
    status = matches[0].get("status")
    return status if status in {"opened", "closed"} else "unknown"


async def project_stats_impl(gns3: "IGns3Client", project_id: str) -> str:
    """Return exact native project counts only while the project is observed open."""
    try:
        normalized_id = str(UUID(project_id))
        if normalized_id != project_id:
            raise ValueError("project_id must be a canonical UUID")
    except (ValueError, TypeError, AttributeError):
        return json.dumps(
            {
                "status": "invalid_target",
                "project_id": project_id,
                "reason": "project_id_must_be_a_canonical_uuid",
            },
            indent=2,
        )

    try:
        deadline = asyncio.get_running_loop().time() + _PROJECT_STATS_DEADLINE_SECONDS

        async def bounded(loader: Callable[[], Awaitable[Any]]) -> Any:
            remaining = deadline - asyncio.get_running_loop().time()
            if remaining <= 0:
                raise asyncio.TimeoutError
            return await asyncio.wait_for(loader(), timeout=remaining)

        initial_status = await bounded(
            lambda: _project_status_from_bounded_inventory(gns3, normalized_id)
        )
        if initial_status == "not_found":
            return json.dumps(
                {"status": "not_found", "project_id": normalized_id}, indent=2
            )
        if initial_status != "opened":
            return json.dumps(
                {
                    "status": "unavailable",
                    "project_id": normalized_id,
                    "project_status": initial_status,
                    "counts": None,
                    "reason": (
                        "project_closed_native_stats_are_in_memory_only"
                        if initial_status == "closed"
                        else "project_status_not_observed"
                    ),
                },
                indent=2,
            )

        counts = await bounded(lambda: gns3.get_project_stats(normalized_id))
        final_status = await bounded(
            lambda: _project_status_from_bounded_inventory(gns3, normalized_id)
        )
        if final_status != "opened":
            return json.dumps(
                {
                    "status": "unavailable",
                    "project_id": normalized_id,
                    "project_status": final_status,
                    "counts": None,
                    "reason": "project_state_changed_or_became_unobservable_during_read",
                },
                indent=2,
            )

        return json.dumps(
            {
                "status": "available",
                "project_id": normalized_id,
                "project_status": "opened",
                "counts": counts.model_dump(),
                "observation": "project_open_before_and_after_stats_request; not an atomic snapshot",
            },
            indent=2,
        )
    except Exception as exc:
        return json.dumps(
            {
                "status": "error",
                "project_id": normalized_id,
                "failure_category": type(exc).__name__,
            },
            indent=2,
        )


async def list_projects_impl(gns3: "IGns3Client", format: str = "table") -> str:
    """List all GNS3 projects with their status

    Args:
        gns3: GNS3 API client
        format: Output format ('table' or 'json')

    Returns:
        JSON array of ProjectInfo objects or formatted table
    """
    try:
        # Get projects directly from API
        projects = await gns3.get_projects()

        # Convert to ProjectInfo models
        project_models = [
            ProjectInfo(
                project_id=p["project_id"],
                name=p["name"],
                status=p["status"],
                auto_start=p.get("auto_start", False),
                auto_close=p.get("auto_close", True),
                auto_open=p.get("auto_open", False),
            )
            for p in projects
        ]

        if format == "json":
            return json.dumps([p.model_dump() for p in project_models], indent=2)
        else:
            # Table format
            from tabulate import tabulate

            headers = ["Name", "Status", "Project ID"]
            rows = [[p.name, p.status, p.project_id] for p in project_models]
            table = tabulate(rows, headers=headers, tablefmt="simple")
            return table

    except Exception as e:
        return create_error_response(
            error="Failed to list projects",
            error_code=ErrorCode.GNS3_API_ERROR.value,
            details=redacted_exception_summary(e, label="GNS3 project inventory"),
            suggested_action="Check that GNS3 server is running and accessible",
            context={"exception": redacted_exception_summary(e, label="GNS3 project inventory")},
        )


def _project_open_uncertain_response(
    project_id: str,
    *,
    failure_category: str,
    http_status: int | None = None,
) -> str:
    response: dict[str, Any] = {
        "status": "uncertain",
        "operation": "project.open",
        "project_id": project_id,
        "failure_category": failure_category,
        "message": (
            "The open request may have completed, but its response did not confirm a usable "
            "Project identity. MCP selection was not changed; inspect project status before retrying."
        ),
    }
    if http_status is not None:
        response["http_status"] = http_status
    return json.dumps(response, indent=2, ensure_ascii=False)


async def open_project_impl(
    gns3: "IGns3Client", project_name: str | None = None, project_id: str | None = None
) -> tuple[str, str]:
    """Open one GNS3 project by its exact name or project UUID.

    Args:
        gns3: GNS3 API client
        project_name: Exact name of the project to open; must be unique.
        project_id: Exact project UUID; takes precedence over name when supplied alone.

    Returns:
        Tuple of (JSON with ProjectInfo for opened project, new project_id)
    """
    try:
        if project_name and project_id:
            return (
                create_error_response(
                    error="Provide either project_id or name, not both",
                    error_code=ErrorCode.INVALID_PARAMETER.value,
                    suggested_action="Select one exact project identity and try again",
                ),
                "",
            )
        if not project_name and not project_id:
            return (
                create_error_response(
                    error="A project_id or exact project name is required",
                    error_code=ErrorCode.INVALID_PARAMETER.value,
                    suggested_action='Call project(action="list", format="json") and select a project_id',
                ),
                "",
            )

        projects = await gns3.get_projects()
        if project_id:
            try:
                normalized_id = str(UUID(project_id))
            except (ValueError, TypeError, AttributeError):
                return (
                    create_error_response(
                        error="project_id must be a valid UUID",
                        error_code=ErrorCode.INVALID_PARAMETER.value,
                        context={"project_id": project_id},
                    ),
                    "",
                )
            matches = [p for p in projects if p.get("project_id") == normalized_id]
            selector = normalized_id
        else:
            matches = [p for p in projects if p.get("name") == project_name]
            selector = project_name or ""

        if not matches:
            error_response = project_not_found_error(selector)
            # Return error response with empty project_id since we failed
            return (error_response, "")
        if len(matches) != 1:
            return (
                create_error_response(
                    error=f"{len(matches)} projects are named '{project_name}'",
                    error_code=ErrorCode.INVALID_PARAMETER.value,
                    details="Project IDs: " + ", ".join(str(p.get("project_id")) for p in matches),
                    suggested_action="Retry with the exact project_id from project(action='list', format='json')",
                    context={"project_name": project_name},
                ),
                "",
            )
        project = matches[0]
        raw_target_project_id = project.get("project_id")
        try:
            if not isinstance(raw_target_project_id, str):
                raise ValueError("project inventory ID is not a string")
            target_project_id = str(UUID(raw_target_project_id))
        except (ValueError, TypeError, AttributeError):
            return (
                create_error_response(
                    error="Project inventory returned an invalid project UUID",
                    error_code=ErrorCode.GNS3_API_ERROR.value,
                    suggested_action="Refresh project(action='list') and inspect the controller inventory",
                ),
                "",
            )

        # Open it
        try:
            result = await gns3.open_project(target_project_id)
        except GNS3ProjectOpenResponseError as exc:
            return (
                _project_open_uncertain_response(
                    target_project_id,
                    failure_category=exc.failure_category,
                    http_status=exc.status_code,
                ),
                "",
            )
        if not isinstance(result, dict):
            return (
                _project_open_uncertain_response(
                    target_project_id, failure_category="response_schema_mismatch"
                ),
                "",
            )
        raw_response_id = result.get("project_id")
        try:
            if not isinstance(raw_response_id, str):
                raise ValueError("response project_id is not a string")
            response_project_id = str(UUID(raw_response_id))
        except (ValueError, TypeError, AttributeError):
            return (
                _project_open_uncertain_response(
                    target_project_id, failure_category="resource_identity_invalid"
                ),
                "",
            )
        if response_project_id != target_project_id:
            return (
                _project_open_uncertain_response(
                    target_project_id, failure_category="response_identity_mismatch"
                ),
                "",
            )
        if (
            not isinstance(result.get("name"), str)
            or len(result["name"]) > 4_096
            or result.get("status") not in {"opened", "closed"}
        ):
            return (
                _project_open_uncertain_response(
                    target_project_id, failure_category="response_schema_mismatch"
                ),
                "",
            )

        # Return ProjectInfo
        project_info = ProjectInfo(
            project_id=response_project_id,
            name=result["name"],
            status=result["status"],
        )

        return (json.dumps(project_info.model_dump(), indent=2), target_project_id)

    except Exception as e:
        error_response = create_error_response(
            error=f"Failed to open project '{project_name or project_id}'",
            error_code=ErrorCode.OPERATION_FAILED.value,
            details=redacted_exception_summary(e, label="GNS3 project open"),
            suggested_action="Verify project exists in GNS3 and is not corrupted",
            context={
                "project_name": project_name,
                "project_id": project_id,
                "exception": redacted_exception_summary(e, label="GNS3 project open"),
            },
        )
        return (error_response, "")


def _project_create_plan(
    gns3: "IGns3Client",
    name: str,
    path: str | None,
    current_project_id: str | None,
    projects: list[dict],
    *,
    resource_pool: dict[str, str] | None = None,
    membership_snapshot: dict[str, Any] | None = None,
) -> tuple[dict, str]:
    """Build a stable, target-aware fingerprint for create-and-open."""
    project_names = sorted(
        project.get("name")
        for project in projects
        if isinstance(project, dict) and isinstance(project.get("name"), str)
    )
    current_project = next(
        (
            project
            for project in projects
            if isinstance(project, dict)
            and project.get("project_id") == current_project_id
        ),
        None,
    )
    server = _server_label(gns3)

    plan = {
        "operation": "project.create_and_open",
        "server": server,
        "name": name,
        "path": path,
        "visible_project_names": project_names,
        "selected_project_before": {
            "project_id": current_project_id,
            "name": current_project.get("name") if current_project else None,
            "status": current_project.get("status") if current_project else None,
        },
        "visible_project_count": len(projects),
        "effects": [
            "Create one GNS3 project",
            "Open the created project",
            "Select it as the current project in this MCP process",
        ],
    }
    if resource_pool is not None:
        if membership_snapshot is None:
            raise ValueError("A complete resource pool membership snapshot is required")
        target_members = next(
            (
                item["members"]
                for item in membership_snapshot["members_by_pool"]
                if item["resource_pool_id"] == resource_pool["resource_pool_id"]
            ),
            None,
        )
        if target_members is None:
            raise ValueError("The exact resource pool is missing from the complete membership snapshot")
        project_baseline = [
            {"project_id": item["project_id"], "name": item["name"]}
            for item in sorted(projects, key=lambda row: row["project_id"])
        ]
        canonical_projects = json.dumps(
            project_baseline, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        )
        plan["resource_pool"] = resource_pool
        plan["project_inventory_baseline"] = {
            "project_count": len(project_baseline),
            "snapshot_sha256": hashlib.sha256(canonical_projects.encode("utf-8")).hexdigest(),
        }
        plan["pool_membership_baseline"] = {
            "pool_count": membership_snapshot["pool_count"],
            "member_count": membership_snapshot["member_count"],
            "target_pool_member_count": len(target_members),
            "snapshot_sha256": membership_snapshot["snapshot_sha256"],
        }
        plan["operator_is_superadmin"] = True
        plan["required_gns3_privileges"] = ["Project.Allocate", "Pool.Modify"]
        plan["effects"].insert(1, "Add the created project to the selected resource pool")
    canonical = json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return plan, hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _project_create_preview(
    plan: dict, plan_sha256: str, *, status: str = "preview", message: str | None = None
) -> str:
    response = {
        "status": status,
        "dry_run": True,
        "target": {
            "server": plan["server"],
            "project_name": plan["name"],
            "path": plan["path"],
            "selected_project_before": plan["selected_project_before"],
            "visible_project_count": plan["visible_project_count"],
            "project_name_available": True,
        },
        "effects": plan["effects"],
        "caveats": [
            "The name check covers projects visible to this GNS3 user and is not an atomic reservation; another client may create a project after the final read.",
            "GNS3 create and open are separate requests; an open failure can leave the project created but closed.",
        ],
        "plan_sha256": plan_sha256,
        "message": message or "No project was created or opened.",
        "next_action": "Review the target and effects, then repeat with confirm=True and this plan_sha256.",
    }
    if "resource_pool" in plan:
        response["target"]["resource_pool"] = plan["resource_pool"]
        response["target"]["project_inventory_baseline"] = plan["project_inventory_baseline"]
        response["target"]["pool_membership_baseline"] = plan["pool_membership_baseline"]
        response["required_gns3_privileges"] = plan["required_gns3_privileges"]
        response["caveats"].extend(
            [
                "Project create and pool membership are separate writes; failure can leave a standalone project.",
                "GNS3 commits Resource metadata and pool association separately; an error may leave partial metadata.",
                "The MCP will not delete the created project or retry an uncertain membership write automatically.",
                "After partial, inspect inventories; use resource_pool_manage(action='add_project') for recovery.",
                "This combined workflow requires a verified GNS3 superadmin identity and a complete bounded inventory.",
                "GNS3 has no conditional membership token; another client can change state after the final scan.",
            ]
        )
        response["message"] = message or "No project, pool membership, or project open operation was applied."
    return json.dumps(response, indent=2, ensure_ascii=False)


def _project_create_unknown_response(
    project_name: str,
    *,
    failure_category: str | None = None,
    http_status: int | None = None,
) -> str:
    response: dict[str, Any] = {
        "status": "unknown",
        "created": "unknown",
        "opened": False,
        "message": (
            "The create request may have completed, but its response did not provide a "
            "usable project identity. No open request was sent; inspect project inventory "
            "before retrying."
        ),
        "project_name": project_name,
    }
    if failure_category is not None:
        response["failure_category"] = failure_category
    if http_status is not None:
        response["http_status"] = http_status
    return json.dumps(response, indent=2, ensure_ascii=False)


async def _read_project_create_pool_context(
    gns3: "IGns3Client", resource_pool_id: str
) -> dict[str, Any]:
    await _require_superadmin(gns3, operation="Creating a project in a resource pool")
    projects = await _read_project_create_pool_projects(gns3)
    membership_snapshot = await _read_pool_membership_snapshot(gns3)
    pool = next(
        (item for item in membership_snapshot["pools"] if item["resource_pool_id"] == resource_pool_id),
        None,
    )
    if pool is None:
        raise ValueError("The exact resource pool is not present in the complete controller inventory")
    raw_pool: Any = await asyncio.wait_for(
        gns3.get_resource_pool(resource_pool_id, max_response_bytes=MAX_RESPONSE_BYTES),
        timeout=MEMBERSHIP_READ_TIMEOUT_SECONDS,
    )
    exact_pool = _safe_pool(raw_pool)
    if exact_pool != pool:
        raise ValueError("Resource pool list and exact detail are inconsistent; refresh the preview")
    target_members = next(
        (
            item["members"]
            for item in membership_snapshot["members_by_pool"]
            if item["resource_pool_id"] == resource_pool_id
        ),
        None,
    )
    if target_members is None or any(member["resource_type"] != "project" for member in target_members):
        raise ValueError("The selected pool has an invalid or unsupported membership inventory")
    return {
        "projects": projects,
        "pool": pool,
        "membership_snapshot": membership_snapshot,
    }


async def _read_project_create_pool_projects(gns3: "IGns3Client") -> list[dict[str, Any]]:
    raw_projects: Any = await asyncio.wait_for(
        gns3.get_projects(max_response_bytes=MAX_RESPONSE_BYTES),
        timeout=MEMBERSHIP_READ_TIMEOUT_SECONDS,
    )
    if (
        not isinstance(raw_projects, list)
        or len(raw_projects) > _PROJECT_CREATE_POOL_MAX_RECORDS
        or any(not isinstance(item, dict) for item in raw_projects)
    ):
        raise ValueError("Complete project inventory is invalid or exceeds its record bound")

    projects: list[dict[str, Any]] = []
    seen_project_ids: set[str] = set()
    for raw in raw_projects:
        try:
            project_id = str(UUID(raw.get("project_id")))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("Project inventory contains an invalid project_id") from exc
        name = raw.get("name")
        if project_id in seen_project_ids or not isinstance(name, str):
            raise ValueError("Project inventory contains duplicate IDs or an invalid name")
        seen_project_ids.add(project_id)
        status = raw.get("status")
        projects.append(
            {
                "project_id": project_id,
                "name": name,
                "status": status if status in {"opened", "closed"} else "unknown",
            }
        )
    projects.sort(key=lambda item: item["project_id"])
    return projects


def _project_create_pool_readback(
    context: dict[str, Any], project_id: str, resource_pool_id: str
) -> dict[str, Any]:
    project = next(
        (item for item in context["projects"] if item["project_id"] == project_id),
        None,
    )
    memberships = [
        row["resource_pool_id"]
        for row in context["membership_snapshot"]["members_by_pool"]
        for member in row["members"]
        if member["resource_id"] == project_id
    ]
    pool = next(
        (item for item in context["membership_snapshot"]["pools"] if item["resource_pool_id"] == resource_pool_id),
        None,
    )
    return {
        "complete": True,
        "project_present": project is not None,
        "project": project,
        "pool_present": pool is not None,
        "pool": pool,
        "project_membership_pool_ids": sorted(memberships),
        "membership_snapshot_sha256": context["membership_snapshot"]["snapshot_sha256"],
    }


async def _read_project_create_pool_outcome(
    gns3: "IGns3Client", project_id: str, resource_pool_id: str
) -> dict[str, Any] | None:
    try:
        context = await _read_project_create_pool_context(gns3, resource_pool_id)
        return _project_create_pool_readback(context, project_id, resource_pool_id)
    except Exception:
        return None


def _project_create_pool_result(
    *,
    status: str,
    project_id: str,
    project_name: str,
    resource_pool: dict[str, str],
    membership_verified: bool,
    readback: dict[str, Any] | None,
    message: str,
    opened: bool | str = False,
    phase_error: str | None = None,
    open_error: str | None = None,
) -> tuple[str, str]:
    result = {
        "status": status,
        "operation": "project.create_in_pool_and_open",
        "created": True,
        "project_id": project_id,
        "project_name": project_name,
        "resource_pool": resource_pool,
        "pool_membership_verified": membership_verified,
        "opened": opened,
        "readback": readback,
        "message": message,
        "recovery_action": None,
    }
    if not membership_verified:
        result["recovery_action"] = (
            "Inspect project and pool inventory, then use resource_pool_manage(action='add_project') if appropriate."
        )
    elif opened is not True:
        result["recovery_action"] = (
            "Inspect project state, then use project(action='open', project_id=...) if appropriate."
        )
    if phase_error is not None:
        result["phase_error"] = phase_error
    if open_error is not None:
        result["open_error"] = open_error
    return json.dumps(result, indent=2, ensure_ascii=False), project_id if opened is True else ""


async def _create_project_in_pool_impl(
    gns3: "IGns3Client",
    *,
    name: str,
    path: str | None,
    resource_pool_id: str,
    confirm: bool,
    expected_plan_sha256: str | None,
    current_project_id: str | None,
) -> tuple[str, str]:
    try:
        initial = await _read_project_create_pool_context(gns3, resource_pool_id)
        projects = initial["projects"]
        existing = next((project for project in projects if project["name"] == name), None)
        if existing:
            return (
                create_error_response(
                    error=f"Project '{name}' already exists",
                    error_code=ErrorCode.INVALID_PARAMETER.value,
                    details=f"Project with ID {existing['project_id']} already has this name",
                    suggested_action='Use project(action="open", name=...) or choose a different name',
                    context={"project_name": name, "existing_project_id": existing["project_id"]},
                ),
                "",
            )
        plan, plan_sha256 = _project_create_plan(
            gns3,
            name,
            path,
            current_project_id,
            projects,
            resource_pool=initial["pool"],
            membership_snapshot=initial["membership_snapshot"],
        )
    except Exception as exc:
        return (
            create_error_response(
                error="Failed to prepare project-in-pool plan",
                error_code=ErrorCode.OPERATION_FAILED.value,
                details=redacted_exception_summary(exc, label="Project/pool revalidation"),
                suggested_action="Verify superadmin and bounded project/pool inventories, then preview again",
                context={"project_name": name, "resource_pool_id": resource_pool_id},
            ),
            "",
        )

    if not confirm:
        return _project_create_preview(plan, plan_sha256), ""
    if expected_plan_sha256 is None:
        return (
            _project_create_preview(
                plan,
                plan_sha256,
                status="confirmation_required",
                message="The project-in-pool workflow needs the exact plan hash from its preview.",
            ),
            "",
        )
    if not isinstance(expected_plan_sha256, str) or re.fullmatch(
        r"[a-fA-F0-9]{64}", expected_plan_sha256
    ) is None:
        return (
            create_error_response(
                error="expected_plan_sha256 must be a 64-character SHA-256 hex value",
                error_code=ErrorCode.INVALID_PARAMETER.value,
                context={"project_name": name, "resource_pool_id": resource_pool_id},
            ),
            "",
        )
    if expected_plan_sha256.casefold() != plan_sha256:
        return (
            _project_create_preview(
                plan,
                plan_sha256,
                status="plan_changed",
                message="Project, pool membership, or selected project state changed; nothing was created.",
            ),
            "",
        )

    try:
        latest = await _read_project_create_pool_context(gns3, resource_pool_id)
        latest_existing = next(
            (project for project in latest["projects"] if project["name"] == name), None
        )
        if latest_existing:
            return (
                create_error_response(
                    error=f"Project '{name}' already exists",
                    error_code=ErrorCode.INVALID_PARAMETER.value,
                    details=f"Project with ID {latest_existing['project_id']} appeared after preview",
                    suggested_action="Choose a new name and create a fresh preview",
                    context={"project_name": name, "existing_project_id": latest_existing["project_id"]},
                ),
                "",
            )
        latest_plan, latest_hash = _project_create_plan(
            gns3,
            name,
            path,
            current_project_id,
            latest["projects"],
            resource_pool=latest["pool"],
            membership_snapshot=latest["membership_snapshot"],
        )
        if latest_hash != plan_sha256:
            return (
                _project_create_preview(
                    latest_plan,
                    latest_hash,
                    status="plan_changed",
                    message="Project, pool, membership, or selected project state changed; nothing was created.",
                ),
                "",
            )
        ensure_mutations_allowed("Creating a GNS3 project and adding it to a resource pool")
    except MutationPolicyError as exc:
        return (
            create_error_response(
                error="Mutation policy blocked project creation",
                error_code=ErrorCode.OPERATION_FAILED.value,
                details="Project creation is blocked by the active mutation policy.",
                context={"project_name": name, "resource_pool_id": resource_pool_id},
            ),
            "",
        )
    except Exception as exc:
        return (
            create_error_response(
                error="Failed to revalidate project-in-pool plan",
                error_code=ErrorCode.OPERATION_FAILED.value,
                details=redacted_exception_summary(exc, label="Project/pool revalidation"),
                suggested_action="No write was sent; refresh the project and pool inventories before retrying",
                context={"project_name": name, "resource_pool_id": resource_pool_id},
            ),
            "",
        )

    try:
        created: Any = await gns3.create_project(name, path)
    except MutationPolicyError as exc:
        return (
            create_error_response(
                error="Mutation policy blocked project creation",
                error_code=ErrorCode.OPERATION_FAILED.value,
                details="Project creation is blocked by the active mutation policy.",
                context={"project_name": name, "resource_pool_id": resource_pool_id},
            ),
            "",
        )
    except Exception as exc:
        return (
            json.dumps(
                {
                    "status": "uncertain",
                    "operation": "project.create_in_pool",
                    "created": "unknown",
                    "pool_membership_attempted": False,
                    "project_name": name,
                    "resource_pool": plan["resource_pool"],
                    "message": "The create request may have reached GNS3; inspect project inventory before retrying.",
                    "error": _http_error_detail(exc),
                },
                indent=2,
                ensure_ascii=False,
            ),
            "",
        )
    raw_project_id = created.get("project_id") if isinstance(created, dict) else None
    try:
        project_id = str(UUID(raw_project_id))
    except (ValueError, TypeError, AttributeError):
        return (
            json.dumps(
                {
                    "status": "uncertain",
                    "operation": "project.create_in_pool",
                    "created": "unknown",
                    "pool_membership_attempted": False,
                    "project_name": name,
                    "resource_pool": plan["resource_pool"],
                    "message": "GNS3 returned no valid project UUID; inspect project inventory before retrying.",
                },
                indent=2,
                ensure_ascii=False,
            ),
            "",
        )

    if project_id in {project["project_id"] for project in initial["projects"]}:
        return (
            json.dumps(
                {
                    "status": "uncertain",
                    "operation": "project.create_in_pool",
                    "created": "unknown",
                    "project_id": project_id,
                    "project_name": name,
                    "pool_membership_attempted": False,
                    "message": "GNS3 returned an existing project UUID; inspect inventories before any recovery.",
                },
                indent=2,
                ensure_ascii=False,
            ),
            "",
        )

    try:
        after_create = await _read_project_create_pool_context(gns3, resource_pool_id)
        created_project = next(
            (project for project in after_create["projects"] if project["project_id"] == project_id),
            None,
        )
        same_name_projects = [project for project in after_create["projects"] if project["name"] == name]
        baseline_hash = plan["pool_membership_baseline"]["snapshot_sha256"]
        if (
            created_project is None
            or created_project["name"] != name
            or len(same_name_projects) != 1
            or same_name_projects[0]["project_id"] != project_id
            or after_create["pool"] != plan["resource_pool"]
            or after_create["membership_snapshot"]["snapshot_sha256"] != baseline_hash
        ):
            return _project_create_pool_result(
                status="partial_success",
                project_id=project_id,
                project_name=name,
                resource_pool=plan["resource_pool"],
                membership_verified=False,
                readback={"project": created_project, "pre_membership_state_verified": False},
                message="The pool baseline changed; the project was created but membership was not attempted.",
            )
        existing_memberships = [
            row["resource_pool_id"]
            for row in after_create["membership_snapshot"]["members_by_pool"]
            for member in row["members"]
            if member["resource_id"] == project_id
        ]
        if existing_memberships:
            return _project_create_pool_result(
                status="partial_success",
                project_id=project_id,
                project_name=name,
                resource_pool=plan["resource_pool"],
                membership_verified=False,
                readback={"project": created_project, "project_membership_pool_ids": existing_memberships},
                message="The project appeared in a pool unexpectedly; no membership write or open was attempted.",
            )
    except Exception as exc:
        return _project_create_pool_result(
            status="partial_success",
            project_id=project_id,
            project_name=name,
            resource_pool=plan["resource_pool"],
            membership_verified=False,
            readback=None,
            message=(
                f"The project was created, but pre-membership read-back failed ({type(exc).__name__}); "
                "membership was not attempted."
            ),
        )

    membership_error: Exception | None = None
    try:
        await gns3.add_project_to_resource_pool(resource_pool_id, project_id)
    except Exception as exc:
        membership_error = exc
    membership_readback = await _read_project_create_pool_outcome(
        gns3, project_id, resource_pool_id
    )
    membership_verified = bool(
        membership_readback
        and membership_readback["project_present"]
        and membership_readback["pool_present"]
        and membership_readback["pool"] == plan["resource_pool"]
        and membership_readback["project_membership_pool_ids"] == [resource_pool_id]
    )
    if not membership_verified:
        return _project_create_pool_result(
            status="partial_success" if membership_readback else "uncertain",
            project_id=project_id,
            project_name=name,
            resource_pool=plan["resource_pool"],
            membership_verified=False,
            readback=membership_readback,
            message=(
                "Project creation succeeded, but membership is unverified; inspect both inventories."
            ),
            phase_error=_http_error_detail(membership_error) if membership_error else None,
        )

    open_error: Exception | None = None
    opened: bool | str = False
    try:
        open_result: Any = await gns3.open_project(project_id)
        if isinstance(open_result, dict) and open_result.get("status") == "opened":
            opened = True
    except Exception as exc:
        open_error = exc
    if opened is not True:
        try:
            await _require_superadmin(gns3, operation="Opening a project created in a resource pool")
            latest_projects = await _read_project_create_pool_projects(gns3)
            project_state = next(
                (project for project in latest_projects if project["project_id"] == project_id),
                None,
            )
            opened = project_state["status"] if project_state else "unknown"
            if opened == "opened":
                opened = True
        except Exception:
            opened = "unknown"
    return _project_create_pool_result(
        project_id=project_id,
        project_name=name,
        resource_pool=plan["resource_pool"],
        membership_verified=True,
        readback=membership_readback,
        message=(
            "The project is created, present in the selected pool, and open."
            if opened is True
            else "The project is created and present in the selected pool, but opening it was not verified."
        ),
        opened=opened,
        phase_error=_http_error_detail(membership_error) if membership_error else None,
        open_error=_http_error_detail(open_error) if open_error else None,
        status=(
            "success_with_warning"
            if opened is True and (membership_error is not None or open_error is not None)
            else "success" if opened is True else "partial_success"
        ),
    )


async def create_project_impl(
    gns3: "IGns3Client",
    name: str,
    path: str | None = None,
    resource_pool_id: str | None = None,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
    current_project_id: str | None = None,
) -> tuple[str, str]:
    """Preview or confirm creation and opening of a new GNS3 project.

    Args:
        gns3: GNS3 API client
        name: Project name
        path: Optional project directory path

        confirm: Apply only when true and the supplied fingerprint still matches.
        expected_plan_sha256: Exact hash returned by the latest preview.
        current_project_id: Current MCP selection, included in the preview fingerprint.

    Returns:
        Tuple of (JSON preview/result, project_id if the created project is open)
    """
    if not is_safe_project_name(name):
        return (
            create_error_response(
                error="Project name is not a safe filename component",
                error_code=ErrorCode.INVALID_PARAMETER.value,
                suggested_action="Use 1-128 letters, digits, spaces, dots, underscores or hyphens; start and end with a letter or digit",
            ),
            "",
        )

    if resource_pool_id is not None:
        try:
            normalized_pool_id = str(UUID(resource_pool_id))
            if normalized_pool_id != resource_pool_id:
                raise ValueError("resource_pool_id must be a canonical UUID")
        except (ValueError, TypeError, AttributeError) as exc:
            return (
                create_error_response(
                    error="Invalid resource pool ID",
                    error_code=ErrorCode.INVALID_PARAMETER.value,
                    details="resource_pool_id must be a canonical UUID.",
                    suggested_action="Use the canonical resource_pool_id from resource_pool_inventory(action='list')",
                    context={"resource_pool_id": resource_pool_id},
                ),
                "",
            )
        return await _create_project_in_pool_impl(
            gns3,
            name=name,
            path=path,
            resource_pool_id=normalized_pool_id,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
            current_project_id=current_project_id,
        )

    try:
        # Check current state before previewing or applying the plan.
        projects = await gns3.get_projects()
        existing = next(
            (p for p in projects if isinstance(p, dict) and p.get("name") == name), None
        )

        if existing:
            error_response = create_error_response(
                error=f"Project '{name}' already exists",
                error_code=ErrorCode.INVALID_PARAMETER.value,
                details=f"Project with ID {existing.get('project_id')} already has this name",
                suggested_action='Use project(action="open", name=...) to open the existing project, or choose a different name',
                context={"project_name": name, "existing_project_id": existing.get("project_id")},
            )
            return (error_response, "")

        plan, plan_sha256 = _project_create_plan(
            gns3, name, path, current_project_id, projects
        )
        if not confirm:
            return (_project_create_preview(plan, plan_sha256), "")

        if expected_plan_sha256 is None:
            return (
                _project_create_preview(
                    plan,
                    plan_sha256,
                    status="confirmation_required",
                    message="The create-and-open action needs the exact plan hash from its preview.",
                ),
                "",
            )
        if not isinstance(expected_plan_sha256, str) or re.fullmatch(
            r"[a-fA-F0-9]{64}", expected_plan_sha256
        ) is None:
            return (
                create_error_response(
                    error="expected_plan_sha256 must be a 64-character SHA-256 hex value",
                    error_code=ErrorCode.INVALID_PARAMETER.value,
                    context={"project_name": name},
                ),
                "",
            )
        if expected_plan_sha256.casefold() != plan_sha256:
            return (
                _project_create_preview(
                    plan,
                    plan_sha256,
                    status="plan_changed",
                    message="The visible project state or selected project changed since preview; nothing was created.",
                ),
                "",
            )

        # Create project
        try:
            result = await gns3.create_project(name, path)
        except GNS3ProjectCreateResponseError as exc:
            return (
                _project_create_unknown_response(
                    name,
                    failure_category=exc.failure_category,
                    http_status=exc.status_code,
                ),
                "",
            )
        if not isinstance(result, dict):
            return (
                _project_create_unknown_response(
                    name, failure_category="response_schema_mismatch"
                ),
                "",
            )
        if "name" in result and (
            not isinstance(result["name"], str)
            or not result["name"]
            or len(result["name"]) > 128
        ):
            return (
                _project_create_unknown_response(
                    name, failure_category="response_schema_mismatch"
                ),
                "",
            )
        raw_project_id = result.get("project_id")
        try:
            if not isinstance(raw_project_id, str):
                raise ValueError("project_id is not a string")
            new_project_id = str(UUID(raw_project_id))
        except (ValueError, TypeError, AttributeError):
            return (
                _project_create_unknown_response(
                    name, failure_category="resource_identity_invalid"
                ),
                "",
            )

        # Auto-open the project
        try:
            await gns3.open_project(new_project_id)
        except Exception as open_error:
            # The create is already durable. Reconcile the open state, but never hide
            # the created ID or report the whole action as if nothing happened.
            opened = False
            open_state = "unknown"
            try:
                latest_projects = await gns3.get_projects()
                created_state = next(
                    (
                        project
                        for project in latest_projects
                        if isinstance(project, dict)
                        and project.get("project_id") == new_project_id
                    ),
                    None,
                )
                if created_state is not None and created_state.get("status") == "opened":
                    opened = True
                    open_state = "opened"
                elif created_state is not None and created_state.get("status") == "closed":
                    open_state = "closed"
            except Exception:
                pass

            if opened:
                project_info = ProjectInfo(
                    project_id=new_project_id,
                    name=result.get("name", name),
                    status="opened",
                )
                return (
                    json.dumps(
                        {
                            "status": "success_with_warning",
                            "project": project_info.model_dump(),
                            "warning": "The open request returned an error, but a follow-up read confirmed the project is open.",
                        },
                        indent=2,
                        ensure_ascii=False,
                    ),
                    new_project_id,
                )

            return (
                json.dumps(
                    {
                        "status": "partial_success",
                        "created": True,
                        "opened": open_state,
                        "project_id": new_project_id,
                        "project_name": result.get("name", name),
                        "message": "The project was created, but opening it did not complete. Use this project_id to inspect or open it; do not repeat create.",
                        "open_error": _http_error_detail(open_error),
                    },
                    indent=2,
                    ensure_ascii=False,
                ),
                "",
            )

        # Return ProjectInfo
        project_info = ProjectInfo(
            project_id=new_project_id,
            name=result.get("name", name),
            status="opened",
        )

        return (json.dumps(project_info.model_dump(), indent=2), new_project_id)

    except Exception as e:
        error_response = create_error_response(
            error=f"Failed to create project '{name}'",
            error_code=ErrorCode.OPERATION_FAILED.value,
            details=redacted_exception_summary(e, label="GNS3 project creation"),
            suggested_action=(
                "Inspect project(action='list', format='json') before retrying; a timed-out "
                "create request may have reached GNS3 even if MCP received no response"
            ),
            context={
                "project_name": name,
                "exception": redacted_exception_summary(e, label="GNS3 project creation"),
            },
        )
        return (error_response, "")


async def close_project_impl(
    gns3: "IGns3Client", project_id: str | None
) -> tuple[str, str | None]:
    """Close an opened project by its exact UUID.

    Args:
        gns3: GNS3 API client
        project_id: Exact project ID to close; the caller may pass its selected project.

    Returns:
        Tuple of (JSON with success/error message, project_id if closed)
    """
    try:
        if not project_id:
            error_response = project_not_found_error()
            return (error_response, None)
        try:
            project_id = str(UUID(project_id))
        except (ValueError, TypeError, AttributeError):
            return (
                create_error_response(
                    error="project_id must be a valid UUID",
                    error_code=ErrorCode.INVALID_PARAMETER.value,
                    context={"project_id": project_id},
                ),
                None,
            )

        # Get project name before closing
        projects = await gns3.get_projects()
        project = next((p for p in projects if p["project_id"] == project_id), None)
        if not project:
            return (project_not_found_error(project_id), None)
        project_name = project["name"]

        # Close project
        await gns3.close_project(project_id)

        # Return the closed ID so the caller clears its selection only after success.
        result = json.dumps(
            {
                "message": "Project closed successfully",
                "project_id": project_id,
                "project_name": project_name,
            },
            indent=2,
        )
        return (result, project_id)

    except Exception as e:
        error_response = create_error_response(
            error="Failed to close project",
            error_code=ErrorCode.OPERATION_FAILED.value,
            details=redacted_exception_summary(e, label="GNS3 project close"),
            suggested_action="Verify project is still accessible in GNS3",
            context={
                "project_id": project_id,
                "exception": redacted_exception_summary(e, label="GNS3 project close"),
            },
        )
        return (error_response, None)


async def delete_project_impl(
    gns3: "IGns3Client", name: str | None = None, confirm: bool = False, project_id: str | None = None
) -> tuple[str, str | None]:
    """Delete one project by exact name or project UUID (GM-101)

    GNS3 removes the project directory with every node disk, and nothing can bring it back,
    so without confirm=True this is a dry run that only describes the project. Patterns are
    not supported on purpose: one call deletes at most one named project.

    Returns:
        Tuple of (JSON dry run / confirmation / error, project_id if it was deleted else None)
    """
    if name and project_id:
        return (
            create_error_response(
                error="Provide either project_id or name, not both",
                error_code=ErrorCode.INVALID_PARAMETER.value,
                suggested_action="Select one exact project identity and try again",
            ),
            None,
        )
    if not name and not project_id:
        return (
            create_error_response(
                error="A project_id or exact project name is required",
                error_code=ErrorCode.INVALID_PARAMETER.value,
                suggested_action='Call project(action="list", format="json") and select a project_id',
            ),
            None,
        )
    try:
        projects = await gns3.get_projects()
    except Exception as e:
        return _delete_error(name or project_id or "unknown", e, ErrorCode.GNS3_API_ERROR.value), None

    if project_id:
        try:
            normalized_id = str(UUID(project_id))
        except (ValueError, TypeError, AttributeError):
            return (
                create_error_response(
                    error="project_id must be a valid UUID",
                    error_code=ErrorCode.INVALID_PARAMETER.value,
                    context={"project_id": project_id},
                ),
                None,
            )
        matches = [p for p in projects if p.get("project_id") == normalized_id]
    else:
        matches = [p for p in projects if p.get("name") == name]
    if not matches:
        return project_not_found_error(name or project_id), None
    if len(matches) > 1:
        return (
            create_error_response(
                error=f"{len(matches)} projects match the selected project name/ID",
                error_code=ErrorCode.INVALID_PARAMETER.value,
                details="Project IDs: " + ", ".join(str(p.get("project_id")) for p in matches),
                suggested_action="Retry with an exact project_id",
                context={"project_name": name},
            ),
            None,
        )
    project = matches[0]
    project_id = project["project_id"]
    name = project["name"]

    if not confirm:
        preview = {
            "dry_run": True,
            "project_name": name,
            "project_id": project_id,
            "status": project.get("status"),
            "path": project.get("path"),
            "message": (
                f"Project '{name}' would be deleted with all its nodes, disks and files; "
                "nothing deleted. Repeat with confirm=True to delete it."
            ),
        }
        # GNS3 only knows the nodes of an opened project; a closed one would list none
        if project.get("status") == "opened":
            try:
                preview["node_count"] = len(await gns3.get_nodes(project_id))
            except Exception:  # the preview stays useful without the count
                pass
        return json.dumps(preview, indent=2), None

    try:
        await gns3.delete_project(project_id)
    except Exception as e:
        error = _delete_error(
            name, e, ErrorCode.OPERATION_FAILED.value, project_id, project.get("path")
        )
        return error, None

    result = {
        "message": f"Project '{name}' deleted",
        "project_id": project_id,
        "project_name": name,
    }
    return json.dumps(result, indent=2), project_id


def _project_delete_plan_fingerprint(plan: dict) -> str:
    canonical = json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class _ProjectDeleteTargetError(ValueError):
    """The caller did not identify one project unambiguously."""


class _ProjectDeleteNotFoundError(LookupError):
    """The requested project is not visible in the current project inventory."""


def _project_delete_preview(
    plan: dict,
    plan_sha256: str,
    *,
    status: str = "preview",
    message: str | None = None,
) -> str:
    project = plan["project"]
    nodes = plan["nodes"]
    response = {
        "status": status,
        "dry_run": True,
        "target": {
            "server": plan["server"],
            "project_id": project["project_id"],
            "project_name": project.get("name"),
            "path": project.get("path"),
            "project_status": project.get("status"),
            "locked": project.get("locked"),
            "selected_project_before": plan["selected_project_before"],
            "selection_will_be_cleared": plan["selection_will_be_cleared"],
        },
        "impact": {
            "node_count": nodes["count"],
            "node_inventory": nodes["status"],
            "contents": "All project nodes, disks, and files are removed with the project.",
        },
        "effects": [
            "Delete this exact GNS3 project and its stored contents",
            "Clear this MCP process's project selection and related sessions if this is the selected project",
        ],
        "caveats": [
            "Project deletion is irreversible; GNS3 does not provide rollback for nodes, disks, or files removed with it.",
            "Node count is unknown for a closed project because its node inventory is not observable through the current flow.",
            "GNS3 exposes no conditional DELETE tied to this fingerprint; another client can change the project after the final read.",
            "A DELETE error can follow partial filesystem removal; inspect the project and server logs before retrying.",
        ],
        "plan_sha256": plan_sha256,
        "message": message or "No project was deleted.",
        "next_action": (
            "Review the target and impact, then repeat with confirm=True and "
            "expected_plan_sha256 set to this plan_sha256."
        ),
    }
    return json.dumps(response, indent=2, ensure_ascii=False)


async def _build_project_delete_plan(
    gns3: "IGns3Client",
    name: str | None,
    project_id: str | None,
    current_project_id: str | None,
) -> tuple[dict, list[str]]:
    if name and project_id:
        raise _ProjectDeleteTargetError("Provide either project_id or name, not both")
    if not name and not project_id:
        raise _ProjectDeleteTargetError("A project_id or exact project name is required")

    projects = await gns3.get_projects()
    if not isinstance(projects, list) or any(
        not isinstance(item, dict)
        or not isinstance(item.get("project_id"), str)
        or not isinstance(item.get("name"), str)
        for item in projects
    ):
        raise ValueError("GNS3 project inventory is incomplete")
    if project_id:
        try:
            target_id = str(UUID(project_id))
        except (ValueError, TypeError, AttributeError) as exc:
            raise _ProjectDeleteTargetError("project_id must be a valid UUID") from exc
        matches = [
            item for item in projects if str(UUID(item["project_id"])) == target_id
        ]
    else:
        matches = [item for item in projects if item.get("name") == name]
    if not matches:
        raise _ProjectDeleteNotFoundError(
            "The selected project is no longer visible to this GNS3 user"
        )
    if len(matches) != 1:
        raise _ProjectDeleteTargetError(
            "The selected project name/ID is ambiguous; pass an exact project_id"
        )

    project = matches[0]
    target_id = project.get("project_id")
    if not isinstance(target_id, str) or not target_id:
        raise ValueError("GNS3 project record has no valid project_id")
    if not isinstance(project.get("name"), str):
        raise ValueError("GNS3 project record has no valid name")
    project_state = {
        key: project.get(key)
        for key in ("project_id", "name", "path", "status", "locked")
        if key in project
    }
    status = str(project.get("status", "")).casefold()
    blockers: list[str] = []
    if status in {"opened", "open"}:
        try:
            raw_nodes = await gns3.get_nodes(target_id)
            if not isinstance(raw_nodes, list) or any(
                not isinstance(node, dict)
                or not isinstance(node.get("node_id"), str)
                or not isinstance(node.get("name"), str)
                for node in raw_nodes
            ):
                raise ValueError("GNS3 node inventory is incomplete")
            nodes = sorted(
                (
                    {
                        "node_id": node["node_id"],
                        "name": node["name"],
                        "template_id": node.get("template_id"),
                        "compute_id": node.get("compute_id"),
                        "status": node.get("status"),
                    }
                    for node in raw_nodes
                ),
                key=lambda item: (item["node_id"], item["name"]),
            )
            node_state = {
                "status": "observed",
                "count": len(raw_nodes),
                "fingerprint": _project_delete_plan_fingerprint({"nodes": nodes}),
            }
        except Exception as exc:
            blockers.append(
                f"Open project node inventory is incomplete ({type(exc).__name__}); deletion is blocked."
            )
            node_state = {"status": "unavailable", "count": None, "fingerprint": None}
    elif status == "closed":
        node_state = {"status": "unknown_closed_project", "count": None, "fingerprint": None}
    else:
        blockers.append("Project status is unknown; deletion is blocked until it can be verified.")
        node_state = {"status": "unknown_project_status", "count": None, "fingerprint": None}

    server = getattr(gns3, "base_url", None)
    if not isinstance(server, str):
        server = None
    plan = {
        "operation": "project.delete",
        "server": server,
        "project": project_state,
        "selected_project_before": current_project_id,
        "selection_will_be_cleared": current_project_id == target_id,
        "nodes": node_state,
    }
    return plan, blockers


async def delete_project_plan_impl(
    gns3: "IGns3Client",
    name: str | None = None,
    confirm: bool = False,
    project_id: str | None = None,
    current_project_id: str | None = None,
    expected_plan_sha256: str | None = None,
) -> tuple[str, str | None]:
    """Preview, confirm, delete, and reconcile one exact project target."""
    try:
        plan, blockers = await _build_project_delete_plan(
            gns3, name, project_id, current_project_id
        )
    except Exception as exc:
        if isinstance(exc, _ProjectDeleteNotFoundError):
            return project_not_found_error(name or project_id or "unknown"), None
        invalid_target = isinstance(exc, _ProjectDeleteTargetError)
        return (
            create_error_response(
                error="Failed to prepare project deletion plan",
                error_code=(
                    ErrorCode.INVALID_PARAMETER.value
                    if invalid_target
                    else ErrorCode.OPERATION_FAILED.value
                ),
                details=(
                    "The project deletion target is invalid."
                    if invalid_target
                    else f"Required project/node state could not be read ({type(exc).__name__})."
                ),
                suggested_action=(
                    "Select one exact project_id and retry."
                    if invalid_target
                    else "Refresh project inventory, select one exact project_id, and request a new preview."
                ),
            ),
            None,
        )

    plan_sha256 = _project_delete_plan_fingerprint(plan)
    if blockers:
        return (
            _project_delete_preview(
                plan,
                plan_sha256,
                status="blocked",
                message="No project was deleted. " + " ".join(blockers),
            ),
            None,
        )
    if not confirm:
        return _project_delete_preview(plan, plan_sha256), None
    if expected_plan_sha256 is None:
        return (
            _project_delete_preview(
                plan,
                plan_sha256,
                status="confirmation_required",
                message="Project deletion requires the exact fingerprint from the latest preview.",
            ),
            None,
        )
    if not isinstance(expected_plan_sha256, str) or re.fullmatch(
        r"[a-fA-F0-9]{64}", expected_plan_sha256
    ) is None:
        return (
            create_error_response(
                error="expected_plan_sha256 must be a 64-character SHA-256 hex value",
                error_code=ErrorCode.INVALID_PARAMETER.value,
                context={"project_id": plan["project"]["project_id"]},
            ),
            None,
        )
    if expected_plan_sha256.casefold() != plan_sha256:
        return (
            _project_delete_preview(
                plan,
                plan_sha256,
                status="plan_changed",
                message="Project metadata, node inventory, or selection changed; nothing was deleted.",
            ),
            None,
        )

    project = plan["project"]
    target_id = project["project_id"]
    delete_error: Exception | None = None
    try:
        await gns3.delete_project(target_id)
    except Exception as exc:
        delete_error = exc

    try:
        projects_after = await gns3.get_projects()
        if not isinstance(projects_after, list) or any(
            not isinstance(item, dict)
            or not isinstance(item.get("project_id"), str)
            or not isinstance(item.get("name"), str)
            for item in projects_after
        ):
            raise ValueError("GNS3 project inventory is incomplete")
        still_visible = any(
            str(UUID(item["project_id"])) == target_id
            for item in projects_after
        )
    except Exception as exc:
        result = {
            "status": "unknown",
            "project_id": target_id,
            "project_name": project.get("name"),
            "delete_request_error": type(delete_error).__name__ if delete_error else None,
            "verification_error": type(exc).__name__,
            "message": (
                "The delete request may have changed project data, but the follow-up project inventory "
                "could not verify the outcome. Do not retry blindly; inspect GNS3 first."
            ),
            "selection_invalidated": True,
        }
        return json.dumps(result, indent=2, ensure_ascii=False), target_id

    if not still_visible:
        result = {
            "status": "success" if delete_error is None else "success_with_warning",
            "project_id": target_id,
            "project_name": project.get("name"),
            "verification": "project_absent_from_visible_inventory",
            "message": (
                "Project deletion was accepted and the project is absent from the follow-up inventory."
                if delete_error is None
                else "The DELETE response failed, but the project is absent from the follow-up inventory."
            ),
        }
        return json.dumps(result, indent=2, ensure_ascii=False), target_id

    if delete_error is not None:
        try:
            error_result = json.loads(
                _delete_error(
                    str(project.get("name") or target_id),
                    delete_error,
                    ErrorCode.OPERATION_FAILED.value,
                    target_id,
                    project.get("path"),
                )
            )
        except Exception:
            error_result = {"error": "Project delete request failed"}
        error_result.update(
            {
                "status": "failed_or_partial",
                "project_still_visible": True,
                "message": (
                    "The project remains visible; GNS3 may have removed some files before failing. "
                    "Inspect the project and server logs before requesting another delete."
                ),
            }
        )
        return json.dumps(error_result, indent=2, ensure_ascii=False), None

    return (
        json.dumps(
            {
                "status": "unverified",
                "project_id": target_id,
                "project_name": project.get("name"),
                "project_still_visible": True,
                "message": (
                    "GNS3 accepted DELETE but the project remains in the visible inventory. "
                    "Inspect the controller before retrying."
                ),
            },
            indent=2,
            ensure_ascii=False,
        ),
        None,
    )


# GM-104: deleting a project fails with "[Errno 13] Permission denied" on GNS3 3.0.x / 2.2.x when
# - a deleted node's folder was left at mode 0200 (its deletion raced a checksum write;
#   gns3-server PR #2876), or
# - Docker containers left root-owned files in their node folders (issue #2764, PR #2874).
# Both are fixed in GNS3 3.1. The MCP has no file access on the GNS3 server, so it says how:
# give everything back to the project folder's owner, then add the owner's missing permissions.
# `chown -R` does not follow symbolic links (coreutils forces -P), so container links that point
# at absolute paths cannot reach files outside the project.
_PERMISSION_DENIED = ("permission denied", "errno 13")


def _delete_error(
    name: str,
    e: Exception,
    error_code: str,
    project_id: str | None = None,
    project_path: str | None = None,
) -> str:
    details = _http_error_detail(e)
    context: dict[str, str | None] = {"project_name": name, "project_id": project_id}
    suggested = "Check that GNS3 is reachable and see its server log"
    if any(marker in details.lower() for marker in _PERMISSION_DENIED):
        target = f"'{project_path}'" if project_path else "<project directory from details>"
        fix = f"sudo chown -Rh --reference={target} {target} && sudo chmod -R u+rwX {target}"
        context["fix_command"] = fix
        suggested = (
            "GNS3 cannot remove something inside the project folder. GNS3 3.0.x and 2.2.x leave "
            "a deleted node's folder at mode 0200 (gns3-server PR #2876), and Docker nodes leave "
            "root-owned files (PR #2874); both are fixed in GNS3 3.1. On the GNS3 server run "
            f"`{fix}` to give everything back to the project folder's owner, then delete the "
            "project again. GNS3 stops at the first such file: files before it may already be "
            "gone, and the project stays listed until a delete succeeds."
        )
    return create_error_response(
        error=f"Failed to delete project '{name}'",
        error_code=error_code,
        details=details,
        suggested_action=suggested,
        context=context,
    )
