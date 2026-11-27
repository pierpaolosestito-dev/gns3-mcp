"""Project management tools for GNS3 MCP Server

Provides tools for listing, opening, creating, closing and deleting GNS3 projects.
"""

import json
from typing import TYPE_CHECKING
from uuid import UUID

from error_utils import create_error_response, project_not_found_error
from models import ErrorCode, ProjectInfo
from tools.node_tools import _http_error_detail

if TYPE_CHECKING:
    from interfaces import IGns3Client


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
                path=p.get("path"),
                filename=p.get("filename"),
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
            details=str(e),
            suggested_action="Check that GNS3 server is running and accessible",
            context={"exception": str(e)},
        )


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

        # Open it
        result = await gns3.open_project(project["project_id"])
        new_project_id = project["project_id"]

        # Return ProjectInfo
        project_info = ProjectInfo(
            project_id=result["project_id"],
            name=result["name"],
            status=result["status"],
            path=result.get("path"),
            filename=result.get("filename"),
        )

        return (json.dumps(project_info.model_dump(), indent=2), new_project_id)

    except Exception as e:
        error_response = create_error_response(
            error=f"Failed to open project '{project_name or project_id}'",
            error_code=ErrorCode.OPERATION_FAILED.value,
            details=str(e),
            suggested_action="Verify project exists in GNS3 and is not corrupted",
            context={"project_name": project_name, "project_id": project_id, "exception": str(e)},
        )
        return (error_response, "")


async def create_project_impl(
    gns3: "IGns3Client", name: str, path: str | None = None
) -> tuple[str, str]:
    """Create a new GNS3 project and auto-open it

    Args:
        gns3: GNS3 API client
        name: Project name
        path: Optional project directory path

    Returns:
        Tuple of (JSON with ProjectInfo for created project, new project_id)
    """
    try:
        # Check if project with same name already exists
        projects = await gns3.get_projects()
        existing = next((p for p in projects if p["name"] == name), None)

        if existing:
            error_response = create_error_response(
                error=f"Project '{name}' already exists",
                error_code=ErrorCode.INVALID_PARAMETER.value,
                details=f"Project with ID {existing['project_id']} already has this name",
                suggested_action='Use project(action="open", name=...) to open the existing project, or choose a different name',
                context={"project_name": name, "existing_project_id": existing["project_id"]},
            )
            return (error_response, "")

        # Create project
        result = await gns3.create_project(name, path)

        # Auto-open the project
        await gns3.open_project(result["project_id"])
        new_project_id = result["project_id"]

        # Return ProjectInfo
        project_info = ProjectInfo(
            project_id=result["project_id"],
            name=result["name"],
            status="opened",
            path=result.get("path"),
            filename=result.get("filename"),
        )

        return (json.dumps(project_info.model_dump(), indent=2), new_project_id)

    except Exception as e:
        error_response = create_error_response(
            error=f"Failed to create project '{name}'",
            error_code=ErrorCode.OPERATION_FAILED.value,
            details=str(e),
            suggested_action="Verify GNS3 server is running and you have write permissions",
            context={"project_name": name, "path": path, "exception": str(e)},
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
            details=str(e),
            suggested_action="Verify project is still accessible in GNS3",
            context={"project_id": project_id, "exception": str(e)},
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
