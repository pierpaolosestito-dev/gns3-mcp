"""Application Context Helpers

Utilities for working with global application context and validation.

v0.49.0: Extracted from main.py for better modularity (GM-45)
v0.50.0: Added get_dependencies() for DI container access (GM-46)

IMPORTANT: HYBRID ACCESS PATTERN (Transitional)
================================================

This module supports TWO ways to access services:

1. **Dependency Injection (RECOMMENDED for tools)**:
   ```python
   @mcp.tool()
   async def my_tool(ctx: Context):
       deps = ctx.request_context.lifespan_context.dependencies
       gns3 = deps.get(IGns3Client)
       console = deps.get(IConsoleManager)
   ```

   Advantages:
   - Type-safe interface-based access
   - Easy to mock for unit tests
   - Explicit dependencies
   - Thread-safe
   - Follows SOLID principles

2. **Global State (LEGACY - only for resources)**:
   ```python
   def resource_callback():
       app = get_app()
       gns3 = app.gns3
       console = app.console
   ```

   Why still needed:
   - FastMCP resources don't receive Context parameter
   - Resource callbacks lack access to request context
   - Global state is acceptable for resources until FastMCP adds context support

Migration Strategy:
-------------------
- NEW CODE: Always use DI (pattern #1)
- TOOLS: Migrate to DI when touching existing code
- RESOURCES: Keep global state until FastMCP supports context in resources
- TARGET: Pure DI architecture (eliminate global state entirely)

See docs/DI_USAGE_GUIDE.md for usage patterns and examples.
"""

import json
import logging
from typing import TYPE_CHECKING
from uuid import UUID

from di_container import Dependencies
from models import ErrorResponse
from error_utils import redacted_exception_summary

if TYPE_CHECKING:
    from interfaces import IAppContext

logger = logging.getLogger(__name__)

# Global app context for static resources (set during lifespan)
_app: "IAppContext | None" = None


def get_app() -> "IAppContext":
    """Get global app context (for resources that don't have Context)

    Raises:
        RuntimeError: If application not initialized

    Returns:
        Application context
    """
    if _app is None:
        raise RuntimeError("Application not initialized")
    return _app


def set_app(app: "IAppContext") -> None:
    """Set global app context

    Called during application startup.

    Args:
        app: Application context to set
    """
    global _app
    _app = app


def clear_app() -> None:
    """Clear global app context

    Called during application shutdown.
    """
    global _app
    _app = None


def get_dependencies() -> Dependencies:
    """Get DI container from global app context

    v0.50.0: New helper for accessing DI container (GM-46)

    Raises:
        RuntimeError: If application not initialized

    Returns:
        Dependencies container

    Example:
        ```python
        # In a tool/resource without FastMCP context
        deps = get_dependencies()
        gns3 = deps.get(IGns3Client)
        ```
    """
    app = get_app()
    return app.dependencies


async def validate_current_project(
    app: "IAppContext",
    *,
    max_response_bytes: int | None = None,
    max_records: int | None = None,
) -> str | None:
    """Validate the selected project, selecting automatically only when unambiguous.

    If exactly one project is open in GNS3 and none is selected, connect to it. If several
    projects are open, leave the selection unset and return their IDs for explicit selection.

    Args:
        app: Application context

    Returns:
        Error message (JSON string) if invalid, None if valid
    """
    if max_records is not None and (
        type(max_records) is not int or not 1 <= max_records <= 200_000
    ):
        return json.dumps(
            ErrorResponse(
                error="Project inventory limit is invalid",
                details="The configured project-record limit is outside the supported range.",
                suggested_action="Use a positive project-record limit no greater than 200000.",
            ).model_dump(),
            indent=2,
        )
    try:
        # Get project list directly from API
        if max_response_bytes is None:
            projects = await app.gns3.get_projects()
        else:
            projects = await app.gns3.get_projects(max_response_bytes=max_response_bytes)

        if max_records is not None and (
            not isinstance(projects, list)
            or len(projects) > max_records
            or any(
                not isinstance(project, dict)
                or not isinstance(project.get("project_id"), str)
                or not isinstance(project.get("name"), str)
                or not isinstance(project.get("status"), str)
                for project in projects
            )
        ):
            return json.dumps(
                ErrorResponse(
                    error="Project inventory is incomplete",
                    details="The bounded project list is oversized or contains an incomplete record.",
                    suggested_action="Inspect project inventory and select one exact project before retrying.",
                ).model_dump(),
                indent=2,
            )
        if max_records is not None:
            try:
                if any(
                    str(UUID(project["project_id"])) != project["project_id"]
                    for project in projects
                ):
                    raise ValueError("Project inventory contains a non-canonical project ID")
            except (ValueError, TypeError, AttributeError) as exc:
                raise ValueError("Project inventory contains an invalid project ID") from exc

        # If no project connected, try to auto-connect to opened project
        if not app.current_project_id:
            opened = [p for p in projects if p.get("status") == "opened"]

            if not opened:
                return json.dumps(
                    ErrorResponse(
                        error="No project opened in GNS3",
                        details='No projects are currently opened. Open one in GNS3 or with project(action="open")',
                        suggested_action='Open a project in the GNS3 GUI, or call project(action="list", format="json") then project(action="open", project_id=...)',
                    ).model_dump(),
                    indent=2,
                )

            if len(opened) > 1:
                available = [
                    {"name": item.get("name"), "project_id": item.get("project_id")}
                    for item in opened
                ]
                return json.dumps(
                    ErrorResponse(
                        error="Multiple GNS3 projects are open; no current project is selected",
                        details=json.dumps(available, ensure_ascii=False),
                        suggested_action='Call project(action="open", project_id="<exact UUID>") to select the intended project',
                        context={"opened_projects": available},
                    ).model_dump(),
                    indent=2,
                )

            # Auto-connect only when the destination is unambiguous.
            app.current_project_id = opened[0]["project_id"]
            logger.info(
                f"Auto-connected to opened project: {opened[0]['name']} ({opened[0]['project_id']})"
            )

            return None  # Successfully auto-connected

        # Validate that connected project still exists and is opened
        project = next((p for p in projects if p["project_id"] == app.current_project_id), None)

        if not project:
            missing_id = app.current_project_id
            app.current_project_id = None
            return json.dumps(
                ErrorResponse(
                    error="Project no longer exists",
                    details=f'Project ID {missing_id} not found. Use project(action="list") and project(action="open")',
                    suggested_action='Call project(action="list", format="json") to see current projects, then project(action="open", project_id=...)',
                ).model_dump(),
                indent=2,
            )

        if project["status"] != "opened":
            app.current_project_id = None
            return json.dumps(
                ErrorResponse(
                    error=f"Project is {project['status']}",
                    details=f"Project '{project['name']}' is not open. Use project(action='open') to reopen",
                    suggested_action=f"Call project(action='open', project_id='{project['project_id']}') to reopen this project",
                ).model_dump(),
                indent=2,
            )

        return None

    except Exception as e:
        return json.dumps(
            ErrorResponse(
                error="Failed to validate project",
                details=redacted_exception_summary(e, label="Project validation"),
                suggested_action="Check GNS3 server connection and project state",
            ).model_dump(),
            indent=2,
        )
