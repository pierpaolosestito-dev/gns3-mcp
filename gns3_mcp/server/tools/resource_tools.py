"""Resource query tools - Claude Desktop compatibility layer.

Provides tool-based access to all MCP resources for Claude Desktop,
which cannot automatically access resources like Claude Code can.

Resources remain the primary data access method for Claude Code.
These tools are thin wrappers that delegate to resource implementations.
"""

import html
import json
import logging
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Literal

# Add server directory to path to avoid package-level circular imports
# This allows importing error_utils and models without triggering __init__.py
server_dir = Path(__file__).parent.parent.resolve()
if str(server_dir) not in sys.path:
    sys.path.insert(0, str(server_dir))

from error_utils import create_error_response  # noqa: E402
from models import ErrorCode  # noqa: E402

# Interfaces imported only for type checking to avoid circular imports at runtime
if TYPE_CHECKING:
    from interfaces import IResourceManager

    from gns3_mcp.server.main import AppContext

logger = logging.getLogger(__name__)


async def query_resource(
    resource_manager: "IResourceManager",
    uri: str,
    format: Literal["table", "json"] = "table",
) -> str:
    """Universal resource query tool - access any GNS3 MCP resource.

    Provides read-only access to all 34 GNS3 MCP resources through URI interface.
    Resources include projects, nodes, links, sessions, templates, and diagrams.

    For Claude Code users: Resources (gns3://{uri}) are preferred over this tool.
    For Claude Desktop users: Use this tool to access resource data.

    Args:
        uri: Resource URI to query. Supported patterns:

            Projects:
              projects://                           List all projects
              projects://{id}                       Allowlisted project details (paths and variable values redacted)
              projects://{project_id}/stats         Native counts for one open project; unavailable when closed
              projects://{project_id}/manifest      Bounded, redacted dependency inventory and source coverage
              projects://{id}/readme                Project documentation
              projects://{id}/topology_report       Unified topology overview
              projects://{id}/snapshots/            Snapshot list for one project
              projects://{id}/snapshots/{snapshot_id} Exact snapshot metadata from the project list
              projects://{id}/sessions/console/     Console sessions in project
              projects://{id}/sessions/ssh/         SSH sessions in project

            Images:
              images://                             Bounded controller image catalog; no compute-level proof

            Appliances:
              appliances://                         Bounded local catalog; never updates registry
              appliances://{appliance_id}            Exact bounded definition; download URLs removed

            Computes:
              computes://                          Bounded controller-known compute summaries
              computes://{compute_id}               Exact compute details and safe capabilities

            Nodes & Links:
              nodes://{project_id}/                 List nodes
              nodes://{project_id}/{node_id}        Node details
              nodes://{project_id}/{node_id}/template Node template info
              links://{project_id}/                 List links
              drawings://{project_id}/              List drawings

            Sessions:
              sessions://console/                   All console sessions
              sessions://console/?project_id={id}   Console sessions (filtered)
              sessions://console/{node_name}        Console session details
              sessions://ssh/                       All SSH sessions
              sessions://ssh/?project_id={id}       SSH sessions (filtered)
              sessions://ssh/{node_name}            SSH session details
              sessions://ssh/{node_name}/history    SSH command history
              sessions://ssh/{node_name}/buffer     SSH output buffer

            Templates & Diagrams:
              templates://                          List all templates
              templates://{template_id}             Template details
              diagrams://{project_id}/topology      Topology diagram (SVG/PNG)

            Proxies:
              proxies:///status                     Main proxy status (3 slashes!)
              proxies://                            Proxy registry
              proxies://sessions                    All proxy sessions
              proxies://project/{project_id}        Project-specific proxies
              proxies://{proxy_id}                  Specific proxy details

        format: Compatibility parameter retained for existing clients; the selected resource's native
            output is returned unchanged.

    Returns:
        Resource data in its native format, or an error message

    Examples:
        # List all projects
        query_resource("projects://")

        # Get nodes in project (replace {project_id} with actual ID)
        query_resource("nodes://abc-123-def-456/")

        # Get SSH session for node
        query_resource("sessions://ssh/Router1")

        # Request the legacy JSON format option (the resource's native output is returned)
        query_resource("templates://", format="json")

        # Get topology report (v0.40.0 unified view)
        query_resource("projects://abc-123/topology_report")

    Note: For write operations, use specific tools like open_project(),
    configure_ssh_session(), set_node_properties(), etc. This tool is read-only.
    """
    try:
        # Delegate to resource manager
        result = await resource_manager.get_resource(uri)

        # Resource implementations already return formatted output
        # If format is JSON and result is table, this needs conversion
        # However, most resources support both formats internally
        # For now, return as-is and enhance later if needed
        return result

    except Exception as e:
        logger.error(f"Resource query failed for URI '{uri}': {e}")
        return create_error_response(
            error="Resource query failed",
            error_code=ErrorCode.INVALID_PARAMETER,
            details=str(e),
            suggested_action="Check URI syntax matches supported patterns. "
            "Verify project_id exists for project-scoped resources. "
            "Use 'projects://' to list available projects first.",
        )


async def list_projects(
    app: "AppContext",
    format: Literal["table", "json"] = "table",
) -> str:
    """List all GNS3 projects (convenience wrapper).

    Convenience tool that wraps query_resource("projects://").
    Provides quick access to most commonly used resource.

    For Claude Code users: Resource gns3://projects:// is preferred.
    For Claude Desktop users: Use this tool for convenience.

    Args:
        format: Output format:
            - "table" (default): Human-readable text table with columns:
              status, name, uri (simple style, no borders)
            - "json": Structured JSON array of project objects

    Returns:
        List of projects in requested format

    Examples:
        # List projects as table
        list_projects()

        # List projects as JSON
        list_projects(format="json")

    See also:
        - query_resource("projects://") - equivalent universal tool
        - open_project(name) - open a specific project
        - create_project(name) - create new project
    """
    return await query_resource(app.resource_manager, "projects://", format)


async def list_nodes(
    app: "AppContext",
    project_id: str,
    format: Literal["table", "json"] = "table",
) -> str:
    """List nodes in a GNS3 project (convenience wrapper).

    Convenience tool that wraps query_resource(f"nodes://{project_id}/").
    Provides quick access to second most commonly used resource.

    For Claude Code users: Resource gns3://nodes://{project_id}/ is preferred.
    For Claude Desktop users: Use this tool for convenience.

    Args:
        project_id: GNS3 project ID (UUID format)
        format: Output format:
            - "table" (default): Human-readable text table with columns:
              name, status, node_type, console_type (simple style, no borders)
            - "json": Structured JSON array of node objects

    Returns:
        List of nodes in requested format

    Examples:
        # List nodes as table (replace with actual project ID)
        list_nodes("abc-123-def-456")

        # List nodes as JSON
        list_nodes("abc-123-def-456", format="json")

    See also:
        - query_resource(f"nodes://{project_id}/") - equivalent universal tool
        - list_projects() - get project IDs
        - set_node_properties() - configure nodes
        - create_node() - add new nodes
    """
    return await query_resource(app.resource_manager, f"nodes://{project_id}/", format)


async def get_topology(
    app: "AppContext",
    project_id: str,
    format: Literal["table", "json"] = "table",
) -> str:
    """Return the bounded project report as JSON or a compact human-readable table."""
    result = await query_resource(
        app.resource_manager, f"projects://{project_id}/topology_report", "json"
    )
    if format == "json":
        return result
    try:
        report = json.loads(result)
    except (TypeError, ValueError):
        return result
    if not isinstance(report, dict) or report.get("report_type") != "gns3_lab_operational_report":
        return result

    def cell(value: object, maximum: int = 128) -> str:
        if not isinstance(value, (str, int)):
            return "unknown"
        text = html.escape(str(value)[:maximum], quote=False)
        return text.replace("|", "\\|").replace("\r", " ").replace("\n", " ")

    project = report.get("project")
    project = project if isinstance(project, dict) else {}
    summary = report.get("summary")
    summary = summary if isinstance(summary, dict) else {}
    topology = report.get("topology")
    topology = topology if isinstance(topology, dict) else {}
    nodes = topology.get("nodes") if isinstance(topology.get("nodes"), list) else []
    links = topology.get("links") if isinstance(topology.get("links"), list) else []
    snapshots = topology.get("snapshots") if isinstance(topology.get("snapshots"), list) else []
    lines = [
        f"# Lab report: {cell(project.get('name', project.get('project_id')))}",
        f"Status: {cell(report.get('status'))} | Generated: {cell(report.get('generated_at'))}",
        f"Nodes: {cell(summary.get('nodes_reported', 0))} | Links: {cell(summary.get('links_reported', 0))} | Snapshots: {cell(summary.get('snapshots_reported', 0))}",
        "",
        "## Nodes",
        "| Name | Type | State | Node ID |",
        "| --- | --- | --- | --- |",
    ]
    for node in nodes[:100]:
        if isinstance(node, dict):
            lines.append(
                f"| {cell(node.get('name'))} | {cell(node.get('node_type'))} | {cell(node.get('status'))} | {cell(node.get('node_id'))} |"
            )
    if len(nodes) > 100:
        lines.append(f"| … | … | … | {len(nodes) - 100} node rows omitted by table view |")
    lines.extend(["", "## Links", "| Link ID | Endpoints |", "| --- | --- |"])
    for link in links[:200]:
        if not isinstance(link, dict):
            continue
        endpoints = link.get("endpoints")
        endpoint_text = " ↔ ".join(
            f"{cell(item.get('node_id'))}:a{cell(item.get('adapter_number'))}/p{cell(item.get('port_number'))}"
            for item in endpoints[:2]
            if isinstance(item, dict)
        ) if isinstance(endpoints, list) else "unknown"
        lines.append(f"| {cell(link.get('link_id'))} | {endpoint_text or 'unknown'} |")
    if len(links) > 200:
        lines.append(f"| … | {len(links) - 200} link rows omitted by table view |")
    lines.extend(["", "## Snapshots"])
    lines.extend(
        f"- {cell(item.get('snapshot_id'))} (created_at_unix={cell(item.get('created_at_unix'))})"
        for item in snapshots[:100]
        if isinstance(item, dict)
    )
    if not snapshots:
        lines.append("- No snapshot records were included.")
    return "\n".join(lines)
