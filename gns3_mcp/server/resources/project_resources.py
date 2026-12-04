"""
Project-related MCP Resources

Handles resources for projects, nodes, links, templates, and drawings.
"""

import asyncio
import json
from typing import TYPE_CHECKING, Any, Callable, Dict, List
from uuid import UUID

from tabulate import tabulate
from gns3_client import GNS3ProjectReadmeTooLargeError

if TYPE_CHECKING:
    from interfaces import IAppContext


_PROJECT_LIST_MAX_RESPONSE_BYTES = 8 * 1024 * 1024
_PROJECT_LIST_MAX_RECORDS = 5_000
_PROJECT_DETAIL_MAX_RESPONSE_BYTES = 1024 * 1024
_TEMPLATE_DETAIL_MAX_RESPONSE_BYTES = 1024 * 1024
_NODE_LIST_MAX_RECORDS = 20_000
_LINK_LIST_MAX_RECORDS = 20_000
_DRAWING_LIST_MAX_RECORDS = 20_000
_README_RESOURCE_MAX_BYTES = 1024 * 1024
_RESOURCE_REQUEST_TIMEOUT_SECONDS = 20
_RESOURCE_DEADLINE_SECONDS = 45
_RESOURCE_OUTPUT_MAX_BYTES = 4 * 1024 * 1024
_PROJECT_DETAIL_FIELDS = (
    "project_id",
    "name",
    "status",
    "auto_start",
    "auto_close",
    "auto_open",
    "scene_height",
    "scene_width",
    "zoom",
    "show_layers",
    "snap_to_grid",
    "show_grid",
    "grid_size",
    "drawing_grid_size",
    "show_interface_labels",
)
_PROJECT_DETAIL_BOOLEAN_FIELDS = {
    "auto_start",
    "auto_close",
    "auto_open",
    "show_layers",
    "snap_to_grid",
    "show_grid",
    "show_interface_labels",
}
_PROJECT_DETAIL_INTEGER_FIELDS = {
    "scene_height",
    "scene_width",
    "zoom",
    "grid_size",
    "drawing_grid_size",
}


def _redacted_project_details(project: Dict[str, Any]) -> Dict[str, Any]:
    """Return bounded, allowlisted project metadata without server paths/secrets."""
    result: Dict[str, Any] = {}
    for key in _PROJECT_DETAIL_FIELDS:
        value = project.get(key)
        if key == "project_id":
            if isinstance(value, str) and len(value) == 36:
                try:
                    if str(UUID(value)) == value:
                        result[key] = value
                except ValueError:
                    pass
        elif key in {"name", "status"}:
            if isinstance(value, str) and len(value) <= 512:
                result[key] = value
        elif key in _PROJECT_DETAIL_BOOLEAN_FIELDS:
            if type(value) is bool:
                result[key] = value
        elif key in _PROJECT_DETAIL_INTEGER_FIELDS:
            if type(value) is int and -1_000_000 <= value <= 1_000_000:
                result[key] = value

    supplier = project.get("supplier")
    result["supplier_configured"] = isinstance(supplier, dict) and bool(supplier)

    variables = project.get("variables")
    if isinstance(variables, list):
        configured_count = None
        if len(variables) <= 10_000 and all(isinstance(item, dict) for item in variables):
            configured_count = sum(item.get("value") is not None for item in variables)
        result["variables_summary"] = {
            "status": "observed" if configured_count is not None else "incomplete",
            "count": len(variables),
            "configured_value_count": configured_count,
            "values_redacted": True,
        }
    else:
        result["variables_summary"] = {
            "status": "unknown",
            "count": None,
            "configured_value_count": None,
            "values_redacted": True,
        }

    result["redacted_fields"] = ["path", "created_by", "supplier.logo", "variables[].value"]
    return result


def format_table(data: List[Dict[str, Any]], columns: List[str]) -> str:
    """Format list of dicts as simple text table

    Args:
        data: List of dictionaries containing data
        columns: List of column names to include in output

    Returns:
        Formatted table string with "simple" style (no borders)
    """
    if not data:
        return "No items found"

    # Extract specified columns from each dict
    rows = [[item.get(col, "") for col in columns] for item in data]
    return tabulate(rows, headers=columns, tablefmt="simple")


def _canonical_uuid(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        normalized = str(UUID(value))
    except (ValueError, TypeError, AttributeError):
        return None
    return normalized if normalized == value else None


def _safe_identifier(value: Any) -> str | None:
    return value if isinstance(value, str) and len(value) <= 64 else None


async def _bounded_read(deadline: float, loader: Callable[[], Any]) -> Any:
    loop = asyncio.get_running_loop()
    remaining = deadline - loop.time()
    if remaining <= 0:
        raise asyncio.TimeoutError
    return await asyncio.wait_for(
        loader(), timeout=min(_RESOURCE_REQUEST_TIMEOUT_SECONDS, remaining)
    )


def _bounded_json_list(
    records: List[Dict[str, Any]],
    *,
    resource: str,
    max_records: int,
    total_count: int | None = None,
) -> str:
    """Keep complete arrays compatible; use a valid counted envelope when partial."""
    total = len(records) if total_count is None else total_count
    if total < len(records):
        raise ValueError("resource JSON count is inconsistent")
    complete = json.dumps(records, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    if (
        total == len(records)
        and total <= max_records
        and len(complete.encode("utf-8")) <= _RESOURCE_OUTPUT_MAX_BYTES
    ):
        return complete

    candidates = records[:max_records]

    def encode(returned_count: int) -> str:
        omitted_count = total - returned_count
        return json.dumps(
            {
                "status": "partial",
                "resource": resource,
                "count": total,
                "returned_count": returned_count,
                "omitted_count": omitted_count,
                "truncated": omitted_count > 0,
                "record_limit_reached": total > max_records,
                "output_limit_reached": returned_count < len(candidates),
                "records": candidates[:returned_count],
            },
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )

    low, high = 0, len(candidates)
    best: str | None = None
    while low <= high:
        middle = (low + high) // 2
        candidate = encode(middle)
        if len(candidate.encode("utf-8")) <= _RESOURCE_OUTPUT_MAX_BYTES:
            best = candidate
            low = middle + 1
        else:
            high = middle - 1
    return best or json.dumps(
        {"status": "error", "reason": "resource_output_exceeds_limit"},
        separators=(",", ":"),
    )


def _bounded_table(
    rows: List[Dict[str, Any]],
    columns: List[str],
    *,
    resource: str,
    max_records: int,
    total_count: int | None = None,
) -> str:
    """Bound a native text table and state the exact number of omitted rows."""
    total = len(rows) if total_count is None else total_count
    if total < len(rows):
        raise ValueError("resource table count is inconsistent")
    candidates = rows[:max_records]

    def encode(returned_count: int) -> str:
        table = format_table(candidates[:returned_count], columns)
        omitted = total - returned_count
        if omitted:
            table += (
                f"\n\nPartial {resource} inventory: returned {returned_count} of {total}; "
                f"omitted {omitted}; output limit {_RESOURCE_OUTPUT_MAX_BYTES} UTF-8 bytes."
            )
        return table

    low, high = 0, len(candidates)
    best: str | None = None
    while low <= high:
        middle = (low + high) // 2
        candidate = encode(middle)
        if len(candidate.encode("utf-8")) <= _RESOURCE_OUTPUT_MAX_BYTES:
            best = candidate
            low = middle + 1
        else:
            high = middle - 1
    return best or f"Partial {resource} inventory omitted because it exceeds the output limit."


def _bounded_json_object(payload: Dict[str, Any], *, resource: str) -> str:
    encoded = json.dumps(payload, indent=2, ensure_ascii=True, allow_nan=False)
    if len(encoded.encode("utf-8")) <= _RESOURCE_OUTPUT_MAX_BYTES:
        return encoded
    identity = {
        key: payload[key]
        for key in ("project_id", "node_id", "template_id")
        if isinstance(payload.get(key), str) and len(payload[key]) <= 64
    }
    return json.dumps(
        {
            "status": "partial",
            "resource": resource,
            **identity,
            "details_omitted": True,
            "output_byte_limit": _RESOURCE_OUTPUT_MAX_BYTES,
        },
        separators=(",", ":"),
        ensure_ascii=True,
    )

async def list_projects_impl(app: "IAppContext", detailed: bool = False) -> str:
    """
    List all GNS3 projects with their statuses and URIs

    Resource URI: projects://

    Args:
        detailed: If False (default), return table format with uri field.
                  If True, return full project data as JSON from GNS3 API.

    Returns:
        Formatted text table of project summaries (default) or JSON (detailed=True)
    """
    try:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + _RESOURCE_DEADLINE_SECONDS
        projects = await _bounded_read(
            deadline,
            lambda: app.gns3.get_projects(
                max_response_bytes=_PROJECT_LIST_MAX_RESPONSE_BYTES
            ),
        )
        if not isinstance(projects, list):
            raise ValueError("GNS3 project inventory is invalid")
        if any(not isinstance(project, dict) for project in projects):
            raise ValueError("GNS3 project inventory contains an invalid record")

        if detailed:
            return _bounded_json_list(
                [
                    _redacted_project_details(project)
                    for project in projects[:_PROJECT_LIST_MAX_RECORDS]
                ],
                resource="projects",
                max_records=_PROJECT_LIST_MAX_RECORDS,
                total_count=len(projects),
            )
        else:
            # Return formatted table with ProjectSummary data
            from models import ProjectSummary

            summaries = [
                ProjectSummary(
                    status=p["status"], name=p["name"], project_id=p["project_id"]
                ).model_dump()
                for p in projects[:_PROJECT_LIST_MAX_RECORDS]
            ]
            return _bounded_table(
                summaries,
                ["status", "name", "uri"],
                resource="projects",
                max_records=_PROJECT_LIST_MAX_RECORDS,
                total_count=len(projects),
            )
    except Exception as e:
        return json.dumps(
            {"error": "Failed to list projects", "failure_category": type(e).__name__},
            separators=(",", ":"),
        )


async def get_project_impl(app: "IAppContext", project_id: str) -> str:
    """
    Get project details by ID

    Resource URI: projects://{project_id}

    Args:
        project_id: GNS3 project UUID

    Returns:
        JSON object with project details
    """
    try:
        normalized_id = _canonical_uuid(project_id)
        if normalized_id is None:
            raise ValueError("project_id must be a canonical UUID")
        loop = asyncio.get_running_loop()
        project = await _bounded_read(
            loop.time() + _RESOURCE_DEADLINE_SECONDS,
            lambda: app.gns3.get_project(
                normalized_id,
                max_response_bytes=_PROJECT_DETAIL_MAX_RESPONSE_BYTES,
            ),
        )
        if not isinstance(project, dict):
            raise ValueError("GNS3 project detail is invalid")
        if project.get("project_id") != normalized_id:
            return json.dumps(
                {"error": "Project identity mismatch", "project_id": normalized_id},
                separators=(",", ":"),
            )
        return _bounded_json_object(_redacted_project_details(project), resource="project")
    except Exception as e:
        return json.dumps(
            {
                "error": "Failed to get project",
                "project_id": _safe_identifier(project_id),
                "failure_category": type(e).__name__,
            },
            separators=(",", ":"),
        )


async def list_nodes_impl(app: "IAppContext", project_id: str) -> str:
    """
    List all nodes in a project

    Resource URI: projects://{project_id}/nodes/

    Args:
        project_id: GNS3 project UUID

    Returns:
        JSON array of node summaries
    """
    try:
        normalized_project_id = _canonical_uuid(project_id)
        if normalized_project_id is None:
            raise ValueError("project_id must be a canonical UUID")
        loop = asyncio.get_running_loop()
        deadline = loop.time() + _RESOURCE_DEADLINE_SECONDS
        project = await _bounded_read(
            deadline,
            lambda: app.gns3.get_project(
                normalized_project_id,
                max_response_bytes=_PROJECT_DETAIL_MAX_RESPONSE_BYTES,
            ),
        )
        if not isinstance(project, dict) or project.get("project_id") != normalized_project_id:
            return json.dumps(
                {"error": "Project not found or identity mismatch", "project_id": normalized_project_id},
                separators=(",", ":"),
            )
        nodes = await _bounded_read(
            deadline,
            lambda: app.gns3.get_nodes(
                normalized_project_id,
                max_response_bytes=_PROJECT_LIST_MAX_RESPONSE_BYTES,
            ),
        )
        if not isinstance(nodes, list) or any(not isinstance(node, dict) for node in nodes):
            raise ValueError("GNS3 node inventory is invalid")
        node_count = len(nodes)
        nodes = nodes[:_NODE_LIST_MAX_RECORDS]

        # Return formatted table with NodeSummary data
        from models import NodeSummary

        summaries = [
            NodeSummary(
                project_id=normalized_project_id,
                node_id=n["node_id"],
                name=n["name"],
                node_type=n["node_type"],
                status=n["status"],
                console_type=n["console_type"],
                console=n.get("console"),
            ).model_dump()
            for n in nodes
        ]

        return _bounded_table(
            summaries,
            ["name", "node_type", "status", "console_type", "console", "uri"],
            resource="nodes",
            max_records=_NODE_LIST_MAX_RECORDS,
            total_count=node_count,
        )
    except Exception as e:
        return json.dumps(
            {"error": "Failed to list nodes", "failure_category": type(e).__name__},
            separators=(",", ":"),
        )


async def get_node_impl(app: "IAppContext", project_id: str, node_id: str) -> str:
    """
    Get detailed node information

    Resource URI: projects://{project_id}/nodes/{node_id}

    Args:
        project_id: GNS3 project UUID
        node_id: Node UUID

    Returns:
        JSON object with complete node details (NodeInfo)
    """
    try:
        normalized_project_id = _canonical_uuid(project_id)
        normalized_node_id = _canonical_uuid(node_id)
        if normalized_project_id is None or normalized_node_id is None:
            raise ValueError("project_id and node_id must be canonical UUIDs")
        loop = asyncio.get_running_loop()
        node = await _bounded_read(
            loop.time() + _RESOURCE_DEADLINE_SECONDS,
            lambda: app.gns3.get_node(
                normalized_project_id,
                normalized_node_id,
                max_response_bytes=_PROJECT_LIST_MAX_RESPONSE_BYTES,
            ),
        )
        if not isinstance(node, dict):
            raise ValueError("GNS3 node detail is invalid")
        if node.get("node_id") != normalized_node_id:
            return json.dumps(
                {
                    "error": "Node not found or identity mismatch",
                    "project_id": normalized_project_id,
                    "node_id": normalized_node_id,
                },
                separators=(",", ":"),
            )

        # Return full NodeInfo format
        from models import NodeInfo

        props = node.get("properties", {})
        if not isinstance(props, dict):
            raise ValueError("GNS3 node properties are invalid")
        info = NodeInfo(
            node_id=node["node_id"],
            name=node["name"],
            node_type=node["node_type"],
            status=node.get("status"),
            console_type=node["console_type"],
            console=node.get("console"),
            console_host=node.get("console_host"),
            compute_id=node.get("compute_id", "local"),
            x=node.get("x", 0),
            y=node.get("y", 0),
            z=node.get("z", 0),
            locked=node.get("locked", False),
            ports=node.get("ports"),
            label=node.get("label"),
            symbol=node.get("symbol"),
            tags=node.get("tags"),
            ram=props.get("ram"),
            cpus=props.get("cpus"),
            adapters=props.get("adapters"),
            hdd_disk_image=props.get("hdd_disk_image"),
            hda_disk_image=props.get("hda_disk_image"),
            hdb_disk_image=props.get("hdb_disk_image"),
            cdrom_image=props.get("cdrom_image"),
            options=props.get("options"),
        ).model_dump()

        return _bounded_json_object(info, resource="node")
    except Exception as e:
        return json.dumps(
            {
                "error": "Failed to get node",
                "project_id": _safe_identifier(project_id),
                "node_id": _safe_identifier(node_id),
                "failure_category": type(e).__name__,
            },
            separators=(",", ":"),
        )


async def list_links_impl(app: "IAppContext", project_id: str) -> str:
    """
    List all network links in a project

    Resource URI: projects://{project_id}/links/

    Args:
        project_id: GNS3 project UUID

    Returns:
        JSON array of link information with adapter/port details
    """
    try:
        normalized_project_id = _canonical_uuid(project_id)
        if normalized_project_id is None:
            raise ValueError("project_id must be a canonical UUID")
        loop = asyncio.get_running_loop()
        deadline = loop.time() + _RESOURCE_DEADLINE_SECONDS
        project = await _bounded_read(
            deadline,
            lambda: app.gns3.get_project(
                normalized_project_id,
                max_response_bytes=_PROJECT_DETAIL_MAX_RESPONSE_BYTES,
            ),
        )
        if not isinstance(project, dict) or project.get("project_id") != normalized_project_id:
            return json.dumps(
                {"error": "Project not found or identity mismatch", "project_id": normalized_project_id},
                separators=(",", ":"),
            )
        links = await _bounded_read(
            deadline,
            lambda: app.gns3.get_links(
                normalized_project_id,
                max_response_bytes=_PROJECT_LIST_MAX_RESPONSE_BYTES,
            ),
        )
        nodes = await _bounded_read(
            deadline,
            lambda: app.gns3.get_nodes(
                normalized_project_id,
                max_response_bytes=_PROJECT_LIST_MAX_RESPONSE_BYTES,
            ),
        )
        if not isinstance(links, list) or any(not isinstance(link, dict) for link in links):
            raise ValueError("GNS3 link inventory is invalid")
        if not isinstance(nodes, list) or any(not isinstance(node, dict) for node in nodes):
            raise ValueError("GNS3 node inventory is invalid")

        node_lookup: Dict[str, Dict[str, Any]] = {}
        port_lookup: Dict[tuple[str, int, int], str] = {}
        for node in nodes[:_NODE_LIST_MAX_RECORDS]:
            node_id = _canonical_uuid(node.get("node_id"))
            if node_id is None:
                raise ValueError("GNS3 node identity is invalid")
            node_lookup[node_id] = node
            ports = node.get("ports") or []
            if not isinstance(ports, list):
                raise ValueError("GNS3 node ports are invalid")
            for port in ports:
                if not isinstance(port, dict):
                    continue
                adapter_number = port.get("adapter_number")
                port_number = port.get("port_number")
                port_name = port.get("name")
                if (
                    type(adapter_number) is int
                    and type(port_number) is int
                    and isinstance(port_name, str)
                    and len(port_name) <= 512
                ):
                    port_lookup.setdefault((node_id, adapter_number, port_number), port_name)

        # Build link info with port names
        from models import LinkInfo

        link_infos = []

        for link in links[:_LINK_LIST_MAX_RECORDS]:
            nodes_data = link.get("nodes", [])
            if not isinstance(nodes_data, list) or len(nodes_data) < 2:
                continue
            endpoints = []
            for endpoint in nodes_data[:2]:
                if not isinstance(endpoint, dict):
                    endpoints = []
                    break
                node_id = _canonical_uuid(endpoint.get("node_id"))
                node = node_lookup.get(node_id) if node_id is not None else None
                if node is None or not isinstance(node.get("name"), str) or len(node["name"]) > 512:
                    endpoints = []
                    break
                adapter_number = endpoint.get("adapter_number", 0)
                port_number = endpoint.get("port_number", 0)
                if type(adapter_number) is not int or type(port_number) is not int:
                    endpoints = []
                    break
                endpoints.append(
                    {
                        "node_id": node_id,
                        "node_name": node["name"],
                        "adapter_number": adapter_number,
                        "port_number": port_number,
                        "port_name": port_lookup.get((node_id, adapter_number, port_number)),
                    }
                )
            if len(endpoints) != 2:
                continue
            link_id = _canonical_uuid(link.get("link_id"))
            if link_id is None:
                continue
            link_infos.append(
                LinkInfo(
                    link_id=link_id,
                    link_type=link.get("link_type", "ethernet"),
                    node_a=endpoints[0],
                    node_b=endpoints[1],
                    capturing=link.get("capturing", False),
                    capture_file_name=link.get("capture_file_name"),
                    capture_compute_id=link.get("capture_compute_id"),
                    suspend=link.get("suspend", False),
                ).model_dump()
            )

        return _bounded_json_list(
            link_infos,
            resource="links",
            max_records=_LINK_LIST_MAX_RECORDS,
            total_count=len(links),
        )
    except Exception as e:
        return json.dumps(
            {
                "error": "Failed to list links",
                "project_id": _safe_identifier(project_id),
                "failure_category": type(e).__name__,
            },
            separators=(",", ":"),
        )


async def list_templates_impl(app: "IAppContext") -> str:
    """
    List available GNS3 templates

    Resource URI: templates://

    Returns:
        Formatted text table of template information (excludes compute_id, symbol, usage)
    """
    try:
        loop = asyncio.get_running_loop()
        templates = await _bounded_read(
            loop.time() + _RESOURCE_DEADLINE_SECONDS,
            lambda: app.gns3.get_templates(
                max_response_bytes=_PROJECT_LIST_MAX_RESPONSE_BYTES
            ),
        )
        if not isinstance(templates, list) or any(not isinstance(template, dict) for template in templates):
            raise ValueError("GNS3 template inventory is invalid")

        # Build template info using list view (hides compute_id, symbol, usage)
        from models import TemplateInfo

        template_infos = [
            TemplateInfo(
                template_id=t["template_id"],
                name=t["name"],
                category=t.get("category", "guest"),
                node_type=t.get("template_type"),
                builtin=t.get("builtin", False),
                compute_id=t.get("compute_id", "local"),
                symbol=t.get("symbol"),
            ).to_list_view()
            for t in templates[:_PROJECT_LIST_MAX_RECORDS]
        ]

        return _bounded_table(
            template_infos,
            ["name", "category", "node_type", "builtin", "uri"],
            resource="templates",
            max_records=_PROJECT_LIST_MAX_RECORDS,
            total_count=len(templates),
        )
    except Exception as e:
        return json.dumps(
            {"error": "Failed to list templates", "failure_category": type(e).__name__},
            separators=(",", ":"),
        )


async def get_template_impl(app: "IAppContext", template_id: str) -> str:
    """
    Get template details including usage notes

    Resource URI: gns3://templates/{template_id}

    Args:
        template_id: Template UUID

    Returns:
        JSON object with full template details including usage field
        (credentials, setup instructions, persistent storage notes)
    """
    try:
        normalized_template_id = _canonical_uuid(template_id)
        if normalized_template_id is None:
            raise ValueError("template_id must be a canonical UUID")
        loop = asyncio.get_running_loop()
        template = await _bounded_read(
            loop.time() + _RESOURCE_DEADLINE_SECONDS,
            lambda: app.gns3.get_template(
                normalized_template_id,
                max_response_bytes=_TEMPLATE_DETAIL_MAX_RESPONSE_BYTES,
            ),
        )
        if not isinstance(template, dict) or template.get("template_id") != normalized_template_id:
            return json.dumps(
                {"error": "Template not found or identity mismatch", "template_id": normalized_template_id},
                separators=(",", ":"),
            )

        from models import TemplateInfo

        template_info = TemplateInfo(
            template_id=template["template_id"],
            name=template["name"],
            category=template.get("category", "guest"),
            node_type=template.get("template_type"),
            builtin=template.get("builtin", False),
            compute_id=template.get("compute_id", "local"),
            symbol=template.get("symbol"),
            usage=template.get("usage", ""),  # Includes credentials/setup instructions
        )

        return _bounded_json_object(template_info.to_detail_view(), resource="template")
    except Exception as e:
        return json.dumps(
            {
                "error": "Failed to get template",
                "template_id": _safe_identifier(template_id),
                "failure_category": type(e).__name__,
            },
            separators=(",", ":"),
        )


async def get_node_template_usage_impl(app: "IAppContext", project_id: str, node_id: str) -> str:
    """
    Get template usage notes for a specific node

    Resource URI: projects://{project_id}/nodes/{node_id}/template

    Args:
        project_id: GNS3 project UUID
        node_id: Node UUID

    Returns:
        JSON object with template details and usage notes for the node's template
    """
    try:
        normalized_project_id = _canonical_uuid(project_id)
        normalized_node_id = _canonical_uuid(node_id)
        if normalized_project_id is None or normalized_node_id is None:
            raise ValueError("project_id and node_id must be canonical UUIDs")
        loop = asyncio.get_running_loop()
        deadline = loop.time() + _RESOURCE_DEADLINE_SECONDS
        node = await _bounded_read(
            deadline,
            lambda: app.gns3.get_node(
                normalized_project_id,
                normalized_node_id,
                max_response_bytes=_PROJECT_LIST_MAX_RESPONSE_BYTES,
            ),
        )
        if not isinstance(node, dict):
            raise ValueError("GNS3 node detail is invalid")
        if node.get("node_id") != normalized_node_id:
            return json.dumps(
                {
                    "error": "Node not found or identity mismatch",
                    "project_id": normalized_project_id,
                    "node_id": normalized_node_id,
                },
                separators=(",", ":"),
            )

        template_id = node.get("template_id")
        normalized_template_id = _canonical_uuid(template_id)
        if normalized_template_id is None:
            if template_id is None or template_id == "":
                return json.dumps(
                    {"error": "Node has no associated template", "node_id": normalized_node_id},
                    separators=(",", ":"),
                )
            raise ValueError("GNS3 node template identity is invalid")
        if not isinstance(node.get("name"), str) or len(node["name"]) > 512:
            raise ValueError("GNS3 node name is invalid")

        # Get template with usage
        template = await _bounded_read(
            deadline,
            lambda: app.gns3.get_template(
                normalized_template_id,
                max_response_bytes=_TEMPLATE_DETAIL_MAX_RESPONSE_BYTES,
            ),
        )
        if not isinstance(template, dict) or template.get("template_id") != normalized_template_id:
            return json.dumps(
                {"error": "Template not found or identity mismatch", "template_id": normalized_template_id},
                separators=(",", ":"),
            )
        return _bounded_json_object(
            {
                "node_id": normalized_node_id,
                "node_name": node.get("name"),
                "template_id": normalized_template_id,
                "template_name": template["name"],
                "usage": template.get("usage", ""),
                "category": template.get("category"),
                "node_type": template.get("template_type"),
            },
            resource="node_template_usage",
        )
    except Exception as e:
        return json.dumps(
            {
                "error": "Failed to get node template usage",
                "project_id": _safe_identifier(project_id),
                "node_id": _safe_identifier(node_id),
                "failure_category": type(e).__name__,
            },
            separators=(",", ":"),
        )


async def list_drawings_impl(app: "IAppContext", project_id: str) -> str:
    """
    List all drawing objects in a project

    Resource URI: projects://{project_id}/drawings/

    Args:
        project_id: GNS3 project UUID

    Returns:
        JSON array of drawing information
    """
    try:
        normalized_project_id = _canonical_uuid(project_id)
        if normalized_project_id is None:
            raise ValueError("project_id must be a canonical UUID")
        loop = asyncio.get_running_loop()
        deadline = loop.time() + _RESOURCE_DEADLINE_SECONDS
        project = await _bounded_read(
            deadline,
            lambda: app.gns3.get_project(
                normalized_project_id,
                max_response_bytes=_PROJECT_DETAIL_MAX_RESPONSE_BYTES,
            ),
        )
        if not isinstance(project, dict) or project.get("project_id") != normalized_project_id:
            return json.dumps(
                {"error": "Project not found or identity mismatch", "project_id": normalized_project_id},
                separators=(",", ":"),
            )
        drawings = await _bounded_read(
            deadline,
            lambda: app.gns3.get_drawings(
                normalized_project_id,
                max_response_bytes=_PROJECT_LIST_MAX_RESPONSE_BYTES,
            ),
        )
        if not isinstance(drawings, list) or any(not isinstance(drawing, dict) for drawing in drawings):
            raise ValueError("GNS3 drawing inventory is invalid")

        # Build drawing info
        from models import DrawingInfo

        drawing_infos = [
            DrawingInfo(
                drawing_id=d["drawing_id"],
                project_id=normalized_project_id,
                x=d.get("x", 0),
                y=d.get("y", 0),
                z=d.get("z", 0),
                rotation=d.get("rotation", 0),
                svg=d.get("svg", ""),
            ).model_dump()
            for d in drawings[:_DRAWING_LIST_MAX_RECORDS]
        ]

        return _bounded_json_list(
            drawing_infos,
            resource="drawings",
            max_records=_DRAWING_LIST_MAX_RECORDS,
            total_count=len(drawings),
        )
    except Exception as e:
        return json.dumps(
            {
                "error": "Failed to list drawings",
                "project_id": _safe_identifier(project_id),
                "failure_category": type(e).__name__,
            },
            separators=(",", ":"),
        )


async def list_snapshots_impl(app: "IAppContext", project_id: str) -> str:
    """List project snapshots through the bounded and redacted public reader."""
    from tools.snapshot_tools import snapshot_impl

    return await snapshot_impl(app, action="list", project_id=project_id)


async def get_snapshot_impl(app: "IAppContext", project_id: str, snapshot_id: str) -> str:
    """Resolve one exact project snapshot through the project list endpoint."""
    from tools.snapshot_tools import snapshot_impl

    return await snapshot_impl(
        app, action="get", project_id=project_id, snapshot_id=snapshot_id
    )


async def get_project_readme_impl(app: "IAppContext", project_id: str) -> str:
    """Resource handler for projects://{id}/readme

    Returns project README/notes in markdown format
    """
    normalized_project_id = _canonical_uuid(project_id)
    try:
        if normalized_project_id is None:
            raise ValueError("project_id must be a canonical UUID")
        loop = asyncio.get_running_loop()
        deadline = loop.time() + _RESOURCE_DEADLINE_SECONDS
        project = await _bounded_read(
            deadline,
            lambda: app.gns3.get_project(
                normalized_project_id,
                max_response_bytes=_PROJECT_DETAIL_MAX_RESPONSE_BYTES,
            ),
        )
        if not isinstance(project, dict) or project.get("project_id") != normalized_project_id:
            return json.dumps(
                {"error": "Project not found or identity mismatch", "project_id": normalized_project_id},
                separators=(",", ":"),
            )
        exists, content = await _bounded_read(
            deadline,
            lambda: app.gns3.get_project_readme_state(
                normalized_project_id,
                max_bytes=_README_RESOURCE_MAX_BYTES,
            ),
        )
        if not isinstance(exists, bool) or not isinstance(content, str):
            raise ValueError("GNS3 project README response is invalid")
        if not exists:
            project_after = await _bounded_read(
                deadline,
                lambda: app.gns3.get_project(
                    normalized_project_id,
                    max_response_bytes=_PROJECT_DETAIL_MAX_RESPONSE_BYTES,
                ),
            )
            if (
                not isinstance(project_after, dict)
                or project_after.get("project_id") != normalized_project_id
            ):
                return json.dumps(
                    {"error": "Project not found or identity mismatch", "project_id": normalized_project_id},
                    separators=(",", ":"),
                )

        # If empty, provide default template
        if not exists or not content:
            content = "# Project Notes\n\n(No notes yet - use update_project_readme tool to add documentation)"

        payload = {"project_id": normalized_project_id, "content": content, "format": "markdown"}
        encoded = json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False)
        if len(encoded.encode("utf-8")) > _RESOURCE_OUTPUT_MAX_BYTES:
            return json.dumps(
                {
                    "error": "Project README exceeds the resource output limit",
                    "project_id": normalized_project_id,
                    "output_byte_limit": _RESOURCE_OUTPUT_MAX_BYTES,
                    "content_omitted": True,
                },
                separators=(",", ":"),
            )
        return encoded
    except GNS3ProjectReadmeTooLargeError:
        return json.dumps(
            {
                "error": "Project README exceeds the resource source limit",
                "project_id": normalized_project_id,
                "source_byte_limit": _README_RESOURCE_MAX_BYTES,
                "partial_content_returned": False,
            },
            separators=(",", ":"),
        )
    except Exception as e:
        return json.dumps(
            {
                "error": "Failed to get project README",
                "project_id": normalized_project_id or _safe_identifier(project_id),
                "failure_category": type(e).__name__,
            },
            separators=(",", ":"),
        )


async def get_topology_report_impl(app: "IAppContext", project_id: str) -> str:
    """Return the bounded, redacted project report for the legacy resource URI."""
    from tools.lab_report_tools import lab_report_impl

    return await lab_report_impl(app, project_id=project_id)
