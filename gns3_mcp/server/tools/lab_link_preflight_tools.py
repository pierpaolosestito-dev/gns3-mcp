"""Read-only batch preflight for links between existing GNS3 nodes."""

import asyncio
import json
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Literal
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictInt,
    StrictStr,
    ValidationError,
    model_validator,
)

from error_utils import create_error_response, redacted_exception_summary
from link_validator import LinkValidator
from models import ErrorCode
from tools.lab_inventory_tools import _bounded_object_list, _collect

if TYPE_CHECKING:
    from interfaces import IAppContext


_LAB_LINK_PREFLIGHT_RESPONSE_BYTES = 4 * 1024 * 1024
_LAB_LINK_PREFLIGHT_INPUT_BYTES = 64 * 1024
_LAB_LINK_PREFLIGHT_OUTPUT_BYTES = 4 * 1024 * 1024
_LAB_LINK_PREFLIGHT_PROJECT_RECORDS = 20_000
_LAB_LINK_PREFLIGHT_NODE_RECORDS = 2_000
_LAB_LINK_PREFLIGHT_LINK_RECORDS = 10_000
_LAB_LINK_PREFLIGHT_DEADLINE_SECONDS = 60.0
_LAB_LINK_PREFLIGHT_LIMITATIONS = (
    "No project, node, or link is created or modified.",
    "The project list, node list, and link list are separate API reads, not an atomic snapshot.",
    "A free-port observation can become stale immediately after this read; it is not a reservation.",
    "A missing node port list is unknown, not proof that the requested port is absent or free.",
    "Automatic port selection is not preflighted; supply an exact port name or adapter/port pair.",
)


class LabLinkEndpointCandidate(BaseModel):
    """One exact node target and one explicit port selector."""

    node_id: UUID
    adapter_number: StrictInt | None = Field(default=None, ge=0)
    port_number: StrictInt | None = Field(default=None, ge=0)
    port_name: str | None = Field(default=None, min_length=1, max_length=128)
    expected_link_type: StrictStr | None = Field(default=None, min_length=1, max_length=32)

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    @model_validator(mode="after")
    def validate_port_selector(self) -> "LabLinkEndpointCandidate":
        numeric_selector = self.adapter_number is not None or self.port_number is not None
        if numeric_selector and (self.adapter_number is None or self.port_number is None):
            raise ValueError("adapter_number and port_number must be supplied together")
        if numeric_selector == (self.port_name is not None):
            raise ValueError("supply either port_name or both numeric port fields")
        if self.expected_link_type is not None and not _is_printable(self.expected_link_type):
            raise ValueError("expected_link_type must contain printable characters only")
        return self


class LabLinkCandidate(BaseModel):
    """One proposed connection between two existing node endpoints."""

    endpoint_a: LabLinkEndpointCandidate
    endpoint_b: LabLinkEndpointCandidate

    model_config = ConfigDict(extra="forbid")


def _error(message: str, details: str, code: ErrorCode = ErrorCode.GNS3_API_ERROR) -> str:
    return create_error_response(
        error=message,
        error_code=code.value,
        details=details,
        suggested_action=(
            "Use lab_inventory to choose an exact project and node IDs, inspect the ports on those nodes, "
            "then retry this read-only link preflight."
        ),
    )


def _is_printable(value: str) -> bool:
    return not any(ord(character) < 32 or ord(character) == 127 for character in value)


def _uuid(value: Any, label: str) -> str:
    if isinstance(value, UUID):
        return str(value)
    if not isinstance(value, str):
        raise ValueError(f"GNS3 {label} record has no valid UUID")
    try:
        return str(UUID(value))
    except ValueError as exc:
        raise ValueError(f"GNS3 {label} record has no valid UUID") from exc


def _safe_text(value: Any, *, max_length: int = 512) -> str | None:
    return (
        value
        if isinstance(value, str) and len(value) <= max_length and _is_printable(value)
        else None
    )


def _convert_projects(raw: Any) -> list[dict[str, Any]]:
    projects: list[dict[str, Any]] = []
    for item in _bounded_object_list(
        raw, "project inventory", _LAB_LINK_PREFLIGHT_PROJECT_RECORDS
    ):
        project_id = _uuid(item.get("project_id"), "project")
        name = _safe_text(item.get("name"))
        status = _safe_text(item.get("status"), max_length=128)
        projects.append({"project_id": project_id, "name": name, "status": status})
    return projects


def _nonnegative_int(value: Any) -> bool:
    return type(value) is int and value >= 0


def _convert_nodes(raw: Any) -> list[dict[str, Any]]:
    nodes: list[dict[str, Any]] = []
    for item in _bounded_object_list(raw, "node inventory", _LAB_LINK_PREFLIGHT_NODE_RECORDS):
        node_id = _uuid(item.get("node_id"), "node")
        name = _safe_text(item.get("name"))
        if not name:
            raise ValueError("GNS3 node record has no safe name")

        raw_ports = item.get("ports")
        ports: list[dict[str, Any]] = []
        # An explicitly empty array is a complete inventory with no ports;
        # an absent or malformed field is incomplete evidence.
        ports_complete = isinstance(raw_ports, list)
        if isinstance(raw_ports, list):
            for port in raw_ports:
                if not isinstance(port, dict):
                    ports_complete = False
                    continue
                adapter_number = port.get("adapter_number", 0)
                port_number = port.get("port_number")
                port_name = _safe_text(port.get("name"), max_length=128)
                link_type = _safe_text(port.get("link_type"), max_length=32)
                if (
                    not _nonnegative_int(adapter_number)
                    or not _nonnegative_int(port_number)
                    or not port_name
                ):
                    ports_complete = False
                    continue
                safe_port = {
                    "adapter_number": adapter_number,
                    "port_number": port_number,
                    "name": port_name,
                }
                if link_type:
                    safe_port["link_type"] = link_type
                ports.append(safe_port)

        port_keys = [(port["adapter_number"], port["port_number"]) for port in ports]
        port_names = [port["name"] for port in ports]
        if len(port_keys) != len(set(port_keys)) or len(port_names) != len(set(port_names)):
            ports_complete = False

        nodes.append(
            {
                "node_id": node_id,
                "name": name,
                "ports": ports,
                "ports_complete": ports_complete,
            }
        )
    return nodes


def _convert_links(raw: Any) -> list[dict[str, Any]]:
    links: list[dict[str, Any]] = []
    for item in _bounded_object_list(raw, "link inventory", _LAB_LINK_PREFLIGHT_LINK_RECORDS):
        raw_nodes = item.get("nodes")
        endpoints: list[dict[str, Any]] = []
        if isinstance(raw_nodes, list):
            for endpoint in raw_nodes:
                if not isinstance(endpoint, dict):
                    endpoints.append(
                        {"node_id": None, "adapter_number": None, "port_number": None}
                    )
                    continue
                try:
                    node_id = _uuid(endpoint.get("node_id"), "link endpoint node")
                except ValueError:
                    node_id = None
                adapter_number = endpoint.get("adapter_number")
                port_number = endpoint.get("port_number")
                endpoints.append(
                    {
                        "node_id": node_id,
                        "adapter_number": adapter_number
                        if _nonnegative_int(adapter_number)
                        else None,
                        "port_number": port_number if _nonnegative_int(port_number) else None,
                    }
                )
        link_id = _safe_text(item.get("link_id"), max_length=128)
        links.append(
            {
                "link_id": link_id,
                "nodes": endpoints,
                "endpoints_complete": isinstance(raw_nodes, list)
                and len(raw_nodes) == 2
                and len(endpoints) == 2
                and all(
                    endpoint["node_id"] is not None
                    and endpoint["adapter_number"] is not None
                    and endpoint["port_number"] is not None
                    for endpoint in endpoints
                ),
            }
        )
    return links


def _source_summary(source: dict[str, Any]) -> dict[str, Any]:
    fields = (
        "status",
        "evidence",
        "observed_at",
        "api",
        "scope",
        "count",
        "error_type",
        "message",
    )
    return {key: source[key] for key in fields if key in source}


def _bounded_link_preflight_json(payload: dict[str, Any]) -> str | None:
    encoder = json.JSONEncoder(ensure_ascii=False, allow_nan=False, indent=2)
    chunks: list[str] = []
    byte_count = 0
    try:
        for chunk in encoder.iterencode(payload):
            byte_count += len(chunk.encode("utf-8"))
            if byte_count > _LAB_LINK_PREFLIGHT_OUTPUT_BYTES:
                return None
            chunks.append(chunk)
    except (TypeError, ValueError, OverflowError, UnicodeError, RecursionError):
        return None
    return "".join(chunks)


def _link_preflight_output_limit_payload(response: dict[str, Any]) -> dict[str, Any]:
    links = []
    for candidate in response["links"]:
        endpoints = {}
        for side in ("a", "b"):
            endpoint = candidate[f"endpoint_{side}"]
            endpoints[f"endpoint_{side}"] = {
                "requested": endpoint["requested"],
                "node_id": endpoint["node_id"],
                "node_name": endpoint["node_name"],
                "resolved_adapter_number": endpoint["resolved_adapter_number"],
                "resolved_port_number": endpoint["resolved_port_number"],
                "resolved_port_name": endpoint["resolved_port_name"],
                "checks": [
                    {
                        "check": check["check"],
                        "status": check["status"],
                        "evidence": check["evidence"],
                    }
                    for check in endpoint["checks"]
                ],
            }
        links.append(
            {
                "index": candidate["index"],
                "project_id": candidate["project_id"],
                **endpoints,
                "checks": [
                    {
                        "check": check["check"],
                        "status": check["status"],
                        "evidence": check["evidence"],
                    }
                    for check in candidate["checks"]
                ],
                "status": candidate["status"],
                "check_details_omitted": True,
            }
        )
    return {
        "status": "partial",
        "read_only": True,
        "collected_at": response["collected_at"],
        "output_truncated": True,
        "output_byte_limit": _LAB_LINK_PREFLIGHT_OUTPUT_BYTES,
        "project": {
            "project_id": response["project"]["project_id"],
            "name": None,
            "status": response["project"].get("status"),
        },
        "links": links,
        "sources": response["sources"],
        "interpretation_limits": response["interpretation_limits"],
    }


def _check(
    name: str,
    status: Literal["pass", "blocked", "unknown", "not_applicable"],
    evidence: Literal["observed", "estimated", "unknown"],
    message: str,
    **details: Any,
) -> dict[str, Any]:
    return {"check": name, "status": status, "evidence": evidence, "message": message, **details}


def _status(checks: list[dict[str, Any]]) -> str:
    if any(check["status"] == "blocked" for check in checks):
        return "blocked"
    if any(check["status"] == "unknown" for check in checks):
        return "unknown"
    return "preconditions_observed"


def _build_occupancy(
    links: list[dict[str, Any]], known_node_ids: set[str]
) -> tuple[dict[tuple[str, int, int], list[str | None]], set[str], bool]:
    occupied: dict[tuple[str, int, int], list[str | None]] = {}
    uncertain_nodes: set[str] = set()
    global_uncertainty = False
    for link in links:
        endpoints = link["nodes"]
        if len(endpoints) != 2:
            global_uncertainty = True
        for endpoint in endpoints:
            node_id = endpoint["node_id"]
            adapter_number = endpoint["adapter_number"]
            port_number = endpoint["port_number"]
            if node_id is None:
                global_uncertainty = True
                continue
            if node_id not in known_node_ids:
                continue
            if adapter_number is None or port_number is None:
                uncertain_nodes.add(node_id)
                continue
            occupied.setdefault((node_id, adapter_number, port_number), []).append(link["link_id"])
        if not link["endpoints_complete"]:
            for endpoint in endpoints:
                if endpoint["node_id"] in known_node_ids:
                    uncertain_nodes.add(endpoint["node_id"])
                elif endpoint["node_id"] is None:
                    global_uncertainty = True
    return occupied, uncertain_nodes, global_uncertainty


def _candidate_input(value: Any) -> LabLinkCandidate:
    item = value if isinstance(value, LabLinkCandidate) else LabLinkCandidate.model_validate(value)
    for endpoint in (item.endpoint_a, item.endpoint_b):
        if endpoint.port_name is not None and not _is_printable(endpoint.port_name):
            raise ValueError("port_name must not contain control characters")
    return item


def _safe_validation_errors(exc: ValidationError) -> tuple[list[dict[str, Any]], int]:
    issues = exc.errors(include_input=False)
    safe_errors = []
    for issue in issues[:16]:
        location = issue.get("loc", ())
        safe_location = [
            part[:128] if isinstance(part, str) else part
            for part in location[:8]
            if isinstance(part, (str, int))
        ]
        safe_errors.append(
            {
                "loc": safe_location,
                "msg": issue.get("msg", "Invalid link candidate field")[:256],
                "type": issue.get("type", "value_error")[:128],
            }
        )
    return safe_errors, max(0, len(issues) - len(safe_errors))


async def lab_link_preflight_impl(
    app: "IAppContext",
    project_id: str | UUID,
    links: list[LabLinkCandidate] | list[dict[str, Any]],
) -> str:
    """Check existing project ports and conflicts in proposed links without mutations."""
    if not isinstance(links, list) or not 1 <= len(links) <= 64:
        return _error(
            "Invalid proposed links",
            "links must contain between 1 and 64 link objects.",
            ErrorCode.INVALID_PARAMETER,
        )
    if not isinstance(project_id, (str, UUID)) or len(str(project_id)) > 64:
        return _error(
            "Invalid project ID",
            "project_id must be a bounded GNS3 project UUID.",
            ErrorCode.INVALID_PARAMETER,
        )
    try:
        target_project_id = str(UUID(str(project_id)))
    except (TypeError, ValueError):
        return _error(
            "Invalid project ID",
            "project_id must be a GNS3 project UUID.",
            ErrorCode.INVALID_PARAMETER,
        )

    parsed: list[LabLinkCandidate] = []
    input_errors: list[dict[str, Any]] = []
    for index, value in enumerate(links):
        try:
            parsed.append(_candidate_input(value))
        except (ValidationError, ValueError, TypeError) as exc:
            if isinstance(exc, ValidationError):
                safe_errors, omitted_error_count = _safe_validation_errors(exc)
            else:
                safe_errors = [
                    {"message": redacted_exception_summary(exc, label="Link candidate validation")}
                ]
                omitted_error_count = 0
            input_errors.append(
                {
                    "index": index,
                    "errors": safe_errors,
                    "omitted_error_count": omitted_error_count,
                }
            )
    if input_errors:
        return _error(
            "Invalid proposed link endpoint fields",
            json.dumps(input_errors, ensure_ascii=False),
            ErrorCode.INVALID_PARAMETER,
        )

    try:
        input_payload = {
            "project_id": target_project_id,
            "links": [item.model_dump(mode="json", exclude_unset=True) for item in parsed],
        }
        input_size = len(
            json.dumps(
                input_payload,
                ensure_ascii=False,
                allow_nan=False,
                separators=(",", ":"),
            ).encode("utf-8")
        )
    except (TypeError, ValueError, OverflowError, RecursionError, UnicodeError):
        return _error(
            "Invalid proposed links",
            "The combined link request must be finite and JSON-compatible.",
            ErrorCode.INVALID_PARAMETER,
        )
    if input_size > _LAB_LINK_PREFLIGHT_INPUT_BYTES:
        return _error(
            "Link candidate input exceeds its limit",
            "Combined project and link candidate JSON exceeds 64 KiB.",
            ErrorCode.INVALID_PARAMETER,
        )

    gns3 = app.gns3
    deadline_at = asyncio.get_running_loop().time() + _LAB_LINK_PREFLIGHT_DEADLINE_SECONDS
    project_source = await _collect(
        api="GET /v3/projects",
        scope="visible_controller_projects",
        loader=lambda: gns3.get_projects(
            max_response_bytes=_LAB_LINK_PREFLIGHT_RESPONSE_BYTES
        ),
        convert=_convert_projects,
        deadline_at=deadline_at,
    )
    project_matches = (
        [
            project
            for project in project_source["data"]
            if project["project_id"] == target_project_id
        ]
        if project_source["status"] == "observed"
        else []
    )
    project_resolved = len(project_matches) == 1
    project_target = project_matches[0] if project_resolved else None

    if project_resolved:
        nodes_source, links_source = await asyncio.gather(
            _collect(
                api=f"GET /v3/projects/{target_project_id}/nodes",
                scope=f"project:{target_project_id}",
                loader=lambda: gns3.get_nodes(
                    target_project_id,
                    max_response_bytes=_LAB_LINK_PREFLIGHT_RESPONSE_BYTES,
                ),
                convert=_convert_nodes,
                deadline_at=deadline_at,
            ),
            _collect(
                api=f"GET /v3/projects/{target_project_id}/links",
                scope=f"project:{target_project_id}",
                loader=lambda: gns3.get_links(
                    target_project_id,
                    max_response_bytes=_LAB_LINK_PREFLIGHT_RESPONSE_BYTES,
                ),
                convert=_convert_links,
                deadline_at=deadline_at,
            ),
        )
    else:
        nodes_source = {
            "status": "not_requested",
            "evidence": "unknown",
            "message": "The exact project is not uniquely visible in the controller project list.",
        }
        links_source = dict(nodes_source)

    nodes = nodes_source.get("data", []) if nodes_source["status"] == "observed" else []
    existing_links = links_source.get("data", []) if links_source["status"] == "observed" else []
    node_matches: dict[str, list[dict[str, Any]]] = {}
    for node in nodes:
        node_matches.setdefault(node["node_id"], []).append(node)
    name_counts: dict[str, int] = {}
    for node in nodes:
        name_counts[node["name"]] = name_counts.get(node["name"], 0) + 1

    validator = LinkValidator(nodes, []) if nodes_source["status"] == "observed" else None
    occupied, uncertain_nodes, global_occupancy_uncertainty = _build_occupancy(
        existing_links,
        set(node_matches),
    )
    candidate_results: list[dict[str, Any]] = []
    reservations: dict[tuple[str, int, int], list[tuple[int, str]]] = {}

    for index, candidate in enumerate(parsed):
        checks: list[dict[str, Any]] = []
        if project_source["status"] != "observed":
            checks.append(
                _check(
                    "project_exists",
                    "unknown",
                    "unknown",
                    "The visible project inventory could not be read or validated.",
                    project_id=target_project_id,
                )
            )
        elif not project_resolved:
            checks.append(
                _check(
                    "project_exists",
                    "unknown",
                    "observed",
                    "The project ID is not uniquely visible; it may be absent or hidden by controller permissions.",
                    project_id=target_project_id,
                    match_count=len(project_matches),
                )
            )
        else:
            checks.append(
                _check(
                    "project_exists",
                    "pass",
                    "observed",
                    "The exact project ID appears once in the visible controller project inventory.",
                    project_id=target_project_id,
                    project_name=project_target.get("name"),
                    project_status=project_target.get("status"),
                )
            )

        endpoint_results: dict[str, dict[str, Any]] = {}
        for side, endpoint in (("a", candidate.endpoint_a), ("b", candidate.endpoint_b)):
            node_id = str(endpoint.node_id)
            endpoint_checks: list[dict[str, Any]] = []
            resolved_node: dict[str, Any] | None = None
            resolved_key: tuple[str, int, int] | None = None
            resolved_port_name: str | None = None

            if not project_resolved:
                endpoint_checks.extend(
                    [
                        _check(f"endpoint_{side}_node_exists", "not_applicable", "unknown", "Project target is unresolved."),
                        _check(f"endpoint_{side}_port_exists", "not_applicable", "unknown", "Project target is unresolved."),
                        _check(f"endpoint_{side}_current_occupancy", "not_applicable", "unknown", "Project target is unresolved."),
                    ]
                )
            elif nodes_source["status"] != "observed":
                endpoint_checks.extend(
                    [
                        _check(
                            f"endpoint_{side}_node_exists",
                            "unknown",
                            "unknown",
                            "The project node inventory could not be read or validated.",
                            node_id=node_id,
                        ),
                        _check(
                            f"endpoint_{side}_port_exists",
                            "unknown",
                            "unknown",
                            "Port existence cannot be checked without the project node inventory.",
                        ),
                        _check(
                            f"endpoint_{side}_current_occupancy",
                            "unknown",
                            "unknown",
                            "Current port occupancy cannot be checked without the project topology.",
                        ),
                    ]
                )
            elif len(node_matches.get(node_id, [])) == 0:
                endpoint_checks.extend(
                    [
                        _check(
                            f"endpoint_{side}_node_exists",
                            "blocked",
                            "observed",
                            "The exact node ID is absent from the selected project.",
                            node_id=node_id,
                        ),
                        _check(
                            f"endpoint_{side}_port_exists",
                            "not_applicable",
                            "observed",
                            "The node does not exist in this project.",
                        ),
                        _check(
                            f"endpoint_{side}_current_occupancy",
                            "not_applicable",
                            "observed",
                            "The node does not exist in this project.",
                        ),
                    ]
                )
            elif len(node_matches[node_id]) > 1:
                endpoint_checks.extend(
                    [
                        _check(
                            f"endpoint_{side}_node_exists",
                            "unknown",
                            "observed",
                            "The project inventory contains duplicate records for this exact node ID.",
                            node_id=node_id,
                        ),
                        _check(
                            f"endpoint_{side}_port_exists",
                            "unknown",
                            "unknown",
                            "The exact node record is ambiguous.",
                        ),
                        _check(
                            f"endpoint_{side}_current_occupancy",
                            "unknown",
                            "unknown",
                            "The exact node record is ambiguous.",
                        ),
                    ]
                )
            else:
                resolved_node = node_matches[node_id][0]
                endpoint_checks.append(
                    _check(
                        f"endpoint_{side}_node_exists",
                        "pass",
                        "observed",
                        "The exact node ID exists in the selected project.",
                        node_id=node_id,
                        node_name=resolved_node["name"],
                    )
                )

                if endpoint.port_name is not None:
                    if name_counts.get(resolved_node["name"], 0) > 1:
                        endpoint_checks.append(
                            _check(
                                f"endpoint_{side}_port_resolves",
                                "unknown",
                                "observed",
                                "The node name is duplicated, so the existing name-based port resolver is ambiguous.",
                                port_name=endpoint.port_name,
                            )
                        )
                    elif validator is None:
                        endpoint_checks.append(
                            _check(
                                f"endpoint_{side}_port_resolves",
                                "unknown",
                                "unknown",
                                "The port-name resolver could not be initialized.",
                                port_name=endpoint.port_name,
                            )
                        )
                    else:
                        adapter_number, port_number, resolved_port_name, resolve_error = (
                            validator.resolve_adapter_identifier(resolved_node["name"], endpoint.port_name, 0)
                        )
                        named_matches = [
                            port for port in resolved_node["ports"] if port["name"] == endpoint.port_name
                        ]
                        if resolve_error:
                            if not resolved_node["ports_complete"]:
                                resolution_status = "unknown"
                                resolution_evidence = "unknown"
                                resolution_message = "The node does not expose a complete usable port-name inventory."
                            else:
                                resolution_status = "blocked"
                                resolution_evidence = "observed"
                                resolution_message = "The exact port name is absent from the node port inventory."
                            endpoint_checks.append(
                                _check(
                                    f"endpoint_{side}_port_resolves",
                                    resolution_status,
                                    resolution_evidence,
                                    resolution_message,
                                    port_name=endpoint.port_name,
                                )
                            )
                        elif len(named_matches) > 1:
                            endpoint_checks.append(
                                _check(
                                    f"endpoint_{side}_port_resolves",
                                    "unknown",
                                    "observed",
                                    "The port name maps to multiple entries in the node inventory.",
                                    port_name=endpoint.port_name,
                                    match_count=len(named_matches),
                                )
                            )
                        else:
                            resolved_key = (node_id, adapter_number, port_number)
                            endpoint_checks.append(
                                _check(
                                    f"endpoint_{side}_port_resolves",
                                    "pass" if resolved_node["ports_complete"] else "unknown",
                                    "observed" if resolved_node["ports_complete"] else "unknown",
                                    "The port name resolves through LinkValidator."
                                    if resolved_node["ports_complete"]
                                    else "The port name resolves in the partial inventory, but the full port list is not verifiable.",
                                    adapter_number=adapter_number,
                                    port_number=port_number,
                                    port_name=resolved_port_name,
                                )
                            )
                else:
                    assert endpoint.adapter_number is not None and endpoint.port_number is not None
                    if validator is None:
                        adapter_number, port_number, resolved_port_name = (
                            endpoint.adapter_number,
                            endpoint.port_number,
                            None,
                        )
                        resolve_error = "resolver unavailable"
                    else:
                        adapter_number, port_number, resolved_port_name, resolve_error = (
                            validator.resolve_adapter_identifier(
                                resolved_node["name"], endpoint.adapter_number, endpoint.port_number
                            )
                        )
                    if resolve_error:
                        endpoint_checks.append(
                            _check(
                                f"endpoint_{side}_port_resolves",
                                "unknown",
                                "unknown",
                                "The numeric endpoint could not be normalized by the existing port resolver.",
                            )
                        )
                    else:
                        resolved_key = (node_id, adapter_number, port_number)
                        endpoint_checks.append(
                            _check(
                                f"endpoint_{side}_port_resolves",
                                "pass",
                                "observed",
                                "The explicit adapter/port pair resolves for the exact node.",
                                adapter_number=adapter_number,
                                port_number=port_number,
                            )
                        )

                if resolved_key is None:
                    endpoint_checks.append(
                        _check(
                            f"endpoint_{side}_port_exists",
                            "unknown",
                            "unknown",
                            "The exact port coordinates could not be resolved.",
                        )
                    )
                else:
                    port_matches = [
                        port
                        for port in resolved_node["ports"]
                        if (port["adapter_number"], port["port_number"])
                        == (resolved_key[1], resolved_key[2])
                    ]
                    if len(port_matches) > 1:
                        port_status, port_evidence = "unknown", "observed"
                        port_message = "The adapter/port pair appears more than once in the node inventory."
                    elif not resolved_node["ports_complete"]:
                        port_status, port_evidence = "unknown", "unknown"
                        port_message = "The node does not provide a complete usable port inventory."
                    elif not port_matches:
                        port_status, port_evidence = "blocked", "observed"
                        port_message = "The adapter/port pair is absent from the complete node port inventory."
                    else:
                        port_status, port_evidence = "pass", "observed"
                        port_message = "The adapter/port pair appears once in the node port inventory."
                        resolved_port_name = port_matches[0]["name"]
                    endpoint_checks.append(
                        _check(
                            f"endpoint_{side}_port_exists",
                            port_status,
                            port_evidence,
                            port_message,
                            adapter_number=resolved_key[1],
                            port_number=resolved_key[2],
                            port_name=resolved_port_name,
                        )
                    )
                    if endpoint.expected_link_type is not None and len(port_matches) == 1:
                        observed_link_type = port_matches[0].get("link_type")
                        if not isinstance(observed_link_type, str):
                            link_type_status, link_type_evidence = "unknown", "unknown"
                            link_type_message = "The exact port does not expose a verifiable link type."
                        elif observed_link_type.casefold() != endpoint.expected_link_type.casefold():
                            link_type_status, link_type_evidence = "blocked", "observed"
                            link_type_message = "The exact port link type differs from the requested type."
                        else:
                            link_type_status, link_type_evidence = "pass", "observed"
                            link_type_message = "The exact port link type matches the requested type."
                        endpoint_checks.append(
                            _check(
                                f"endpoint_{side}_link_type",
                                link_type_status,
                                link_type_evidence,
                                link_type_message,
                                expected_link_type=endpoint.expected_link_type,
                                observed_link_type=observed_link_type,
                            )
                        )

                if resolved_key is None:
                    endpoint_checks.append(
                        _check(
                            f"endpoint_{side}_current_occupancy",
                            "unknown",
                            "unknown",
                            "Port occupancy cannot be tied to an unresolved endpoint.",
                        )
                    )
                elif links_source["status"] != "observed":
                    endpoint_checks.append(
                        _check(
                            f"endpoint_{side}_current_occupancy",
                            "unknown",
                            "unknown",
                            "The current project link inventory could not be read or validated.",
                            node_id=node_id,
                            adapter_number=resolved_key[1],
                            port_number=resolved_key[2],
                        )
                    )
                elif occupied.get(resolved_key):
                    endpoint_checks.append(
                        _check(
                            f"endpoint_{side}_current_occupancy",
                            "blocked",
                            "observed",
                            "The exact endpoint is already used by an existing project link.",
                            existing_link_count=len(occupied[resolved_key]),
                            existing_link_ids=sorted(
                                link_id for link_id in occupied[resolved_key] if link_id is not None
                            ),
                        )
                    )
                elif node_id in uncertain_nodes or global_occupancy_uncertainty:
                    endpoint_checks.append(
                        _check(
                            f"endpoint_{side}_current_occupancy",
                            "unknown",
                            "unknown",
                            "At least one existing link endpoint has incomplete occupancy data for this project.",
                            node_id=node_id,
                        )
                    )
                else:
                    endpoint_checks.append(
                        _check(
                            f"endpoint_{side}_current_occupancy",
                            "pass",
                            "observed",
                            "No existing project link uses this exact endpoint.",
                        )
                    )

                if resolved_key is not None:
                    reservations.setdefault(resolved_key, []).append((index, side))

            checks.extend(endpoint_checks)
            endpoint_results[side] = {
                "requested": endpoint.model_dump(mode="json", exclude_none=True),
                "node_id": node_id,
                "node_name": resolved_node.get("name") if resolved_node else None,
                "resolved_adapter_number": resolved_key[1] if resolved_key else None,
                "resolved_port_number": resolved_key[2] if resolved_key else None,
                "resolved_port_name": resolved_port_name,
                "checks": endpoint_checks,
                "port_key": resolved_key,
            }

        endpoint_a_key = endpoint_results["a"]["port_key"]
        endpoint_b_key = endpoint_results["b"]["port_key"]
        if endpoint_a_key is not None and endpoint_a_key == endpoint_b_key:
            checks.append(
                _check(
                    "distinct_link_endpoints",
                    "blocked",
                    "observed",
                    "Both ends of the proposed link resolve to the same physical port.",
                    endpoint_key={
                        "node_id": endpoint_a_key[0],
                        "adapter_number": endpoint_a_key[1],
                        "port_number": endpoint_a_key[2],
                    },
                )
            )

        candidate_results.append(
            {
                "index": index,
                "project_id": target_project_id,
                "endpoint_a": endpoint_results["a"],
                "endpoint_b": endpoint_results["b"],
                "checks": checks,
                "status": _status(checks),
            }
        )

    for endpoint_key, uses in reservations.items():
        link_indexes = sorted({index for index, _ in uses})
        if len(uses) < 2:
            continue
        for index in link_indexes:
            related_sides = sorted(side for use_index, side in uses if use_index == index)
            candidate_results[index]["checks"].append(
                _check(
                    "requested_port_conflict",
                    "blocked",
                    "observed",
                    "The requested batch assigns the same physical port to multiple endpoints.",
                    endpoint_key={
                        "node_id": endpoint_key[0],
                        "adapter_number": endpoint_key[1],
                        "port_number": endpoint_key[2],
                    },
                    link_indexes=link_indexes,
                    endpoint_sides=related_sides,
                    conflict_within_one_link=len(related_sides) > 1,
                )
            )
            candidate_results[index]["status"] = _status(candidate_results[index]["checks"])

    sources = {
        "projects": _source_summary(project_source),
        "nodes": _source_summary(nodes_source),
        "links": _source_summary(links_source),
    }
    has_unknown = any(
        check["status"] == "unknown"
        for candidate in candidate_results
        for check in candidate["checks"]
    )
    has_blocked = any(candidate["status"] == "blocked" for candidate in candidate_results)
    overall_status = "partial" if has_unknown else "blocked" if has_blocked else "completed"
    for candidate in candidate_results:
        candidate["endpoint_a"].pop("port_key", None)
        candidate["endpoint_b"].pop("port_key", None)

    response = {
        "status": overall_status,
        "read_only": True,
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "project": project_target
        or {"project_id": target_project_id, "name": None, "status": "unknown"},
        "links": candidate_results,
        "sources": sources,
        "interpretation_limits": list(_LAB_LINK_PREFLIGHT_LIMITATIONS),
    }
    output = _bounded_link_preflight_json(response)
    if output is not None:
        return output
    summary_output = _bounded_link_preflight_json(
        _link_preflight_output_limit_payload(response)
    )
    if summary_output is not None:
        return summary_output
    return _error(
        "Link preflight output exceeds its limit",
        "The bounded endpoint and check summary did not fit the 4 MiB output budget.",
    )
