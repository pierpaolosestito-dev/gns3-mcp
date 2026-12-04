"""Bounded read-only inventory of GNS3 traffic-insight markers."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import re
import secrets
from typing import TYPE_CHECKING, Any, Literal
from uuid import UUID

from exceptions import GNS3ControllerReleaseFeatureUnsupportedError
from models import (
    LinkDetailSnapshot,
    MarkerDefinitionSnapshot,
    ProjectTrafficMarkerSnapshot,
    TrafficMarkerCreateRequest,
    TrafficMarkerDefinitionCreateRequest,
    TrafficMarkerDefinitionMutationResponse,
    TrafficMarkerDefinitionUpdateRequest,
    TrafficMarkerSnapshot,
    TrafficMarkerUpdateRequest,
)
from mutation_policy import MutationPolicyError, ensure_mutations_allowed

if TYPE_CHECKING:
    from interfaces import IGns3Client

_MARKER_RESPONSE_MAX_BYTES = 2 * 1024 * 1024
_PROJECT_MARKER_MAX_RECORDS = 5_000
_LINK_MARKER_MAX_RECORDS = 128
_DEFINITION_MAX_RECORDS = 256
_MARKER_OUTPUT_MAX_BYTES = 2 * 1024 * 1024
_READ_TIMEOUT_SECONDS = 20.0
_CREATE_PLAN_KEY = secrets.token_bytes(32)
_UPDATE_PLAN_KEY = secrets.token_bytes(32)
_DELETE_PLAN_KEY = secrets.token_bytes(32)
_DEFINITION_CREATE_PLAN_KEY = secrets.token_bytes(32)
_DEFINITION_UPDATE_PLAN_KEY = secrets.token_bytes(32)
_DEFINITION_STATE_PLAN_KEY = secrets.token_bytes(32)
_DEFINITION_DELETE_PLAN_KEY = secrets.token_bytes(32)
_CREATE_PROJECTS_MAX_BYTES = 8 * 1024 * 1024
_CREATE_NODES_MAX_BYTES = 8 * 1024 * 1024
_CREATE_LINK_MAX_BYTES = 512 * 1024
_CREATE_MARKERS_MAX_BYTES = 2 * 1024 * 1024
_CREATE_RESPONSE_MAX_BYTES = 512 * 1024
_CREATE_OUTPUT_MAX_BYTES = 64 * 1024
_CREATE_DISPATCH_TIMEOUT_SECONDS = 62.0
_CREATE_OPERATION_TIMEOUT_SECONDS = 120.0
_UPDATE_PROJECTS_MAX_BYTES = 8 * 1024 * 1024
_UPDATE_LINK_MAX_BYTES = 512 * 1024
_UPDATE_MARKERS_MAX_BYTES = 2 * 1024 * 1024
_UPDATE_RESPONSE_MAX_BYTES = 512 * 1024
_UPDATE_OUTPUT_MAX_BYTES = 64 * 1024
_UPDATE_DISPATCH_TIMEOUT_SECONDS = 62.0
_UPDATE_OPERATION_TIMEOUT_SECONDS = 120.0
_DELETE_PROJECTS_MAX_BYTES = 8 * 1024 * 1024
_DELETE_LINK_MAX_BYTES = 512 * 1024
_DELETE_MARKERS_MAX_BYTES = 2 * 1024 * 1024
_DELETE_OUTPUT_MAX_BYTES = 64 * 1024
_DELETE_DISPATCH_TIMEOUT_SECONDS = 62.0
_DELETE_OPERATION_TIMEOUT_SECONDS = 120.0
_DEFINITION_LINK_MAX_RECORDS = 64
_DEFINITION_NODE_MAX_RECORDS = 2_000
_DEFINITION_PROJECTS_MAX_BYTES = 8 * 1024 * 1024
_DEFINITION_LINKS_MAX_BYTES = 8 * 1024 * 1024
_DEFINITION_NODES_MAX_BYTES = 8 * 1024 * 1024
_DEFINITION_MARKERS_MAX_BYTES = 2 * 1024 * 1024
_DEFINITION_RESPONSE_MAX_BYTES = 512 * 1024
_DEFINITION_OUTPUT_MAX_BYTES = 64 * 1024
_DEFINITION_DISPATCH_TIMEOUT_SECONDS = 335.0
_DEFINITION_OPERATION_TIMEOUT_SECONDS = 480.0
_MARKER_CAPABLE_TYPES = frozenset(
    {"vpcs", "qemu", "docker", "iou", "dynamips", "cloud", "ethernet_switch"}
)
_NODE_STATUS_VALUES = frozenset({"started", "stopped", "suspended", "starting", "stopping"})
_SERIAL_DLT_TYPES = frozenset(
    {"DLT_C_HDLC", "DLT_PPP_SERIAL", "DLT_FRELAY", "DLT_ATM_RFC1483"}
)
_LINK_CONTROLLER_FIELDS = frozenset(
    {
        "link_id",
        "project_id",
        "link_type",
        "kernel_datapath",
        "capturing",
        "capture_file_name",
        "capture_file_path",
        "capture_compute_id",
        "wireshark",
        "nodes",
        "suspend",
        "link_style",
        "filters",
        "markers",
        "show_filters_icon",
    }
)
_MARKER_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,38}$")
_DEFINITION_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$")


def _canonical_uuid(value: Any, field: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field} must be a canonical UUID")
    try:
        canonical = str(UUID(value))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError(f"{field} must be a canonical UUID") from exc
    if canonical != value:
        raise ValueError(f"{field} must be a canonical UUID")
    return canonical


def _marker_name(value: Any) -> str:
    if not isinstance(value, str) or _MARKER_NAME.fullmatch(value) is None:
        raise ValueError("GNS3 returned a marker name outside the supported safe format")
    return value


def _definition_name(value: Any) -> str:
    if not isinstance(value, str) or _DEFINITION_NAME.fullmatch(value) is None:
        raise ValueError("GNS3 returned a definition name outside the supported safe format")
    return value


def _parse_link_markers(raw: object) -> list[dict[str, Any]]:
    if (
        not isinstance(raw, dict)
        or len(raw) > _LINK_MARKER_MAX_RECORDS
        or any(not isinstance(name, str) or not isinstance(value, dict) for name, value in raw.items())
    ):
        raise ValueError("GNS3 link marker inventory is invalid or exceeds its record bound")
    result: list[dict[str, Any]] = []
    for raw_name, raw_marker in raw.items():
        name = _marker_name(raw_name)
        marker = TrafficMarkerSnapshot.model_validate(raw_marker)
        if marker.capture_node_id is not None:
            _canonical_uuid(marker.capture_node_id, "capture_node_id")
        if marker.inherited_from is not None:
            _marker_name(marker.inherited_from)
        result.append({"marker_name": name, **marker.model_dump(exclude_none=True)})
    return sorted(result, key=lambda item: str(item["marker_name"]))


def _parse_project_markers(raw: object) -> list[dict[str, Any]]:
    if (
        not isinstance(raw, dict)
        or len(raw) > _PROJECT_MARKER_MAX_RECORDS
        or any(not isinstance(key, str) or not isinstance(value, dict) for key, value in raw.items())
    ):
        raise ValueError("GNS3 project marker inventory is invalid or exceeds its record bound")
    result: list[dict[str, Any]] = []
    for raw_key, raw_marker in raw.items():
        parts = raw_key.split("/", 1)
        if len(parts) != 2:
            raise ValueError("GNS3 project marker key has an invalid shape")
        link_id = _canonical_uuid(parts[0], "link_id")
        name = _marker_name(parts[1])
        marker = ProjectTrafficMarkerSnapshot.model_validate(raw_marker)
        if _canonical_uuid(marker.link_id, "link_id") != link_id:
            raise ValueError("GNS3 project marker key and payload link IDs disagree")
        if marker.node_id is not None:
            _canonical_uuid(marker.node_id, "node_id")
        if marker.capture_node_id is not None:
            _canonical_uuid(marker.capture_node_id, "capture_node_id")
        if marker.inherited_from is not None:
            _marker_name(marker.inherited_from)
        result.append(
            {
                "link_id": link_id,
                "marker_name": name,
                **marker.model_dump(exclude={"link_id"}, exclude_none=True),
            }
        )
    return sorted(result, key=lambda item: (str(item["link_id"]), str(item["marker_name"])))


def _parse_definitions(raw: object) -> list[dict[str, Any]]:
    if (
        not isinstance(raw, dict)
        or len(raw) > _DEFINITION_MAX_RECORDS
        or any(not isinstance(name, str) or not isinstance(value, dict) for name, value in raw.items())
    ):
        raise ValueError("GNS3 marker definitions are invalid or exceed their record bound")
    result: list[dict[str, Any]] = []
    for raw_name, raw_definition in raw.items():
        name = _definition_name(raw_name)
        definition = MarkerDefinitionSnapshot.model_validate(raw_definition)
        link_ids = [_canonical_uuid(item, "link_id") for item in definition.link_ids]
        if len(set(link_ids)) != len(link_ids):
            raise ValueError("GNS3 marker definition contains duplicate link IDs")
        result.append(
            {
                "definition_name": name,
                **definition.model_dump(exclude={"link_ids"}, exclude_none=True),
                "link_ids": sorted(link_ids),
            }
        )
    return sorted(result, key=lambda item: str(item["definition_name"]))


def _json_result(payload: dict[str, Any], *, max_bytes: int = _MARKER_OUTPUT_MAX_BYTES) -> str:
    encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    if len(encoded.encode("utf-8")) > max_bytes:
        return json.dumps(
            {"status": "invalid_response", "failure_category": "marker_output_over_limit"},
            separators=(",", ":"),
        )
    return encoded


def _error(status: str, category: str) -> str:
    return json.dumps(
        {"status": status, "failure_category": category},
        separators=(",", ":"),
    )


def _marker_preflight_error_type(error: Exception) -> str:
    if isinstance(error, GNS3ControllerReleaseFeatureUnsupportedError):
        return error.error_code
    return type(error).__name__


def _fingerprint(payload: dict[str, Any]) -> str:
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return hmac.new(_CREATE_PLAN_KEY, canonical.encode("utf-8"), hashlib.sha256).hexdigest()


def _safe_server_identity(gns3: Any) -> str:
    value = getattr(gns3, "base_url", None)
    if not isinstance(value, str) or len(value) > 2048:
        return "unknown-controller"
    # Credentials are not permitted in the public confirmation summary.
    from urllib.parse import urlsplit

    try:
        parsed = urlsplit(value)
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        return "unknown-controller"
    if not parsed.scheme or not host:
        return "unknown-controller"
    host = host.casefold()
    if ":" in host:
        host = f"[{host}]"
    return f"{parsed.scheme.casefold()}://{host}{f':{port}' if port is not None else ''}"


def _link_detail_snapshot(raw: Any, project_id: str, link_id: str) -> tuple[LinkDetailSnapshot, str | None]:
    if not isinstance(raw, dict) or set(raw).difference(_LINK_CONTROLLER_FIELDS):
        raise ValueError("link detail schema mismatch")
    if _canonical_uuid(raw.get("link_id"), "link_id") != link_id:
        raise ValueError("link identity mismatch")
    raw_project = raw.get("project_id")
    if _canonical_uuid(raw_project, "project_id") != project_id:
        raise ValueError("link project identity mismatch")
    markers = raw.get("markers")
    if markers is not None and (not isinstance(markers, dict) or len(markers) > _LINK_MARKER_MAX_RECORDS):
        raise ValueError("link marker detail exceeds its record bound")
    safe_fields = {
        key: raw[key]
        for key in _LINK_CONTROLLER_FIELDS
        if key not in {"capture_file_path", "markers"} and key in raw
    }
    detail = LinkDetailSnapshot.model_validate(safe_fields)
    if detail.nodes is None or len(detail.nodes) != 2:
        raise ValueError("link endpoint inventory is incomplete")
    for endpoint in detail.nodes:
        _canonical_uuid(endpoint.node_id, "node_id")
    return detail, markers is not None


def _marker_endpoint_nodes(
    raw_nodes: Any,
    detail: LinkDetailSnapshot,
    project_id: str,
    capture_node_id: str,
    data_link_type: str,
) -> list[dict[str, Any]]:
    if not isinstance(raw_nodes, list) or len(raw_nodes) > 2000:
        raise ValueError("node inventory is invalid or exceeds its record bound")
    wanted_ids = {endpoint.node_id for endpoint in detail.nodes or []}
    if capture_node_id not in wanted_ids:
        raise ValueError("capture_node_id is not an endpoint of the target link")
    records: dict[str, dict[str, Any]] = {}
    for raw in raw_nodes:
        if not isinstance(raw, dict):
            raise ValueError("node inventory contains an invalid record")
        node_id = _canonical_uuid(raw.get("node_id"), "node_id")
        if node_id in records:
            raise ValueError("node inventory contains duplicate IDs")
        node_project_id = _canonical_uuid(raw.get("project_id"), "project_id")
        if node_project_id != project_id:
            raise ValueError("node inventory contains a node from another project")
        node_type = raw.get("node_type")
        status = raw.get("status")
        if not isinstance(node_type, str) or not 1 <= len(node_type) <= 64:
            raise ValueError("node inventory contains an invalid type")
        if status is None:
            observed_status = None
        elif isinstance(status, str) and status.casefold() in _NODE_STATUS_VALUES:
            observed_status = status.casefold()
        else:
            raise ValueError("node inventory contains an unknown endpoint state")
        ports = raw.get("ports")
        if not isinstance(ports, list) or len(ports) > 512:
            raise ValueError("node port inventory is invalid or exceeds its record bound")
        records[node_id] = {
            "node_id": node_id,
            "node_type": node_type,
            "status": observed_status,
            "ports": ports,
        }

    selected: list[dict[str, Any]] = []
    for endpoint in detail.nodes or []:
        node = records.get(endpoint.node_id)
        if node is None:
            raise ValueError("a link endpoint is missing from the project node inventory")
        port_data_link_types: list[str]
        ports = node["ports"]
        if any(
            not isinstance(port, dict)
            or type(port.get("adapter_number")) is not int
            or type(port.get("port_number")) is not int
            for port in ports
        ):
            raise ValueError("node port inventory contains an invalid port record")
        matching_ports = [
            port
            for port in ports
            if port["adapter_number"] == endpoint.adapter_number
            and port["port_number"] == endpoint.port_number
        ]
        if len(matching_ports) != 1:
            raise ValueError("link endpoint port is missing or duplicated in the node inventory")
        raw_types = matching_ports[0].get("data_link_types")
        if (
            not isinstance(raw_types, dict)
            or not 1 <= len(raw_types) <= 32
            or any(
                not isinstance(label, str)
                or not 1 <= len(label) <= 64
                or not isinstance(value, str)
                or not 1 <= len(value) <= 64
                for label, value in raw_types.items()
            )
        ):
            raise ValueError("endpoint DLT inventory is invalid")
        port_data_link_types = sorted(set(raw_types.values()))
        selected.append(
            {
                "node_id": node["node_id"],
                "node_type": node["node_type"],
                "status": node["status"],
                "adapter_number": endpoint.adapter_number,
                "port_number": endpoint.port_number,
                "data_link_types": port_data_link_types,
            }
        )

    observer = next(item for item in selected if item["node_id"] == capture_node_id)
    if observer["node_type"].casefold() not in _MARKER_CAPABLE_TYPES:
        raise ValueError("capture node type cannot host a traffic marker")
    if detail.link_type == "ethernet":
        if data_link_type != "DLT_EN10MB":
            raise ValueError("Ethernet links require DLT_EN10MB")
        if "DLT_EN10MB" not in observer["data_link_types"]:
            raise ValueError("capture-node port does not advertise DLT_EN10MB")
    elif detail.link_type == "serial":
        if data_link_type not in _SERIAL_DLT_TYPES:
            raise ValueError("Serial links require one of the supported serial DLT values")
        advertised = observer["data_link_types"]
        if advertised is None or data_link_type not in advertised:
            raise ValueError("capture-node port does not advertise the requested serial DLT")
    else:
        raise ValueError("link type is unknown")
    return selected


async def _read_marker_create_snapshot(
    gns3: Any, project_id: str, link_id: str, request: TrafficMarkerCreateRequest
) -> dict[str, Any]:
    projects = await asyncio.wait_for(
        gns3.get_projects(max_response_bytes=_CREATE_PROJECTS_MAX_BYTES), timeout=_READ_TIMEOUT_SECONDS
    )
    if not isinstance(projects, list) or len(projects) > 10_000:
        raise ValueError("project inventory is invalid or exceeds its record bound")
    project_records: dict[str, dict[str, Any]] = {}
    for raw in projects:
        if not isinstance(raw, dict):
            raise ValueError("project inventory contains an invalid record")
        current_id = _canonical_uuid(raw.get("project_id"), "project_id")
        if current_id in project_records:
            raise ValueError("project inventory contains duplicate IDs")
        status = raw.get("status")
        if not isinstance(status, str) or not 1 <= len(status) <= 64:
            raise ValueError("project inventory contains an invalid status")
        project_records[current_id] = {"project_id": current_id, "status": status.casefold()}
    project = project_records.get(project_id)
    if project is None:
        raise ValueError("project is missing from the controller inventory")
    locked = await asyncio.wait_for(gns3.get_project_locked(project_id), timeout=_READ_TIMEOUT_SECONDS)
    if type(locked) is not bool:
        raise ValueError("project lock state is unknown")
    project = {**project, "locked": locked}

    raw_link, etag = await asyncio.wait_for(
        gns3.get_link_with_etag(project_id, link_id, max_response_bytes=_CREATE_LINK_MAX_BYTES),
        timeout=_READ_TIMEOUT_SECONDS,
    )
    detail, _markers_field_present = _link_detail_snapshot(raw_link, project_id, link_id)
    raw_nodes = await asyncio.wait_for(
        gns3.get_nodes(project_id, max_response_bytes=_CREATE_NODES_MAX_BYTES), timeout=_READ_TIMEOUT_SECONDS
    )
    endpoints = _marker_endpoint_nodes(
        raw_nodes, detail, project_id, request.capture_node_id, request.data_link_type
    )
    raw_markers = await asyncio.wait_for(
        gns3.get_link_markers(
            project_id, link_id, max_response_bytes=_CREATE_MARKERS_MAX_BYTES
        ),
        timeout=_READ_TIMEOUT_SECONDS,
    )
    markers = _parse_link_markers(raw_markers)
    if any(item["marker_name"] == request.marker_name for item in markers):
        raise ValueError("marker name already exists on this link")
    return {
        "server": _safe_server_identity(gns3),
        "project": project,
        "link": {
            "detail": detail.model_dump(exclude_none=True),
            "etag": etag if isinstance(etag, str) and len(etag) <= 512 else None,
        },
        "endpoints": endpoints,
        "markers": markers,
        "request": request.model_dump(mode="json", exclude_none=True),
        "side_effects": [
            "The marker is observational and records packets matching its BPF on the selected link endpoint.",
            "The GNS3 v3.1.0a7 controller route creates markers enabled; its request schema's enabled field is not forwarded to the link implementation.",
            "If the link is active, GNS3 updates the two endpoint NIOs sequentially; the route has no transaction or rollback.",
            "Controller marker read-back confirms stored configuration, not successful installation on both computes or packet matches.",
            "Marker mutation routes have no If-Match; an external GNS3 client can race after the final recheck.",
        ],
    }


def _create_blockers(snapshot: dict[str, Any]) -> list[str]:
    blockers: list[str] = []
    if snapshot["project"]["status"] not in {"open", "opened"}:
        blockers.append("project_must_be_open")
    if snapshot["project"]["locked"]:
        blockers.append("project_must_be_unlocked")
    detail = LinkDetailSnapshot.model_validate(snapshot["link"]["detail"])
    if detail.link_type not in {"ethernet", "serial"}:
        blockers.append("link_type_unknown")
    if any(item["node_type"].casefold() not in _MARKER_CAPABLE_TYPES for item in snapshot["endpoints"]):
        # A marker needs one capable endpoint; the selected observer is checked
        # separately. Non-capable peers do not prevent creation.
        if not any(
            item["node_id"] == snapshot["request"]["capture_node_id"]
            and item["node_type"].casefold() in _MARKER_CAPABLE_TYPES
            for item in snapshot["endpoints"]
        ):
            blockers.append("capture_node_not_marker_capable")
    return blockers


def _create_plan_result(
    plan: dict[str, Any],
    fingerprint: str,
    *,
    status: str,
    message: str,
    blockers: list[str] | None = None,
) -> str:
    link = plan["link"]["detail"]
    visible_request = {
        key: value
        for key, value in plan["request"].items()
        if key not in {"capture_node_id"} or isinstance(value, str)
    }
    return _json_result(
        {
            "status": status,
            "message": message,
            "action": "create",
            "target": {"project_id": plan["project"]["project_id"], "link_id": link["link_id"]},
            "server": plan["server"],
            "project": plan["project"],
            "link": {
                "link_id": link["link_id"],
                "link_type": link.get("link_type"),
                "endpoints": [
                    {
                        "node_id": item["node_id"],
                        "node_type": item["node_type"],
                        "status": item["status"],
                        "adapter_number": item["adapter_number"],
                        "port_number": item["port_number"],
                    }
                    for item in plan["endpoints"]
                ],
            },
            "requested_marker": visible_request,
            "markers_before": [
                {
                    "marker_name": item["marker_name"],
                    "inherited": item.get("inherited_from") is not None,
                }
                for item in plan["markers"]
            ],
            "side_effects": plan["side_effects"],
            "blockers": blockers or [],
            "plan_sha256": fingerprint,
            "confirmation_required": status == "ready_for_confirmation",
            "confirmation_scope": "The process-local HMAC expires when the MCP server restarts.",
            "next_action": (
                "Review the exact link and marker, then repeat with confirm=true and this plan_sha256."
                if status == "ready_for_confirmation"
                else None
            ),
            "snapshot_atomic": False,
        },
        max_bytes=_CREATE_OUTPUT_MAX_BYTES,
    )


def _marker_matches_request(record: dict[str, Any], request: TrafficMarkerCreateRequest) -> bool:
    expected_direction = None if request.direction == "both" else request.direction
    return (
        record.get("bpf") == request.bpf
        and record.get("tag") == request.tag
        and record.get("enabled", True) is True
        and record.get("color") == request.color
        and record.get("highlight_duration") == request.highlight_duration
        and record.get("capture_node_id") == request.capture_node_id
        and record.get("direction") == expected_direction
        and record.get("data_link_type") == request.data_link_type
        and record.get("inherited_from") is None
    )


def _create_outcome(
    *,
    plan: dict[str, Any],
    fingerprint: str,
    controller_acknowledged: bool,
    response_status: int | None,
    error_type: str | None,
    observed: dict[str, Any] | None,
    readback_error_type: str | None = None,
) -> str:
    request = TrafficMarkerCreateRequest.model_validate(plan["request"])
    record = None
    matches = False
    if observed is not None:
        record = next(
            (item for item in observed if item["marker_name"] == request.marker_name),
            None,
        )
        if record is not None:
            matches = _marker_matches_request(record, request)
    before_names = {item["marker_name"] for item in plan["markers"]}
    after_names = {item["marker_name"] for item in observed or []}
    if controller_acknowledged and matches:
        status = "acknowledged"
        message = "GNS3 acknowledged marker creation and bounded controller read-back matches the requested marker state. Compute installation and packet matches are not independently observable."
    elif not controller_acknowledged and response_status is not None and 400 <= response_status < 500 and before_names == after_names:
        status = "failed"
        message = "GNS3 rejected marker creation and controller read-back shows the link marker inventory unchanged; no retry was sent."
    else:
        status = "uncertain"
        message = "Marker creation may have been applied or partially applied; inspect the exact link and compute state before retrying."
    return _json_result(
        {
            "status": status,
            "message": message,
            "action": "create",
            "target": {"project_id": plan["project"]["project_id"], "link_id": plan["link"]["detail"]["link_id"]},
            "controller_acknowledged": controller_acknowledged,
            "http_status": response_status,
            "error_type": error_type,
            "readback_error_type": readback_error_type,
            "marker_state_matches": matches,
            "marker_observed": record,
            "compute_effect_verified": False,
            "pcap_path_returned": False,
            "snapshot_atomic": False,
            "plan_sha256": fingerprint,
            "next_action": (
                "Inspect this exact marker and the observer compute before any retry."
                if status == "uncertain"
                else "No automatic retry was sent."
            ),
        },
        max_bytes=_CREATE_OUTPUT_MAX_BYTES,
    )


async def link_markers_create_impl(
    gns3: "IGns3Client",
    project_id: str,
    link_id: str,
    request: TrafficMarkerCreateRequest,
    *,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview, confirm once, and reconcile one private per-link marker creation."""
    try:
        project_uuid = _canonical_uuid(project_id, "project_id")
        link_uuid = _canonical_uuid(link_id, "link_id")
        if not isinstance(request, TrafficMarkerCreateRequest):
            raise ValueError("marker create request is invalid")
        if type(confirm) is not bool:
            raise ValueError("confirm must be a boolean")
    except (TypeError, ValueError):
        return _error("invalid_input", "invalid_marker_create_arguments")

    try:
        snapshot = await asyncio.wait_for(
            _read_marker_create_snapshot(gns3, project_uuid, link_uuid, request),
            timeout=_CREATE_OPERATION_TIMEOUT_SECONDS,
        )
        blockers = _create_blockers(snapshot)
        fingerprint = _fingerprint(snapshot)
    except asyncio.CancelledError:
        raise
    except asyncio.TimeoutError:
        return _error("timed_out", "marker_create_preflight_deadline")
    except Exception as exc:
        status_code = getattr(getattr(exc, "response", None), "status_code", None)
        return _json_result(
            {
                "status": "blocked",
                "failure_category": "marker_create_preflight_failed",
                "http_status": status_code,
                "error_type": _marker_preflight_error_type(exc),
            },
            max_bytes=_CREATE_OUTPUT_MAX_BYTES,
        )
    if blockers:
        return _create_plan_result(
            snapshot,
            fingerprint,
            status="blocked",
            message="No marker request was sent because project or link preconditions failed.",
            blockers=blockers,
        )
    if not confirm:
        return _create_plan_result(
            snapshot,
            fingerprint,
            status="ready_for_confirmation",
            message="Review the exact marker, observer endpoint, and PCAP side effects before confirming.",
        )
    if not isinstance(expected_plan_sha256, str) or re.fullmatch(r"[a-fA-F0-9]{64}", expected_plan_sha256) is None:
        return _create_plan_result(
            snapshot,
            fingerprint,
            status="confirmation_required",
            message="No marker request was sent; provide the exact 64-character preview fingerprint.",
        )
    if not hmac.compare_digest(expected_plan_sha256.casefold(), fingerprint):
        return _create_plan_result(
            snapshot,
            fingerprint,
            status="plan_changed",
            message="The project, link endpoints, marker inventory, observer port, or requested marker changed; no POST was sent.",
        )

    try:
        fresh = await asyncio.wait_for(
            _read_marker_create_snapshot(gns3, project_uuid, link_uuid, request),
            timeout=_CREATE_OPERATION_TIMEOUT_SECONDS,
        )
        fresh_blockers = _create_blockers(fresh)
        fresh_fingerprint = _fingerprint(fresh)
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        return _create_plan_result(
            snapshot,
            fingerprint,
            status="blocked",
            message="No marker request was sent because the bounded final recheck failed.",
            blockers=[type(exc).__name__],
        )
    if fresh_blockers:
        return _create_plan_result(
            fresh,
            fresh_fingerprint,
            status="blocked",
            message="No marker request was sent because project or link preconditions changed.",
            blockers=fresh_blockers,
        )
    if not hmac.compare_digest(fresh_fingerprint, expected_plan_sha256.casefold()):
        return _create_plan_result(
            fresh,
            fresh_fingerprint,
            status="plan_changed",
            message="The project, link endpoints, marker inventory, observer port, or request changed during recheck.",
        )

    try:
        ensure_mutations_allowed("create per-link traffic marker")
    except MutationPolicyError:
        return _create_plan_result(
            fresh,
            fresh_fingerprint,
            status="blocked",
            message="The process mutation policy blocked marker creation before dispatch.",
            blockers=["mutation_policy_read_only"],
        )
    except ValueError:
        return _create_plan_result(
            fresh,
            fresh_fingerprint,
            status="blocked",
            message="The configured mutation policy is invalid; no marker request was sent.",
            blockers=["invalid_mutation_policy"],
        )

    controller_acknowledged = False
    response_status: int | None = None
    error_type: str | None = None
    request_cancelled: asyncio.CancelledError | None = None
    try:
        response = await asyncio.wait_for(
            gns3.create_link_marker(
                project_uuid,
                link_uuid,
                request,
                max_response_bytes=_CREATE_RESPONSE_MAX_BYTES,
            ),
            timeout=_CREATE_DISPATCH_TIMEOUT_SECONDS,
        )
        response_status = 201
        controller_acknowledged = True
        response_record = TrafficMarkerSnapshot.model_validate(response)
        if not _marker_matches_request(
            {"marker_name": request.marker_name, **response_record.model_dump(exclude_none=True)}, request
        ):
            error_type = "MarkerCreateResponseMismatch"
    except asyncio.CancelledError as exc:
        request_cancelled = exc
        error_type = type(exc).__name__
    except Exception as exc:
        response_status = getattr(getattr(exc, "response", None), "status_code", None)
        error_type = type(exc).__name__

    readback_task = asyncio.create_task(
        asyncio.wait_for(
            gns3.get_link_markers(
                project_uuid,
                link_uuid,
                max_response_bytes=_CREATE_MARKERS_MAX_BYTES,
            ),
            timeout=_READ_TIMEOUT_SECONDS,
        )
    )
    try:
        raw_observed = await asyncio.wait_for(asyncio.shield(readback_task), timeout=_READ_TIMEOUT_SECONDS + 1)
        observed = _parse_link_markers(raw_observed)
    except asyncio.CancelledError as exc:
        try:
            await asyncio.wait_for(asyncio.shield(readback_task), timeout=_READ_TIMEOUT_SECONDS + 1)
        except Exception:
            pass
        raise request_cancelled or exc
    except Exception as exc:
        if request_cancelled is not None:
            raise request_cancelled
        return _create_outcome(
            plan=fresh,
            fingerprint=fresh_fingerprint,
            controller_acknowledged=controller_acknowledged,
            response_status=response_status,
            error_type=error_type,
            observed=None,
            readback_error_type=type(exc).__name__,
        )
    if request_cancelled is not None:
        raise request_cancelled
    return _create_outcome(
        plan=fresh,
        fingerprint=fresh_fingerprint,
        controller_acknowledged=controller_acknowledged,
        response_status=response_status,
        error_type=error_type,
        observed=observed,
    )


def _update_fingerprint(payload: dict[str, Any]) -> str:
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return hmac.new(_UPDATE_PLAN_KEY, canonical.encode("utf-8"), hashlib.sha256).hexdigest()


def _normalized_direction(value: Any) -> Any:
    return None if value in {None, "both"} else value


def _effective_marker_update(
    current: dict[str, Any], request: TrafficMarkerUpdateRequest
) -> dict[str, Any]:
    requested = request.model_dump(mode="json", exclude_unset=True)
    effective: dict[str, Any] = {}
    for field, value in requested.items():
        if field == "direction":
            if _normalized_direction(current.get("direction")) != _normalized_direction(value):
                effective[field] = value
        elif current.get(field) != value:
            effective[field] = value
    return effective


def _marker_update_effects(changes: dict[str, Any]) -> list[str]:
    effects: list[str] = []
    rebuild_fields = sorted(set(changes).intersection({"bpf", "tag", "direction"}))
    if rebuild_fields:
        effects.append(
            "GNS3 rebuilds this marker on its capture-node compute and reopens its PCAP; "
            "the previous capture may be flushed. Sibling marker PCAP sessions are preserved."
        )
    if "enabled" in changes:
        effects.append(
            "The marker is toggled on the capture-node compute without closing its current PCAP; "
            "the controller swallows compute errors, so read-back cannot verify this effect."
        )
    if set(changes).intersection({"color", "highlight_duration"}):
        effects.append(
            "Color/highlight are stored as controller/UI metadata and are not sent to uBridge."
        )
    return effects


async def _read_marker_update_snapshot(
    gns3: Any,
    project_id: str,
    link_id: str,
    marker_name: str,
    request: TrafficMarkerUpdateRequest,
) -> dict[str, Any]:
    projects = await asyncio.wait_for(
        gns3.get_projects(max_response_bytes=_UPDATE_PROJECTS_MAX_BYTES),
        timeout=_READ_TIMEOUT_SECONDS,
    )
    if not isinstance(projects, list) or len(projects) > 10_000:
        raise ValueError("project inventory is invalid or exceeds its record bound")
    project_records: dict[str, dict[str, Any]] = {}
    for raw in projects:
        if not isinstance(raw, dict):
            raise ValueError("project inventory contains an invalid record")
        current_id = _canonical_uuid(raw.get("project_id"), "project_id")
        if current_id in project_records:
            raise ValueError("project inventory contains duplicate IDs")
        status = raw.get("status")
        if not isinstance(status, str) or not 1 <= len(status) <= 64:
            raise ValueError("project inventory contains an invalid status")
        project_records[current_id] = {"project_id": current_id, "status": status.casefold()}
    project = project_records.get(project_id)
    if project is None:
        raise ValueError("project is missing from the controller inventory")
    locked = await asyncio.wait_for(
        gns3.get_project_locked(project_id), timeout=_READ_TIMEOUT_SECONDS
    )
    if type(locked) is not bool:
        raise ValueError("project lock state is unknown")
    project = {**project, "locked": locked}

    raw_link, etag = await asyncio.wait_for(
        gns3.get_link_with_etag(project_id, link_id, max_response_bytes=_UPDATE_LINK_MAX_BYTES),
        timeout=_READ_TIMEOUT_SECONDS,
    )
    detail, _markers_field_present = _link_detail_snapshot(raw_link, project_id, link_id)
    raw_markers = await asyncio.wait_for(
        gns3.get_link_markers(project_id, link_id, max_response_bytes=_UPDATE_MARKERS_MAX_BYTES),
        timeout=_READ_TIMEOUT_SECONDS,
    )
    markers = _parse_link_markers(raw_markers)
    marker = next((item for item in markers if item["marker_name"] == marker_name), None)
    if marker is None:
        raise ValueError("the exact marker is missing from the link inventory")
    endpoint_ids = sorted(
        _canonical_uuid(endpoint.node_id, "node_id") for endpoint in detail.nodes or []
    )
    capture_node_id = marker.get("capture_node_id")
    if capture_node_id is not None:
        capture_node_id = _canonical_uuid(capture_node_id, "capture_node_id")

    requested = request.model_dump(mode="json", exclude_unset=True)
    changes = _effective_marker_update(marker, request)
    return {
        "server": _safe_server_identity(gns3),
        "project": project,
        "link": {
            "detail": detail.model_dump(exclude_none=True),
            "etag": etag if isinstance(etag, str) and len(etag) <= 512 else None,
        },
        "endpoint_node_ids": endpoint_ids,
        "marker_name": marker_name,
        "marker_before": marker,
        "capture_node_id": capture_node_id,
        "requested_changes": requested,
        "changes": changes,
        "side_effects": _marker_update_effects(changes),
    }


def _marker_update_blockers(plan: dict[str, Any]) -> list[str]:
    blockers: list[str] = []
    if plan["project"]["status"] not in {"open", "opened"}:
        blockers.append("project_must_be_open")
    if plan["project"]["locked"]:
        blockers.append("project_must_be_unlocked")
    marker = plan["marker_before"]
    if marker.get("inherited_from") is not None:
        blockers.append("marker_is_inherited_use_project_definition")
    if plan["marker_name"].casefold().startswith("global"):
        blockers.append("reserved_global_marker_name")
    capture_node_id = plan["capture_node_id"]
    if capture_node_id is None or capture_node_id not in plan["endpoint_node_ids"]:
        blockers.append("marker_capture_node_is_missing_or_not_a_link_endpoint")
    return blockers


def _marker_update_plan_result(
    plan: dict[str, Any],
    fingerprint: str,
    *,
    status: str,
    message: str,
    blockers: list[str] | None = None,
) -> str:
    link = plan["link"]["detail"]
    return _json_result(
        {
            "status": status,
            "message": message,
            "action": "update",
            "target": {
                "project_id": plan["project"]["project_id"],
                "link_id": link["link_id"],
                "marker_name": plan["marker_name"],
            },
            "server": plan["server"],
            "project": plan["project"],
            "link": {
                "link_id": link["link_id"],
                "link_type": link.get("link_type"),
                "endpoint_node_ids": plan["endpoint_node_ids"],
            },
            "marker_before": plan["marker_before"],
            "requested_changes": plan["requested_changes"],
            "effective_changes": plan["changes"],
            "side_effects": plan["side_effects"],
            "blockers": blockers or [],
            "plan_sha256": fingerprint,
            "confirmation_required": status == "ready_for_confirmation",
            "confirmation_scope": "The process-local HMAC expires when the MCP server restarts.",
            "next_action": (
                "Review the marker and patch/PCAP effects, then confirm with this plan_sha256."
                if status == "ready_for_confirmation"
                else None
            ),
            "snapshot_atomic": False,
        },
        max_bytes=_UPDATE_OUTPUT_MAX_BYTES,
    )


def _marker_update_matches(record: dict[str, Any], changes: dict[str, Any]) -> bool:
    for field, expected in changes.items():
        if field == "direction":
            expected = _normalized_direction(expected)
            observed = _normalized_direction(record.get(field))
        else:
            observed = record.get(field)
        if observed != expected:
            return False
    return True


def _marker_update_outcome(
    *,
    plan: dict[str, Any],
    fingerprint: str,
    controller_acknowledged: bool,
    response_status: int | None,
    error_type: str | None,
    observed: list[dict[str, Any]] | None,
    readback_error_type: str | None = None,
) -> str:
    marker = next(
        (item for item in observed or [] if item["marker_name"] == plan["marker_name"]),
        None,
    )
    matches = marker is not None and _marker_update_matches(marker, plan["changes"])
    unchanged = marker is not None and marker == plan["marker_before"]
    if controller_acknowledged and matches:
        status = "acknowledged"
        message = (
            "GNS3 acknowledged the update and bounded controller read-back matches the patch. "
            "The controller does not expose whether the compute accepted its marker operation."
        )
    elif (
        not controller_acknowledged
        and response_status is not None
        and 400 <= response_status < 500
        and unchanged
    ):
        status = "failed"
        message = (
            "GNS3 rejected the update and read-back shows the marker unchanged; no retry was sent."
        )
    else:
        status = "uncertain"
        message = (
            "Update may be partial; inspect exact controller and compute state before retrying."
        )
    return _json_result(
        {
            "status": status,
            "message": message,
            "action": "update",
            "target": {
                "project_id": plan["project"]["project_id"],
                "link_id": plan["link"]["detail"]["link_id"],
                "marker_name": plan["marker_name"],
            },
            "controller_acknowledged": controller_acknowledged,
            "http_status": response_status,
            "error_type": error_type,
            "readback_error_type": readback_error_type,
            "controller_state_matches": matches,
            "marker_observed": marker,
            "compute_effect_verified": False,
            "pcap_may_have_been_reopened": bool(
                set(plan["changes"]).intersection({"bpf", "tag", "direction"})
            ),
            "pcap_path_returned": False,
            "snapshot_atomic": False,
            "plan_sha256": fingerprint,
            "next_action": (
                "Inspect the exact marker and capture-node compute before any retry."
                if status == "uncertain"
                else "No automatic retry was sent."
            ),
        },
        max_bytes=_UPDATE_OUTPUT_MAX_BYTES,
    )


async def link_markers_update_impl(
    gns3: "IGns3Client",
    project_id: str,
    link_id: str,
    marker_name: str,
    request: TrafficMarkerUpdateRequest,
    *,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview, confirm once and reconcile one private per-link marker update."""
    try:
        project_uuid = _canonical_uuid(project_id, "project_id")
        link_uuid = _canonical_uuid(link_id, "link_id")
        marker_name = _marker_name(marker_name)
        if not isinstance(request, TrafficMarkerUpdateRequest):
            raise ValueError("marker update request is invalid")
        if type(confirm) is not bool:
            raise ValueError("confirm must be a boolean")
    except (TypeError, ValueError):
        return _error("invalid_input", "invalid_marker_update_arguments")

    try:
        plan = await asyncio.wait_for(
            _read_marker_update_snapshot(gns3, project_uuid, link_uuid, marker_name, request),
            timeout=_UPDATE_OPERATION_TIMEOUT_SECONDS,
        )
        blockers = _marker_update_blockers(plan)
        fingerprint = _update_fingerprint(plan)
    except asyncio.CancelledError:
        raise
    except asyncio.TimeoutError:
        return _error("timed_out", "marker_update_preflight_deadline")
    except Exception as exc:
        status_code = getattr(getattr(exc, "response", None), "status_code", None)
        return _json_result(
            {
                "status": "blocked",
                "failure_category": "marker_update_preflight_failed",
                "http_status": status_code,
                "error_type": _marker_preflight_error_type(exc),
            },
            max_bytes=_UPDATE_OUTPUT_MAX_BYTES,
        )
    if blockers:
        return _marker_update_plan_result(
            plan,
            fingerprint,
            status="blocked",
            message="No marker update was sent because project or marker preconditions failed.",
            blockers=blockers,
        )
    if not plan["changes"]:
        return _marker_update_plan_result(
            plan,
            fingerprint,
            status="unchanged",
            message="All requested values already match; no PUT was sent and no PCAP was reopened.",
        )
    if not confirm:
        return _marker_update_plan_result(
            plan,
            fingerprint,
            status="ready_for_confirmation",
            message="Review the exact marker and patch/PCAP effects before confirming.",
        )
    if not isinstance(expected_plan_sha256, str) or re.fullmatch(
        r"[a-fA-F0-9]{64}", expected_plan_sha256
    ) is None:
        return _marker_update_plan_result(
            plan,
            fingerprint,
            status="confirmation_required",
            message="No update was sent; provide the exact 64-character preview fingerprint.",
        )
    if not hmac.compare_digest(expected_plan_sha256.casefold(), fingerprint):
        return _marker_update_plan_result(
            plan,
            fingerprint,
            status="plan_changed",
            message="Project, link, marker or requested update changed; no PUT was sent.",
        )

    try:
        fresh = await asyncio.wait_for(
            _read_marker_update_snapshot(gns3, project_uuid, link_uuid, marker_name, request),
            timeout=_UPDATE_OPERATION_TIMEOUT_SECONDS,
        )
        fresh_blockers = _marker_update_blockers(fresh)
        fresh_fingerprint = _update_fingerprint(fresh)
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        return _marker_update_plan_result(
            plan,
            fingerprint,
            status="blocked",
            message="No marker update was sent because the bounded final recheck failed.",
            blockers=[type(exc).__name__],
        )
    if fresh_blockers:
        return _marker_update_plan_result(
            fresh,
            fresh_fingerprint,
            status="blocked",
            message="No marker update was sent because project or marker preconditions changed.",
            blockers=fresh_blockers,
        )
    if not hmac.compare_digest(fresh_fingerprint, expected_plan_sha256.casefold()):
        return _marker_update_plan_result(
            fresh,
            fresh_fingerprint,
            status="plan_changed",
            message="Project, link or marker state changed during the final recheck.",
        )

    try:
        ensure_mutations_allowed("update private per-link traffic marker")
    except MutationPolicyError:
        return _marker_update_plan_result(
            fresh,
            fresh_fingerprint,
            status="blocked",
            message="The process mutation policy blocked marker update before dispatch.",
            blockers=["mutation_policy_read_only"],
        )
    except ValueError:
        return _marker_update_plan_result(
            fresh,
            fresh_fingerprint,
            status="blocked",
            message="The configured mutation policy is invalid; no marker update was sent.",
            blockers=["invalid_mutation_policy"],
        )

    effective_request = TrafficMarkerUpdateRequest.model_validate(fresh["changes"])
    controller_acknowledged = False
    response_status: int | None = None
    error_type: str | None = None
    request_cancelled: asyncio.CancelledError | None = None
    try:
        response = await asyncio.wait_for(
            gns3.update_link_marker(
                project_uuid,
                link_uuid,
                marker_name,
                effective_request,
                max_response_bytes=_UPDATE_RESPONSE_MAX_BYTES,
            ),
            timeout=_UPDATE_DISPATCH_TIMEOUT_SECONDS,
        )
        response_status = 200
        controller_acknowledged = True
        response_record = TrafficMarkerSnapshot.model_validate(response).model_dump(
            exclude_none=True
        )
        if not _marker_update_matches(response_record, fresh["changes"]):
            error_type = "MarkerUpdateResponseMismatch"
    except asyncio.CancelledError as exc:
        request_cancelled = exc
        error_type = type(exc).__name__
    except Exception as exc:
        response_status = getattr(getattr(exc, "response", None), "status_code", None)
        error_type = type(exc).__name__

    readback_task = asyncio.create_task(
        asyncio.wait_for(
            gns3.get_link_markers(
                project_uuid,
                link_uuid,
                max_response_bytes=_UPDATE_MARKERS_MAX_BYTES,
            ),
            timeout=_READ_TIMEOUT_SECONDS,
        )
    )
    try:
        raw_observed = await asyncio.wait_for(
            asyncio.shield(readback_task), timeout=_READ_TIMEOUT_SECONDS + 1
        )
        observed = _parse_link_markers(raw_observed)
    except asyncio.CancelledError as exc:
        try:
            await asyncio.wait_for(asyncio.shield(readback_task), timeout=_READ_TIMEOUT_SECONDS + 1)
        except Exception:
            pass
        raise request_cancelled or exc
    except Exception as exc:
        if request_cancelled is not None:
            raise request_cancelled
        return _marker_update_outcome(
            plan=fresh,
            fingerprint=fresh_fingerprint,
            controller_acknowledged=controller_acknowledged,
            response_status=response_status,
            error_type=error_type,
            observed=None,
            readback_error_type=type(exc).__name__,
        )
    if request_cancelled is not None:
        raise request_cancelled
    return _marker_update_outcome(
        plan=fresh,
        fingerprint=fresh_fingerprint,
        controller_acknowledged=controller_acknowledged,
        response_status=response_status,
        error_type=error_type,
        observed=observed,
    )


def _delete_fingerprint(payload: dict[str, Any]) -> str:
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return hmac.new(_DELETE_PLAN_KEY, canonical.encode("utf-8"), hashlib.sha256).hexdigest()


async def _read_marker_delete_snapshot(
    gns3: Any,
    project_id: str,
    link_id: str,
    marker_name: str,
) -> dict[str, Any]:
    projects = await asyncio.wait_for(
        gns3.get_projects(max_response_bytes=_DELETE_PROJECTS_MAX_BYTES),
        timeout=_READ_TIMEOUT_SECONDS,
    )
    if not isinstance(projects, list) or len(projects) > 10_000:
        raise ValueError("project inventory is invalid or exceeds its record bound")
    project_records: dict[str, dict[str, Any]] = {}
    for raw in projects:
        if not isinstance(raw, dict):
            raise ValueError("project inventory contains an invalid record")
        current_id = _canonical_uuid(raw.get("project_id"), "project_id")
        if current_id in project_records:
            raise ValueError("project inventory contains duplicate IDs")
        status = raw.get("status")
        if not isinstance(status, str) or not 1 <= len(status) <= 64:
            raise ValueError("project inventory contains an invalid status")
        project_records[current_id] = {"project_id": current_id, "status": status.casefold()}
    project = project_records.get(project_id)
    if project is None:
        raise ValueError("project is missing from the controller inventory")
    locked = await asyncio.wait_for(
        gns3.get_project_locked(project_id), timeout=_READ_TIMEOUT_SECONDS
    )
    if type(locked) is not bool:
        raise ValueError("project lock state is unknown")
    project = {**project, "locked": locked}

    raw_link, etag = await asyncio.wait_for(
        gns3.get_link_with_etag(project_id, link_id, max_response_bytes=_DELETE_LINK_MAX_BYTES),
        timeout=_READ_TIMEOUT_SECONDS,
    )
    detail, _markers_field_present = _link_detail_snapshot(raw_link, project_id, link_id)
    raw_markers = await asyncio.wait_for(
        gns3.get_link_markers(
            project_id, link_id, max_response_bytes=_DELETE_MARKERS_MAX_BYTES
        ),
        timeout=_READ_TIMEOUT_SECONDS,
    )
    markers = _parse_link_markers(raw_markers)
    marker = next((item for item in markers if item["marker_name"] == marker_name), None)
    if marker is None:
        raise ValueError("the exact marker is missing from the link inventory")
    endpoint_ids = sorted(
        _canonical_uuid(endpoint.node_id, "node_id") for endpoint in detail.nodes or []
    )
    capture_node_id = marker.get("capture_node_id")
    if capture_node_id is not None:
        capture_node_id = _canonical_uuid(capture_node_id, "capture_node_id")

    return {
        "server": _safe_server_identity(gns3),
        "project": project,
        "link": {
            "detail": detail.model_dump(exclude_none=True),
            "etag": etag if isinstance(etag, str) and len(etag) <= 512 else None,
        },
        "endpoint_node_ids": endpoint_ids,
        "marker_name": marker_name,
        "marker_before": marker,
        "capture_node_id": capture_node_id,
        "side_effects": [
            "Irreversible: GNS3 removes this marker from controller state and asks the capture-node compute to delete its PCAP file.",
            "The controller may swallow compute-side deletion errors; marker read-back cannot verify that the PCAP file was removed.",
            "The marker route has no If-Match; another GNS3 client can change state after the final re-read.",
        ],
    }


def _marker_delete_blockers(plan: dict[str, Any]) -> list[str]:
    blockers: list[str] = []
    if plan["project"]["status"] not in {"open", "opened"}:
        blockers.append("project_must_be_open")
    if plan["project"]["locked"]:
        blockers.append("project_must_be_unlocked")
    marker = plan["marker_before"]
    if marker.get("inherited_from") is not None:
        blockers.append("marker_is_inherited_use_project_definition")
    if plan["marker_name"].casefold().startswith("global"):
        blockers.append("reserved_global_marker_name")
    capture_node_id = plan["capture_node_id"]
    if capture_node_id is None or capture_node_id not in plan["endpoint_node_ids"]:
        blockers.append("marker_capture_node_is_missing_or_not_a_link_endpoint")
    return blockers


def _marker_delete_plan_result(
    plan: dict[str, Any],
    fingerprint: str,
    *,
    status: str,
    message: str,
    blockers: list[str] | None = None,
) -> str:
    link = plan["link"]["detail"]
    return _json_result(
        {
            "status": status,
            "message": message,
            "action": "delete",
            "target": {
                "project_id": plan["project"]["project_id"],
                "link_id": link["link_id"],
                "marker_name": plan["marker_name"],
            },
            "server": plan["server"],
            "project": plan["project"],
            "link": {
                "link_id": link["link_id"],
                "link_type": link.get("link_type"),
                "endpoint_node_ids": plan["endpoint_node_ids"],
            },
            "marker_before": plan["marker_before"],
            "side_effects": plan["side_effects"],
            "blockers": blockers or [],
            "plan_sha256": fingerprint,
            "confirmation_required": status == "ready_for_confirmation",
            "confirmation_scope": "The process-local HMAC expires when the MCP server restarts.",
            "next_action": (
                "Review the irreversible controller/PCAP deletion effects, then confirm with this plan_sha256."
                if status == "ready_for_confirmation"
                else None
            ),
            "snapshot_atomic": False,
        },
        max_bytes=_DELETE_OUTPUT_MAX_BYTES,
    )


def _marker_delete_outcome(
    *,
    plan: dict[str, Any],
    fingerprint: str,
    controller_acknowledged: bool,
    response_status: int | None,
    error_type: str | None,
    observed: list[dict[str, Any]] | None,
    readback_error_type: str | None = None,
) -> str:
    marker = next(
        (item for item in observed or [] if item["marker_name"] == plan["marker_name"]),
        None,
    )
    absent = observed is not None and marker is None
    unchanged = marker is not None and marker == plan["marker_before"]
    if controller_acknowledged and absent:
        status = "acknowledged"
        message = (
            "GNS3 acknowledged the deletion and bounded controller read-back shows the marker absent. "
            "The API cannot verify whether the compute deleted the marker PCAP."
        )
    elif (
        not controller_acknowledged
        and response_status is not None
        and 400 <= response_status < 500
        and unchanged
    ):
        status = "failed"
        message = "GNS3 rejected the deletion and read-back shows the marker unchanged; no retry was sent."
    else:
        status = "uncertain"
        message = (
            "Marker deletion may be partial; inspect controller state and compute-side PCAP cleanup "
            "before any retry."
        )
    return _json_result(
        {
            "status": status,
            "message": message,
            "action": "delete",
            "target": {
                "project_id": plan["project"]["project_id"],
                "link_id": plan["link"]["detail"]["link_id"],
                "marker_name": plan["marker_name"],
            },
            "controller_acknowledged": controller_acknowledged,
            "http_status": response_status,
            "error_type": error_type,
            "readback_error_type": readback_error_type,
            "controller_marker_absent": absent,
            "marker_observed": marker,
            "pcap_deletion_verified": False,
            "pcap_path_returned": False,
            "snapshot_atomic": False,
            "plan_sha256": fingerprint,
            "next_action": (
                "No automatic retry was sent. Verify compute-side PCAP cleanup separately if required."
                if status == "acknowledged"
                else "Inspect exact controller and compute state before any retry."
                if status == "uncertain"
                else "No automatic retry was sent."
            ),
        },
        max_bytes=_DELETE_OUTPUT_MAX_BYTES,
    )


async def link_markers_delete_impl(
    gns3: "IGns3Client",
    project_id: str,
    link_id: str,
    marker_name: str,
    *,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview, confirm once, and reconcile one irreversible private marker deletion."""
    try:
        project_uuid = _canonical_uuid(project_id, "project_id")
        link_uuid = _canonical_uuid(link_id, "link_id")
        marker_name = _marker_name(marker_name)
        if type(confirm) is not bool:
            raise ValueError("confirm must be a boolean")
    except (TypeError, ValueError):
        return _error("invalid_input", "invalid_marker_delete_arguments")

    try:
        plan = await asyncio.wait_for(
            _read_marker_delete_snapshot(gns3, project_uuid, link_uuid, marker_name),
            timeout=_DELETE_OPERATION_TIMEOUT_SECONDS,
        )
        blockers = _marker_delete_blockers(plan)
        fingerprint = _delete_fingerprint(plan)
    except asyncio.CancelledError:
        raise
    except asyncio.TimeoutError:
        return _error("timed_out", "marker_delete_preflight_deadline")
    except Exception as exc:
        status_code = getattr(getattr(exc, "response", None), "status_code", None)
        return _json_result(
            {
                "status": "blocked",
                "failure_category": "marker_delete_preflight_failed",
                "http_status": status_code,
                "error_type": _marker_preflight_error_type(exc),
            },
            max_bytes=_DELETE_OUTPUT_MAX_BYTES,
        )
    if blockers:
        return _marker_delete_plan_result(
            plan,
            fingerprint,
            status="blocked",
            message="No marker delete was sent because project or marker preconditions failed.",
            blockers=blockers,
        )
    if not confirm:
        return _marker_delete_plan_result(
            plan,
            fingerprint,
            status="ready_for_confirmation",
            message="Review the irreversible marker and PCAP deletion effects before confirming.",
        )
    if not isinstance(expected_plan_sha256, str) or re.fullmatch(
        r"[a-fA-F0-9]{64}", expected_plan_sha256
    ) is None:
        return _marker_delete_plan_result(
            plan,
            fingerprint,
            status="confirmation_required",
            message="No marker was deleted; provide the exact 64-character preview fingerprint.",
        )
    if not hmac.compare_digest(expected_plan_sha256.casefold(), fingerprint):
        return _marker_delete_plan_result(
            plan,
            fingerprint,
            status="plan_changed",
            message="Project, link or marker state changed; no DELETE was sent.",
        )

    try:
        fresh = await asyncio.wait_for(
            _read_marker_delete_snapshot(gns3, project_uuid, link_uuid, marker_name),
            timeout=_DELETE_OPERATION_TIMEOUT_SECONDS,
        )
        fresh_blockers = _marker_delete_blockers(fresh)
        fresh_fingerprint = _delete_fingerprint(fresh)
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        return _marker_delete_plan_result(
            plan,
            fingerprint,
            status="blocked",
            message="No marker was deleted because the bounded final recheck failed.",
            blockers=[type(exc).__name__],
        )
    if fresh_blockers:
        return _marker_delete_plan_result(
            fresh,
            fresh_fingerprint,
            status="blocked",
            message="No marker was deleted because project or marker preconditions changed.",
            blockers=fresh_blockers,
        )
    if not hmac.compare_digest(fresh_fingerprint, expected_plan_sha256.casefold()):
        return _marker_delete_plan_result(
            fresh,
            fresh_fingerprint,
            status="plan_changed",
            message="Project, link or marker state changed during the final recheck.",
        )

    try:
        ensure_mutations_allowed("delete private per-link traffic marker")
    except MutationPolicyError:
        return _marker_delete_plan_result(
            fresh,
            fresh_fingerprint,
            status="blocked",
            message="The process mutation policy blocked marker delete before dispatch.",
            blockers=["mutation_policy_read_only"],
        )
    except ValueError:
        return _marker_delete_plan_result(
            fresh,
            fresh_fingerprint,
            status="blocked",
            message="The configured mutation policy is invalid; no marker was deleted.",
            blockers=["invalid_mutation_policy"],
        )

    controller_acknowledged = False
    response_status: int | None = None
    error_type: str | None = None
    request_cancelled: asyncio.CancelledError | None = None
    try:
        await asyncio.wait_for(
            gns3.delete_link_marker(project_uuid, link_uuid, marker_name),
            timeout=_DELETE_DISPATCH_TIMEOUT_SECONDS,
        )
        response_status = 204
        controller_acknowledged = True
    except asyncio.CancelledError as exc:
        request_cancelled = exc
        error_type = type(exc).__name__
    except Exception as exc:
        response_status = getattr(getattr(exc, "response", None), "status_code", None)
        error_type = type(exc).__name__

    readback_task = asyncio.create_task(
        asyncio.wait_for(
            gns3.get_link_markers(
                project_uuid,
                link_uuid,
                max_response_bytes=_DELETE_MARKERS_MAX_BYTES,
            ),
            timeout=_READ_TIMEOUT_SECONDS,
        )
    )
    try:
        raw_observed = await asyncio.wait_for(
            asyncio.shield(readback_task), timeout=_READ_TIMEOUT_SECONDS + 1
        )
        observed = _parse_link_markers(raw_observed)
    except asyncio.CancelledError as exc:
        try:
            await asyncio.wait_for(asyncio.shield(readback_task), timeout=_READ_TIMEOUT_SECONDS + 1)
        except Exception:
            pass
        raise request_cancelled or exc
    except Exception as exc:
        if request_cancelled is not None:
            raise request_cancelled
        return _marker_delete_outcome(
            plan=fresh,
            fingerprint=fresh_fingerprint,
            controller_acknowledged=controller_acknowledged,
            response_status=response_status,
            error_type=error_type,
            observed=None,
            readback_error_type=type(exc).__name__,
        )
    if request_cancelled is not None:
        raise request_cancelled
    return _marker_delete_outcome(
        plan=fresh,
        fingerprint=fresh_fingerprint,
        controller_acknowledged=controller_acknowledged,
        response_status=response_status,
        error_type=error_type,
        observed=observed,
    )


class _DefinitionFanoutLimitError(ValueError):
    """Raised when a project-wide mutation would exceed the local link fan-out cap."""


def _definition_fingerprint(payload: dict[str, Any]) -> str:
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return hmac.new(
        _DEFINITION_CREATE_PLAN_KEY, canonical.encode("utf-8"), hashlib.sha256
    ).hexdigest()


def _definition_direction(value: Any) -> Any:
    return None if value in {None, "both"} else value


async def _read_project_marker_definition_snapshot(
    gns3: Any,
    project_id: str,
    definition_name: str,
    data_link_type: str | None,
    *,
    allow_orphaned_definition_name: bool = False,
) -> dict[str, Any]:
    _definition_name(definition_name)
    if data_link_type is not None and data_link_type not in {"DLT_EN10MB", *_SERIAL_DLT_TYPES}:
        raise ValueError("project marker definition DLT is outside the supported allowlist")
    raw_projects = await asyncio.wait_for(
        gns3.get_projects(max_response_bytes=_DEFINITION_PROJECTS_MAX_BYTES),
        timeout=_READ_TIMEOUT_SECONDS,
    )
    if not isinstance(raw_projects, list) or len(raw_projects) > 10_000:
        raise ValueError("project inventory is invalid or exceeds its record bound")
    projects: dict[str, dict[str, Any]] = {}
    for raw in raw_projects:
        if not isinstance(raw, dict):
            raise ValueError("project inventory contains an invalid record")
        current_id = _canonical_uuid(raw.get("project_id"), "project_id")
        if current_id in projects:
            raise ValueError("project inventory contains duplicate IDs")
        status = raw.get("status")
        if not isinstance(status, str) or not 1 <= len(status) <= 64:
            raise ValueError("project inventory contains an invalid status")
        projects[current_id] = {"project_id": current_id, "status": status.casefold()}
    project = projects.get(project_id)
    if project is None:
        raise ValueError("project is missing from the controller inventory")
    locked = await asyncio.wait_for(
        gns3.get_project_locked(project_id), timeout=_READ_TIMEOUT_SECONDS
    )
    if type(locked) is not bool:
        raise ValueError("project lock state is unknown")
    project = {**project, "locked": locked}

    raw_links, raw_nodes, raw_definitions, raw_markers = await asyncio.gather(
        asyncio.wait_for(
            gns3.get_links(project_id, max_response_bytes=_DEFINITION_LINKS_MAX_BYTES),
            timeout=_READ_TIMEOUT_SECONDS,
        ),
        asyncio.wait_for(
            gns3.get_nodes(project_id, max_response_bytes=_DEFINITION_NODES_MAX_BYTES),
            timeout=_READ_TIMEOUT_SECONDS,
        ),
        asyncio.wait_for(
            gns3.get_project_marker_definitions(
                project_id, max_response_bytes=_DEFINITION_MARKERS_MAX_BYTES
            ),
            timeout=_READ_TIMEOUT_SECONDS,
        ),
        asyncio.wait_for(
            gns3.get_project_markers(
                project_id, max_response_bytes=_DEFINITION_MARKERS_MAX_BYTES
            ),
            timeout=_READ_TIMEOUT_SECONDS,
        ),
    )

    definitions = _parse_definitions(raw_definitions)
    current_definition = next(
        (item for item in definitions if item["definition_name"] == definition_name),
        None,
    )
    effective_dlt = data_link_type
    if effective_dlt is None:
        effective_dlt = (
            current_definition.get("data_link_type") or "DLT_EN10MB"
            if current_definition is not None
            else "DLT_EN10MB"
        )
    if effective_dlt not in {"DLT_EN10MB", *_SERIAL_DLT_TYPES}:
        raise ValueError("stored project marker definition DLT is outside the supported allowlist")

    if not isinstance(raw_links, list):
        raise ValueError("project link inventory is invalid")
    if len(raw_links) > _DEFINITION_LINK_MAX_RECORDS:
        raise _DefinitionFanoutLimitError("project link inventory exceeds the 64-link fan-out cap")
    if not isinstance(raw_nodes, list) or len(raw_nodes) > _DEFINITION_NODE_MAX_RECORDS:
        raise ValueError("project node inventory is invalid or exceeds its record bound")

    node_types: dict[str, str] = {}
    for raw_node in raw_nodes:
        if not isinstance(raw_node, dict):
            raise ValueError("project node inventory contains an invalid record")
        node_id = _canonical_uuid(raw_node.get("node_id"), "node_id")
        if _canonical_uuid(raw_node.get("project_id"), "project_id") != project_id:
            raise ValueError("project node inventory contains a node from another project")
        node_type = raw_node.get("node_type")
        if not isinstance(node_type, str) or not 1 <= len(node_type) <= 64:
            raise ValueError("project node inventory contains an invalid node type")
        if node_id in node_types:
            raise ValueError("project node inventory contains duplicate IDs")
        node_types[node_id] = node_type

    all_links: list[dict[str, Any]] = []
    seen_link_ids: set[str] = set()
    for raw_link in raw_links:
        if not isinstance(raw_link, dict):
            raise ValueError("project link inventory contains an invalid record")
        link_id = _canonical_uuid(raw_link.get("link_id"), "link_id")
        if link_id in seen_link_ids:
            raise ValueError("project link inventory contains duplicate IDs")
        seen_link_ids.add(link_id)
        detail, _has_link_markers = _link_detail_snapshot(raw_link, project_id, link_id)
        if detail.link_type not in {"ethernet", "serial"}:
            raise ValueError("project link inventory contains an unknown link type")
        endpoints: list[dict[str, str]] = []
        for endpoint in detail.nodes or []:
            node_type = node_types.get(endpoint.node_id)
            if node_type is None:
                raise ValueError("a project link endpoint is missing from the node inventory")
            endpoints.append({"node_id": endpoint.node_id, "node_type": node_type})
        capable = [
            item
            for item in endpoints
            if item["node_type"].casefold() in _MARKER_CAPABLE_TYPES
        ]
        record = {
            "link_id": link_id,
            "link_type": detail.link_type,
            "endpoints": endpoints,
            "marker_capable_endpoint_ids": sorted(item["node_id"] for item in capable),
        }
        all_links.append(record)

    all_links.sort(key=lambda item: item["link_id"])
    eligible_links, skipped_links = _definition_link_partition(all_links, effective_dlt)

    marker_inventory = _parse_project_markers(raw_markers)
    inherited_by_definition: dict[str, set[str]] = {}
    for marker in marker_inventory:
        inherited_from = marker.get("inherited_from")
        if inherited_from is not None:
            inherited_by_definition.setdefault(inherited_from, set()).add(marker["link_id"])
    definition_names = {item["definition_name"] for item in definitions}
    orphaned_definitions = set(inherited_by_definition).difference(definition_names)
    if allow_orphaned_definition_name:
        orphaned_definitions.discard(definition_name)
    if orphaned_definitions:
        raise ValueError("project contains inherited markers without a matching definition")
    for definition in definitions:
        bound = set(definition["link_ids"])
        observed = inherited_by_definition.get(definition["definition_name"], set())
        if bound != observed:
            raise ValueError("definition link IDs disagree with inherited project markers")

    return {
        "server": _safe_server_identity(gns3),
        "project": project,
        "all_links": all_links,
        "links": eligible_links + skipped_links,
        "eligible_links": eligible_links,
        "skipped_links": skipped_links,
        "definitions": definitions,
        "project_markers": marker_inventory,
        "definition_name": definition_name,
        "data_link_type": effective_dlt,
    }


def _definition_link_partition(
    all_links: list[dict[str, Any]], data_link_type: str
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    eligible: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    for link in all_links:
        dlt_compatible = link["link_type"] == "ethernet" or data_link_type in _SERIAL_DLT_TYPES
        if not dlt_compatible:
            skipped.append({**link, "reason": "definition_dlt_does_not_match_link_type"})
        elif not link["marker_capable_endpoint_ids"]:
            skipped.append({**link, "reason": "no_marker_capable_endpoint"})
        else:
            eligible.append(link)
    return eligible, skipped


async def _read_project_definition_create_snapshot(
    gns3: Any,
    project_id: str,
    request: TrafficMarkerDefinitionCreateRequest,
) -> dict[str, Any]:
    snapshot = await _read_project_marker_definition_snapshot(
        gns3,
        project_id,
        request.definition_name,
        request.data_link_type,
    )
    return {**snapshot, "request": request.model_dump(mode="json", exclude_none=True)}


def _definition_create_blockers(snapshot: dict[str, Any]) -> list[str]:
    blockers: list[str] = []
    if snapshot["project"]["status"] not in {"open", "opened"}:
        blockers.append("project_must_be_open")
    if snapshot["project"]["locked"]:
        blockers.append("project_must_be_unlocked")
    name = snapshot["request"]["definition_name"]
    if any(item["definition_name"] == name for item in snapshot["definitions"]):
        blockers.append("definition_name_already_exists")
    return blockers


def _definition_create_plan_result(
    snapshot: dict[str, Any],
    fingerprint: str,
    *,
    status: str,
    message: str,
    blockers: list[str] | None = None,
) -> str:
    return _json_result(
        {
            "status": status,
            "message": message,
            "action": "definition_create",
            "target": {
                "project_id": snapshot["project"]["project_id"],
                "definition_name": snapshot["request"]["definition_name"],
            },
            "server": snapshot["server"],
            "project": snapshot["project"],
            "requested_definition": snapshot["request"],
            "fanout": {
                "link_limit": _DEFINITION_LINK_MAX_RECORDS,
                "project_link_count": len(snapshot["links"]),
                "eligible_link_ids": [item["link_id"] for item in snapshot["eligible_links"]],
                "eligible_links": snapshot["eligible_links"],
                "skipped_links": snapshot["skipped_links"],
                "existing_definition_count": len(snapshot["definitions"]),
                "existing_inherited_marker_count": sum(
                    item.get("inherited_from") == snapshot["request"]["definition_name"]
                    for item in snapshot["project_markers"]
                ),
            },
            "side_effects": [
                "GNS3 stores the project definition and fans it out to eligible existing links; links without a marker-capable endpoint or with a different link-layer type are skipped.",
                "The controller has no transaction/rollback for the per-compute fan-out and may suppress individual compute errors.",
                "A successful controller response and read-back do not prove that every compute installed the marker.",
                "GNS3 marker definition routes have no If-Match; another controller client can race after the final recheck.",
            ],
            "blockers": blockers or [],
            "plan_sha256": fingerprint,
            "confirmation_required": status == "ready_for_confirmation",
            "confirmation_scope": "The process-local HMAC expires when the MCP server restarts.",
            "next_action": (
                "Review the definition and complete eligible-link fan-out, then repeat with confirm=true and this plan_sha256."
                if status == "ready_for_confirmation"
                else None
            ),
            "snapshot_atomic": False,
            "limits": {
                "project_links": _DEFINITION_LINK_MAX_RECORDS,
                "project_nodes": _DEFINITION_NODE_MAX_RECORDS,
                "project_markers": _PROJECT_MARKER_MAX_RECORDS,
                "definitions": _DEFINITION_MAX_RECORDS,
                "response_bytes": {
                    "projects": _DEFINITION_PROJECTS_MAX_BYTES,
                    "links": _DEFINITION_LINKS_MAX_BYTES,
                    "nodes": _DEFINITION_NODES_MAX_BYTES,
                    "markers_and_definitions": _DEFINITION_MARKERS_MAX_BYTES,
                },
                "output_bytes": _DEFINITION_OUTPUT_MAX_BYTES,
            },
        },
        max_bytes=_DEFINITION_OUTPUT_MAX_BYTES,
    )


def _definition_create_state_matches(
    definition: dict[str, Any],
    request: TrafficMarkerDefinitionCreateRequest,
) -> bool:
    return (
        definition.get("bpf") == request.bpf
        and definition.get("tag") == request.tag
        and _definition_direction(definition.get("direction")) is None
        and definition.get("color") == request.color
        and definition.get("highlight_duration") == request.highlight_duration
        and definition.get("data_link_type") == request.data_link_type
        and definition.get("paused", False) is False
    )


def _definition_create_fanout_matches(
    snapshot: dict[str, Any],
    request: TrafficMarkerDefinitionCreateRequest,
) -> tuple[bool, list[str], list[str]]:
    definition = next(
        (
            item
            for item in snapshot["definitions"]
            if item["definition_name"] == request.definition_name
        ),
        None,
    )
    if definition is None:
        return False, [], []
    expected = {item["link_id"] for item in snapshot["eligible_links"]}
    observed_definition = set(definition["link_ids"])
    copies = [
        item
        for item in snapshot["project_markers"]
        if item.get("inherited_from") == request.definition_name
    ]
    observed_copies = {item["link_id"] for item in copies}
    link_types = {item["link_id"]: item["link_type"] for item in snapshot["eligible_links"]}
    expected_direction = None
    copies_match = all(
        item.get("bpf") == request.bpf
        and item.get("tag") == request.tag
        and item.get("enabled", True) is True
        and item.get("color") == request.color
        and item.get("highlight_duration") == request.highlight_duration
        and _definition_direction(item.get("direction")) == expected_direction
        and item.get("data_link_type")
        == (
            "DLT_EN10MB"
            if link_types.get(item["link_id"]) == "ethernet"
            else request.data_link_type
        )
        for item in copies
    )
    matches = (
        _definition_create_state_matches(definition, request)
        and observed_definition == expected
        and observed_copies == expected
        and len(copies) == len(observed_copies)
        and copies_match
    )
    return matches, sorted(observed_definition), sorted(observed_copies)


def _definition_create_outcome(
    *,
    before: dict[str, Any],
    request: TrafficMarkerDefinitionCreateRequest,
    fingerprint: str,
    controller_acknowledged: bool,
    response_status: int | None,
    error_type: str | None,
    observed: dict[str, Any] | None,
    readback_error_type: str | None = None,
) -> str:
    definition = None
    definition_matches = False
    fanout_matches = False
    observed_definition_links: list[str] = []
    observed_marker_links: list[str] = []
    if observed is not None:
        definition = next(
            (
                item
                for item in observed["definitions"]
                if item["definition_name"] == request.definition_name
            ),
            None,
        )
        if definition is not None:
            definition_matches = _definition_create_state_matches(definition, request)
            fanout_matches, observed_definition_links, observed_marker_links = (
                _definition_create_fanout_matches(observed, request)
            )
    definition_present = definition is not None
    if controller_acknowledged and definition_matches and fanout_matches:
        status = "acknowledged"
        message = "GNS3 acknowledged the project definition and bounded read-back matches the expected inherited marker fan-out. Compute installation is not independently verified."
    elif definition_matches and fanout_matches:
        status = "uncertain"
        message = "Controller read-back matches the requested definition and fan-out, but the mutation response was not confirmed; another client may have created the same state."
    elif definition_present:
        status = "partial"
        message = "The project definition exists, but its stored fields or inherited-link fan-out differ from the bounded preflight projection. Compute convergence is unverified."
    elif (
        not controller_acknowledged
        and response_status is not None
        and 400 <= response_status < 500
        and observed is not None
        and observed["definitions"] == before["definitions"]
        and observed["project_markers"] == before["project_markers"]
    ):
        status = "failed"
        message = "GNS3 rejected definition creation and bounded controller inventories remained unchanged; no retry was sent."
    else:
        status = "uncertain"
        message = "Definition creation may have been applied or partially fanned out; inspect this project before retrying."

    return _json_result(
        {
            "status": status,
            "message": message,
            "action": "definition_create",
            "target": {
                "project_id": before["project"]["project_id"],
                "definition_name": request.definition_name,
            },
            "controller_acknowledged": controller_acknowledged,
            "http_status": response_status,
            "error_type": error_type,
            "readback_error_type": readback_error_type,
            "definition_state_matches": definition_matches,
            "fanout_matches": fanout_matches,
            "expected_eligible_link_ids": [
                item["link_id"] for item in before["eligible_links"]
            ],
            "observed_definition_link_ids": observed_definition_links,
            "observed_inherited_marker_link_ids": observed_marker_links,
            "definition_observed": definition,
            "compute_effect_verified": False,
            "pcap_deletion_verified": False,
            "snapshot_atomic": False,
            "plan_sha256": fingerprint,
            "next_action": (
                "Review definitions and inherited marker records before any retry."
                if status in {"partial", "uncertain"}
                else "No automatic retry was sent."
            ),
        },
        max_bytes=_DEFINITION_OUTPUT_MAX_BYTES,
    )


async def link_markers_definition_create_impl(
    gns3: "IGns3Client",
    project_id: str,
    request: TrafficMarkerDefinitionCreateRequest,
    *,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview, confirm once, and reconcile project-wide marker definition creation."""
    try:
        project_uuid = _canonical_uuid(project_id, "project_id")
        if not isinstance(request, TrafficMarkerDefinitionCreateRequest):
            raise ValueError("marker definition create request is invalid")
        if type(confirm) is not bool:
            raise ValueError("confirm must be a boolean")
    except (TypeError, ValueError):
        return _error("invalid_input", "invalid_marker_definition_create_arguments")

    try:
        snapshot = await asyncio.wait_for(
            _read_project_definition_create_snapshot(gns3, project_uuid, request),
            timeout=_DEFINITION_OPERATION_TIMEOUT_SECONDS,
        )
        blockers = _definition_create_blockers(snapshot)
        fingerprint = _definition_fingerprint(snapshot)
    except asyncio.CancelledError:
        raise
    except _DefinitionFanoutLimitError:
        return _json_result(
            {
                "status": "blocked",
                "action": "definition_create",
                "failure_category": "project_link_fanout_limit_exceeded",
                "link_limit": _DEFINITION_LINK_MAX_RECORDS,
                "message": "No definition request was sent because the project exceeds the bounded 64-link fan-out limit.",
            },
            max_bytes=_DEFINITION_OUTPUT_MAX_BYTES,
        )
    except asyncio.TimeoutError:
        return _error("timed_out", "marker_definition_create_preflight_deadline")
    except Exception as exc:
        status_code = getattr(getattr(exc, "response", None), "status_code", None)
        return _json_result(
            {
                "status": "blocked",
                "failure_category": "marker_definition_create_preflight_failed",
                "http_status": status_code,
                "error_type": _marker_preflight_error_type(exc),
            },
            max_bytes=_DEFINITION_OUTPUT_MAX_BYTES,
        )

    if blockers:
        return _definition_create_plan_result(
            snapshot,
            fingerprint,
            status="blocked",
            message="No definition request was sent because project or definition preconditions failed.",
            blockers=blockers,
        )
    if not confirm:
        return _definition_create_plan_result(
            snapshot,
            fingerprint,
            status="ready_for_confirmation",
            message="Review the project definition, every eligible link, and the non-atomic compute fan-out before confirming.",
        )
    if not isinstance(expected_plan_sha256, str) or re.fullmatch(
        r"[a-fA-F0-9]{64}", expected_plan_sha256
    ) is None:
        return _definition_create_plan_result(
            snapshot,
            fingerprint,
            status="confirmation_required",
            message="No definition request was sent; provide the exact 64-character preview fingerprint.",
        )
    if not hmac.compare_digest(expected_plan_sha256.casefold(), fingerprint):
        return _definition_create_plan_result(
            snapshot,
            fingerprint,
            status="plan_changed",
            message="The project, link eligibility, definition inventory, inherited markers, or request changed; no POST was sent.",
        )

    try:
        fresh = await asyncio.wait_for(
            _read_project_definition_create_snapshot(gns3, project_uuid, request),
            timeout=_DEFINITION_OPERATION_TIMEOUT_SECONDS,
        )
        fresh_blockers = _definition_create_blockers(fresh)
        fresh_fingerprint = _definition_fingerprint(fresh)
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        return _definition_create_plan_result(
            snapshot,
            fingerprint,
            status="blocked",
            message="No definition request was sent because the bounded final recheck failed.",
            blockers=[type(exc).__name__],
        )
    if fresh_blockers:
        return _definition_create_plan_result(
            fresh,
            fresh_fingerprint,
            status="blocked",
            message="No definition request was sent because project or definition preconditions changed.",
            blockers=fresh_blockers,
        )
    if not hmac.compare_digest(fresh_fingerprint, expected_plan_sha256.casefold()):
        return _definition_create_plan_result(
            fresh,
            fresh_fingerprint,
            status="plan_changed",
            message="The project, link eligibility, definition inventory, inherited markers, or request changed during recheck.",
        )

    try:
        ensure_mutations_allowed("create project-wide traffic marker definition")
    except MutationPolicyError:
        return _definition_create_plan_result(
            fresh,
            fresh_fingerprint,
            status="blocked",
            message="The process mutation policy blocked definition creation before dispatch.",
            blockers=["mutation_policy_read_only"],
        )
    except ValueError:
        return _definition_create_plan_result(
            fresh,
            fresh_fingerprint,
            status="blocked",
            message="The configured mutation policy is invalid; no definition request was sent.",
            blockers=["invalid_mutation_policy"],
        )

    controller_acknowledged = False
    response_status: int | None = None
    error_type: str | None = None
    request_cancelled: asyncio.CancelledError | None = None
    try:
        response = await asyncio.wait_for(
            gns3.create_project_marker_definition(
                project_uuid,
                request,
                max_response_bytes=_DEFINITION_RESPONSE_MAX_BYTES,
            ),
            timeout=_DEFINITION_DISPATCH_TIMEOUT_SECONDS,
        )
        response_status = 201
        response_state = TrafficMarkerDefinitionMutationResponse.model_validate(response)
        controller_acknowledged = True
        if not _definition_create_state_matches(
            response_state.model_dump(exclude_none=True), request
        ):
            error_type = "MarkerDefinitionCreateResponseMismatch"
    except asyncio.CancelledError as exc:
        request_cancelled = exc
        error_type = type(exc).__name__
    except Exception as exc:
        response_status = getattr(getattr(exc, "response", None), "status_code", None)
        error_type = type(exc).__name__

    readback_task = asyncio.create_task(
        asyncio.wait_for(
            _read_project_definition_create_snapshot(gns3, project_uuid, request),
            timeout=_DEFINITION_OPERATION_TIMEOUT_SECONDS,
        )
    )
    try:
        observed = await asyncio.wait_for(
            asyncio.shield(readback_task), timeout=_DEFINITION_OPERATION_TIMEOUT_SECONDS + 1
        )
    except asyncio.CancelledError as exc:
        try:
            await asyncio.wait_for(
                asyncio.shield(readback_task), timeout=_DEFINITION_OPERATION_TIMEOUT_SECONDS + 1
            )
        except Exception:
            pass
        raise request_cancelled or exc
    except Exception as exc:
        if request_cancelled is not None:
            raise request_cancelled
        return _definition_create_outcome(
            before=fresh,
            request=request,
            fingerprint=fresh_fingerprint,
            controller_acknowledged=controller_acknowledged,
            response_status=response_status,
            error_type=error_type,
            observed=None,
            readback_error_type=type(exc).__name__,
        )
    if request_cancelled is not None:
        raise request_cancelled
    return _definition_create_outcome(
        before=fresh,
        request=request,
        fingerprint=fresh_fingerprint,
        controller_acknowledged=controller_acknowledged,
        response_status=response_status,
        error_type=error_type,
        observed=observed,
    )


def _definition_update_fingerprint(payload: dict[str, Any]) -> str:
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return hmac.new(
        _DEFINITION_UPDATE_PLAN_KEY, canonical.encode("utf-8"), hashlib.sha256
    ).hexdigest()


async def _read_project_definition_update_snapshot(
    gns3: Any,
    project_id: str,
    definition_name: str,
    request: TrafficMarkerDefinitionUpdateRequest,
) -> dict[str, Any]:
    snapshot = await _read_project_marker_definition_snapshot(
        gns3, project_id, definition_name, None
    )
    current = next(
        (
            item
            for item in snapshot["definitions"]
            if item["definition_name"] == definition_name
        ),
        None,
    )
    requested = request.model_dump(mode="json", exclude_unset=True)
    effective: dict[str, Any] = {}
    if current is not None:
        current_dlt = current.get("data_link_type") or "DLT_EN10MB"
        for field, value in requested.items():
            if field == "direction":
                if _definition_direction(current.get("direction")) is not None:
                    effective[field] = "both"
            elif field == "data_link_type":
                if value != current_dlt:
                    effective[field] = value
            elif current.get(field) != value:
                effective[field] = value
        target_dlt = effective.get("data_link_type", current_dlt)
        before_eligible, before_skipped = _definition_link_partition(
            snapshot["all_links"], current_dlt
        )
        after_eligible, after_skipped = _definition_link_partition(
            snapshot["all_links"], target_dlt
        )
        actual_link_ids = sorted(current["link_ids"])
        projected_before_ids = sorted(item["link_id"] for item in before_eligible)
        expected_link_ids = sorted(item["link_id"] for item in after_eligible)
        expected_definition = {
            field: current.get(field)
            for field in (
                "bpf",
                "tag",
                "direction",
                "color",
                "highlight_duration",
                "data_link_type",
                "paused",
            )
        }
        for field, value in effective.items():
            expected_definition[field] = None if field == "direction" else value
        if "data_link_type" in effective:
            expected_definition["data_link_type"] = effective["data_link_type"]
        expected_definition["link_ids"] = expected_link_ids
    else:
        current_dlt = "DLT_EN10MB"
        target_dlt = current_dlt
        before_eligible, before_skipped = _definition_link_partition(
            snapshot["all_links"], current_dlt
        )
        after_eligible, after_skipped = before_eligible, before_skipped
        actual_link_ids = []
        projected_before_ids = sorted(item["link_id"] for item in before_eligible)
        expected_link_ids = []
        expected_definition = None

    snapshot.update(
        {
            "definition_name": definition_name,
            "current_definition": current,
            "requested_changes": requested,
            "effective_changes": effective,
            "current_data_link_type": current_dlt,
            "target_data_link_type": target_dlt,
            "fanout_before_eligible": before_eligible,
            "fanout_before_skipped": before_skipped,
            "fanout_after_eligible": after_eligible,
            "fanout_after_skipped": after_skipped,
            "actual_before_link_ids": actual_link_ids,
            "projected_before_link_ids": projected_before_ids,
            "expected_after_link_ids": expected_link_ids,
            "expected_definition": expected_definition,
        }
    )
    return snapshot


def _definition_update_blockers(snapshot: dict[str, Any]) -> list[str]:
    blockers: list[str] = []
    if snapshot["project"]["status"] not in {"open", "opened"}:
        blockers.append("project_must_be_open")
    if snapshot["project"]["locked"]:
        blockers.append("project_must_be_unlocked")
    if snapshot["current_definition"] is None:
        blockers.append("definition_not_found")
        return blockers
    if not snapshot["effective_changes"]:
        blockers.append("no_effective_definition_change")
    if (
        "data_link_type" not in snapshot["effective_changes"]
        and snapshot["actual_before_link_ids"] != snapshot["projected_before_link_ids"]
    ):
        blockers.append("current_fanout_does_not_match_topology_projection")
    return blockers


def _definition_update_plan_result(
    snapshot: dict[str, Any],
    fingerprint: str,
    *,
    status: str,
    message: str,
    blockers: list[str] | None = None,
) -> str:
    current = snapshot["current_definition"]
    before_ids = snapshot["actual_before_link_ids"]
    expected_ids = snapshot["expected_after_link_ids"]
    before_set = set(before_ids)
    after_set = set(expected_ids)
    return _json_result(
        {
            "status": status,
            "message": message,
            "action": "definition_update",
            "target": {
                "project_id": snapshot["project"]["project_id"],
                "definition_name": snapshot["definition_name"],
            },
            "server": snapshot["server"],
            "project": snapshot["project"],
            "definition_before": current,
            "requested_changes": snapshot["requested_changes"],
            "effective_changes": snapshot["effective_changes"],
            "fanout": {
                "link_limit": _DEFINITION_LINK_MAX_RECORDS,
                "project_link_count": len(snapshot["all_links"]),
                "existing_link_ids": before_ids,
                "projected_current_link_ids": snapshot["projected_before_link_ids"],
                "expected_after_link_ids": expected_ids,
                "added_link_ids": sorted(after_set - before_set),
                "removed_link_ids": sorted(before_set - after_set),
                "eligible_links_after": snapshot["fanout_after_eligible"],
                "skipped_links_after": snapshot["fanout_after_skipped"],
            },
            "side_effects": [
                "A BPF, tag, or direction change may rebuild each inherited marker and flush/reopen its PCAP session.",
                "Changing data_link_type removes and re-fans-out inherited copies; Ethernet remains EN10MB while serial links need a WAN DLT.",
                "GNS3 has no transaction/rollback for project fan-out and may suppress individual compute errors; read-back proves controller state only.",
                "GNS3 marker definition routes have no If-Match; another controller client can race after the final recheck.",
            ],
            "blockers": blockers or [],
            "plan_sha256": fingerprint,
            "confirmation_required": status == "ready_for_confirmation",
            "confirmation_scope": "The process-local HMAC expires when the MCP server restarts.",
            "next_action": (
                "Review the exact update and current/target fan-out, then repeat with confirm=true and this plan_sha256."
                if status == "ready_for_confirmation"
                else None
            ),
            "snapshot_atomic": False,
            "limits": {
                "project_links": _DEFINITION_LINK_MAX_RECORDS,
                "project_nodes": _DEFINITION_NODE_MAX_RECORDS,
                "project_markers": _PROJECT_MARKER_MAX_RECORDS,
                "definitions": _DEFINITION_MAX_RECORDS,
                "output_bytes": _DEFINITION_OUTPUT_MAX_BYTES,
            },
        },
        max_bytes=_DEFINITION_OUTPUT_MAX_BYTES,
    )


def _definition_update_state_matches(
    observed: dict[str, Any], snapshot: dict[str, Any]
) -> tuple[bool, list[str], list[str]]:
    definition = next(
        (
            item
            for item in observed["definitions"]
            if item["definition_name"] == snapshot["definition_name"]
        ),
        None,
    )
    if definition is None:
        return False, [], []
    expected = snapshot["expected_definition"]
    fields_match = all(
        (
            _definition_direction(definition.get(field))
            == _definition_direction(expected.get(field))
            if field == "direction"
            else definition.get(field) == expected.get(field)
        )
        for field in (
            "bpf",
            "tag",
            "direction",
            "color",
            "highlight_duration",
            "data_link_type",
            "paused",
        )
    )
    observed_definition_ids = set(definition["link_ids"])
    observed_copies = [
        item
        for item in observed["project_markers"]
        if item.get("inherited_from") == snapshot["definition_name"]
    ]
    observed_copy_ids = {item["link_id"] for item in observed_copies}
    target_dlt = snapshot["target_data_link_type"]
    link_types = {
        item["link_id"]: item["link_type"]
        for item in snapshot["fanout_after_eligible"]
    }
    copies_match = all(
        item.get("bpf") == expected.get("bpf")
        and item.get("tag") == expected.get("tag")
        and item.get("enabled", True) is (not bool(expected.get("paused", False)))
        and item.get("color") == expected.get("color")
        and item.get("highlight_duration") == expected.get("highlight_duration")
        and _definition_direction(item.get("direction"))
        == _definition_direction(expected.get("direction"))
        and item.get("data_link_type")
        == (
            "DLT_EN10MB"
            if link_types.get(item["link_id"]) == "ethernet"
            else target_dlt
        )
        for item in observed_copies
    )
    expected_ids = set(snapshot["expected_after_link_ids"])
    matches = (
        fields_match
        and observed_definition_ids == expected_ids
        and observed_copy_ids == expected_ids
        and len(observed_copies) == len(observed_copy_ids)
        and copies_match
    )
    return matches, sorted(observed_definition_ids), sorted(observed_copy_ids)


def _definition_update_outcome(
    *,
    before: dict[str, Any],
    fingerprint: str,
    controller_acknowledged: bool,
    response_status: int | None,
    error_type: str | None,
    observed: dict[str, Any] | None,
    readback_error_type: str | None = None,
) -> str:
    definition = None
    matches = False
    observed_definition_ids: list[str] = []
    observed_copy_ids: list[str] = []
    if observed is not None:
        definition = next(
            (
                item
                for item in observed["definitions"]
                if item["definition_name"] == before["definition_name"]
            ),
            None,
        )
        if definition is not None:
            matches, observed_definition_ids, observed_copy_ids = (
                _definition_update_state_matches(observed, before)
            )
    if controller_acknowledged and matches:
        status = "acknowledged"
        message = "GNS3 acknowledged the update and bounded controller read-back matches the expected definition and inherited-link fan-out. Compute effects are not independently verified."
    elif matches:
        status = "uncertain"
        message = "Controller read-back matches the requested update, but the mutation response was not confirmed; another client may have made the same change."
    elif definition is not None:
        status = "partial"
        message = "The project definition exists, but its stored fields or inherited copies differ from the expected post-update state."
    elif (
        not controller_acknowledged
        and response_status is not None
        and 400 <= response_status < 500
        and observed is not None
        and observed["definitions"] == before["definitions"]
        and observed["project_markers"] == before["project_markers"]
    ):
        status = "failed"
        message = "GNS3 rejected definition update and bounded controller inventories remained unchanged; no retry was sent."
    else:
        status = "uncertain"
        message = "Definition update may have been applied or partially fanned out; inspect this project before retrying."
    return _json_result(
        {
            "status": status,
            "message": message,
            "action": "definition_update",
            "target": {
                "project_id": before["project"]["project_id"],
                "definition_name": before["definition_name"],
            },
            "controller_acknowledged": controller_acknowledged,
            "http_status": response_status,
            "error_type": error_type,
            "readback_error_type": readback_error_type,
            "definition_matches": matches,
            "expected_after_link_ids": before["expected_after_link_ids"],
            "observed_definition_link_ids": observed_definition_ids,
            "observed_inherited_marker_link_ids": observed_copy_ids,
            "definition_observed": definition,
            "compute_effect_verified": False,
            "pcap_effect_verified": False,
            "snapshot_atomic": False,
            "plan_sha256": fingerprint,
            "next_action": (
                "Inspect the definition, inherited marker records, and affected computes before any retry."
                if status in {"partial", "uncertain"}
                else "No automatic retry was sent."
            ),
        },
        max_bytes=_DEFINITION_OUTPUT_MAX_BYTES,
    )


async def link_markers_definition_update_impl(
    gns3: "IGns3Client",
    project_id: str,
    definition_name: str,
    request: TrafficMarkerDefinitionUpdateRequest,
    *,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview, confirm once, and reconcile an update to one global marker definition."""
    try:
        project_uuid = _canonical_uuid(project_id, "project_id")
        name = _definition_name(definition_name)
        if name.casefold().startswith("global"):
            raise ValueError("global prefix is reserved")
        if not isinstance(request, TrafficMarkerDefinitionUpdateRequest):
            raise ValueError("marker definition update request is invalid")
        if type(confirm) is not bool:
            raise ValueError("confirm must be a boolean")
    except (TypeError, ValueError):
        return _error("invalid_input", "invalid_marker_definition_update_arguments")

    try:
        snapshot = await asyncio.wait_for(
            _read_project_definition_update_snapshot(gns3, project_uuid, name, request),
            timeout=_DEFINITION_OPERATION_TIMEOUT_SECONDS,
        )
        blockers = _definition_update_blockers(snapshot)
        fingerprint = _definition_update_fingerprint(snapshot)
    except asyncio.CancelledError:
        raise
    except _DefinitionFanoutLimitError:
        return _json_result(
            {
                "status": "blocked",
                "action": "definition_update",
                "failure_category": "project_link_fanout_limit_exceeded",
                "link_limit": _DEFINITION_LINK_MAX_RECORDS,
            },
            max_bytes=_DEFINITION_OUTPUT_MAX_BYTES,
        )
    except asyncio.TimeoutError:
        return _error("timed_out", "marker_definition_update_preflight_deadline")
    except Exception as exc:
        return _json_result(
            {
                "status": "blocked",
                "failure_category": "marker_definition_update_preflight_failed",
                "http_status": getattr(getattr(exc, "response", None), "status_code", None),
                "error_type": _marker_preflight_error_type(exc),
            },
            max_bytes=_DEFINITION_OUTPUT_MAX_BYTES,
        )

    if blockers:
        return _definition_update_plan_result(
            snapshot,
            fingerprint,
            status="blocked",
            message="No definition update was sent because project, definition, or fan-out preconditions failed.",
            blockers=blockers,
        )
    if not confirm:
        return _definition_update_plan_result(
            snapshot,
            fingerprint,
            status="ready_for_confirmation",
            message="Review the typed patch, expected current/target links, and possible PCAP rebuilds before confirming.",
        )
    if not isinstance(expected_plan_sha256, str) or re.fullmatch(
        r"[a-fA-F0-9]{64}", expected_plan_sha256
    ) is None:
        return _definition_update_plan_result(
            snapshot,
            fingerprint,
            status="confirmation_required",
            message="No update was sent; provide the exact 64-character preview fingerprint.",
        )
    if not hmac.compare_digest(expected_plan_sha256.casefold(), fingerprint):
        return _definition_update_plan_result(
            snapshot,
            fingerprint,
            status="plan_changed",
            message="Project state, inherited copies, fan-out eligibility, or requested changes differ from the preview.",
        )

    try:
        fresh = await asyncio.wait_for(
            _read_project_definition_update_snapshot(gns3, project_uuid, name, request),
            timeout=_DEFINITION_OPERATION_TIMEOUT_SECONDS,
        )
        fresh_blockers = _definition_update_blockers(fresh)
        fresh_fingerprint = _definition_update_fingerprint(fresh)
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        return _definition_update_plan_result(
            snapshot,
            fingerprint,
            status="blocked",
            message="No update was sent because the bounded final recheck failed.",
            blockers=[type(exc).__name__],
        )
    if fresh_blockers:
        return _definition_update_plan_result(
            fresh,
            fresh_fingerprint,
            status="blocked",
            message="No update was sent because project, definition, or fan-out preconditions changed.",
            blockers=fresh_blockers,
        )
    if not hmac.compare_digest(fresh_fingerprint, expected_plan_sha256.casefold()):
        return _definition_update_plan_result(
            fresh,
            fresh_fingerprint,
            status="plan_changed",
            message="Project state, inherited copies, fan-out eligibility, or requested changes changed during recheck.",
        )

    try:
        ensure_mutations_allowed("update project-wide traffic marker definition")
    except MutationPolicyError:
        return _definition_update_plan_result(
            fresh,
            fresh_fingerprint,
            status="blocked",
            message="The process mutation policy blocked definition update before dispatch.",
            blockers=["mutation_policy_read_only"],
        )
    except ValueError:
        return _definition_update_plan_result(
            fresh,
            fresh_fingerprint,
            status="blocked",
            message="The configured mutation policy is invalid; no definition update was sent.",
            blockers=["invalid_mutation_policy"],
        )

    controller_acknowledged = False
    response_status: int | None = None
    error_type: str | None = None
    request_cancelled: asyncio.CancelledError | None = None
    try:
        response = await asyncio.wait_for(
            gns3.update_project_marker_definition(
                project_uuid,
                name,
                TrafficMarkerDefinitionUpdateRequest.model_validate(
                    fresh["effective_changes"]
                ),
                current_bpf=fresh["current_definition"]["bpf"],
                max_response_bytes=_DEFINITION_RESPONSE_MAX_BYTES,
            ),
            timeout=_DEFINITION_DISPATCH_TIMEOUT_SECONDS,
        )
        response_status = 200
        response_state = TrafficMarkerDefinitionMutationResponse.model_validate(response)
        controller_acknowledged = True
        if response_state.model_dump(exclude_none=True).get("bpf") != fresh["expected_definition"].get("bpf"):
            error_type = "MarkerDefinitionUpdateResponseMismatch"
    except asyncio.CancelledError as exc:
        request_cancelled = exc
        error_type = type(exc).__name__
    except Exception as exc:
        response_status = getattr(getattr(exc, "response", None), "status_code", None)
        error_type = type(exc).__name__

    readback_task = asyncio.create_task(
        asyncio.wait_for(
            _read_project_definition_update_snapshot(
                gns3,
                project_uuid,
                name,
                TrafficMarkerDefinitionUpdateRequest.model_validate(
                    fresh["effective_changes"]
                ),
            ),
            timeout=_DEFINITION_OPERATION_TIMEOUT_SECONDS,
        )
    )
    try:
        observed = await asyncio.wait_for(
            asyncio.shield(readback_task), timeout=_DEFINITION_OPERATION_TIMEOUT_SECONDS + 1
        )
    except asyncio.CancelledError as exc:
        try:
            await asyncio.wait_for(
                asyncio.shield(readback_task), timeout=_DEFINITION_OPERATION_TIMEOUT_SECONDS + 1
            )
        except Exception:
            pass
        raise request_cancelled or exc
    except Exception as exc:
        if request_cancelled is not None:
            raise request_cancelled
        return _definition_update_outcome(
            before=fresh,
            fingerprint=fresh_fingerprint,
            controller_acknowledged=controller_acknowledged,
            response_status=response_status,
            error_type=error_type,
            observed=None,
            readback_error_type=type(exc).__name__,
        )
    if request_cancelled is not None:
        raise request_cancelled
    return _definition_update_outcome(
        before=fresh,
        fingerprint=fresh_fingerprint,
        controller_acknowledged=controller_acknowledged,
        response_status=response_status,
        error_type=error_type,
        observed=observed,
    )


def _definition_state_fingerprint(payload: dict[str, Any]) -> str:
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return hmac.new(
        _DEFINITION_STATE_PLAN_KEY, canonical.encode("utf-8"), hashlib.sha256
    ).hexdigest()


async def _read_project_definition_state_snapshot(
    gns3: Any,
    project_id: str,
    definition_name: str,
    *,
    target_paused: bool,
) -> dict[str, Any]:
    snapshot = await _read_project_marker_definition_snapshot(
        gns3, project_id, definition_name, None
    )
    current = next(
        (
            item
            for item in snapshot["definitions"]
            if item["definition_name"] == definition_name
        ),
        None,
    )
    copies = [
        item
        for item in snapshot["project_markers"]
        if item.get("inherited_from") == definition_name
    ]
    topology_link_ids = sorted(
        item["link_id"] for item in snapshot["eligible_links"]
    )
    snapshot.update(
        {
            "definition_name": definition_name,
            "current_definition": current,
            "current_copies": copies,
            "target_paused": target_paused,
            "expected_definition": (
                {**current, "paused": target_paused} if current is not None else None
            ),
            "expected_link_ids": sorted(current["link_ids"]) if current is not None else [],
            "topology_link_ids": topology_link_ids,
        }
    )
    return snapshot


def _definition_state_blockers(snapshot: dict[str, Any]) -> list[str]:
    blockers: list[str] = []
    if snapshot["project"]["status"] not in {"open", "opened"}:
        blockers.append("project_must_be_open")
    if snapshot["project"]["locked"]:
        blockers.append("project_must_be_unlocked")
    current = snapshot["current_definition"]
    if current is None:
        blockers.append("definition_not_found")
    else:
        if snapshot["expected_link_ids"] != snapshot["topology_link_ids"]:
            blockers.append("definition_fanout_does_not_match_current_topology")
        elif (
            current.get("paused", False) is snapshot["target_paused"]
            and all(
                item.get("enabled", True) is (not snapshot["target_paused"])
                for item in snapshot["current_copies"]
            )
        ):
            blockers.append("definition_already_in_requested_state")
    return blockers


def _definition_state_plan_result(
    snapshot: dict[str, Any],
    fingerprint: str,
    *,
    action: str,
    status: str,
    message: str,
    blockers: list[str] | None = None,
) -> str:
    return _json_result(
        {
            "status": status,
            "message": message,
            "action": action,
            "target": {
                "project_id": snapshot["project"]["project_id"],
                "definition_name": snapshot["definition_name"],
            },
            "server": snapshot["server"],
            "project": snapshot["project"],
            "definition_before": snapshot["current_definition"],
            "target_paused": snapshot["target_paused"],
            "inherited_copies": [
                {
                    "link_id": item["link_id"],
                    "marker_name": item["marker_name"],
                    "enabled_before": item.get("enabled", True),
                    "enabled_after": not snapshot["target_paused"],
                }
                for item in snapshot["current_copies"]
            ],
            "affected_link_ids": snapshot["expected_link_ids"],
            "eligible_topology_link_ids": snapshot["topology_link_ids"],
            "side_effects": [
                "GNS3 changes the project paused flag and toggles every inherited marker copy on its capture-node compute without a NIO rebuild.",
                "The route can suppress per-compute errors; controller read-back of paused/enabled fields does not prove compute convergence.",
                "GNS3 marker definition routes have no If-Match or transaction; another controller client can race after the final recheck.",
            ],
            "blockers": blockers or [],
            "plan_sha256": fingerprint,
            "confirmation_required": status == "ready_for_confirmation",
            "confirmation_scope": "The process-local HMAC expires when the MCP server restarts.",
            "next_action": (
                "Review every inherited copy and repeat with confirm=true and this plan_sha256."
                if status == "ready_for_confirmation"
                else None
            ),
            "snapshot_atomic": False,
            "limits": {
                "project_links": _DEFINITION_LINK_MAX_RECORDS,
                "project_nodes": _DEFINITION_NODE_MAX_RECORDS,
                "project_markers": _PROJECT_MARKER_MAX_RECORDS,
                "definitions": _DEFINITION_MAX_RECORDS,
                "output_bytes": _DEFINITION_OUTPUT_MAX_BYTES,
            },
        },
        max_bytes=_DEFINITION_OUTPUT_MAX_BYTES,
    )


def _definition_state_matches(
    before: dict[str, Any], observed: dict[str, Any]
) -> tuple[bool, dict[str, Any] | None, list[str]]:
    name = before["definition_name"]
    definition = next(
        (item for item in observed["definitions"] if item["definition_name"] == name),
        None,
    )
    if definition is None:
        return False, None, []
    expected = before["expected_definition"]
    definition_matches = all(
        (
            _definition_direction(definition.get(field))
            == _definition_direction(expected.get(field))
            if field == "direction"
            else definition.get(field) == expected.get(field)
        )
        for field in (
            "bpf",
            "tag",
            "direction",
            "color",
            "highlight_duration",
            "data_link_type",
        )
    ) and definition.get("paused", False) is before["target_paused"]
    observed_copies = [
        item
        for item in observed["project_markers"]
        if item.get("inherited_from") == name
    ]
    copy_fields = (
        "marker_name",
        "link_id",
        "node_id",
        "capture_node_id",
        "bpf",
        "tag",
        "color",
        "highlight_duration",
        "direction",
        "data_link_type",
        "inherited_from",
    )
    before_by_key = {
        (item["link_id"], item["marker_name"]): item
        for item in before["current_copies"]
    }
    observed_by_key = {
        (item["link_id"], item["marker_name"]): item
        for item in observed_copies
    }
    expected_keys = set(before_by_key)
    observed_keys = set(observed_by_key)
    copies_match = expected_keys == observed_keys and all(
        all(
            (
                _definition_direction(actual.get(field))
                == _definition_direction(original.get(field))
                if field == "direction"
                else actual.get(field) == original.get(field)
            )
            for field in copy_fields
        )
        and actual.get("enabled", True) is (not before["target_paused"])
        for key, actual in observed_by_key.items()
        for original in [before_by_key.get(key, {})]
    )
    link_ids = sorted(definition["link_ids"])
    topology_link_ids = sorted(
        item["link_id"] for item in observed["eligible_links"]
    )
    matches = (
        definition_matches
        and link_ids == before["expected_link_ids"]
        and topology_link_ids == before["topology_link_ids"]
        and link_ids == topology_link_ids
        and len(observed_copies) == len(observed_by_key)
        and copies_match
    )
    return matches, definition, sorted({link_id for link_id, _name in observed_keys})


def _definition_state_outcome(
    *,
    before: dict[str, Any],
    action: str,
    fingerprint: str,
    controller_acknowledged: bool,
    response_status: int | None,
    error_type: str | None,
    observed: dict[str, Any] | None,
    readback_error_type: str | None = None,
) -> str:
    definition = None
    matches = False
    observed_link_ids: list[str] = []
    if observed is not None:
        matches, definition, observed_link_ids = _definition_state_matches(before, observed)
    unchanged = (
        observed is not None
        and observed["definitions"] == before["definitions"]
        and observed["project_markers"] == before["project_markers"]
    )
    if controller_acknowledged and matches:
        status = "acknowledged"
        message = "GNS3 acknowledged the definition state change and bounded controller read-back matches every inherited copy; compute convergence is not independently verified."
    elif matches:
        status = "uncertain"
        message = "Controller read-back matches the requested state, but the mutation response was not confirmed; another client may have made the same change."
    elif not controller_acknowledged and response_status is not None and 400 <= response_status < 500 and unchanged:
        status = "failed"
        message = "GNS3 rejected the definition state change and controller inventories remained unchanged; no retry was sent."
    elif definition is not None:
        status = "partial"
        message = "The project definition or inherited-copy enabled states differ from the requested state."
    else:
        status = "uncertain"
        message = "The global definition state change may have been applied; inspect the project before retrying."
    return _json_result(
        {
            "status": status,
            "message": message,
            "action": action,
            "target": {
                "project_id": before["project"]["project_id"],
                "definition_name": before["definition_name"],
            },
            "controller_acknowledged": controller_acknowledged,
            "http_status": response_status,
            "error_type": error_type,
            "readback_error_type": readback_error_type,
            "definition_paused_expected": before["target_paused"],
            "definition_paused_observed": definition.get("paused") if definition else None,
            "state_matches": matches,
            "expected_link_ids": before["expected_link_ids"],
            "observed_link_ids": observed_link_ids,
            "compute_effect_verified": False,
            "snapshot_atomic": False,
            "plan_sha256": fingerprint,
            "next_action": (
                "Inspect the definition and affected computes before any retry."
                if status in {"partial", "uncertain"}
                else "No automatic retry was sent."
            ),
        },
        max_bytes=_DEFINITION_OUTPUT_MAX_BYTES,
    )


async def link_markers_definition_state_impl(
    gns3: "IGns3Client",
    project_id: str,
    definition_name: str,
    *,
    action: Literal["definition_pause", "definition_resume"],
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview, confirm, and reconcile the paused/enabled state of one definition."""
    try:
        project_uuid = _canonical_uuid(project_id, "project_id")
        name = _definition_name(definition_name)
        if name.casefold().startswith("global"):
            raise ValueError("global prefix is reserved")
        if action not in {"definition_pause", "definition_resume"}:
            raise ValueError("unsupported definition state action")
        if type(confirm) is not bool:
            raise ValueError("confirm must be a boolean")
    except (TypeError, ValueError):
        return _error("invalid_input", "invalid_marker_definition_state_arguments")

    target_paused = action == "definition_pause"
    try:
        snapshot = await asyncio.wait_for(
            _read_project_definition_state_snapshot(
                gns3, project_uuid, name, target_paused=target_paused
            ),
            timeout=_DEFINITION_OPERATION_TIMEOUT_SECONDS,
        )
        blockers = _definition_state_blockers(snapshot)
        fingerprint = _definition_state_fingerprint({**snapshot, "action": action})
    except asyncio.CancelledError:
        raise
    except _DefinitionFanoutLimitError:
        return _json_result(
            {
                "status": "blocked",
                "action": action,
                "failure_category": "project_link_fanout_limit_exceeded",
                "link_limit": _DEFINITION_LINK_MAX_RECORDS,
            },
            max_bytes=_DEFINITION_OUTPUT_MAX_BYTES,
        )
    except asyncio.TimeoutError:
        return _error("timed_out", "marker_definition_state_preflight_deadline")
    except Exception as exc:
        return _json_result(
            {
                "status": "blocked",
                "failure_category": "marker_definition_state_preflight_failed",
                "http_status": getattr(getattr(exc, "response", None), "status_code", None),
                "error_type": _marker_preflight_error_type(exc),
            },
            max_bytes=_DEFINITION_OUTPUT_MAX_BYTES,
        )

    if blockers:
        return _definition_state_plan_result(
            snapshot,
            fingerprint,
            action=action,
            status="blocked",
            message="No pause/resume request was sent because project or definition preconditions failed.",
            blockers=blockers,
        )
    if not confirm:
        return _definition_state_plan_result(
            snapshot,
            fingerprint,
            action=action,
            status="ready_for_confirmation",
            message="Review the target paused state and each inherited marker copy before confirming.",
        )
    if not isinstance(expected_plan_sha256, str) or re.fullmatch(
        r"[a-fA-F0-9]{64}", expected_plan_sha256
    ) is None:
        return _definition_state_plan_result(
            snapshot,
            fingerprint,
            action=action,
            status="confirmation_required",
            message="No pause/resume request was sent; provide the exact 64-character preview fingerprint.",
        )
    if not hmac.compare_digest(expected_plan_sha256.casefold(), fingerprint):
        return _definition_state_plan_result(
            snapshot,
            fingerprint,
            action=action,
            status="plan_changed",
            message="The project, definition, inherited copies, requested state, or target changed since preview.",
        )

    try:
        fresh = await asyncio.wait_for(
            _read_project_definition_state_snapshot(
                gns3, project_uuid, name, target_paused=target_paused
            ),
            timeout=_DEFINITION_OPERATION_TIMEOUT_SECONDS,
        )
        fresh_blockers = _definition_state_blockers(fresh)
        fresh_fingerprint = _definition_state_fingerprint({**fresh, "action": action})
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        return _definition_state_plan_result(
            snapshot,
            fingerprint,
            action=action,
            status="blocked",
            message="No pause/resume request was sent because the bounded final recheck failed.",
            blockers=[type(exc).__name__],
        )
    if fresh_blockers:
        return _definition_state_plan_result(
            fresh,
            fresh_fingerprint,
            action=action,
            status="blocked",
            message="No pause/resume request was sent because project or definition state changed.",
            blockers=fresh_blockers,
        )
    if not hmac.compare_digest(fresh_fingerprint, expected_plan_sha256.casefold()):
        return _definition_state_plan_result(
            fresh,
            fresh_fingerprint,
            action=action,
            status="plan_changed",
            message="The project, definition, inherited copies, or target changed during recheck.",
        )

    try:
        ensure_mutations_allowed(
            "pause project-wide traffic marker definition"
            if target_paused
            else "resume project-wide traffic marker definition"
        )
    except MutationPolicyError:
        return _definition_state_plan_result(
            fresh,
            fresh_fingerprint,
            action=action,
            status="blocked",
            message="The process mutation policy blocked the definition state change before dispatch.",
            blockers=["mutation_policy_read_only"],
        )
    except ValueError:
        return _definition_state_plan_result(
            fresh,
            fresh_fingerprint,
            action=action,
            status="blocked",
            message="The configured mutation policy is invalid; no state change was sent.",
            blockers=["invalid_mutation_policy"],
        )

    controller_acknowledged = False
    response_status: int | None = None
    error_type: str | None = None
    request_cancelled: asyncio.CancelledError | None = None
    try:
        if target_paused:
            await asyncio.wait_for(
                gns3.pause_project_marker_definition(project_uuid, name),
                timeout=_DEFINITION_DISPATCH_TIMEOUT_SECONDS,
            )
        else:
            await asyncio.wait_for(
                gns3.resume_project_marker_definition(project_uuid, name),
                timeout=_DEFINITION_DISPATCH_TIMEOUT_SECONDS,
            )
        response_status = 204
        controller_acknowledged = True
    except asyncio.CancelledError as exc:
        request_cancelled = exc
        error_type = type(exc).__name__
    except Exception as exc:
        response_status = getattr(getattr(exc, "response", None), "status_code", None)
        error_type = type(exc).__name__

    readback_task = asyncio.create_task(
        asyncio.wait_for(
            _read_project_definition_state_snapshot(
                gns3, project_uuid, name, target_paused=target_paused
            ),
            timeout=_DEFINITION_OPERATION_TIMEOUT_SECONDS,
        )
    )
    try:
        observed = await asyncio.wait_for(
            asyncio.shield(readback_task), timeout=_DEFINITION_OPERATION_TIMEOUT_SECONDS + 1
        )
    except asyncio.CancelledError as exc:
        try:
            await asyncio.wait_for(
                asyncio.shield(readback_task), timeout=_DEFINITION_OPERATION_TIMEOUT_SECONDS + 1
            )
        except Exception:
            pass
        raise request_cancelled or exc
    except Exception as exc:
        if request_cancelled is not None:
            raise request_cancelled
        return _definition_state_outcome(
            before=fresh,
            action=action,
            fingerprint=fresh_fingerprint,
            controller_acknowledged=controller_acknowledged,
            response_status=response_status,
            error_type=error_type,
            observed=None,
            readback_error_type=type(exc).__name__,
        )
    if request_cancelled is not None:
        raise request_cancelled
    return _definition_state_outcome(
        before=fresh,
        action=action,
        fingerprint=fresh_fingerprint,
        controller_acknowledged=controller_acknowledged,
        response_status=response_status,
        error_type=error_type,
        observed=observed,
    )


def _definition_delete_fingerprint(payload: dict[str, Any]) -> str:
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return hmac.new(
        _DEFINITION_DELETE_PLAN_KEY, canonical.encode("utf-8"), hashlib.sha256
    ).hexdigest()


async def _read_project_definition_delete_snapshot(
    gns3: Any,
    project_id: str,
    definition_name: str,
    *,
    allow_deleted_copy_orphans: bool = False,
) -> dict[str, Any]:
    snapshot = await _read_project_marker_definition_snapshot(
        gns3,
        project_id,
        definition_name,
        None,
        allow_orphaned_definition_name=allow_deleted_copy_orphans,
    )
    current = next(
        (
            item
            for item in snapshot["definitions"]
            if item["definition_name"] == definition_name
        ),
        None,
    )
    copies = [
        item
        for item in snapshot["project_markers"]
        if item.get("inherited_from") == definition_name
    ]
    snapshot.update(
        {
            "definition_name": definition_name,
            "current_definition": current,
            "current_copies": copies,
            "expected_link_ids": sorted(current["link_ids"]) if current is not None else [],
        }
    )
    return snapshot


def _definition_delete_blockers(snapshot: dict[str, Any]) -> list[str]:
    blockers: list[str] = []
    if snapshot["project"]["status"] not in {"open", "opened"}:
        blockers.append("project_must_be_open")
    if snapshot["project"]["locked"]:
        blockers.append("project_must_be_unlocked")
    if snapshot["current_definition"] is None:
        blockers.append("definition_not_found")
    return blockers


def _definition_delete_plan_result(
    snapshot: dict[str, Any],
    fingerprint: str,
    *,
    status: str,
    message: str,
    blockers: list[str] | None = None,
) -> str:
    return _json_result(
        {
            "status": status,
            "message": message,
            "action": "definition_delete",
            "target": {
                "project_id": snapshot["project"]["project_id"],
                "definition_name": snapshot["definition_name"],
            },
            "server": snapshot["server"],
            "project": snapshot["project"],
            "definition_before": snapshot["current_definition"],
            "affected_link_ids": snapshot["expected_link_ids"],
            "inherited_copies": [
                {
                    "link_id": item["link_id"],
                    "marker_name": item["marker_name"],
                    "capture_node_id": item.get("capture_node_id"),
                }
                for item in snapshot["current_copies"]
            ],
            "side_effects": [
                "GNS3 removes the project definition and its inherited controller marker copies.",
                "The controller asks each compute to remove its marker state/PCAP, but suppresses individual errors; PCAP deletion cannot be verified through this API.",
                "The operation has no transaction/rollback or If-Match; compute and external-client state can race after final recheck.",
            ],
            "blockers": blockers or [],
            "plan_sha256": fingerprint,
            "confirmation_required": status == "ready_for_confirmation",
            "confirmation_scope": "The process-local HMAC expires when the MCP server restarts.",
            "next_action": (
                "Review the irreversible removal of this definition and all inherited copies, then repeat with confirm=true and this plan_sha256."
                if status == "ready_for_confirmation"
                else None
            ),
            "snapshot_atomic": False,
            "limits": {
                "project_links": _DEFINITION_LINK_MAX_RECORDS,
                "project_nodes": _DEFINITION_NODE_MAX_RECORDS,
                "project_markers": _PROJECT_MARKER_MAX_RECORDS,
                "definitions": _DEFINITION_MAX_RECORDS,
                "output_bytes": _DEFINITION_OUTPUT_MAX_BYTES,
            },
        },
        max_bytes=_DEFINITION_OUTPUT_MAX_BYTES,
    )


def _definition_delete_state_matches(
    observed: dict[str, Any], definition_name: str
) -> tuple[bool, list[str], bool]:
    definition = next(
        (
            item
            for item in observed["definitions"]
            if item["definition_name"] == definition_name
        ),
        None,
    )
    copies = [
        item
        for item in observed["project_markers"]
        if item.get("inherited_from") == definition_name
    ]
    copy_ids = sorted({item["link_id"] for item in copies})
    return definition is None and not copies, copy_ids, definition is not None


def _definition_delete_outcome(
    *,
    before: dict[str, Any],
    fingerprint: str,
    controller_acknowledged: bool,
    response_status: int | None,
    error_type: str | None,
    observed: dict[str, Any] | None,
    readback_error_type: str | None = None,
) -> str:
    definition_present: bool | None = None
    matches = False
    observed_copy_ids: list[str] = []
    if observed is not None:
        matches, observed_copy_ids, definition_present = _definition_delete_state_matches(
            observed, before["definition_name"]
        )
    unchanged = (
        observed is not None
        and observed["definitions"] == before["definitions"]
        and observed["project_markers"] == before["project_markers"]
    )
    if controller_acknowledged and matches:
        status = "acknowledged"
        message = "GNS3 acknowledged definition deletion and bounded controller read-back shows no definition or inherited marker copies. Compute/PCAP cleanup is not verified."
    elif matches:
        status = "uncertain"
        message = "The definition and controller marker copies are absent, but the DELETE response was not confirmed; another client may have removed them."
    elif not controller_acknowledged and response_status is not None and 400 <= response_status < 500 and unchanged:
        status = "failed"
        message = "GNS3 rejected definition deletion and controller inventories remained unchanged; no retry was sent."
    else:
        status = "partial"
        message = "The definition or some inherited controller marker copies remain after the delete attempt."
    return _json_result(
        {
            "status": status,
            "message": message,
            "action": "definition_delete",
            "target": {
                "project_id": before["project"]["project_id"],
                "definition_name": before["definition_name"],
            },
            "controller_acknowledged": controller_acknowledged,
            "http_status": response_status,
            "error_type": error_type,
            "readback_error_type": readback_error_type,
            "definition_present_after": definition_present,
            "expected_removed_link_ids": before["expected_link_ids"],
            "inherited_marker_link_ids_after": observed_copy_ids,
            "pcap_deletion_verified": False,
            "compute_effect_verified": False,
            "snapshot_atomic": False,
            "plan_sha256": fingerprint,
            "next_action": (
                "Inspect remaining definitions, inherited markers, and computes before any retry."
                if status in {"partial", "uncertain"}
                else "No automatic retry was sent."
            ),
        },
        max_bytes=_DEFINITION_OUTPUT_MAX_BYTES,
    )


async def link_markers_definition_delete_impl(
    gns3: "IGns3Client",
    project_id: str,
    definition_name: str,
    *,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview and confirm irreversible global definition deletion, then reconcile controller state."""
    try:
        project_uuid = _canonical_uuid(project_id, "project_id")
        name = _definition_name(definition_name)
        if name.casefold().startswith("global"):
            raise ValueError("global prefix is reserved")
        if type(confirm) is not bool:
            raise ValueError("confirm must be a boolean")
    except (TypeError, ValueError):
        return _error("invalid_input", "invalid_marker_definition_delete_arguments")

    try:
        snapshot = await asyncio.wait_for(
            _read_project_definition_delete_snapshot(gns3, project_uuid, name),
            timeout=_DEFINITION_OPERATION_TIMEOUT_SECONDS,
        )
        blockers = _definition_delete_blockers(snapshot)
        fingerprint = _definition_delete_fingerprint(snapshot)
    except asyncio.CancelledError:
        raise
    except _DefinitionFanoutLimitError:
        return _json_result(
            {
                "status": "blocked",
                "action": "definition_delete",
                "failure_category": "project_link_fanout_limit_exceeded",
                "link_limit": _DEFINITION_LINK_MAX_RECORDS,
            },
            max_bytes=_DEFINITION_OUTPUT_MAX_BYTES,
        )
    except asyncio.TimeoutError:
        return _error("timed_out", "marker_definition_delete_preflight_deadline")
    except Exception as exc:
        return _json_result(
            {
                "status": "blocked",
                "failure_category": "marker_definition_delete_preflight_failed",
                "http_status": getattr(getattr(exc, "response", None), "status_code", None),
                "error_type": _marker_preflight_error_type(exc),
            },
            max_bytes=_DEFINITION_OUTPUT_MAX_BYTES,
        )

    if blockers:
        return _definition_delete_plan_result(
            snapshot,
            fingerprint,
            status="blocked",
            message="No definition DELETE was sent because project or definition preconditions failed.",
            blockers=blockers,
        )
    if not confirm:
        return _definition_delete_plan_result(
            snapshot,
            fingerprint,
            status="ready_for_confirmation",
            message="Review the irreversible removal of the global definition and its inherited marker copies.",
        )
    if not isinstance(expected_plan_sha256, str) or re.fullmatch(
        r"[a-fA-F0-9]{64}", expected_plan_sha256
    ) is None:
        return _definition_delete_plan_result(
            snapshot,
            fingerprint,
            status="confirmation_required",
            message="No definition DELETE was sent; provide the exact 64-character preview fingerprint.",
        )
    if not hmac.compare_digest(expected_plan_sha256.casefold(), fingerprint):
        return _definition_delete_plan_result(
            snapshot,
            fingerprint,
            status="plan_changed",
            message="The project, definition, inherited copies, or target changed since preview.",
        )

    try:
        fresh = await asyncio.wait_for(
            _read_project_definition_delete_snapshot(gns3, project_uuid, name),
            timeout=_DEFINITION_OPERATION_TIMEOUT_SECONDS,
        )
        fresh_blockers = _definition_delete_blockers(fresh)
        fresh_fingerprint = _definition_delete_fingerprint(fresh)
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        return _definition_delete_plan_result(
            snapshot,
            fingerprint,
            status="blocked",
            message="No definition DELETE was sent because the bounded final recheck failed.",
            blockers=[type(exc).__name__],
        )
    if fresh_blockers:
        return _definition_delete_plan_result(
            fresh,
            fresh_fingerprint,
            status="blocked",
            message="No definition DELETE was sent because project or definition preconditions changed.",
            blockers=fresh_blockers,
        )
    if not hmac.compare_digest(fresh_fingerprint, expected_plan_sha256.casefold()):
        return _definition_delete_plan_result(
            fresh,
            fresh_fingerprint,
            status="plan_changed",
            message="The project, definition, or inherited copies changed during recheck.",
        )

    try:
        ensure_mutations_allowed("delete project-wide traffic marker definition")
    except MutationPolicyError:
        return _definition_delete_plan_result(
            fresh,
            fresh_fingerprint,
            status="blocked",
            message="The process mutation policy blocked definition deletion before dispatch.",
            blockers=["mutation_policy_read_only"],
        )
    except ValueError:
        return _definition_delete_plan_result(
            fresh,
            fresh_fingerprint,
            status="blocked",
            message="The configured mutation policy is invalid; no definition DELETE was sent.",
            blockers=["invalid_mutation_policy"],
        )

    controller_acknowledged = False
    response_status: int | None = None
    error_type: str | None = None
    request_cancelled: asyncio.CancelledError | None = None
    try:
        await asyncio.wait_for(
            gns3.delete_project_marker_definition(project_uuid, name),
            timeout=_DEFINITION_DISPATCH_TIMEOUT_SECONDS,
        )
        response_status = 204
        controller_acknowledged = True
    except asyncio.CancelledError as exc:
        request_cancelled = exc
        error_type = type(exc).__name__
    except Exception as exc:
        response_status = getattr(getattr(exc, "response", None), "status_code", None)
        error_type = type(exc).__name__

    readback_task = asyncio.create_task(
        asyncio.wait_for(
            _read_project_definition_delete_snapshot(
                gns3,
                project_uuid,
                name,
                allow_deleted_copy_orphans=True,
            ),
            timeout=_DEFINITION_OPERATION_TIMEOUT_SECONDS,
        )
    )
    try:
        observed = await asyncio.wait_for(
            asyncio.shield(readback_task), timeout=_DEFINITION_OPERATION_TIMEOUT_SECONDS + 1
        )
    except asyncio.CancelledError as exc:
        try:
            await asyncio.wait_for(
                asyncio.shield(readback_task), timeout=_DEFINITION_OPERATION_TIMEOUT_SECONDS + 1
            )
        except Exception:
            pass
        raise request_cancelled or exc
    except Exception as exc:
        if request_cancelled is not None:
            raise request_cancelled
        return _definition_delete_outcome(
            before=fresh,
            fingerprint=fresh_fingerprint,
            controller_acknowledged=controller_acknowledged,
            response_status=response_status,
            error_type=error_type,
            observed=None,
            readback_error_type=type(exc).__name__,
        )
    if request_cancelled is not None:
        raise request_cancelled
    return _definition_delete_outcome(
        before=fresh,
        fingerprint=fresh_fingerprint,
        controller_acknowledged=controller_acknowledged,
        response_status=response_status,
        error_type=error_type,
        observed=observed,
    )


async def _read_marker_inventory(
    gns3: "IGns3Client",
    action: Literal["link", "project", "definitions"],
    project_id: str,
    link_id: str | None,
) -> str:
    if action not in {"link", "project", "definitions"}:
        raise ValueError("unsupported marker inventory action")
    if action == "link" and link_id is None:
        raise ValueError("link_id is required for action='link'")
    if action != "link" and link_id is not None:
        raise ValueError("link_id is only accepted for action='link'")

    try:
        raw = await asyncio.wait_for(
            gns3.get_link_markers(
                project_id,
                link_id or "",
                max_response_bytes=_MARKER_RESPONSE_MAX_BYTES,
            )
            if action == "link"
            else gns3.get_project_markers(
                project_id, max_response_bytes=_MARKER_RESPONSE_MAX_BYTES
            )
            if action == "project"
            else gns3.get_project_marker_definitions(
                project_id, max_response_bytes=_MARKER_RESPONSE_MAX_BYTES
            ),
            timeout=_READ_TIMEOUT_SECONDS,
        )

        if action == "link":
            inventory = _parse_link_markers(raw)
        elif action == "project":
            inventory = _parse_project_markers(raw)
        else:
            inventory = _parse_definitions(raw)

        target: dict[str, str] = {"project_id": project_id}
        if link_id is not None:
            target["link_id"] = link_id
        return _json_result(
            {
                "status": "ok",
                "action": action,
                "target": target,
                "count": len(inventory),
                "items": inventory,
                "snapshot_atomic": False,
                "limits": {
                    "response_bytes": _MARKER_RESPONSE_MAX_BYTES,
                    "project_records": _PROJECT_MARKER_MAX_RECORDS,
                    "link_markers": _LINK_MARKER_MAX_RECORDS,
                    "definitions": _DEFINITION_MAX_RECORDS,
                    "output_bytes": _MARKER_OUTPUT_MAX_BYTES,
                },
            }
        )
    except asyncio.TimeoutError:
        return _error("timed_out", "marker_inventory_timeout")
    except (TypeError, ValueError) as exc:
        category = (
            "marker_inventory_exceeded_response_limit"
            if type(exc).__name__ == "GNS3ResponseTooLargeError"
            else "marker_inventory_schema_mismatch"
        )
        return _error("invalid_response", category)
    except Exception as exc:
        if isinstance(exc, GNS3ControllerReleaseFeatureUnsupportedError):
            return _error("read_error", "controller_release_feature_unsupported")
        status_code = getattr(getattr(exc, "response", None), "status_code", None)
        if status_code == 403:
            privilege = "link_audit_privilege_required" if action == "link" else "project_audit_privilege_required"
            return _error("forbidden", privilege)
        if status_code == 404:
            category = (
                "link_not_found_or_project_not_open"
                if action == "link"
                else "marker_project_not_found"
            )
            return _error("not_found", category)
        if type(exc).__name__ == "GNS3ResponseTooLargeError":
            return _error("invalid_response", "marker_inventory_exceeded_response_limit")
        return _error("read_error", type(exc).__name__)


async def link_markers_inventory_impl(
    gns3: "IGns3Client",
    action: Literal["link", "project", "definitions"],
    project_id: str,
    link_id: str | None = None,
) -> str:
    """Read bounded, typed marker inventory for one link, a project, or its definitions."""
    if action not in {"link", "project", "definitions"}:
        return _error("invalid_input", "unsupported_marker_action")
    if action == "link" and link_id is None:
        return _error("invalid_input", "link_id_required")
    if action != "link" and link_id is not None:
        return _error("invalid_input", "link_id_not_allowed_for_action")
    try:
        project_uuid = _canonical_uuid(project_id, "project_id")
        link_uuid = _canonical_uuid(link_id, "link_id") if link_id is not None else None
    except ValueError as exc:
        return _error("invalid_input", "invalid_target_uuid")
    try:
        return await asyncio.wait_for(
            _read_marker_inventory(gns3, action, project_uuid, link_uuid),
            timeout=_READ_TIMEOUT_SECONDS + 5,
        )
    except asyncio.TimeoutError:
        return _error("timed_out", "marker_inventory_deadline")
