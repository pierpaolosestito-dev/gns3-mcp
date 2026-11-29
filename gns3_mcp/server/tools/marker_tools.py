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

from models import (
    LinkDetailSnapshot,
    MarkerDefinitionSnapshot,
    ProjectTrafficMarkerSnapshot,
    TrafficMarkerCreateRequest,
    TrafficMarkerSnapshot,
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
_CREATE_PROJECTS_MAX_BYTES = 8 * 1024 * 1024
_CREATE_NODES_MAX_BYTES = 8 * 1024 * 1024
_CREATE_LINK_MAX_BYTES = 512 * 1024
_CREATE_MARKERS_MAX_BYTES = 2 * 1024 * 1024
_CREATE_RESPONSE_MAX_BYTES = 512 * 1024
_CREATE_OUTPUT_MAX_BYTES = 64 * 1024
_CREATE_DISPATCH_TIMEOUT_SECONDS = 62.0
_CREATE_OPERATION_TIMEOUT_SECONDS = 120.0
_MARKER_CAPABLE_TYPES = frozenset(
    {"vpcs", "qemu", "docker", "iou", "dynamips", "cloud", "ethernet_switch"}
)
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


def _link_detail_for_create(raw: Any, project_id: str, link_id: str) -> tuple[LinkDetailSnapshot, str | None]:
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
        if not isinstance(status, str) or status.casefold() not in {"started", "stopped", "suspended"}:
            raise ValueError("node inventory contains an unknown endpoint state")
        ports = raw.get("ports")
        if not isinstance(ports, list) or len(ports) > 512:
            raise ValueError("node port inventory is invalid or exceeds its record bound")
        records[node_id] = {
            "node_id": node_id,
            "node_type": node_type,
            "status": status.casefold(),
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
    detail, _markers_field_present = _link_detail_for_create(raw_link, project_id, link_id)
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
                "error_type": type(exc).__name__,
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
