"""Read-only dependency manifest for one explicitly selected GNS3 project."""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Awaitable, Callable
from unicodedata import category
from uuid import UUID

from error_utils import create_error_response
from models import (
    ComputeDockerImageInfo,
    ComputeNetworkInterfaceInfo,
    ComputeVMwareVMInfo,
    ComputeVirtualBoxVMInfo,
    ErrorCode,
)
from tools.lab_inventory_tools import (
    _collect,
    _object_list,
    _safe_compute,
    _safe_image,
    _safe_link,
    _safe_node,
    _safe_project,
    _safe_template,
)
from tools.lab_preflight_tools import _needed_controller_images
from tools.network_template_tools import _cloud_interface_preflight

if TYPE_CHECKING:
    from interfaces import IAppContext


_READ_TIMEOUT_SECONDS = 20.0
_MAX_COLLECTION_SECONDS = 180.0
_MAX_CONCURRENT_READS = 8
_MAX_NODES = 2000
_MAX_LINKS = 10000
_MAX_DRAWINGS = 5000
_MAX_SNAPSHOTS = 500
_MAX_TEMPLATES = 20000
_MAX_IMAGES_PER_TYPE = 20000
_MAX_COMPUTES = 32
_MAX_COMPUTE_ASSET_QUERIES = 64
_MAX_CLOUD_MAPPING_PORTS = 64
_MAX_REFERENCE_LENGTH = 1024
_MAX_ID_LENGTH = 255
_MAX_JSON_RESPONSE_BYTES = 8 * 1024 * 1024
_MAX_MANIFEST_OUTPUT_BYTES = 4 * 1024 * 1024

_KNOWN_NO_IMAGE_TYPES = {
    "vpcs",
    "traceng",
    "trace_ng",
    "ethernet_switch",
    "ethernet_hub",
    "atm_switch",
    "frame_relay_switch",
    "nat",
}
_VERSION_FIELDS = (
    "version",
    "local",
    "revision",
    "build",
    "code",
    "major",
    "minor",
    "patch",
)


def _json(payload: dict[str, Any]) -> str:
    encoder = json.JSONEncoder(indent=2, ensure_ascii=False, allow_nan=False)
    chunks: list[str] = []
    size = 0
    for chunk in encoder.iterencode(payload):
        try:
            chunk_size = len(chunk.encode("utf-8"))
        except UnicodeEncodeError:
            return _manifest_output_fallback(payload)
        if size + chunk_size > _MAX_MANIFEST_OUTPUT_BYTES:
            return _manifest_output_fallback(payload)
        chunks.append(chunk)
        size += chunk_size
    return "".join(chunks)


def _manifest_output_fallback(payload: dict[str, Any]) -> str:
    """Return a compact, valid manifest summary when full output exceeds its byte budget."""
    topology = payload.get("topology")
    topology = topology if isinstance(topology, dict) else {}
    omitted_records = {
        key: len(value)
        for key, value in topology.items()
        if key in {"nodes", "links", "drawings", "snapshots"} and isinstance(value, list)
    }
    node_records = topology.get("nodes", [])
    if isinstance(node_records, list):
        omitted_records["node_asset_references"] = sum(
            len(node.get("asset_references", []))
            for node in node_records
            if isinstance(node, dict) and isinstance(node.get("asset_references", []), list)
        )
        omitted_records["compute_asset_references"] = sum(
            len(node.get("compute_asset_references", []))
            for node in node_records
            if isinstance(node, dict) and isinstance(node.get("compute_asset_references", []), list)
        )
    sources = payload.get("sources")
    sources = sources if isinstance(sources, dict) else {}
    source_summary: dict[str, Any] = {}
    compute_inventory_count = 0
    for key, source in sources.items():
        if key == "compute_inventories" and isinstance(source, dict):
            compute_inventory_count = len(source)
            source_summary[key] = {
                compute_id: {
                    "compute": details.get("compute", {}),
                    "assets": details.get("assets", {}),
                }
                for compute_id, details in sorted(source.items())[:_MAX_COMPUTES]
                if isinstance(compute_id, str) and isinstance(details, dict)
            }
        elif isinstance(source, dict) and key == "images":
            source_summary[key] = {
                image_type: _source_view(details)
                for image_type, details in source.items()
                if isinstance(image_type, str) and isinstance(details, dict)
            }
        elif isinstance(source, dict):
            source_summary[key] = _source_view(source)

    coverage = payload.get("coverage")
    coverage = dict(coverage) if isinstance(coverage, dict) else {}
    partial_sources = coverage.get("partial_sources")
    if isinstance(partial_sources, list) and len(partial_sources) > 64:
        coverage["partial_sources_omitted"] = len(partial_sources) - 64
        coverage["partial_sources"] = partial_sources[:64]
    if compute_inventory_count > _MAX_COMPUTES:
        omitted_records["computes"] = compute_inventory_count - _MAX_COMPUTES
    fallback = {
        "status": "partial",
        "read_only": True,
        "collected_at": payload.get("collected_at"),
        "target": payload.get("target"),
        "project": payload.get("project"),
        "controller_version": payload.get("controller_version"),
        "topology": {key: [] for key in ("nodes", "links", "drawings", "snapshots")},
        "coverage": {
            **coverage,
            "status": "partial",
            "manifest_output_truncated": True,
            "output_byte_limit": _MAX_MANIFEST_OUTPUT_BYTES,
            "omitted_records": omitted_records,
            "dependency_details_omitted": True,
        },
        "sources": source_summary,
        "file_coverage": payload.get("file_coverage", {}),
        "interpretation_limits": payload.get("interpretation_limits", []),
    }
    encoded = json.dumps(fallback, indent=2, ensure_ascii=True, allow_nan=False)
    if len(encoded.encode("utf-8")) <= _MAX_MANIFEST_OUTPUT_BYTES:
        return encoded
    emergency = {
        "status": "partial",
        "read_only": True,
        "target": payload.get("target", {}),
        "coverage": {
            "manifest_output_truncated": True,
            "output_byte_limit": _MAX_MANIFEST_OUTPUT_BYTES,
            "omitted_records": omitted_records,
            "dependency_details_omitted": True,
        },
    }
    return json.dumps(emergency, ensure_ascii=True, allow_nan=False)


def _error(message: str, details: str, code: ErrorCode = ErrorCode.GNS3_API_ERROR) -> str:
    return create_error_response(
        error=message,
        error_code=code.value,
        details=details,
        suggested_action="Pass an exact project UUID from project(action='list') and review source coverage in the manifest.",
    )


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _safe_text(value: Any, maximum: int = _MAX_REFERENCE_LENGTH) -> str | None:
    if not isinstance(value, str) or not value or len(value) > maximum:
        return None
    if any(category(char) in {"Cc", "Cf", "Cs"} for char in value):
        return None
    return value


def _bounded_records(raw: Any, label: str, limit: int, convert: Callable[[dict[str, Any]], Any]) -> dict[str, Any]:
    items = _object_list(raw, label)
    selected = items[:limit]
    return {
        "items": [convert(item) for item in selected],
        "total_count": len(items),
        "truncated": len(items) > limit,
    }


def _project_match(raw: Any, project_id: str) -> dict[str, Any]:
    items = _object_list(raw, "project inventory")
    matches = [item for item in items if item.get("project_id") == project_id]
    return {
        "matches": [_safe_project_record(item) for item in matches],
        "visible_project_count": len(items),
    }


def _safe_project_record(raw: dict[str, Any]) -> dict[str, Any]:
    safe = _safe_project(raw)
    result: dict[str, Any] = {"project_id": _safe_text(safe.get("project_id"), _MAX_ID_LENGTH)}
    for key in ("name", "status"):
        value = _safe_text(safe.get(key), 512)
        if value is not None:
            result[key] = value
    for key in ("scene_width", "scene_height"):
        value = safe.get(key)
        if type(value) is int and -1000000 <= value <= 1000000:
            result[key] = value
    if type(safe.get("auto_close")) is bool:
        result["auto_close"] = safe["auto_close"]
    return result


def _safe_version(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError("GNS3 version response must be an object")
    result: dict[str, Any] = {}
    for key in _VERSION_FIELDS:
        value = raw.get(key)
        if isinstance(value, str):
            safe_value = _safe_text(value, 128)
            if safe_value is not None:
                result[key] = safe_value
        elif type(value) is int and 0 <= value <= 1000000:
            result[key] = value
    if not result:
        raise ValueError("GNS3 version response has no allowlisted version fields")
    return result


def _strict_bool(raw: Any) -> bool:
    if type(raw) is not bool:
        raise ValueError("GNS3 lock response must be a boolean")
    return raw


def _safe_node_record(raw: dict[str, Any]) -> dict[str, Any]:
    safe = _safe_node(raw)
    result: dict[str, Any] = {}
    for key in ("node_id", "name", "node_type", "template_id", "compute_id", "status"):
        value = safe.get(key)
        if key == "status" and isinstance(value, str) and value in {
            "started",
            "stopped",
            "suspended",
            "starting",
            "stopping",
            "started on compute",
            "stopped on compute",
        }:
            result[key] = value
        elif key != "status":
            result[key] = _safe_text(value, _MAX_ID_LENGTH if key.endswith("_id") or key == "node_id" else 512)
    refs, invalid = _safe_references(safe.get("asset_references"))
    result["asset_references"] = refs
    has_property_source = isinstance(raw.get("properties"), dict) or any(
        key in raw
        for key in (
            "hda_disk_image",
            "hdb_disk_image",
            "hdc_disk_image",
            "hdd_disk_image",
            "cdrom_image",
            "cdrom2_image",
            "cdrom_image2",
            "kernel_image",
            "initrd",
            "bios_image",
            "image",
            "path",
            "vmname",
            "vmx_path",
        )
    )
    result["asset_reference_values_complete"] = not invalid and has_property_source
    return result


def _safe_references(raw: Any) -> tuple[dict[str, str], bool]:
    if not isinstance(raw, dict):
        return {}, False
    values: dict[str, str] = {}
    invalid = False
    for key, value in raw.items():
        safe_value = _safe_text(value)
        if safe_value is None:
            invalid = True
        else:
            values[key] = safe_value
    return values, invalid


def _safe_link_record(raw: dict[str, Any]) -> dict[str, Any]:
    safe = _safe_link(raw)
    endpoints = []
    for endpoint in safe.get("nodes", []):
        if not isinstance(endpoint, dict):
            continue
        record: dict[str, Any] = {}
        node_id = _safe_text(endpoint.get("node_id"), _MAX_ID_LENGTH)
        if node_id is not None:
            record["node_id"] = node_id
        for key in ("adapter_number", "port_number"):
            value = endpoint.get(key)
            if type(value) is int and 0 <= value <= 1000000:
                record[key] = value
        adapter_type = _safe_text(endpoint.get("adapter_type"), 128)
        if adapter_type is not None:
            record["adapter_type"] = adapter_type
        endpoints.append(record)
    link_id = _safe_text(safe.get("link_id"), _MAX_ID_LENGTH)
    return {
        "link_id": link_id,
        "link_type": _safe_text(safe.get("link_type"), 64),
        "nodes": endpoints,
    }


def _safe_drawing_record(raw: dict[str, Any]) -> dict[str, Any]:
    drawing_id = _safe_text(raw.get("drawing_id"), _MAX_ID_LENGTH)
    if drawing_id is None:
        raise ValueError("Drawing inventory contains an invalid drawing ID")
    record: dict[str, Any] = {"drawing_id": drawing_id}
    for key in ("x", "y", "z", "rotation"):
        value = raw.get(key)
        if value is None and key in {"z", "rotation"}:
            value = 0
        if type(value) is not int or not -1000000 <= value <= 1000000:
            raise ValueError("Drawing inventory contains invalid geometry")
        record[key] = value
    if type(raw.get("locked", False)) is not bool:
        raise ValueError("Drawing inventory contains an invalid lock state")
    record["locked"] = raw.get("locked", False)
    record["content_included"] = False
    return record


def _safe_snapshot_record(raw: dict[str, Any], project_id: str) -> dict[str, Any]:
    try:
        snapshot_id = str(UUID(raw.get("snapshot_id", "")))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("Snapshot inventory contains an invalid snapshot ID") from exc
    if snapshot_id != raw.get("snapshot_id") or raw.get("project_id") != project_id:
        raise ValueError("Snapshot inventory identity does not match the requested project")
    created_at = raw.get("created_at")
    if type(created_at) is not int or created_at < 0:
        raise ValueError("Snapshot inventory contains an invalid timestamp")
    return {"snapshot_id": snapshot_id, "created_at": created_at}


def _safe_cloud_mappings(raw: Any) -> list[dict[str, Any]]:
    if not isinstance(raw, list):
        return []
    mappings: list[dict[str, Any]] = []
    for port in raw[:_MAX_CLOUD_MAPPING_PORTS]:
        if not isinstance(port, dict):
            continue
        record: dict[str, Any] = {}
        port_type = _safe_text(port.get("type"), 32)
        if port_type in {"ethernet", "tap", "udp"}:
            record["type"] = port_type
        number = port.get("port_number")
        if type(number) is int and 0 <= number <= 63:
            record["port_number"] = number
        for key in ("interface", "bridge"):
            value = _safe_text(port.get(key), 255)
            if value is not None:
                record[key] = value
        if record:
            mappings.append(record)
    return mappings


def _record_items(source: dict[str, Any]) -> list[dict[str, Any]]:
    data = source.get("data")
    if source.get("status") not in {"observed", "partial"} or not isinstance(data, dict):
        return []
    items = data.get("items")
    return items if isinstance(items, list) else []


def _finalize_records(source: dict[str, Any]) -> dict[str, Any]:
    data = source.get("data")
    if source.get("status") != "observed" or not isinstance(data, dict):
        return source
    if data.get("truncated") is True:
        source["status"] = "partial"
        source["evidence"] = "observed"
    if isinstance(data.get("total_count"), int):
        source["count"] = data["total_count"]
        source["returned_count"] = len(data.get("items", []))
        source["truncated"] = data.get("truncated") is True
    return source


def _source_view(source: dict[str, Any]) -> dict[str, Any]:
    fields = (
        "status",
        "evidence",
        "observed_at",
        "api",
        "scope",
        "count",
        "returned_count",
        "truncated",
        "error_type",
        "message",
    )
    return {key: source[key] for key in fields if key in source}


def _not_checked(api: str, scope: str, message: str) -> dict[str, Any]:
    return {
        "status": "not_checked",
        "evidence": "unknown",
        "api": api,
        "scope": scope,
        "message": message,
    }


def _required_assets(node_type: str, references: dict[str, str], source: str) -> list[dict[str, str]]:
    template = {"template_type": node_type, "asset_references": references}
    return [
        {**item, "source": source, "kind": "controller_image"}
        for item in _needed_controller_images(template)
    ]


def _compute_asset_kind(node_type: str) -> str | None:
    return {
        "docker": "docker_images",
        "virtualbox": "virtualbox_vms",
        "vmware": "vmware_vms",
        "cloud": "network_interfaces",
    }.get(node_type)


def _asset_api(gns3: Any, compute_id: str, kind: str) -> tuple[str, Callable[[], Awaitable[Any]], Any | None]:
    if kind == "docker_images":
        return (
            f"GET /v3/computes/{compute_id}/docker/images",
            lambda: gns3.get_compute_docker_images(
                compute_id, max_response_bytes=_MAX_JSON_RESPONSE_BYTES
            ),
            ComputeDockerImageInfo,
        )
    if kind == "virtualbox_vms":
        return (
            f"GET /v3/computes/{compute_id}/virtualbox/vms",
            lambda: gns3.get_compute_virtualbox_vms(
                compute_id, max_response_bytes=_MAX_JSON_RESPONSE_BYTES
            ),
            ComputeVirtualBoxVMInfo,
        )
    if kind == "vmware_vms":
        return (
            f"GET /v3/computes/{compute_id}/vmware/vms",
            lambda: gns3.get_compute_vmware_vms(
                compute_id, max_response_bytes=_MAX_JSON_RESPONSE_BYTES
            ),
            ComputeVMwareVMInfo,
        )
    return (
        f"GET /v3/computes/{compute_id}/compute/network/interfaces",
        lambda: gns3.get_compute_network_interfaces(
            compute_id, max_response_bytes=_MAX_JSON_RESPONSE_BYTES
        ),
        ComputeNetworkInterfaceInfo,
    )


async def project_manifest_impl(app: "IAppContext", *, project_id: str) -> str:
    """Read one project and reconcile only dependency references it exposes."""
    if not isinstance(project_id, str):
        return _error("Invalid project ID", "project_id must be a canonical UUID.", ErrorCode.INVALID_PARAMETER)
    try:
        normalized_project_id = str(UUID(project_id))
    except (ValueError, TypeError, AttributeError):
        return _error("Invalid project ID", "project_id must be a canonical UUID.", ErrorCode.INVALID_PARAMETER)
    if normalized_project_id != project_id:
        return _error("Invalid project ID", "project_id must use canonical lowercase UUID form.", ErrorCode.INVALID_PARAMETER)

    gns3 = app.gns3
    semaphore = asyncio.Semaphore(_MAX_CONCURRENT_READS)
    deadline = asyncio.get_running_loop().time() + _MAX_COLLECTION_SECONDS

    async def bounded(loader: Callable[[], Awaitable[Any]]) -> Any:
        remaining = deadline - asyncio.get_running_loop().time()
        if remaining <= 0:
            raise asyncio.TimeoutError
        async with semaphore:
            remaining = deadline - asyncio.get_running_loop().time()
            if remaining <= 0:
                raise asyncio.TimeoutError
            return await asyncio.wait_for(loader(), timeout=min(_READ_TIMEOUT_SECONDS, remaining))

    projects_task = _collect(
        api="GET /v3/projects",
        scope="projects_visible_to_authenticated_user",
        loader=lambda: bounded(
            lambda: gns3.get_projects(max_response_bytes=_MAX_JSON_RESPONSE_BYTES)
        ),
        convert=lambda raw: _project_match(raw, project_id),
    )
    version_task = _collect(
        api="GET /v3/version",
        scope="controller_version",
        loader=lambda: bounded(
            lambda: gns3.get_version(max_response_bytes=_MAX_JSON_RESPONSE_BYTES)
        ),
        convert=_safe_version,
    )
    projects, version = await asyncio.gather(projects_task, version_task)
    if projects.get("status") == "observed":
        projects["count"] = projects.get("data", {}).get("visible_project_count")
    sources: dict[str, Any] = {"project_inventory": projects, "controller_version": version}
    project_matches = projects.get("data", {}).get("matches", []) if projects.get("status") == "observed" else []
    if projects.get("status") != "observed" or len(project_matches) != 1:
        lookup_status = "unknown" if projects.get("status") != "observed" else "not_found" if not project_matches else "ambiguous"
        return _json(
            {
                "status": "partial",
                "read_only": True,
                "collected_at": _now(),
                "target": {"project_id": project_id},
                "project": {"status": lookup_status, "evidence": "unknown" if lookup_status == "unknown" else "observed"},
                "sources": {key: _source_view(value) for key, value in sources.items()},
                "coverage": {
                    "status": "partial",
                    "project_topology": "not_read_because_exact_visible_project_match_is_unavailable",
                    "project_files": "not_enumerable",
                    "archive_members": "delegated_to_C3",
                },
            }
        )

    project = project_matches[0]
    topology_tasks = {
        "project_lock": _collect(
            api=f"GET /v3/projects/{project_id}/locked",
            scope=f"project:{project_id}",
            loader=lambda: bounded(
                lambda: gns3.get_project_locked(
                    project_id, max_response_bytes=_MAX_JSON_RESPONSE_BYTES
                )
            ),
            convert=_strict_bool,
        ),
        "nodes": _collect(
            api=f"GET /v3/projects/{project_id}/nodes",
            scope=f"project:{project_id}",
            loader=lambda: bounded(
                lambda: gns3.get_nodes(project_id, max_response_bytes=_MAX_JSON_RESPONSE_BYTES)
            ),
            convert=lambda raw: _bounded_records(raw, "node inventory", _MAX_NODES, _safe_node_record),
        ),
        "links": _collect(
            api=f"GET /v3/projects/{project_id}/links",
            scope=f"project:{project_id}",
            loader=lambda: bounded(
                lambda: gns3.get_links(project_id, max_response_bytes=_MAX_JSON_RESPONSE_BYTES)
            ),
            convert=lambda raw: _bounded_records(raw, "link inventory", _MAX_LINKS, _safe_link_record),
        ),
        "drawings": _collect(
            api=f"GET /v3/projects/{project_id}/drawings",
            scope=f"project:{project_id}",
            loader=lambda: bounded(
                lambda: gns3.get_drawings(project_id, max_response_bytes=_MAX_JSON_RESPONSE_BYTES)
            ),
            convert=lambda raw: _bounded_records(raw, "drawing inventory", _MAX_DRAWINGS, _safe_drawing_record),
        ),
        "snapshots": _collect(
            api=f"GET /v3/projects/{project_id}/snapshots",
            scope=f"project:{project_id}",
            loader=lambda: bounded(
                lambda: gns3.get_snapshots(
                    project_id, max_response_bytes=_MAX_JSON_RESPONSE_BYTES
                )
            ),
            convert=lambda raw: _bounded_records(
                raw, "snapshot inventory", _MAX_SNAPSHOTS, lambda item: _safe_snapshot_record(item, project_id)
            ),
        ),
    }
    topology_results = await asyncio.gather(*topology_tasks.values())
    for key, source in zip(topology_tasks, topology_results):
        sources[key] = _finalize_records(source)

    nodes = _record_items(sources["nodes"])
    raw_templates_ids = sorted(
        {node["template_id"] for node in nodes if isinstance(node.get("template_id"), str)}
    )
    template_source: dict[str, Any]
    if sources["nodes"].get("status") not in {"observed", "partial"}:
        template_source = _not_checked("GET /v3/templates", "controller_templates_referenced_by_project", "Node inventory is unavailable.")
    elif not raw_templates_ids:
        template_source = {
            "status": "not_requested",
            "evidence": "unknown",
            "api": "GET /v3/templates",
            "scope": "controller_templates_referenced_by_project",
            "message": "No template IDs were observed in the project nodes.",
        }
    else:
        template_source = _finalize_records(
            await _collect(
                api="GET /v3/templates",
                scope="controller_templates_referenced_by_project",
                loader=lambda: bounded(
                    lambda: gns3.get_templates(max_response_bytes=_MAX_JSON_RESPONSE_BYTES)
                ),
                convert=lambda raw: _bounded_records(raw, "template inventory", _MAX_TEMPLATES, _safe_template),
            )
        )
    sources["templates"] = template_source
    templates = _record_items(template_source)
    template_index: dict[str, list[dict[str, Any]]] = {}
    for template in templates:
        template_id = _safe_text(template.get("template_id"), _MAX_ID_LENGTH)
        if template_id:
            template_index.setdefault(template_id, []).append(template)

    node_details: list[dict[str, Any]] = []
    image_requirements: list[dict[str, Any]] = []
    compute_targets: dict[str, set[str]] = {}
    compute_ids_all: set[str] = set()
    for node in nodes:
        template_id = node.get("template_id")
        matches = template_index.get(template_id, []) if isinstance(template_id, str) else []
        template = matches[0] if len(matches) == 1 else None
        template_state = (
            "template_id_not_observed"
            if not isinstance(template_id, str)
            else "observed_unique"
            if template is not None and template_source.get("status") == "observed"
            else "observed_match_inventory_partial"
            if template is not None and template_source.get("status") == "partial"
            else "unknown_inventory_unavailable"
            if template_source.get("status") not in {"observed", "partial"}
            else "unknown_inventory_partial"
            if template_source.get("status") == "partial"
            else "missing"
            if not matches
            else "ambiguous"
        )
        raw_node_type = (template or {}).get("template_type") or node.get("node_type")
        node_type = _safe_text(raw_node_type, 64)
        node_type = node_type.casefold() if node_type else ""
        node_refs, node_refs_invalid = _safe_references(node.get("asset_references"))
        template_refs, template_refs_invalid = _safe_references((template or {}).get("asset_references"))
        node_assets = _required_assets(node_type, node_refs, "node")
        template_assets = _required_assets(node_type, template_refs, "template")
        asset_records: list[dict[str, Any]] = []
        for asset in node_assets + template_assets:
            requirement = {**asset, "node_id": node.get("node_id"), "node_type": node_type}
            image_requirements.append(requirement)
            asset_records.append(requirement)
        compute_id = _safe_text(node.get("compute_id"), _MAX_ID_LENGTH)
        if compute_id:
            compute_ids_all.add(compute_id)
            endpoint = _compute_asset_kind(node_type)
            if endpoint:
                compute_targets.setdefault(compute_id, set()).add(endpoint)
        cloud_mapping = (template or {}).get("ports_mapping") if node_type == "cloud" else None
        if node_type == "cloud" and compute_id and isinstance(cloud_mapping, list):
            compute_targets.setdefault(compute_id, set()).add("network_interfaces")
        node_details.append(
            {
                "node_id": node.get("node_id"),
                "name": node.get("name"),
                "node_type": node_type or None,
                "status": node.get("status"),
                "template_id": template_id,
                "template_resolution": template_state,
                "template": {
                    **{
                        key: _safe_text(template.get(key), 512)
                        for key in ("name", "template_type", "compute_id", "version")
                        if _safe_text(template.get(key), 512) is not None
                    },
                    **({"builtin": template["builtin"]} if type(template.get("builtin")) is bool else {}),
                }
                if template is not None
                else None,
                "compute_id": compute_id,
                "asset_references": asset_records,
                "asset_reference_evidence": "unknown_invalid_value_omitted"
                if node_refs_invalid or template_refs_invalid or not node.get("asset_reference_values_complete", True)
                else "observed_allowlisted_values",
                "_node_asset_references": node_refs,
                "_template_asset_references": template_refs,
                "_template_ports_mapping": (template or {}).get("ports_mapping"),
                "_unclassified_reference_keys": sorted(set(node_refs) | set(template_refs)),
            }
        )

    image_types = sorted({item["image_type"] for item in image_requirements})
    image_sources: dict[str, dict[str, Any]] = {}
    image_catalogs: dict[str, list[dict[str, Any]]] = {}
    async def read_image_type(image_type: str) -> tuple[str, dict[str, Any]]:
        source = await _collect(
            api=f"GET /v3/images?image_type={image_type}",
            scope=f"controller_image_catalog:{image_type}",
            loader=lambda image_type=image_type: bounded(
                lambda: gns3.get_images(
                    image_type=image_type, max_response_bytes=_MAX_JSON_RESPONSE_BYTES
                )
            ),
            convert=lambda raw: _bounded_records(
                raw, "controller image inventory", _MAX_IMAGES_PER_TYPE, _safe_image
            ),
        )
        return image_type, _finalize_records(source)

    image_results = await asyncio.gather(*(read_image_type(image_type) for image_type in image_types))
    for image_type, source in image_results:
        image_sources[image_type] = source
        image_catalogs[image_type] = _record_items(source)

    compute_ids = sorted(compute_ids_all)
    queried_compute_ids = compute_ids[:_MAX_COMPUTES]
    compute_sources: dict[str, dict[str, Any]] = {}

    async def read_compute(compute_id: str) -> tuple[str, dict[str, Any]]:
        source = await _collect(
            api=f"GET /v3/computes/{compute_id}",
            scope=f"compute:{compute_id}",
            loader=lambda: bounded(
                lambda: gns3.get_compute(
                    compute_id, max_response_bytes=_MAX_JSON_RESPONSE_BYTES
                )
            ),
            convert=lambda raw: _convert_compute(raw, compute_id),
        )
        return compute_id, source

    compute_results = await asyncio.gather(*(read_compute(item) for item in queried_compute_ids))
    compute_sources.update(dict(compute_results))
    for compute_id in compute_ids[_MAX_COMPUTES:]:
        compute_sources[compute_id] = _not_checked(
            f"GET /v3/computes/{compute_id}",
            f"compute:{compute_id}",
            f"Project uses more than {_MAX_COMPUTES} distinct computes; this compute was outside the query cap.",
        )

    endpoint_sources: dict[str, dict[str, dict[str, Any]]] = {item: {} for item in queried_compute_ids}
    endpoint_jobs: list[tuple[str, str, str, Callable[[], Awaitable[Any]], Any | None]] = []
    for compute_id in queried_compute_ids:
        compute_source = compute_sources[compute_id]
        compute_data = compute_source.get("data") if compute_source.get("status") == "observed" else None
        for kind in sorted(compute_targets.get(compute_id, set())):
            api, loader, model = _asset_api(gns3, compute_id, kind)
            if compute_data is None or compute_data.get("connected") is False:
                endpoint_sources[compute_id][kind] = _not_checked(
                    api,
                    f"compute:{compute_id}",
                    "Compute state is unknown or disconnected; its per-compute inventory was not queried.",
                )
                continue
            node_types = (compute_data.get("capabilities") or {}).get("node_types")
            if isinstance(node_types, list) and kind in {"docker_images", "virtualbox_vms", "vmware_vms"}:
                required_type = {
                    "docker_images": "docker",
                    "virtualbox_vms": "virtualbox",
                    "vmware_vms": "vmware",
                }[kind]
                if required_type not in node_types:
                    endpoint_sources[compute_id][kind] = {
                        "status": "unsupported",
                        "evidence": "observed",
                        "observed_at": compute_source.get("observed_at"),
                        "api": api,
                        "scope": f"compute:{compute_id}",
                        "message": f"Compute capabilities do not report {required_type}.",
                    }
                    continue
            if len(endpoint_jobs) >= _MAX_COMPUTE_ASSET_QUERIES:
                endpoint_sources[compute_id][kind] = _not_checked(
                    api,
                    f"compute:{compute_id}",
                    f"The manifest reached its {_MAX_COMPUTE_ASSET_QUERIES}-query per-compute asset inventory cap.",
                )
                continue
            endpoint_jobs.append((compute_id, kind, api, loader, model))

    async def read_endpoint(
        compute_id: str,
        kind: str,
        api: str,
        loader: Callable[[], Awaitable[Any]],
        model: Any | None,
    ) -> tuple[str, str, dict[str, Any]]:
        def convert(raw: Any) -> dict[str, Any]:
            if model is ComputeNetworkInterfaceInfo:
                records = _object_list(raw, "network interface inventory")
                return {
                    "items": [
                        ComputeNetworkInterfaceInfo.model_validate(item).model_dump(mode="json", exclude_none=False)
                        for item in records[:_MAX_IMAGES_PER_TYPE]
                    ],
                    "total_count": len(records),
                    "truncated": len(records) > _MAX_IMAGES_PER_TYPE,
                }
            if model is None:
                raise ValueError("Compute inventory model is unavailable")
            return _bounded_records(
                raw,
                "compute inventory",
                _MAX_IMAGES_PER_TYPE,
                lambda item: model.model_validate(item).model_dump(mode="json", exclude_none=False),
            )

        source = await _collect(
            api=api,
            scope=f"compute:{compute_id}",
            loader=lambda: bounded(loader),
            convert=convert,
        )
        return compute_id, kind, _finalize_records(source)

    endpoint_results = await asyncio.gather(
        *(read_endpoint(*job) for job in endpoint_jobs)
    )
    for compute_id, kind, source in endpoint_results:
        endpoint_sources[compute_id][kind] = source

    def check_controller_image(requirement: dict[str, Any]) -> dict[str, Any]:
        candidates = image_catalogs.get(requirement["image_type"], [])
        matches = [item for item in candidates if item.get("path") == requirement["path"]]
        source = image_sources.get(requirement["image_type"], {})
        status = "unknown" if source.get("status") not in {"observed", "partial"} else "not_in_catalog" if not matches else "cataloged"
        availability = matches[0].get("availability") if matches else None
        if len(matches) > 1:
            status = "catalog_ambiguous"
        elif status == "cataloged" and availability == "available":
            status = "catalog_available"
        elif status == "cataloged" and availability not in {"available", "missing"}:
            status = "catalog_availability_unknown"
        elif status == "cataloged" and availability == "missing":
            status = "catalog_missing"
        if not matches and source.get("truncated"):
            status = "unknown_inventory_truncated"
        return {
            "kind": "controller_image",
            "slot": requirement["slot"],
            "image_type": requirement["image_type"],
            "path": requirement["path"],
            "configuration_source": requirement["source"],
            "catalog_status": status,
            "catalog_evidence": "observed" if source.get("status") in {"observed", "partial"} else "unknown",
            "compute_file_presence": "unknown_api_has_no_per_compute_non_docker_inventory",
            "catalog_api": source.get("api"),
            "catalog_observed_at": source.get("observed_at"),
        }

    def check_compute_asset(node: dict[str, Any], asset: dict[str, Any]) -> dict[str, Any]:
        compute_id = node.get("compute_id")
        node_type = node.get("node_type") or ""
        kind = _compute_asset_kind(node_type)
        if not compute_id or kind is None:
            return {**asset, "presence_status": "unknown_compute_or_asset_type"}
        source = endpoint_sources.get(compute_id, {}).get(kind)
        if source is None:
            return {**asset, "presence_status": "unknown_not_queried"}
        if source.get("status") not in {"observed", "partial"}:
            return {**asset, "presence_status": "unknown", "inventory_status": source.get("status")}
        records = _record_items(source)
        ref = asset.get("reference")
        key = asset.get("reference_key")
        matching = [item for item in records if key and item.get(key) == ref]
        if matching:
            presence = "present_on_compute"
        elif source.get("truncated"):
            presence = "unknown_inventory_truncated"
        else:
            presence = "not_listed_on_compute"
        return {
            **asset,
            "presence_status": presence,
            "inventory_status": source.get("status"),
            "inventory_api": source.get("api"),
            "inventory_observed_at": source.get("observed_at"),
        }

    for node in node_details:
        node_refs = node.pop("_node_asset_references", {})
        template_refs = node.pop("_template_asset_references", {})
        cloud_mapping = node.pop("_template_ports_mapping", None)
        checked_assets: list[dict[str, Any]] = []
        for asset in node["asset_references"]:
            if asset["kind"] == "controller_image":
                checked_assets.append(check_controller_image(asset))
            else:
                checked_assets.append(asset)
        node["asset_references"] = checked_assets
        node_type = node.get("node_type") or ""
        if node_type in {"docker", "virtualbox", "vmware"}:
            node_type_sources = []
            key = "image" if node_type == "docker" else "vmname" if node_type == "virtualbox" else "vmx_path"
            references = []
            for source_name, mapping in (("node", node_refs), ("template", template_refs)):
                value = mapping.get(key)
                if value:
                    references.append((source_name, value))
            unique_references = list(dict.fromkeys(references))
            for source_name, reference in unique_references:
                node_type_sources.append(
                    {
                        "kind": node_type,
                        "reference_key": {"docker": "image", "virtualbox": "vmname", "vmware": "vmx_path"}[node_type],
                        "reference": reference,
                        "configuration_source": source_name,
                    }
                )
            node["compute_asset_references"] = [check_compute_asset(node, asset) for asset in node_type_sources]
            if not node_type_sources:
                node["asset_requirement"] = "unknown_no_exact_asset_reference_observed"
        elif node_type == "iou":
            node["iou_license_status"] = "unknown_not_exposed_by_project_manifest_api"
        elif node_type in {"qemu", "dynamips"} and not checked_assets:
            node["asset_requirement"] = "unknown_no_exact_image_reference_observed"
        elif node_type == "cloud":
            mapping = cloud_mapping
            compute_id = node.get("compute_id")
            interface_source = endpoint_sources.get(compute_id, {}).get("network_interfaces") if compute_id else None
            cloud_result: dict[str, Any] = {
                "status": "unknown",
                "evidence": "unknown",
                "ports_mapping_count": len(mapping) if isinstance(mapping, list) else None,
                "ports_mapping_truncated": isinstance(mapping, list)
                and len(mapping) > _MAX_CLOUD_MAPPING_PORTS,
                "configuration_source": "template" if isinstance(mapping, list) else "unknown",
                "node_level_mapping": "not_observed_by_this_join",
                "udp_peer_reachability": "not_checked",
                "interface_references": _safe_cloud_mappings(mapping),
            }
            if isinstance(mapping, list) and len(mapping) > _MAX_CLOUD_MAPPING_PORTS:
                cloud_result.update(
                    status="mapping_truncated_not_fully_checked",
                    evidence="observed",
                    udp_port_count=None,
                    udp_port_count_evidence="unknown_mapping_truncated",
                )
                if interface_source is not None:
                    cloud_result["inventory_status"] = interface_source.get("status")
            elif (
                isinstance(mapping, list)
                and interface_source
                and interface_source.get("status") in {"observed", "partial"}
            ):
                raw_interfaces = _record_items(interface_source)
                udp_count = sum(1 for port in mapping if isinstance(port, dict) and port.get("type") == "udp")
                try:
                    checked = _cloud_interface_preflight(
                        {"compute_id": compute_id, "ports_mapping": mapping}, raw_interfaces
                    )
                    cloud_status = (
                        "interfaces_observed_with_warnings"
                        if checked.get("warnings")
                        else "interfaces_observed_partial_inventory"
                        if interface_source.get("status") == "partial"
                        else "interfaces_observed"
                    )
                    cloud_result.update(
                        status=cloud_status,
                        evidence="observed",
                        verified_interface_count=len(checked.get("verified_interfaces", [])),
                        udp_port_count=udp_count,
                        warning_count=len(checked.get("warnings", [])),
                        inventory_api=interface_source.get("api"),
                        inventory_observed_at=interface_source.get("observed_at"),
                    )
                except (LookupError, ValueError, TypeError):
                    cloud_result.update(
                        status="interface_mapping_mismatch_or_unknown",
                        evidence="observed",
                        udp_port_count=udp_count,
                    )
            elif interface_source is not None:
                cloud_result["inventory_status"] = interface_source.get("status")
            node["cloud_mapping"] = cloud_result
        elif node_type in _KNOWN_NO_IMAGE_TYPES:
            node["asset_requirement"] = "no_external_image_expected_for_known_builtin_type"
        else:
            node["asset_requirement"] = "unknown_node_type_or_external_runtime_requirement"
            node["unclassified_asset_reference_keys"] = node.pop("_unclassified_reference_keys", [])
        node.pop("_unclassified_reference_keys", None)

    sources["images"] = image_sources
    sources["compute_inventories"] = {
        compute_id: {
            "compute": _source_view(compute_sources[compute_id]),
            "state": {
                key: compute_sources[compute_id].get("data", {}).get(key)
                for key in ("compute_id", "name", "connected", "state", "capabilities")
                if compute_sources[compute_id].get("status") == "observed"
                and key in compute_sources[compute_id].get("data", {})
            },
            "assets": {
                kind: _source_view(source)
                for kind, source in endpoint_sources.get(compute_id, {}).items()
            },
        }
        for compute_id in compute_ids
    }
    sources["templates"] = template_source

    known_file_scopes = {
        "project_files": {
            "status": "not_enumerable",
            "evidence": "unknown",
            "api": "GET /v3/projects/{project_id}/files/{path}",
            "scope": f"project:{project_id}",
            "message": "The current API requires a known path; the project directory cannot be listed generically.",
        },
        "project_readme": {
            "status": "not_read",
            "evidence": "unknown",
            "api": "GET /v3/projects/{project_id}/files/README.txt",
            "scope": f"project:{project_id}",
            "message": "README is available only by a known path and is deliberately not read into this manifest.",
        },
        "archive_members": {
            "status": "delegated_to_C3",
            "evidence": "unknown",
            "message": "Export archive member inspection belongs to the C3 export/import feature.",
        },
    }
    project_state = dict(project)
    if sources.get("project_lock", {}).get("status") == "observed":
        project_state["locked"] = sources["project_lock"].get("data")
    source_views: dict[str, Any] = {}
    for key, value in sources.items():
        if key == "images":
            source_views[key] = {image_type: _source_view(source) for image_type, source in value.items()}
        elif key == "compute_inventories":
            source_views[key] = value
        else:
            source_views[key] = _source_view(value)

    unresolved = sum(
        1
        for node in node_details
        for item in node.get("asset_references", [])
        if item.get("catalog_status") != "catalog_available"
    )
    unresolved += sum(
        1
        for node in node_details
        for item in node.get("compute_asset_references", [])
        if item.get("presence_status") != "present_on_compute"
    )
    unresolved += sum(1 for node in node_details if node.get("iou_license_status") is not None)
    unresolved += sum(1 for node in node_details if node.get("asset_requirement", "").startswith("unknown_"))
    unresolved += sum(
        1 for node in node_details
        if node.get("template_resolution") not in {"observed_unique"}
    )
    unresolved += sum(
        1 for node in node_details
        if node.get("node_type") == "cloud"
        and node.get("cloud_mapping", {}).get("status") not in {"interfaces_observed", "interfaces_observed_partial_inventory"}
    )
    partial_sources = [
        key for key, source in sources.items()
        if isinstance(source, dict) and source.get("status") not in {"observed", "not_requested", "unsupported"}
    ]
    if any(source.get("status") != "observed" for source in image_sources.values()):
        partial_sources.append("images")
    if any(
        node.get("cloud_mapping", {}).get("ports_mapping_truncated") is True
        for node in node_details
    ):
        partial_sources.append("cloud_template_mapping_truncated")
    for compute_id, compute_source in compute_sources.items():
        if compute_source.get("status") != "observed":
            partial_sources.append(f"compute:{compute_id}")
        for kind, source in endpoint_sources.get(compute_id, {}).items():
            if source.get("status") not in {"observed", "unsupported"}:
                partial_sources.append(f"compute:{compute_id}:{kind}")
    project_topology_truncated = any(
        sources[key].get("status") == "partial" for key in ("nodes", "links", "drawings", "snapshots")
    )
    return _json(
        {
            "status": "partial",
            "read_only": True,
            "collected_at": _now(),
            "target": {"project_id": project_id, "project_selection": "explicit_only"},
            "project": project_state,
            "controller_version": version.get("data") if version.get("status") == "observed" else None,
            "topology": {
                "nodes": node_details,
                "links": _record_items(sources["links"]),
                "drawings": _record_items(sources["drawings"]),
                "snapshots": _record_items(sources["snapshots"]),
            },
            "coverage": {
                "status": "partial",
                "partial_sources": sorted(set(partial_sources)),
                "project_topology_truncated": project_topology_truncated,
                "compute_count": len(compute_ids_all),
                "compute_query_limit": _MAX_COMPUTES,
                "compute_asset_inventory_requests_planned": len(endpoint_jobs),
                "compute_asset_inventory_query_limit": _MAX_COMPUTE_ASSET_QUERIES,
                "max_collection_seconds": _MAX_COLLECTION_SECONDS,
                "unresolved_dependency_checks": unresolved,
                "project_files": "not_enumerable",
                "project_readme": "not_read",
                "archive_members": "delegated_to_C3",
            },
            "sources": source_views,
            "file_coverage": known_file_scopes,
            "interpretation_limits": [
                "The manifest relates node template IDs and actual node compute IDs only when those values are returned by GNS3.",
                "QEMU, Dynamips, and IOU image catalog matches are controller-level; the API does not prove per-compute file presence or readability.",
                "IOU licensing, guest boot, appliance service readiness, host resource reservation, and UDP peer reachability are not verified.",
                "GNS3 node-type capability and inventory records do not prove emulator binaries or host services are installed and ready.",
                "Docker/VirtualBox/VMware inventory matches prove only that an exact reference was listed by that compute at collection time.",
                "Template defaults and node properties are reported as separate observed references; the manifest does not prove which files a running guest opened.",
                "Drawing SVG/text, snapshot names/descriptions, README contents, guest configuration, credentials, and raw controller error strings are omitted.",
                "The controller and per-compute APIs may change immediately after collection; no state is reserved and this tool performs no mutations.",
                f"Inventories are capped at nodes={_MAX_NODES}, links={_MAX_LINKS}, drawings={_MAX_DRAWINGS}, snapshots={_MAX_SNAPSHOTS}, templates={_MAX_TEMPLATES}, images/type={_MAX_IMAGES_PER_TYPE}, computes={_MAX_COMPUTES}.",
                f"At most {_MAX_COMPUTE_ASSET_QUERIES} per-compute asset/interface inventory calls are issued; larger dependency sets remain unknown.",
                f"The aggregate collection deadline is {_MAX_COLLECTION_SECONDS} seconds; sources remaining after the deadline are returned as unknown.",
            ],
        }
    )


def _convert_compute(raw: Any, requested_id: str) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError("GNS3 compute detail must be an object")
    safe = _safe_compute(raw)
    if safe.get("compute_id") != requested_id:
        raise ValueError("GNS3 compute detail does not match the requested compute ID")
    return safe
