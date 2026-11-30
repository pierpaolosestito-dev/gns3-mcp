"""Read-only aggregate inventory for GNS3 lab prerequisites."""

import asyncio
import json
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Awaitable, Callable

from error_utils import create_error_response
from models import (
    ComputeDockerImageInfo,
    ComputeInfo,
    ComputeNetworkInterfaceInfo,
    ComputeVMwareVMInfo,
    ComputeVirtualBoxVMInfo,
    ErrorCode,
    ImageInfo,
)

if TYPE_CHECKING:
    from interfaces import IAppContext


_SAFE_PROPERTY_KEYS = (
    "ram",
    "cpus",
    "maxcpus",
    "adapters",
    "ethernet_adapters",
    "serial_adapters",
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
    "path",
    "image",
    "vmname",
    "vmx_path",
    "base_script_file",
    "platform",
    "console_type",
    "linked_clone",
)
_IMAGE_PROPERTY_KEYS = (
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
    "path",
    "image",
    "vmname",
    "vmx_path",
)
_SAFE_PORT_KEYS = (
    "adapter_number",
    "port_number",
    "name",
    "adapter_type",
    "link_type",
    "is_connected",
)
_SAFE_MAPPING_KEYS = (
    "port_number",
    "name",
    "type",
    "vlan",
    "ethertype",
    "interface",
    "bridge",
)
_SAFE_IMAGE_KEYS = (
    "filename",
    "path",
    "reference",
    "image_type",
    "image_size",
    "checksum",
    "checksum_algorithm",
    "availability",
    "last_seen_at",
    "last_verified_at",
    "created_at",
    "updated_at",
)
_LAB_INVENTORY_RESPONSE_BYTES = 8 * 1024 * 1024
_LAB_INVENTORY_OUTPUT_BYTES = 4 * 1024 * 1024
_LAB_INVENTORY_INPUT_BYTES = 4 * 1024
_LAB_INVENTORY_RECORDS = 20_000
_LAB_INVENTORY_NODES = 2_000
_LAB_INVENTORY_LINKS = 10_000
_LAB_INVENTORY_DEADLINE_SECONDS = 120.0


def _error(message: str, details: str, code: ErrorCode = ErrorCode.GNS3_API_ERROR) -> str:
    return create_error_response(
        error=message,
        error_code=code.value,
        details=details,
        suggested_action=(
            "Use project(action='list') and compute_inventory(action='list') to select exact targets, "
            "then retry the read-only inventory."
        ),
    )


def _object_list(raw: Any, label: str) -> list[dict[str, Any]]:
    if not isinstance(raw, list) or any(not isinstance(item, dict) for item in raw):
        raise ValueError(f"GNS3 {label} response must be an array of objects")
    return raw


def _bounded_object_list(raw: Any, label: str, maximum: int) -> list[dict[str, Any]]:
    records = _object_list(raw, label)
    if len(records) > maximum:
        raise ValueError(f"GNS3 {label} response exceeded the record limit")
    return records


def _safe_compute(raw: dict[str, Any]) -> dict[str, Any]:
    compute_id = raw.get("compute_id")
    if not isinstance(compute_id, str) or not compute_id:
        raise ValueError("GNS3 compute record has no valid compute_id")
    capabilities = raw.get("capabilities")
    safe_capabilities = None
    if isinstance(capabilities, dict):
        keys = (
            "version",
            "node_types",
            "platform",
            "cpus",
            "memory",
            "disk_size",
            "ubridge_tap",
            "ubridge_iol_tap",
            "ubridge_bridge_tap",
            "vpcs_tap",
            "ubridge_vxlan",
        )
        safe_capabilities = {key: capabilities[key] for key in keys if key in capabilities}
    connected = raw.get("connected")
    if connected is not None and not isinstance(connected, bool):
        raise ValueError("GNS3 compute connected status must be boolean or null")
    safe = {
        "compute_id": compute_id,
        "name": raw.get("name") if isinstance(raw.get("name"), str) else None,
        "connected": connected,
        "state": "connected" if connected is True else "disconnected" if connected is False else "unknown",
        "cpu_usage_percent": raw.get("cpu_usage_percent"),
        "memory_usage_percent": raw.get("memory_usage_percent"),
        "disk_usage_percent": raw.get("disk_usage_percent"),
        "has_last_error": bool(raw.get("last_error")),
        "capabilities": safe_capabilities,
    }
    return ComputeInfo.model_validate(safe).model_dump(mode="json", exclude_none=False)


def _safe_properties(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        return {}
    return {key: raw[key] for key in _SAFE_PROPERTY_KEYS if key in raw}


def _image_refs(properties: dict[str, Any]) -> dict[str, Any]:
    return {
        key: properties[key]
        for key in _IMAGE_PROPERTY_KEYS
        if key in properties and properties[key] not in (None, "")
    }


def _safe_mapping(raw: Any) -> list[dict[str, Any]] | None:
    if not isinstance(raw, list):
        return None
    return [
        {key: item[key] for key in _SAFE_MAPPING_KEYS if key in item}
        for item in raw
        if isinstance(item, dict)
    ]


def _safe_template(raw: dict[str, Any]) -> dict[str, Any]:
    properties = _safe_properties(raw.get("properties"))
    # Some GNS3 versions flatten template properties into the template record.
    for key in _SAFE_PROPERTY_KEYS:
        if key not in properties and key in raw:
            properties[key] = raw[key]
    result = {}
    for key in ("template_id", "name", "template_type", "category", "compute_id", "builtin", "version"):
        value = raw.get(key)
        if isinstance(value, (str, bool, int, float)) or value is None:
            if key in raw:
                result[key] = value
    result["safe_properties"] = properties
    result["asset_references"] = _image_refs(properties)
    if "ports_mapping" in raw:
        result["ports_mapping"] = _safe_mapping(raw.get("ports_mapping"))
    elif isinstance(raw.get("properties"), dict) and "ports_mapping" in raw["properties"]:
        result["ports_mapping"] = _safe_mapping(raw["properties"].get("ports_mapping"))
    return result


def _safe_node(raw: dict[str, Any]) -> dict[str, Any]:
    properties = _safe_properties(raw.get("properties"))
    ports = raw.get("ports")
    safe_ports = None
    ports_complete = isinstance(ports, list)
    if isinstance(ports, list):
        safe_ports = []
        required = {"adapter_number", "port_number", "name", "link_type"}
        for port in ports:
            if not isinstance(port, dict):
                ports_complete = False
                continue
            safe_port: dict[str, Any] = {}
            for key in _SAFE_PORT_KEYS:
                if key not in port:
                    continue
                value = port[key]
                if key in {"adapter_number", "port_number"}:
                    if type(value) is int and 0 <= value <= 65535:
                        safe_port[key] = value
                    else:
                        ports_complete = False
                elif key in {"name", "adapter_type", "link_type"}:
                    maximum = 32 if key == "link_type" else 128
                    if (
                        isinstance(value, str)
                        and 1 <= len(value) <= maximum
                        and not any(ord(char) < 32 or ord(char) == 127 for char in value)
                    ):
                        safe_port[key] = value
                    elif key in required:
                        ports_complete = False
                elif key == "is_connected":
                    if type(value) is bool:
                        safe_port[key] = value
                    elif value is not None:
                        ports_complete = False
            if not required.issubset(safe_port):
                ports_complete = False
            safe_ports.append(safe_port)
        coordinates = [
            (port.get("adapter_number"), port.get("port_number"))
            for port in safe_ports
            if "adapter_number" in port and "port_number" in port
        ]
        names = [port.get("name") for port in safe_ports if isinstance(port.get("name"), str)]
        if len(coordinates) != len(set(coordinates)) or len(names) != len(set(names)):
            ports_complete = False
    return {
        key: raw.get(key)
        for key in (
            "node_id",
            "name",
            "node_type",
            "template_id",
            "compute_id",
            "status",
            "locked",
        )
        if key in raw
    } | {
        "safe_properties": properties,
        "asset_references": _image_refs(properties),
        "ports": safe_ports,
        "ports_complete": ports_complete,
    }


def _safe_link(raw: dict[str, Any]) -> dict[str, Any]:
    endpoints: list[dict[str, Any]] = []
    raw_endpoints = raw.get("nodes")
    endpoints_complete = isinstance(raw_endpoints, list) and len(raw_endpoints) == 2
    if isinstance(raw_endpoints, list):
        for endpoint in raw_endpoints:
            if not isinstance(endpoint, dict):
                endpoints_complete = False
                continue
            safe_endpoint = {
                key: endpoint[key]
                for key in ("node_id", "adapter_number", "port_number", "name", "adapter_type")
                if key in endpoint
            }
            if (
                not isinstance(safe_endpoint.get("node_id"), str)
                or not safe_endpoint["node_id"]
                or type(safe_endpoint.get("adapter_number")) is not int
                or safe_endpoint["adapter_number"] < 0
                or type(safe_endpoint.get("port_number")) is not int
                or safe_endpoint["port_number"] < 0
            ):
                endpoints_complete = False
            endpoints.append(safe_endpoint)
    return {
        key: raw.get(key)
        for key in ("link_id", "link_type", "capturing", "suspend")
        if key in raw
    } | {"nodes": endpoints, "endpoints_complete": endpoints_complete}


def _safe_image(raw: dict[str, Any]) -> dict[str, Any]:
    image = ImageInfo.model_validate(raw).model_dump(mode="json", exclude_none=True)
    # Last-error text can include controller details; availability/checksum are enough for preflight.
    return {key: image[key] for key in _SAFE_IMAGE_KEYS if key in image}


def _safe_appliance(raw: dict[str, Any]) -> dict[str, Any]:
    category = raw.get("category")
    if isinstance(category, dict):
        category = category.get("name")
    versions = raw.get("versions")
    version_names = [
        version.get("name")
        for version in versions
        if isinstance(version, dict) and isinstance(version.get("name"), str)
    ] if isinstance(versions, list) else []
    result = {}
    for key in (
        "appliance_id",
        "name",
        "registry_version",
        "vendor_name",
        "product_name",
        "availability",
        "status",
    ):
        value = raw.get(key)
        if isinstance(value, (str, bool, int, float)) or value is None:
            if key in raw:
                result[key] = value
    result["category"] = category if isinstance(category, str) or category is None else None
    result["versions"] = version_names
    return result


def _safe_project(raw: dict[str, Any]) -> dict[str, Any]:
    keys = ("project_id", "name", "status", "scene_width", "scene_height", "auto_close")
    return {key: raw[key] for key in keys if key in raw}


async def _collect(
    *,
    api: str,
    scope: str,
    loader: Callable[[], Awaitable[Any]],
    convert: Callable[[Any], Any],
    deadline_at: float | None = None,
) -> dict[str, Any]:
    try:
        if deadline_at is None:
            raw = await loader()
        else:
            remaining = deadline_at - asyncio.get_running_loop().time()
            raw = await asyncio.wait_for(loader(), timeout=max(0.001, remaining))
        data = convert(raw)
        result = {
            "status": "observed",
            "evidence": "observed",
            "observed_at": datetime.now(timezone.utc).isoformat(),
            "api": api,
            "scope": scope,
            "data": data,
        }
        if isinstance(data, list):
            result["count"] = len(data)
        return result
    except Exception as exc:
        return {
            "status": "error",
            "evidence": "unknown",
            "observed_at": datetime.now(timezone.utc).isoformat(),
            "api": api,
            "scope": scope,
            "error_type": type(exc).__name__,
            "message": "The inventory source could not be read or validated; raw controller error text is omitted.",
        }


def _convert_projects(raw: Any) -> list[dict[str, Any]]:
    records = _bounded_object_list(raw, "project inventory", _LAB_INVENTORY_RECORDS)
    return [_safe_project(item) for item in records]


def _convert_computes(raw: Any) -> list[dict[str, Any]]:
    records = _bounded_object_list(raw, "compute inventory", _LAB_INVENTORY_RECORDS)
    return [_safe_compute(item) for item in records]


def _convert_templates(raw: Any) -> list[dict[str, Any]]:
    records = _bounded_object_list(raw, "template inventory", _LAB_INVENTORY_RECORDS)
    return [_safe_template(item) for item in records]


def _convert_images(raw: Any) -> list[dict[str, Any]]:
    records = _bounded_object_list(raw, "image inventory", _LAB_INVENTORY_RECORDS)
    return [_safe_image(item) for item in records]


def _convert_appliances(raw: Any) -> list[dict[str, Any]]:
    records = _bounded_object_list(raw, "appliance inventory", _LAB_INVENTORY_RECORDS)
    return [_safe_appliance(item) for item in records]


def _convert_nodes(raw: Any) -> list[dict[str, Any]]:
    records = _bounded_object_list(raw, "node inventory", _LAB_INVENTORY_NODES)
    return [_safe_node(item) for item in records]


def _convert_links(raw: Any) -> list[dict[str, Any]]:
    records = _bounded_object_list(raw, "link inventory", _LAB_INVENTORY_LINKS)
    return [_safe_link(item) for item in records]


def _evidence_port_occupancy(
    nodes: list[dict[str, Any]], links: list[dict[str, Any]]
) -> None:
    used = set()
    known_node_ids = {
        node.get("node_id") for node in nodes if isinstance(node.get("node_id"), str)
    }
    occupancy_unknown = any(link.get("endpoints_complete") is not True for link in links)
    for link in links:
        for endpoint in link["nodes"]:
            node_id = endpoint.get("node_id")
            adapter = endpoint.get("adapter_number")
            port = endpoint.get("port_number")
            if (
                node_id not in known_node_ids
                or type(adapter) is not int
                or adapter < 0
                or type(port) is not int
                or port < 0
            ):
                occupancy_unknown = True
            else:
                used.add((node_id, adapter, port))
    for node in nodes:
        if (
            occupancy_unknown
            or node["ports"] is None
            or node.get("ports_complete") is not True
        ):
            node["port_occupancy_evidence"] = "unknown"
            if isinstance(node.get("ports"), list):
                for port in node["ports"]:
                    port["occupied"] = None
                    port["occupancy_evidence"] = "unknown"
            continue
        for port in node["ports"]:
            adapter = port.get("adapter_number")
            number = port.get("port_number")
            if (
                type(adapter) is not int
                or adapter < 0
                or type(number) is not int
                or number < 0
                or not node.get("node_id")
            ):
                port["occupied"] = None
                port["occupancy_evidence"] = "unknown"
            else:
                port["occupied"] = (node["node_id"], adapter, number) in used
                port["occupancy_evidence"] = "derived_from_observed_links"
        node["port_occupancy_evidence"] = "derived_from_observed_links"


def _inventory_models(raw: Any, model: Any) -> list[dict[str, Any]]:
    records = _bounded_object_list(raw, "compute inventory", _LAB_INVENTORY_RECORDS)
    return [item.model_validate(record).model_dump(mode="json", exclude_none=False) for record in records]


def _bounded_inventory_json(payload: dict[str, Any]) -> str | None:
    encoder = json.JSONEncoder(ensure_ascii=False, allow_nan=False, indent=2)
    chunks: list[str] = []
    byte_count = 0
    try:
        for chunk in encoder.iterencode(payload):
            byte_count += len(chunk.encode("utf-8"))
            if byte_count > _LAB_INVENTORY_OUTPUT_BYTES:
                return None
            chunks.append(chunk)
    except (TypeError, ValueError, UnicodeError, RecursionError):
        return None
    return "".join(chunks)


def _inventory_source_summary(source: dict[str, Any]) -> dict[str, Any]:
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
    summary = {key: source[key] for key in fields if key in source}
    if "data" in source:
        data = source["data"]
        if isinstance(data, list):
            summary["count"] = len(data)
        summary["data_omitted"] = True
    return summary


def _inventory_output_limit_payload(response: dict[str, Any]) -> dict[str, Any]:
    source_summaries: dict[str, Any] = {}
    for key, source in response["sources"].items():
        if key == "project_topology" and isinstance(source, dict):
            summary = {
                field: source[field]
                for field in ("status", "evidence", "observed_at", "project_id", "message")
                if field in source
            }
            if isinstance(source.get("project"), dict):
                project = source["project"]
                summary["project"] = {
                    field: project[field]
                    for field in ("project_id", "status")
                    if field in project
                }
            for nested_key in ("nodes", "links"):
                nested = source.get(nested_key)
                if isinstance(nested, dict):
                    summary[nested_key] = _inventory_source_summary(nested)
            source_summaries[key] = summary
        elif isinstance(source, dict):
            source_summaries[key] = _inventory_source_summary(source)
    return {
        "status": "partial",
        "read_only": True,
        "collected_at": response["collected_at"],
        "target": response["target"],
        "output_truncated": True,
        "output_byte_limit": _LAB_INVENTORY_OUTPUT_BYTES,
        "sources": source_summaries,
        "interpretation_limits": response["interpretation_limits"],
    }


async def lab_inventory_impl(
    app: "IAppContext", *, project_id: str | None = None, compute_id: str | None = None
) -> str:
    """Aggregate current lab inventory while preserving source scope and read failures."""
    if project_id is not None and (
        not isinstance(project_id, str)
        or not project_id.strip()
        or len(project_id.strip()) > 255
        or any(ord(char) < 32 for char in project_id)
    ):
        return _error("Invalid project ID", "project_id must contain 1 to 255 safe characters.", ErrorCode.INVALID_PARAMETER)
    if compute_id is not None and (
        not isinstance(compute_id, str)
        or not compute_id.strip()
        or len(compute_id.strip()) > 255
        or any(ord(char) < 32 for char in compute_id)
    ):
        return _error("Invalid compute ID", "compute_id must contain 1 to 255 safe characters.", ErrorCode.INVALID_PARAMETER)

    try:
        input_size = len(
            json.dumps(
                {"project_id": project_id, "compute_id": compute_id},
                ensure_ascii=False,
                separators=(",", ":"),
            ).encode("utf-8")
        )
    except (TypeError, ValueError, UnicodeError):
        return _error(
            "Invalid inventory target",
            "Target IDs must be valid JSON strings.",
            ErrorCode.INVALID_PARAMETER,
        )
    if input_size > _LAB_INVENTORY_INPUT_BYTES:
        return _error(
            "Inventory input exceeds its limit",
            "Combined target IDs exceed 4 KiB.",
            ErrorCode.INVALID_PARAMETER,
        )

    project_selection = (
        "explicit"
        if project_id is not None
        else "current"
        if app.current_project_id is not None
        else "none"
    )
    project_id = project_id.strip() if project_id else app.current_project_id
    compute_id = compute_id.strip() if compute_id else None
    gns3 = app.gns3
    deadline_at = asyncio.get_running_loop().time() + _LAB_INVENTORY_DEADLINE_SECONDS

    project_task = _collect(
        api="GET /v3/projects",
        scope="projects_visible_to_authenticated_user",
        loader=lambda: gns3.get_projects(max_response_bytes=_LAB_INVENTORY_RESPONSE_BYTES),
        convert=_convert_projects,
        deadline_at=deadline_at,
    )
    template_task = _collect(
        api="GET /v3/templates",
        scope="controller_templates",
        loader=lambda: gns3.get_templates(max_response_bytes=_LAB_INVENTORY_RESPONSE_BYTES),
        convert=_convert_templates,
        deadline_at=deadline_at,
    )
    image_task = _collect(
        api="GET /v3/images",
        scope="controller_image_catalog_only",
        loader=lambda: gns3.get_images(max_response_bytes=_LAB_INVENTORY_RESPONSE_BYTES),
        convert=_convert_images,
        deadline_at=deadline_at,
    )
    appliance_task = _collect(
        api="GET /v3/appliances?update=false",
        scope="local_controller_appliance_definitions",
        loader=lambda: gns3.get_appliances(max_response_bytes=_LAB_INVENTORY_RESPONSE_BYTES),
        convert=_convert_appliances,
        deadline_at=deadline_at,
    )
    compute_task = _collect(
        api="GET /v3/computes",
        scope="controller_known_computes",
        loader=lambda: gns3.get_computes(max_response_bytes=_LAB_INVENTORY_RESPONSE_BYTES),
        convert=_convert_computes,
        deadline_at=deadline_at,
    )
    projects, templates, images, appliances, computes = await asyncio.gather(
        project_task, template_task, image_task, appliance_task, compute_task
    )
    sources: dict[str, Any] = {
        "projects": projects,
        "templates": templates,
        "images": images,
        "appliances": appliances,
        "computes": computes,
    }

    selected_project: dict[str, Any] | None = None
    if project_id is None:
        sources["project_topology"] = {
            "status": "not_requested",
            "evidence": "unknown",
            "message": "No explicit or currently selected project is available.",
        }
    elif projects["status"] != "observed":
        sources["project_topology"] = {
            "status": "not_checked",
            "evidence": "unknown",
            "project_id": project_id,
            "message": "Project existence could not be checked because the project inventory failed.",
        }
    else:
        matches = [item for item in projects["data"] if item.get("project_id") == project_id]
        if len(matches) != 1:
            sources["project_topology"] = {
                "status": "not_found" if not matches else "ambiguous",
                "evidence": "observed",
                "project_id": project_id,
                "message": "The exact project ID is not uniquely present in the visible project inventory.",
            }
        else:
            selected_project = matches[0]
            node_task = _collect(
                api=f"GET /v3/projects/{project_id}/nodes",
                scope=f"project:{project_id}",
                loader=lambda: gns3.get_nodes(
                    project_id, max_response_bytes=_LAB_INVENTORY_RESPONSE_BYTES
                ),
                convert=_convert_nodes,
                deadline_at=deadline_at,
            )
            link_task = _collect(
                api=f"GET /v3/projects/{project_id}/links",
                scope=f"project:{project_id}",
                loader=lambda: gns3.get_links(
                    project_id, max_response_bytes=_LAB_INVENTORY_RESPONSE_BYTES
                ),
                convert=_convert_links,
                deadline_at=deadline_at,
            )
            nodes, links = await asyncio.gather(node_task, link_task)
            if nodes["status"] == "observed" and links["status"] == "observed":
                _evidence_port_occupancy(nodes["data"], links["data"])
            sources["project_topology"] = {
                "status": "observed" if nodes["status"] == links["status"] == "observed" else "partial",
                "evidence": "observed",
                "project": selected_project,
                "nodes": nodes,
                "links": links,
            }

    selected_compute: dict[str, Any] | None = None
    if compute_id is not None:
        def convert_compute_detail(raw: Any) -> dict[str, Any]:
            if not isinstance(raw, dict):
                raise ValueError("GNS3 compute detail must be an object")
            return _safe_compute(raw)

        compute_source = await _collect(
            api=f"GET /v3/computes/{compute_id}",
            scope=f"compute:{compute_id}",
            loader=lambda: gns3.get_compute(
                compute_id, max_response_bytes=_LAB_INVENTORY_RESPONSE_BYTES
            ),
            convert=convert_compute_detail,
            deadline_at=deadline_at,
        )
        if compute_source["status"] == "observed" and compute_source["data"]["compute_id"] != compute_id:
            compute_source = {
                "status": "error",
                "evidence": "unknown",
                "api": f"GET /v3/computes/{compute_id}",
                "scope": f"compute:{compute_id}",
                "error_type": "TargetMismatch",
                "message": "The returned compute ID did not match the requested target.",
            }
        if compute_source["status"] == "observed":
            selected_compute = compute_source["data"]
        sources["selected_compute"] = compute_source

        if selected_compute is None:
            for key in ("docker_images", "virtualbox_vms", "vmware_vms", "network_interfaces"):
                sources[key] = {
                    "status": "not_checked",
                    "evidence": "unknown",
                    "scope": f"compute:{compute_id}",
                    "message": "The selected compute could not be verified.",
                }
        elif selected_compute["connected"] is False:
            for key in ("docker_images", "virtualbox_vms", "vmware_vms", "network_interfaces"):
                sources[key] = {
                    "status": "not_checked",
                    "evidence": "unknown",
                    "scope": f"compute:{compute_id}",
                    "message": "Compute is disconnected; per-compute inventory was not queried.",
                }
        else:
            capability_types = (selected_compute.get("capabilities") or {}).get("node_types")

            def compute_endpoint_status(node_type: str) -> str | None:
                if (
                    isinstance(capability_types, list)
                    and all(isinstance(item, str) for item in capability_types)
                    and node_type not in capability_types
                ):
                    return "unsupported"
                return None

            async def compute_source(
                key: str,
                api: str,
                node_type: str | None,
                loader: Callable[[], Awaitable[Any]],
                model: Any | None = None,
            ) -> tuple[str, dict[str, Any]]:
                unsupported = compute_endpoint_status(node_type) if node_type else None
                if unsupported:
                    return key, {
                        "status": "unsupported",
                        "evidence": "observed",
                        "api": api,
                        "scope": f"compute:{compute_id}",
                        "message": f"Reported compute capabilities do not include {node_type}.",
                    }
                converter = (
                    (lambda raw: _inventory_models(raw, model))
                    if model is not None
                    else lambda raw: [
                        ComputeNetworkInterfaceInfo.model_validate(item).model_dump(
                            mode="json", exclude_none=False
                        )
                        for item in _bounded_object_list(
                            raw, "network interface inventory", _LAB_INVENTORY_RECORDS
                        )
                    ]
                )
                source = await _collect(
                    api=api,
                    scope=f"compute:{compute_id}",
                    loader=loader,
                    convert=converter,
                    deadline_at=deadline_at,
                )
                return key, source

            supplemental = await asyncio.gather(
                compute_source(
                    "docker_images",
                    f"GET /v3/computes/{compute_id}/docker/images",
                    "docker",
                    lambda: gns3.get_compute_docker_images(
                        compute_id, max_response_bytes=_LAB_INVENTORY_RESPONSE_BYTES
                    ),
                    ComputeDockerImageInfo,
                ),
                compute_source(
                    "virtualbox_vms",
                    f"GET /v3/computes/{compute_id}/virtualbox/vms",
                    "virtualbox",
                    lambda: gns3.get_compute_virtualbox_vms(
                        compute_id, max_response_bytes=_LAB_INVENTORY_RESPONSE_BYTES
                    ),
                    ComputeVirtualBoxVMInfo,
                ),
                compute_source(
                    "vmware_vms",
                    f"GET /v3/computes/{compute_id}/vmware/vms",
                    "vmware",
                    lambda: gns3.get_compute_vmware_vms(
                        compute_id, max_response_bytes=_LAB_INVENTORY_RESPONSE_BYTES
                    ),
                    ComputeVMwareVMInfo,
                ),
                compute_source(
                    "network_interfaces",
                    f"GET /v3/computes/{compute_id}/compute/network/interfaces",
                    None,
                    lambda: gns3.get_compute_network_interfaces(
                        compute_id, max_response_bytes=_LAB_INVENTORY_RESPONSE_BYTES
                    ),
                ),
            )
            sources.update(dict(supplemental))

    error_statuses = {"error", "not_found", "ambiguous", "partial"}
    overall_status = (
        "partial"
        if any(source.get("status") in error_statuses for source in sources.values())
        or (
            compute_id is not None
            and any(source.get("status") == "not_checked" for source in sources.values())
        )
        else "ok"
    )
    response = {
        "status": overall_status,
        "read_only": True,
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "target": {
            "project_id": project_id,
            "project_selection": project_selection,
            "compute_id": compute_id,
            "compute_scope": "explicit_only" if compute_id else "not_requested",
        },
        "evidence_legend": {
            "observed": "Returned directly by the named GNS3 API at collection time.",
            "derived": "Calculated from observed records, such as port occupancy from current links.",
            "estimated": "No estimates are made in this inventory response.",
            "unknown": "Not reported, not requested, or unavailable from the API response.",
        },
        "sources": sources,
        "interpretation_limits": [
            "Controller-level non-Docker image inventory does not prove that a file is present or readable on a selected compute.",
            "Compute CPU/memory/disk usage and reported capabilities do not reserve resources or guarantee capacity for a new node.",
            "A listed template, image, VM, or interface does not prove that a node will boot or that its guest software is ready.",
            "Port occupancy is derived from the links read in this snapshot; it can change immediately after collection.",
            "The tool does not open/close projects, create nodes or links, or change compute/image/template state.",
        ],
    }
    output = _bounded_inventory_json(response)
    if output is not None:
        return output
    summary_output = _bounded_inventory_json(_inventory_output_limit_payload(response))
    if summary_output is not None:
        return summary_output
    return _error(
        "Inventory output exceeds its limit",
        "The bounded source summary did not fit the 4 MiB output budget.",
    )
