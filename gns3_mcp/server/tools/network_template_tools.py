"""Typed template operations for built-in network devices."""

import hashlib
import ipaddress
import json
import re
from typing import TYPE_CHECKING, Any

from error_utils import create_error_response, redacted_exception_summary
from models import ComputeNetworkInterfaceInfo, ErrorCode
from batch_models import MAX_TEMPLATE_PORTS
from pydantic import ValidationError
from template_creation_reconciliation import create_template_with_reconciliation
from tools.network_template_output_models import _validate_created_template

if TYPE_CHECKING:
    from interfaces import IGns3Client


_CATEGORIES = {"router", "switch", "guest", "firewall"}
_VPCS_CONSOLES = {"telnet", "ssh", "none"}
_SAFE_FILENAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_LINUX_IFACE = re.compile(r"^[A-Za-z0-9_.:-]{1,15}$")
_HOST_LABEL = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


def _error(message: str, details: str, code: ErrorCode = ErrorCode.GNS3_API_ERROR) -> str:
    return create_error_response(
        error=message,
        error_code=code.value,
        details=details,
        suggested_action="Check the template fields and GNS3 3.1 schema, then review the latest preview before confirming.",
    )


def _validate_text(value: Any, field: str, *, required: bool, maximum: int) -> str | None:
    if value is None and not required:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{field} must be a string")
    normalized = value.strip()
    if required and not normalized:
        raise ValueError(f"{field} must not be empty")
    if len(normalized) > maximum or any(ord(char) < 32 for char in normalized):
        raise ValueError(f"{field} must be at most {maximum} printable characters")
    return normalized


def _validate_common(
    *,
    template_type: str,
    name: str,
    version: str | None,
    category: str,
    usage: str,
    default_name_format: str | None,
    tags: list[str] | None,
    compute_id: str | None,
) -> dict[str, Any]:
    normalized_name = _validate_text(name, "name", required=True, maximum=255)
    normalized_version = _validate_text(version, "version", required=False, maximum=255)
    normalized_usage = _validate_text(usage, "usage", required=False, maximum=5000)
    normalized_format = _validate_text(default_name_format, "default_name_format", required=False, maximum=255)
    normalized_version = normalized_version or None
    normalized_format = normalized_format or None
    if category not in _CATEGORIES:
        raise ValueError("category must be router, switch, guest, or firewall")
    if tags is not None:
        if not isinstance(tags, list) or len(tags) > 64:
            raise ValueError("tags must contain at most 64 strings")
        normalized_tags = []
        for tag in tags:
            normalized = _validate_text(tag, "tag", required=True, maximum=128)
            normalized_tags.append(normalized)
    else:
        normalized_tags = None
    if compute_id is not None:
        compute_id = _validate_text(compute_id, "compute_id", required=True, maximum=255)

    payload: dict[str, Any] = {
        "name": normalized_name,
        "template_type": template_type,
        "category": category,
        "usage": normalized_usage or "",
    }
    optional = {
        "version": normalized_version,
        "default_name_format": normalized_format,
        "tags": normalized_tags,
        "compute_id": compute_id,
    }
    payload.update({key: value for key, value in optional.items() if value is not None})
    return payload


def _compute_summary(raw: Any, compute_id: str, template_type: str) -> dict[str, Any]:
    if not isinstance(raw, dict) or raw.get("compute_id") != compute_id:
        raise ValueError("GNS3 compute detail does not match the selected compute ID")
    connected = raw.get("connected")
    if connected not in (True, False, None):
        raise ValueError("GNS3 compute connected status must be boolean or null")
    capabilities = raw.get("capabilities")
    node_types = capabilities.get("node_types") if isinstance(capabilities, dict) else None
    if node_types is not None and (not isinstance(node_types, list) or any(not isinstance(item, str) for item in node_types)):
        raise ValueError("GNS3 compute node_types must be an array of strings when present")
    return {
        "compute_id": compute_id,
        "name": raw.get("name") if isinstance(raw.get("name"), str) else None,
        "connected": connected,
        "template_type_capability": ("supported" if template_type in node_types else "unsupported")
        if node_types is not None
        else "unknown",
    }


async def _read_template_plan(
    gns3: "IGns3Client", payload: dict[str, Any]
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], str, dict[str, Any]]:
    compute_id = payload.get("compute_id")
    compute = None
    preflight: dict[str, Any] = {}
    if compute_id:
        template_type = payload["template_type"]
        compute = _compute_summary(await gns3.get_compute(compute_id), compute_id, template_type)
        if compute["connected"] is False:
            raise RuntimeError(f"Compute '{compute_id}' is disconnected")
        if compute["template_type_capability"] == "unsupported":
            raise RuntimeError(f"Compute '{compute_id}' does not report {template_type} in its capabilities")
        if template_type == "cloud":
            raw_interfaces: Any = await gns3.get_compute_network_interfaces(compute_id)
            preflight = _cloud_interface_preflight(payload, raw_interfaces)

    raw_templates: Any = await gns3.get_templates()
    if not isinstance(raw_templates, list) or any(not isinstance(item, dict) for item in raw_templates):
        raise ValueError("GNS3 template inventory response must be an array of objects")
    collisions = sorted(
        (
            {
                "template_id": item.get("template_id"),
                "name": item.get("name"),
                "version": item.get("version"),
                "template_type": item.get("template_type"),
            }
            for item in raw_templates
            if item.get("name") == payload["name"] and item.get("version") == payload.get("version")
        ),
        key=lambda item: str(item.get("template_id") or ""),
    )
    identity = {
        "payload": payload,
        "compute": compute,
        "compute_network_preflight": preflight,
        "name_version_collisions": collisions,
    }
    canonical = json.dumps(identity, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return compute, collisions, hashlib.sha256(canonical.encode("utf-8")).hexdigest(), preflight


def _validate_host_or_ip(value: Any, field: str) -> str:
    host = _validate_text(value, field, required=True, maximum=253)
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        labels = host.rstrip(".").split(".")
        if not labels or any(_HOST_LABEL.fullmatch(label) is None for label in labels):
            raise ValueError(f"{field} must be an IP address or a valid host name")
        return host


def _validated_cloud_ports(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_TEMPLATE_PORTS:
        raise ValueError(f"ports_mapping must contain between 1 and {MAX_TEMPLATE_PORTS} port objects")
    ports: list[dict[str, Any]] = []
    used_numbers: set[int] = set()
    used_names: set[str] = set()
    used_local_udp_ports: set[int] = set()
    for item in value:
        if not isinstance(item, dict):
            raise ValueError("each Cloud port must be an object")
        port_type = item.get("type")
        number = item.get("port_number")
        name = _validate_text(item.get("name"), "port name", required=True, maximum=64)
        if type(number) is not int or not 0 <= number < MAX_TEMPLATE_PORTS or number in used_numbers:
            raise ValueError("Cloud port_number values must be unique integers from 0 to 63")
        if name.casefold() in used_names:
            raise ValueError("Cloud port names must be unique, case-insensitively")
        used_numbers.add(number)
        used_names.add(name.casefold())

        if port_type == "ethernet":
            if set(item) != {"type", "port_number", "name", "interface"}:
                raise ValueError("Ethernet Cloud ports require only type, port_number, name, and interface")
            interface = _validate_text(item["interface"], "interface", required=True, maximum=255)
            ports.append({"type": "ethernet", "port_number": number, "name": name, "interface": interface})
        elif port_type == "tap":
            if set(item) - {"type", "port_number", "name", "interface", "bridge"} or not {
                "type", "port_number", "name", "interface"
            }.issubset(item):
                raise ValueError("TAP Cloud ports require type, port_number, name, interface, and optional bridge")
            interface = _validate_text(item["interface"], "interface", required=True, maximum=255)
            tap_port: dict[str, Any] = {"type": "tap", "port_number": number, "name": name, "interface": interface}
            bridge = item.get("bridge")
            if bridge is not None:
                bridge = _validate_text(bridge, "bridge", required=True, maximum=15)
                if _LINUX_IFACE.fullmatch(bridge) is None or _LINUX_IFACE.fullmatch(interface) is None:
                    raise ValueError("bridged TAP interface and bridge names must use 1-15 safe Linux interface characters")
                tap_port["bridge"] = bridge
            ports.append(tap_port)
        elif port_type == "udp":
            if set(item) != {"type", "port_number", "name", "lport", "rhost", "rport"}:
                raise ValueError("UDP Cloud ports require only type, port_number, name, lport, rhost, and rport")
            local_port = item["lport"]
            remote_port = item["rport"]
            if type(local_port) is not int or not 1 <= local_port <= 65535:
                raise ValueError("UDP lport must be an integer from 1 to 65535")
            if type(remote_port) is not int or not 1 <= remote_port <= 65535:
                raise ValueError("UDP rport must be an integer from 1 to 65535")
            if local_port in used_local_udp_ports:
                raise ValueError("UDP lport values must be unique within a Cloud template")
            used_local_udp_ports.add(local_port)
            remote_host = _validate_host_or_ip(item["rhost"], "rhost")
            ports.append(
                {
                    "type": "udp",
                    "port_number": number,
                    "name": name,
                    "lport": local_port,
                    "rhost": remote_host,
                    "rport": remote_port,
                }
            )
        else:
            raise ValueError("Cloud port type must be ethernet, tap, or udp")

    if sorted(used_numbers) != list(range(len(ports))):
        raise ValueError("Cloud port_number values must be contiguous starting at 0")
    return sorted(ports, key=lambda port: port["port_number"])


def _cloud_interface_preflight(payload: dict[str, Any], raw_interfaces: Any) -> dict[str, Any]:
    if not isinstance(raw_interfaces, list):
        raise ValueError("GNS3 compute network interface response must be a JSON array")
    try:
        interfaces = [
            ComputeNetworkInterfaceInfo.model_validate(item).model_dump(mode="json", exclude_none=False)
            for item in raw_interfaces
        ]
    except ValidationError as exc:
        safe_errors = [
            {key: value for key, value in error.items() if key in {"loc", "msg", "type"}}
            for error in exc.errors(include_input=False)
        ]
        raise ValueError(f"Compute interface inventory contains invalid records: {safe_errors}") from None
    by_name: dict[str, dict[str, Any]] = {}
    duplicate_names: set[str] = set()
    for interface in interfaces:
        name = interface["name"]
        if name in by_name:
            duplicate_names.add(name)
        by_name[name] = interface
    if duplicate_names:
        raise ValueError(f"Compute interface names are ambiguous: {', '.join(sorted(duplicate_names)[:20])}")

    selected: dict[str, dict[str, Any]] = {}
    warnings: list[str] = []
    for port in payload["ports_mapping"]:
        if port["type"] == "ethernet":
            interface = by_name.get(port["interface"])
            if interface is None:
                raise LookupError(
                    f"Ethernet interface '{port['interface']}' is not present on compute '{payload['compute_id']}'"
                )
            if interface.get("type") not in (None, "ethernet"):
                raise ValueError(
                    f"Interface '{port['interface']}' is reported as type '{interface['type']}', not ethernet"
                )
            selected[interface["name"]] = {
                key: interface.get(key) for key in ("name", "type", "is_bridge")
            }
        elif port["type"] == "tap":
            tap_interface = by_name.get(port["interface"])
            if tap_interface is not None and tap_interface.get("type") not in (None, "tap"):
                raise ValueError(
                    f"Interface '{port['interface']}' is reported as type '{tap_interface['type']}', not tap"
                )
            if tap_interface is not None:
                selected[tap_interface["name"]] = {
                    key: tap_interface.get(key) for key in ("name", "type", "is_bridge")
                }
            else:
                warnings.append(
                    f"TAP interface '{port['interface']}' is not present in the compute inventory; its runtime availability is unknown."
                )
            if "bridge" in port:
                bridge = by_name.get(port["bridge"])
                if bridge is None:
                    raise LookupError(
                        f"TAP bridge '{port['bridge']}' is not present on compute '{payload['compute_id']}'"
                    )
                if bridge.get("is_bridge") is False:
                    raise ValueError(f"Interface '{port['bridge']}' is present but is not reported as a bridge")
                if bridge.get("is_bridge") is not True:
                    warnings.append(
                        f"Bridge '{port['bridge']}' exists by name, but this compute response does not confirm its bridge role."
                    )
                selected[bridge["name"]] = {
                    key: bridge.get(key) for key in ("name", "type", "is_bridge")
                }

    return {
        "verified_interfaces": [selected[name] for name in sorted(selected)],
        "warnings": warnings,
        "peer_reachability": "not_checked",
        "note": "Ethernet interface names are matched on the selected compute; TAP bridge role is checked when reported.",
    }


async def _preview_or_create(
    gns3: "IGns3Client",
    *,
    operation: str,
    payload: dict[str, Any],
    details: dict[str, Any],
    confirm: bool,
    expected_plan_sha256: str | None,
) -> str:
    if not isinstance(confirm, bool) or (
        expected_plan_sha256 is not None
        and (not isinstance(expected_plan_sha256, str) or re.fullmatch(r"[a-fA-F0-9]{64}", expected_plan_sha256) is None)
    ):
        return _error(
            "Invalid confirmation",
            "confirm must be boolean and expected_plan_sha256 must be a 64-character SHA-256 hex value.",
            ErrorCode.INVALID_PARAMETER,
        )
    try:
        compute, collisions, plan_sha256, preflight = await _read_template_plan(gns3, payload)
    except Exception as exc:
        return _error(
            f"Unable to prepare {operation} template",
            redacted_exception_summary(exc, label="Network template preflight"),
        )

    preview = {
        "status": "name_conflict" if collisions else "preview",
        "operation": operation,
        "template": payload,
        **details,
        "compute": compute,
        **({"compute_network_preflight": preflight} if preflight else {}),
        "name_version_collisions": collisions,
        "plan_sha256": plan_sha256,
        "confirmation_required": True,
        "concurrency_note": "GNS3 has no conditional template-create precondition; state is re-read immediately before POST.",
    }
    if collisions:
        preview["message"] = "A template with this exact name and version already exists."
        return json.dumps(preview, indent=2, ensure_ascii=False)
    if not confirm:
        preview["next_action"] = "Review settings and target, then repeat with confirm=True and this plan_sha256."
        return json.dumps(preview, indent=2, ensure_ascii=False)
    if expected_plan_sha256 is None or expected_plan_sha256.lower() != plan_sha256:
        return _error(
            "Template plan was not confirmed",
            "Pass the exact plan_sha256 from the latest preview; re-run preview if settings or inventory changed.",
            ErrorCode.INVALID_PARAMETER,
        )

    try:
        current_compute, current_collisions, current_hash, current_preflight = await _read_template_plan(gns3, payload)
    except Exception as exc:
        return _error(
            "Template prerequisites changed or could not be rechecked",
            "No template was submitted. "
            + redacted_exception_summary(exc, label="Template prerequisite revalidation"),
        )
    if current_hash != plan_sha256 or current_collisions:
        return json.dumps(
            {
                **preview,
                "status": "changed_since_preview",
                "compute": current_compute,
                **({"compute_network_preflight": current_preflight} if current_preflight else {}),
                "name_version_collisions": current_collisions,
                "plan_sha256": current_hash,
                "next_action": "Review the refreshed state and confirm again using its plan_sha256.",
            },
            indent=2,
            ensure_ascii=False,
        )

    def validate_create_acknowledgement(created: dict[str, Any]) -> None:
        _validate_created_template(
            created, payload=payload, template_type=payload["template_type"]
        )

    created, unknown_outcome = await create_template_with_reconciliation(
        gns3,
        payload,
        operation=operation,
        error_label="GNS3 network template creation",
        acknowledgement_validator=validate_create_acknowledgement,
    )
    if unknown_outcome is not None:
        return unknown_outcome
    if created is None:
        raise ValueError("Template creation returned neither a template nor an unknown outcome")
    try:
        return json.dumps(
            {
                "status": "created",
                "template": created,
                "compute": current_compute,
                **({"compute_network_preflight": current_preflight} if current_preflight else {}),
            },
            indent=2,
            ensure_ascii=False,
        )
    except Exception as exc:
        return _error(
            f"Failed to create {operation} template",
            redacted_exception_summary(exc, label="GNS3 network template response"),
        )


async def create_vpcs_template_impl(
    gns3: "IGns3Client",
    *,
    name: str,
    version: str | None = None,
    compute_id: str | None = None,
    base_script_file: str | None = None,
    console_type: str | None = None,
    console_auto_start: bool | None = None,
    category: str = "guest",
    usage: str = "",
    default_name_format: str | None = None,
    tags: list[str] | None = None,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview or create a VPCS template with an optional startup script reference."""
    try:
        payload = _build_vpcs_template_payload(
            name=name,
            version=version,
            compute_id=compute_id,
            base_script_file=base_script_file,
            console_type=console_type,
            console_auto_start=console_auto_start,
            category=category,
            usage=usage,
            default_name_format=default_name_format,
            tags=tags,
        )
    except Exception as exc:
        return _error(
            "Invalid VPCS template settings",
            "One or more VPCS settings are invalid or outside the supported limits.",
            ErrorCode.INVALID_PARAMETER,
        )

    return await _preview_or_create(
        gns3,
        operation="create_vpcs_template",
        payload=payload,
        details={
            "script_note": "base_script_file names a per-template script; use template_base_config to manage its content.",
            "builtin_note": "Use the existing VPCS builtin template for standard nodes without custom script or console defaults.",
        },
        confirm=confirm,
        expected_plan_sha256=expected_plan_sha256,
    )


def _build_vpcs_template_payload(
    *,
    name: str,
    version: str | None,
    compute_id: str | None,
    base_script_file: str | None,
    console_type: str | None,
    console_auto_start: bool | None,
    category: str,
    usage: str,
    default_name_format: str | None,
    tags: list[str] | None,
) -> dict[str, Any]:
    """Build the exact normalized VPCS payload shared by the runner and MCP wrapper."""
    payload = _validate_common(
        template_type="vpcs",
        name=name,
        version=version,
        category=category,
        usage=usage,
        default_name_format=default_name_format,
        tags=tags,
        compute_id=compute_id,
    )
    if base_script_file is not None:
        filename = _validate_text(base_script_file, "base_script_file", required=True, maximum=128)
        if _SAFE_FILENAME.fullmatch(filename) is None or filename in (".", ".."):
            raise ValueError("base_script_file must be a safe basename without path separators")
        payload["base_script_file"] = filename
    if console_type is not None:
        if console_type not in _VPCS_CONSOLES:
            raise ValueError("console_type must be telnet, ssh, or none")
        payload["console_type"] = console_type
    if console_auto_start is not None:
        if not isinstance(console_auto_start, bool):
            raise ValueError("console_auto_start must be boolean")
        payload["console_auto_start"] = console_auto_start
    return payload


def _validate_ports_identity(ports: list[dict[str, Any]], *, maximum: int = MAX_TEMPLATE_PORTS) -> None:
    if not ports or len(ports) > maximum:
        raise ValueError(f"ports_mapping must contain between 1 and {maximum} ports")
    numbers = [port["port_number"] for port in ports]
    names = [port["name"].casefold() for port in ports]
    if len(numbers) != len(set(numbers)):
        raise ValueError("ports_mapping port_number values must be unique")
    if sorted(numbers) != list(range(len(numbers))):
        raise ValueError("ports_mapping port_number values must be contiguous starting at 0")
    if len(names) != len(set(names)):
        raise ValueError("ports_mapping port names must be unique, case-insensitively")


def _validated_hub_ports(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list) or any(not isinstance(item, dict) for item in value):
        raise ValueError("ports_mapping must be a list of port objects")
    ports: list[dict[str, Any]] = []
    for item in value:
        if set(item) != {"port_number", "name"}:
            raise ValueError("hub ports accept only port_number and name")
        number = item["port_number"]
        if type(number) is not int or not 0 <= number < MAX_TEMPLATE_PORTS:
            raise ValueError("hub port_number must be an integer from 0 to 63")
        name = _validate_text(item["name"], "port name", required=True, maximum=64)
        ports.append({"port_number": number, "name": name})
    _validate_ports_identity(ports)
    return sorted(ports, key=lambda port: port["port_number"])


def _validated_switch_ports(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list) or any(not isinstance(item, dict) for item in value):
        raise ValueError("ports_mapping must be a list of port objects")
    ports: list[dict[str, Any]] = []
    allowed_types = {"access", "dot1q", "qinq"}
    allowed_ethertypes = {"0x8100", "0x88A8", "0x9100", "0x9200"}
    for item in value:
        if set(item) - {"port_number", "name", "type", "vlan", "ethertype"}:
            raise ValueError("switch ports accept only port_number, name, type, vlan, and ethertype")
        if not {"port_number", "name", "type", "vlan"}.issubset(item):
            raise ValueError("each switch port requires port_number, name, type, and vlan")
        number = item["port_number"]
        vlan = item["vlan"]
        port_type = item["type"]
        if type(number) is not int or not 0 <= number < MAX_TEMPLATE_PORTS:
            raise ValueError("switch port_number must be an integer from 0 to 63")
        if type(vlan) is not int or not 1 <= vlan <= 4094:
            raise ValueError("switch vlan must be an integer from 1 to 4094")
        if port_type not in allowed_types:
            raise ValueError("switch port type must be access, dot1q, or qinq")
        ethertype = item.get("ethertype", "0x8100")
        if ethertype not in allowed_ethertypes:
            raise ValueError("switch ethertype must be 0x8100, 0x88A8, 0x9100, or 0x9200")
        if port_type != "qinq" and ethertype != "0x8100":
            raise ValueError("a non-default ethertype is valid only for qinq ports")
        name = _validate_text(item["name"], "port name", required=True, maximum=64)
        ports.append(
            {
                "port_number": number,
                "name": name,
                "type": port_type,
                "vlan": vlan,
                "ethertype": ethertype,
            }
        )
    _validate_ports_identity(ports)
    return sorted(ports, key=lambda port: port["port_number"])


def _build_hub_template_payload(
    *,
    name: str,
    ports_mapping: list[dict[str, Any]],
    version: str | None,
    compute_id: str | None,
    category: str,
    usage: str,
    default_name_format: str | None,
    tags: list[str] | None,
) -> dict[str, Any]:
    payload = _validate_common(
        template_type="ethernet_hub",
        name=name,
        version=version,
        category=category,
        usage=usage,
        default_name_format=default_name_format,
        tags=tags,
        compute_id=compute_id,
    )
    payload["ports_mapping"] = _validated_hub_ports(ports_mapping)
    return payload


def _build_switch_template_payload(
    *,
    name: str,
    ports_mapping: list[dict[str, Any]],
    version: str | None,
    compute_id: str | None,
    console_type: str | None,
    category: str,
    usage: str,
    default_name_format: str | None,
    tags: list[str] | None,
) -> dict[str, Any]:
    payload = _validate_common(
        template_type="ethernet_switch",
        name=name,
        version=version,
        category=category,
        usage=usage,
        default_name_format=default_name_format,
        tags=tags,
        compute_id=compute_id,
    )
    payload["ports_mapping"] = _validated_switch_ports(ports_mapping)
    if console_type is not None:
        if console_type not in {"none", "telnet"}:
            raise ValueError("console_type must be none or telnet")
        payload["console_type"] = console_type
    return payload


def _build_cloud_template_payload(
    *,
    name: str,
    compute_id: str,
    ports_mapping: list[dict[str, Any]],
    version: str | None,
    remote_console_host: str | None,
    remote_console_port: int | None,
    remote_console_type: str | None,
    remote_console_http_path: str | None,
    category: str,
    usage: str,
    default_name_format: str | None,
    tags: list[str] | None,
) -> dict[str, Any]:
    payload = _validate_common(
        template_type="cloud",
        name=name,
        version=version,
        category=category,
        usage=usage,
        default_name_format=default_name_format,
        tags=tags,
        compute_id=compute_id,
    )
    if not payload.get("compute_id"):
        raise ValueError("compute_id is required for a Cloud template")
    payload["ports_mapping"] = _validated_cloud_ports(ports_mapping)
    if remote_console_host is not None:
        payload["remote_console_host"] = _validate_host_or_ip(
            remote_console_host, "remote_console_host"
        )
    if remote_console_port is not None:
        if type(remote_console_port) is not int or not 1 <= remote_console_port <= 65535:
            raise ValueError("remote_console_port must be an integer from 1 to 65535")
        payload["remote_console_port"] = remote_console_port
    if remote_console_type is not None:
        if remote_console_type not in {"telnet", "ssh", "vnc", "spice", "http", "https", "none"}:
            raise ValueError("remote_console_type must be telnet, ssh, vnc, spice, http, https, or none")
        payload["remote_console_type"] = remote_console_type
    if remote_console_http_path is not None:
        payload["remote_console_http_path"] = _validate_text(
            remote_console_http_path, "remote_console_http_path", required=True, maximum=2048
        )
    return payload


async def create_ethernet_hub_template_impl(
    gns3: "IGns3Client",
    *,
    name: str,
    ports_mapping: list[dict[str, Any]],
    version: str | None = None,
    compute_id: str | None = None,
    category: str = "switch",
    usage: str = "",
    default_name_format: str | None = None,
    tags: list[str] | None = None,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview or create an Ethernet hub template with an explicit port layout."""
    try:
        payload = _build_hub_template_payload(
            name=name,
            ports_mapping=ports_mapping,
            version=version,
            compute_id=compute_id,
            category=category,
            usage=usage,
            default_name_format=default_name_format,
            tags=tags,
        )
    except Exception as exc:
        return _error(
            "Invalid Ethernet hub template settings",
            "One or more hub settings are invalid or outside the supported limits.",
            ErrorCode.INVALID_PARAMETER,
        )
    return await _preview_or_create(
        gns3,
        operation="create_ethernet_hub_template",
        payload=payload,
        details={"builtin_note": "Use the existing Ethernet hub builtin for its standard eight-port layout."},
        confirm=confirm,
        expected_plan_sha256=expected_plan_sha256,
    )


async def create_ethernet_switch_template_impl(
    gns3: "IGns3Client",
    *,
    name: str,
    ports_mapping: list[dict[str, Any]],
    version: str | None = None,
    compute_id: str | None = None,
    console_type: str | None = None,
    category: str = "switch",
    usage: str = "",
    default_name_format: str | None = None,
    tags: list[str] | None = None,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview or create an Ethernet switch template with typed VLAN port settings."""
    try:
        payload = _build_switch_template_payload(
            name=name,
            ports_mapping=ports_mapping,
            version=version,
            compute_id=compute_id,
            console_type=console_type,
            category=category,
            usage=usage,
            default_name_format=default_name_format,
            tags=tags,
        )
    except Exception as exc:
        return _error(
            "Invalid Ethernet switch template settings",
            "One or more switch settings are invalid or outside the supported limits.",
            ErrorCode.INVALID_PARAMETER,
        )
    return await _preview_or_create(
        gns3,
        operation="create_ethernet_switch_template",
        payload=payload,
        details={
            "builtin_note": "Use the existing Ethernet switch builtin for its standard eight access ports in VLAN 1.",
            "port_mapping_note": "GNS3 3.1 supports access, 802.1Q (dot1q), and QinQ ports; QinQ ethertype is constrained by the server schema.",
        },
        confirm=confirm,
        expected_plan_sha256=expected_plan_sha256,
    )


async def create_cloud_template_impl(
    gns3: "IGns3Client",
    *,
    name: str,
    compute_id: str,
    ports_mapping: list[dict[str, Any]],
    version: str | None = None,
    remote_console_host: str | None = None,
    remote_console_port: int | None = None,
    remote_console_type: str | None = None,
    remote_console_http_path: str | None = None,
    category: str = "guest",
    usage: str = "",
    default_name_format: str | None = None,
    tags: list[str] | None = None,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview or create a Cloud template with compute-bound interface mappings."""
    try:
        payload = _build_cloud_template_payload(
            name=name,
            compute_id=compute_id,
            ports_mapping=ports_mapping,
            version=version,
            remote_console_host=remote_console_host,
            remote_console_port=remote_console_port,
            remote_console_type=remote_console_type,
            remote_console_http_path=remote_console_http_path,
            category=category,
            usage=usage,
            default_name_format=default_name_format,
            tags=tags,
        )
    except Exception as exc:
        return _error(
            "Invalid Cloud template settings",
            "One or more Cloud settings are invalid or outside the supported limits.",
            ErrorCode.INVALID_PARAMETER,
        )

    return await _preview_or_create(
        gns3,
        operation="create_cloud_template",
        payload=payload,
        details={
            "builtin_note": "Use the existing Cloud builtin for the default node behavior without custom mappings.",
            "udp_note": "Remote UDP peer reachability is not tested by template creation.",
        },
        confirm=confirm,
        expected_plan_sha256=expected_plan_sha256,
    )
