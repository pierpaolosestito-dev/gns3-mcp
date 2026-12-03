"""Create VirtualBox and VMware templates from VMs verified on a compute."""

import hashlib
import json
import re
from typing import TYPE_CHECKING, Any

from batch_models import (
    COLON_MAC_ADDRESS_PATTERN,
    MAX_CUSTOM_ADAPTER_TEXT_CHARS,
    MAX_VIRTUALBOX_CUSTOM_ADAPTERS,
    MAX_VMWARE_CUSTOM_ADAPTERS,
)
from error_utils import create_error_response, redacted_exception_summary
from models import ComputeVMwareVMInfo, ComputeVirtualBoxVMInfo, ErrorCode
from template_creation_reconciliation import create_template_with_reconciliation
from tools.vm_template_output_models import _validate_created_template

if TYPE_CHECKING:
    from interfaces import IGns3Client


_CATEGORIES = {"router", "switch", "guest", "firewall"}
_VBOX_ADAPTER_TYPES = {
    "PCnet-PCI II (Am79C970A)",
    "PCNet-FAST III (Am79C973)",
    "Intel PRO/1000 MT Desktop (82540EM)",
    "Intel PRO/1000 T Server (82543GC)",
    "Intel PRO/1000 MT Server (82545EM)",
    "Paravirtualized Network (virtio-net)",
}
_VBOX_CONSOLE_TYPES = {"telnet", "ssh", "none"}
_VMWARE_ADAPTER_TYPES = {
    "default",
    "e1000",
    "e1000e",
    "flexible",
    "vlance",
    "vmxnet",
    "vmxnet2",
    "vmxnet3",
}
_VMWARE_CONSOLE_TYPES = {"telnet", "ssh", "none"}
_ON_CLOSE = {"power_off", "shutdown_signal", "save_vm_state"}
_CUSTOM_ADAPTER_FIELDS = {"adapter_number", "port_name", "adapter_type", "mac_address"}
_MAC_ADDRESS = re.compile(COLON_MAC_ADDRESS_PATTERN)
_MAX_SETTING = 1_048_576


def _error(message: str, details: str, code: ErrorCode = ErrorCode.GNS3_API_ERROR) -> str:
    return create_error_response(
        error=message,
        error_code=code.value,
        details=details,
        suggested_action=(
            "Use compute_vm_inventory on the selected compute and verify the exact VM name before retrying."
        ),
    )


def _validated_custom_adapters(value: Any, maximum: int) -> list[dict[str, Any]] | None:
    if value is None:
        return None
    if not isinstance(value, list) or len(value) > maximum:
        raise ValueError(f"custom_adapters must contain at most {maximum} adapter objects")
    result: list[dict[str, Any]] = []
    used_numbers: set[int] = set()
    for entry in value:
        if not isinstance(entry, dict) or set(entry) - _CUSTOM_ADAPTER_FIELDS:
            raise ValueError("each custom adapter may contain adapter_number, port_name, adapter_type, and mac_address only")
        number = entry.get("adapter_number")
        if type(number) is not int or not 0 <= number < maximum or number in used_numbers:
            raise ValueError(f"custom adapter numbers must be unique and between 0 and {maximum - 1}")
        used_numbers.add(number)
        normalized: dict[str, Any] = {"adapter_number": number}
        for field in ("port_name", "adapter_type"):
            text = entry.get(field)
            if text is not None:
                if (
                    not isinstance(text, str)
                    or len(text) > MAX_CUSTOM_ADAPTER_TEXT_CHARS
                    or any(ord(char) < 32 for char in text)
                ):
                    raise ValueError(f"{field} must be at most 128 printable characters")
                normalized[field] = text
        mac = entry.get("mac_address")
        if mac is not None:
            if not isinstance(mac, str) or _MAC_ADDRESS.fullmatch(mac) is None:
                raise ValueError("custom adapter mac_address must be a colon-separated six-byte MAC")
            normalized["mac_address"] = mac
        result.append(normalized)
    return result


def _build_vm_template_payload(
    *,
    vm_type: str,
    name: str,
    vm_reference: str,
    compute_id: str,
    version: str | None,
    category: str,
    usage: str,
    settings: dict[str, Any],
    custom_adapters: list[dict[str, Any]] | None,
) -> dict[str, Any]:
    """Build the exact normalized VM-template payload shared by runner and wrapper."""
    if vm_type not in {"virtualbox", "vmware"}:
        raise ValueError("unsupported VM template type")
    reference_field = "vmname" if vm_type == "virtualbox" else "vmx_path"
    maximum = MAX_VIRTUALBOX_CUSTOM_ADAPTERS if vm_type == "virtualbox" else MAX_VMWARE_CUSTOM_ADAPTERS
    validated_adapters = _validated_custom_adapters(custom_adapters, maximum)
    normalized_version = version.strip() if version else None
    payload: dict[str, Any] = {
        "name": name.strip(),
        "version": normalized_version,
        "template_type": vm_type,
        "compute_id": compute_id.strip(),
        reference_field: vm_reference,
        "category": category,
        "usage": usage,
    }
    optional_fields = dict(settings)
    optional_fields["custom_adapters"] = validated_adapters
    payload.update({field: value for field, value in optional_fields.items() if value is not None})
    return payload


def _compute_summary(raw: Any, compute_id: str, vm_type: str) -> dict[str, Any]:
    if not isinstance(raw, dict) or raw.get("compute_id") != compute_id:
        raise ValueError("GNS3 compute detail does not match the selected compute ID")
    connected = raw.get("connected")
    if connected is not None and type(connected) is not bool:
        raise ValueError("GNS3 compute connected status must be boolean or null")
    capabilities = raw.get("capabilities")
    node_types = capabilities.get("node_types") if isinstance(capabilities, dict) else None
    capability = (
        "supported" if vm_type in node_types else "unsupported"
    ) if isinstance(node_types, list) and all(isinstance(item, str) for item in node_types) else "unknown"
    return {
        "compute_id": compute_id,
        "name": raw.get("name") if isinstance(raw.get("name"), str) else None,
        "connected": connected,
        "vm_type_capability": capability,
    }


def _validate_vm_inventory_record(raw: object, vm_type: str) -> None:
    if type(raw) is not dict:
        raise ValueError(f"GNS3 {vm_type} VM inventory record must be an object")
    if vm_type == "virtualbox":
        if set(raw) != {"vmname", "ram"}:
            raise ValueError("GNS3 VirtualBox VM inventory record has an invalid field set")
        vmname = raw.get("vmname")
        ram = raw.get("ram")
        if not isinstance(vmname, str) or not 1 <= len(vmname) <= 512:
            raise ValueError("GNS3 VirtualBox VM inventory name is invalid")
        if type(ram) is not int or ram < 0:
            raise ValueError("GNS3 VirtualBox VM inventory RAM must be a non-negative integer")
        return
    if vm_type == "vmware":
        if set(raw) != {"vmname", "vmx_path"}:
            raise ValueError("GNS3 VMware VM inventory record has an invalid field set")
        vmname = raw.get("vmname")
        vmx_path = raw.get("vmx_path")
        if not isinstance(vmname, str) or not 1 <= len(vmname) <= 512:
            raise ValueError("GNS3 VMware VM inventory name is invalid")
        if not isinstance(vmx_path, str) or not 1 <= len(vmx_path) <= 4096:
            raise ValueError("GNS3 VMware VM inventory path is invalid")
        return
    raise ValueError("GNS3 VM inventory type is unsupported")


async def _read_vm_template_plan(
    gns3: "IGns3Client",
    vm_type: str,
    compute_id: str,
    vm_reference: str,
    payload: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]], str]:
    compute = _compute_summary(await gns3.get_compute(compute_id), compute_id, vm_type)
    if compute["connected"] is False:
        raise RuntimeError(f"Compute '{compute_id}' is disconnected")
    if compute["vm_type_capability"] == "unsupported":
        raise RuntimeError(f"Compute '{compute_id}' does not report {vm_type} in its capabilities")
    if vm_type == "virtualbox":
        raw_vms: Any = await gns3.get_compute_virtualbox_vms(compute_id)
        model = ComputeVirtualBoxVMInfo
        reference_field = "vmname"
    else:
        raw_vms = await gns3.get_compute_vmware_vms(compute_id)
        model = ComputeVMwareVMInfo
        reference_field = "vmx_path"
    if not isinstance(raw_vms, list):
        raise ValueError(f"GNS3 {vm_type} VM inventory response must be a JSON array")
    for raw_vm in raw_vms:
        _validate_vm_inventory_record(raw_vm, vm_type)
    vms = [model.model_validate(item).model_dump(mode="json", exclude_none=False) for item in raw_vms]
    matches = [item for item in vms if item.get(reference_field) == vm_reference]
    if len(matches) != 1:
        available = sorted({str(item.get(reference_field)) for item in vms})
        raise LookupError(
            f"{reference_field} must exactly match one {vm_type} inventory entry on compute '{compute_id}'; "
            f"available references: {', '.join(available[:100]) or '(none)'}"
        )
    raw_templates: Any = await gns3.get_templates()
    if not isinstance(raw_templates, list) or any(not isinstance(item, dict) for item in raw_templates):
        raise ValueError("GNS3 template inventory response must be an array of objects")
    collisions = sorted(
        (
            {"template_id": item.get("template_id"), "name": item.get("name"), "version": item.get("version")}
            for item in raw_templates
            if item.get("name") == payload["name"] and item.get("version") == payload.get("version")
        ),
        key=lambda item: str(item.get("template_id") or ""),
    )
    identity = {
        "payload": payload,
        "compute": compute,
        "vm_inventory": matches,
        "name_version_collisions": collisions,
    }
    canonical = json.dumps(identity, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    plan_sha256 = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return compute, matches[0], collisions, plan_sha256


async def _preview_or_create_vm_template(
    gns3: "IGns3Client",
    *,
    vm_type: str,
    vm_reference: str,
    payload: dict[str, Any],
    confirm: bool,
    expected_plan_sha256: str | None,
    schema_defaults_note: str,
) -> str:
    if not isinstance(confirm, bool) or (
        expected_plan_sha256 is not None
        and (
            not isinstance(expected_plan_sha256, str)
            or re.fullmatch(r"[a-fA-F0-9]{64}", expected_plan_sha256) is None
        )
    ):
        return _error("Invalid confirmation", "confirm must be boolean and expected_plan_sha256 must be a 64-character SHA-256 hex value.", ErrorCode.INVALID_PARAMETER)
    compute_id = payload["compute_id"]
    try:
        compute, vm, collisions, plan_sha256 = await _read_vm_template_plan(
            gns3, vm_type, compute_id, vm_reference, payload
        )
    except LookupError as exc:
        return json.dumps(
            {
                "status": "vm_not_found_on_compute",
                "compute_id": compute_id,
                "vm_type": vm_type,
                "vm_reference": vm_reference,
                "message": "The exact VM reference was not found in the selected compute inventory.",
            },
            indent=2,
            ensure_ascii=False,
        )
    except Exception as exc:
        return _error(
            f"Unable to prepare {vm_type} template",
            redacted_exception_summary(exc, label="Compute VM template preflight"),
        )

    preview = {
        "status": "name_conflict" if collisions else "preview",
        "operation": f"create_{vm_type}_template",
        "template": payload,
        "compute": compute,
        "verified_vm": vm,
        "vm_reference_field": "vmname" if vm_type == "virtualbox" else "vmx_path",
        "name_version_collisions": collisions,
        "schema_defaults_note": schema_defaults_note,
        "plan_sha256": plan_sha256,
        "confirmation_required": True,
        "concurrency_note": "The compute inventory is checked again before POST; GNS3 exposes no conditional create precondition.",
    }
    if collisions:
        preview["message"] = "A template with this exact name and version already exists."
        return json.dumps(preview, indent=2, ensure_ascii=False)
    if not confirm:
        preview["next_action"] = "Review compute, VM reference and settings; repeat with confirm=True and this plan_sha256."
        return json.dumps(preview, indent=2, ensure_ascii=False)
    if expected_plan_sha256 is None or expected_plan_sha256.lower() != plan_sha256:
        return _error(
            "VM template plan was not confirmed",
            "Pass the exact plan_sha256 from the latest preview; re-run preview if the VM or template inventory changed.",
            ErrorCode.INVALID_PARAMETER,
        )
    try:
        current_compute, current_vm, current_collisions, current_hash = await _read_vm_template_plan(
            gns3, vm_type, compute_id, vm_reference, payload
        )
    except Exception as exc:
        return _error(
            "VM template prerequisites changed or could not be rechecked",
            "No template was submitted. "
            + redacted_exception_summary(exc, label="VM template prerequisite revalidation"),
        )
    if current_hash != plan_sha256 or current_collisions:
        return json.dumps(
            {
                **preview,
                "status": "changed_since_preview",
                "compute": current_compute,
                "verified_vm": current_vm,
                "name_version_collisions": current_collisions,
                "plan_sha256": current_hash,
                "next_action": "Review the refreshed state and confirm again using its plan_sha256.",
            },
            indent=2,
            ensure_ascii=False,
        )

    def validate_create_acknowledgement(created: dict[str, Any]) -> None:
        _validate_created_template(created, payload=payload, vm_type=vm_type)

    created, unknown_outcome = await create_template_with_reconciliation(
        gns3,
        payload,
        operation=f"create_{vm_type}_template",
        error_label="GNS3 VM template creation",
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
                "verified_vm": current_vm,
                "plan_sha256": current_hash,
                "vm_existence_note": "The VM was present immediately before template creation; later removal or runtime failure remains possible.",
            },
            indent=2,
            ensure_ascii=False,
        )
    except Exception as exc:
        return _error(
            f"Failed to create {vm_type} template",
            redacted_exception_summary(exc, label="GNS3 VM template creation"),
        )


async def create_virtualbox_template_impl(
    gns3: "IGns3Client",
    *,
    name: str,
    vmname: str,
    compute_id: str,
    version: str | None = None,
    ram: int | None = None,
    linked_clone: bool | None = None,
    adapters: int | None = None,
    use_any_adapter: bool | None = None,
    adapter_type: str | None = None,
    first_port_name: str | None = None,
    port_name_format: str | None = None,
    port_segment_size: int | None = None,
    headless: bool | None = None,
    on_close: str | None = None,
    console_type: str | None = None,
    console_auto_start: bool | None = None,
    custom_adapters: list[dict[str, Any]] | None = None,
    category: str = "guest",
    usage: str = "",
    default_name_format: str | None = None,
    tags: list[str] | None = None,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview or create a VirtualBox template from an exact VM inventory entry."""
    if not isinstance(name, str) or not name.strip() or len(name.strip()) > 255 or any(ord(char) < 32 for char in name):
        return _error("Invalid template name", "name must contain 1 to 255 printable characters.", ErrorCode.INVALID_PARAMETER)
    if not isinstance(compute_id, str) or not compute_id.strip() or len(compute_id.strip()) > 255 or any(ord(char) < 32 for char in compute_id):
        return _error("Invalid compute ID", "compute_id must contain 1 to 255 printable characters.", ErrorCode.INVALID_PARAMETER)
    if not isinstance(vmname, str) or not vmname or len(vmname) > 255 or any(ord(char) < 32 for char in vmname):
        return _error("Invalid VirtualBox VM name", "vmname must be an exact printable name from the compute inventory.", ErrorCode.INVALID_PARAMETER)
    if version is not None and (
        not isinstance(version, str)
        or not version.strip()
        or len(version.strip()) > 255
        or any(ord(char) < 32 for char in version)
    ):
        return _error("Invalid template version", "version must contain 1 to 255 characters when supplied.", ErrorCode.INVALID_PARAMETER)
    if not isinstance(category, str) or category not in _CATEGORIES or not isinstance(usage, str) or len(usage) > 5000 or "\x00" in usage:
        return _error("Invalid template metadata", "category must be valid and usage must be at most 5000 characters.", ErrorCode.INVALID_PARAMETER)
    if ram is not None and (type(ram) is not int or not 1 <= ram <= _MAX_SETTING):
        return _error("Invalid VirtualBox RAM", "ram must be between 1 and 1048576 MB when supplied.", ErrorCode.INVALID_PARAMETER)
    if adapters is not None and (type(adapters) is not int or not 0 <= adapters <= 36):
        return _error("Invalid VirtualBox adapter count", "adapters must be between 0 and 36.", ErrorCode.INVALID_PARAMETER)
    if port_segment_size is not None and (type(port_segment_size) is not int or not 0 <= port_segment_size <= 65535):
        return _error("Invalid port segment size", "port_segment_size must be between 0 and 65535.", ErrorCode.INVALID_PARAMETER)
    for field, value in (("linked_clone", linked_clone), ("use_any_adapter", use_any_adapter), ("headless", headless), ("console_auto_start", console_auto_start)):
        if value is not None and not isinstance(value, bool):
            return _error(f"Invalid {field}", f"{field} must be boolean.", ErrorCode.INVALID_PARAMETER)
    for field, value in (("first_port_name", first_port_name), ("port_name_format", port_name_format), ("default_name_format", default_name_format)):
        if value is not None and (not isinstance(value, str) or len(value) > 255 or any(ord(char) < 32 for char in value)):
            return _error(f"Invalid {field}", f"{field} must be at most 255 printable characters.", ErrorCode.INVALID_PARAMETER)
    if adapter_type is not None and (not isinstance(adapter_type, str) or adapter_type not in _VBOX_ADAPTER_TYPES):
        return _error("Invalid VirtualBox adapter type", "adapter_type must match one of the GNS3 3.1 VirtualBox adapter enum values.", ErrorCode.INVALID_PARAMETER)
    if on_close is not None and (not isinstance(on_close, str) or on_close not in _ON_CLOSE):
        return _error("Invalid VirtualBox close action", f"on_close must be one of: {', '.join(sorted(_ON_CLOSE))}.", ErrorCode.INVALID_PARAMETER)
    if console_type is not None and (not isinstance(console_type, str) or console_type not in _VBOX_CONSOLE_TYPES):
        return _error("Invalid VirtualBox console type", f"console_type must be one of: {', '.join(sorted(_VBOX_CONSOLE_TYPES))}.", ErrorCode.INVALID_PARAMETER)
    if tags is not None and (not isinstance(tags, list) or len(tags) > 50 or any(not isinstance(tag, str) or not tag.strip() or len(tag) > 200 for tag in tags)):
        return _error("Invalid template tags", "tags must contain at most 50 non-empty strings of at most 200 characters.", ErrorCode.INVALID_PARAMETER)
    try:
        payload = _build_vm_template_payload(
            vm_type="virtualbox",
            name=name,
            vm_reference=vmname,
            compute_id=compute_id,
            version=version,
            category=category,
            usage=usage,
            custom_adapters=custom_adapters,
            settings={
                "ram": ram,
                "linked_clone": linked_clone,
                "adapters": adapters,
                "use_any_adapter": use_any_adapter,
                "adapter_type": adapter_type,
                "first_port_name": first_port_name,
                "port_name_format": port_name_format,
                "port_segment_size": port_segment_size,
                "headless": headless,
                "on_close": on_close,
                "console_type": console_type,
                "console_auto_start": console_auto_start,
                "default_name_format": default_name_format,
                "tags": tags,
            },
        )
    except ValueError:
        return _error(
            "Invalid custom adapters",
            "Custom adapters must match the supported format and adapter limit.",
            ErrorCode.INVALID_PARAMETER,
        )
    return await _preview_or_create_vm_template(
        gns3,
        vm_type="virtualbox",
        vm_reference=vmname,
        payload=payload,
        confirm=confirm,
        expected_plan_sha256=expected_plan_sha256,
        schema_defaults_note=(
            "Omitted fields use GNS3 3.1 schema defaults. In particular, the schema's RAM default is 256 MB; "
            "the compute inventory RAM value is displayed as raw data and is not copied automatically."
        ),
    )


async def create_vmware_template_impl(
    gns3: "IGns3Client",
    *,
    name: str,
    vmx_path: str,
    compute_id: str,
    version: str | None = None,
    linked_clone: bool | None = None,
    adapters: int | None = None,
    adapter_type: str | None = None,
    use_any_adapter: bool | None = None,
    first_port_name: str | None = None,
    port_name_format: str | None = None,
    port_segment_size: int | None = None,
    headless: bool | None = None,
    on_close: str | None = None,
    console_type: str | None = None,
    console_auto_start: bool | None = None,
    custom_adapters: list[dict[str, Any]] | None = None,
    category: str = "guest",
    usage: str = "",
    default_name_format: str | None = None,
    tags: list[str] | None = None,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview or create a VMware template from an exact compute-side VMX path."""
    if not isinstance(name, str) or not name.strip() or len(name.strip()) > 255 or any(ord(char) < 32 for char in name):
        return _error("Invalid template name", "name must contain 1 to 255 printable characters.", ErrorCode.INVALID_PARAMETER)
    if not isinstance(compute_id, str) or not compute_id.strip() or len(compute_id.strip()) > 255 or any(ord(char) < 32 for char in compute_id):
        return _error("Invalid compute ID", "compute_id must contain 1 to 255 printable characters.", ErrorCode.INVALID_PARAMETER)
    if not isinstance(vmx_path, str) or not vmx_path or len(vmx_path) > 4096 or any(ord(char) < 32 for char in vmx_path):
        return _error("Invalid VMware VMX path", "vmx_path must be an exact printable path from the selected compute inventory.", ErrorCode.INVALID_PARAMETER)
    if version is not None and (
        not isinstance(version, str)
        or not version.strip()
        or len(version.strip()) > 255
        or any(ord(char) < 32 for char in version)
    ):
        return _error("Invalid template version", "version must contain 1 to 255 printable characters when supplied.", ErrorCode.INVALID_PARAMETER)
    if not isinstance(category, str) or category not in _CATEGORIES or not isinstance(usage, str) or len(usage) > 5000 or "\x00" in usage:
        return _error("Invalid template metadata", "category must be valid and usage must be at most 5000 characters.", ErrorCode.INVALID_PARAMETER)
    if adapters is not None and (type(adapters) is not int or not 0 <= adapters <= 10):
        return _error("Invalid VMware adapter count", "adapters must be between 0 and 10.", ErrorCode.INVALID_PARAMETER)
    if port_segment_size is not None and (type(port_segment_size) is not int or not 0 <= port_segment_size <= 65535):
        return _error("Invalid port segment size", "port_segment_size must be between 0 and 65535.", ErrorCode.INVALID_PARAMETER)
    for field, value in (("linked_clone", linked_clone), ("use_any_adapter", use_any_adapter), ("headless", headless), ("console_auto_start", console_auto_start)):
        if value is not None and not isinstance(value, bool):
            return _error(f"Invalid {field}", f"{field} must be boolean.", ErrorCode.INVALID_PARAMETER)
    for field, value in (("first_port_name", first_port_name), ("port_name_format", port_name_format), ("default_name_format", default_name_format)):
        if value is not None and (not isinstance(value, str) or len(value) > 255 or any(ord(char) < 32 for char in value)):
            return _error(f"Invalid {field}", f"{field} must be at most 255 printable characters.", ErrorCode.INVALID_PARAMETER)
    if adapter_type is not None and (not isinstance(adapter_type, str) or adapter_type not in _VMWARE_ADAPTER_TYPES):
        return _error("Invalid VMware adapter type", f"adapter_type must be one of: {', '.join(sorted(_VMWARE_ADAPTER_TYPES))}.", ErrorCode.INVALID_PARAMETER)
    if on_close is not None and (not isinstance(on_close, str) or on_close not in _ON_CLOSE):
        return _error("Invalid VMware close action", f"on_close must be one of: {', '.join(sorted(_ON_CLOSE))}.", ErrorCode.INVALID_PARAMETER)
    if console_type is not None and (not isinstance(console_type, str) or console_type not in _VMWARE_CONSOLE_TYPES):
        return _error("Invalid VMware console type", f"console_type must be one of: {', '.join(sorted(_VMWARE_CONSOLE_TYPES))}.", ErrorCode.INVALID_PARAMETER)
    if tags is not None and (not isinstance(tags, list) or len(tags) > 50 or any(not isinstance(tag, str) or not tag.strip() or len(tag) > 200 for tag in tags)):
        return _error("Invalid template tags", "tags must contain at most 50 non-empty strings of at most 200 characters.", ErrorCode.INVALID_PARAMETER)
    try:
        payload = _build_vm_template_payload(
            vm_type="vmware",
            name=name,
            vm_reference=vmx_path,
            compute_id=compute_id,
            version=version,
            category=category,
            usage=usage,
            custom_adapters=custom_adapters,
            settings={
                "linked_clone": linked_clone,
                "adapters": adapters,
                "adapter_type": adapter_type,
                "use_any_adapter": use_any_adapter,
                "first_port_name": first_port_name,
                "port_name_format": port_name_format,
                "port_segment_size": port_segment_size,
                "headless": headless,
                "on_close": on_close,
                "console_type": console_type,
                "console_auto_start": console_auto_start,
                "default_name_format": default_name_format,
                "tags": tags,
            },
        )
    except ValueError:
        return _error(
            "Invalid custom adapters",
            "Custom adapters must match the supported format and adapter limit.",
            ErrorCode.INVALID_PARAMETER,
        )
    return await _preview_or_create_vm_template(
        gns3,
        vm_type="vmware",
        vm_reference=vmx_path,
        payload=payload,
        confirm=confirm,
        expected_plan_sha256=expected_plan_sha256,
        schema_defaults_note=(
            "Omitted fields use GNS3 3.1 schema defaults. vmx_path is copied exactly from the selected compute inventory; "
            "it is not resolved or opened on the MCP host."
        ),
    )
