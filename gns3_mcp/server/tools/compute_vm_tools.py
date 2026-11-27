"""Read-only VirtualBox and VMware VM inventories from explicit computes."""

import json
from typing import TYPE_CHECKING, Any, Literal

from error_utils import create_error_response
from models import ComputeVMwareVMInfo, ComputeVirtualBoxVMInfo, ErrorCode

if TYPE_CHECKING:
    from interfaces import IGns3Client


VM_TYPES = {"virtualbox", "vmware"}


def _error(message: str, details: str, code: ErrorCode = ErrorCode.GNS3_API_ERROR) -> str:
    return create_error_response(
        error=message,
        error_code=code.value,
        details=details,
        suggested_action=(
            "Use compute_inventory(action='list') to select a compute, then retry with its exact compute ID."
        ),
    )


def _compute_summary(raw: Any, compute_id: str, vm_type: str) -> dict[str, Any]:
    if not isinstance(raw, dict) or raw.get("compute_id") != compute_id:
        raise ValueError("GNS3 compute detail does not match the selected compute ID")
    connected = raw.get("connected")
    if connected not in (True, False, None):
        raise ValueError("GNS3 compute connected status must be boolean or null")
    capabilities = raw.get("capabilities")
    node_types = capabilities.get("node_types") if isinstance(capabilities, dict) else None
    if isinstance(node_types, list) and all(isinstance(item, str) for item in node_types):
        capability = "supported" if vm_type in node_types else "unsupported"
    else:
        capability = "unknown"
    return {
        "compute_id": compute_id,
        "name": raw.get("name") if isinstance(raw.get("name"), str) else None,
        "connected": connected,
        "vm_type_capability": capability,
    }


async def compute_vm_inventory_impl(
    gns3: "IGns3Client",
    compute_id: str,
    vm_type: Literal["virtualbox", "vmware"],
) -> str:
    """List one emulator's VMs on a selected compute without mutating controller state."""
    if (
        not isinstance(compute_id, str)
        or not compute_id.strip()
        or len(compute_id.strip()) > 255
        or any(ord(char) < 32 for char in compute_id)
    ):
        return _error("Invalid compute ID", "compute_id must contain 1 to 255 non-whitespace characters.", ErrorCode.INVALID_PARAMETER)
    if not isinstance(vm_type, str) or vm_type not in VM_TYPES:
        return _error("Invalid VM inventory type", "vm_type must be 'virtualbox' or 'vmware'.", ErrorCode.INVALID_PARAMETER)
    compute_id = compute_id.strip()

    try:
        compute = _compute_summary(await gns3.get_compute(compute_id), compute_id, vm_type)
    except Exception as exc:
        return _error("Unable to inspect the selected compute", str(exc))
    if compute["connected"] is False:
        return json.dumps(
            {
                "status": "compute_disconnected",
                "compute": compute,
                "vm_type": vm_type,
                "vms": [],
                "message": "The compute is disconnected; its VM inventory cannot be verified.",
            },
            indent=2,
            ensure_ascii=False,
        )
    if compute["vm_type_capability"] == "unsupported":
        return json.dumps(
            {
                "status": "emulator_unsupported",
                "compute": compute,
                "vm_type": vm_type,
                "vms": [],
                "message": f"The compute's reported capabilities do not include {vm_type}.",
            },
            indent=2,
            ensure_ascii=False,
        )

    try:
        raw_vms: Any = (
            await gns3.get_compute_virtualbox_vms(compute_id)
            if vm_type == "virtualbox"
            else await gns3.get_compute_vmware_vms(compute_id)
        )
        if not isinstance(raw_vms, list):
            raise ValueError("GNS3 VM inventory response must be a JSON array")
        model = ComputeVirtualBoxVMInfo if vm_type == "virtualbox" else ComputeVMwareVMInfo
        vms = [model.model_validate(item).model_dump(mode="json", exclude_none=False) for item in raw_vms]
        return json.dumps(
            {
                "status": "ok",
                "compute": compute,
                "vm_type": vm_type,
                "count": len(vms),
                "vms": vms,
                "inventory_note": (
                    "VirtualBox RAM is returned as reported by GNS3; the public schema does not state its unit."
                    if vm_type == "virtualbox"
                    else "vmx_path is the path returned by the selected compute and is not a controller-local path."
                ),
                "capability_note": (
                    "The compute did not report node_types; the inventory endpoint succeeded, but the capability is recorded as unknown."
                    if compute["vm_type_capability"] == "unknown"
                    else None
                ),
            },
            indent=2,
            ensure_ascii=False,
        )
    except Exception as exc:
        return _error(f"Unable to read {vm_type} VM inventory", str(exc))
