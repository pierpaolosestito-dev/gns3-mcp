"""Read-only VirtualBox and VMware VM inventories from explicit computes."""

import asyncio
import json
from typing import TYPE_CHECKING, Any, Literal

from error_utils import create_error_response
from models import ComputeVMwareVMInfo, ComputeVirtualBoxVMInfo, ErrorCode
from tools.compute_inventory_common import (
    COMPUTE_DETAIL_RESPONSE_BYTES,
    COMPUTE_INVENTORY_DEADLINE_SECONDS,
    COMPUTE_INVENTORY_RECORD_LIMIT,
    COMPUTE_INVENTORY_REQUEST_TIMEOUT_SECONDS,
    COMPUTE_INVENTORY_RESPONSE_BYTES,
    bounded_compute_inventory_json,
)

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
    name = raw.get("name")
    if name is not None and (not isinstance(name, str) or len(name) > 255):
        raise ValueError("GNS3 compute name exceeds the configured bound")
    return {
        "compute_id": compute_id,
        "name": name,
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
        return await asyncio.wait_for(
            _read_compute_vm_inventory(gns3, compute_id, vm_type),
            timeout=COMPUTE_INVENTORY_DEADLINE_SECONDS,
        )
    except asyncio.TimeoutError:
        return _error(
            "Unable to read compute VM inventory",
            "The aggregate read deadline expired; inspect the compute before retrying.",
        )


async def _read_compute_vm_inventory(
    gns3: "IGns3Client", compute_id: str, vm_type: Literal["virtualbox", "vmware"]
) -> str:
    try:
        raw_compute = await asyncio.wait_for(
            gns3.get_compute(compute_id, max_response_bytes=COMPUTE_DETAIL_RESPONSE_BYTES),
            timeout=COMPUTE_INVENTORY_REQUEST_TIMEOUT_SECONDS,
        )
        compute = _compute_summary(raw_compute, compute_id, vm_type)
    except Exception as exc:
        return _error(
            "Unable to inspect the selected compute",
            f"The bounded compute lookup failed ({type(exc).__name__}); raw response details are omitted.",
        )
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
        raw_vms: Any = await asyncio.wait_for(
            gns3.get_compute_virtualbox_vms(
                compute_id, max_response_bytes=COMPUTE_INVENTORY_RESPONSE_BYTES
            )
            if vm_type == "virtualbox"
            else gns3.get_compute_vmware_vms(
                compute_id, max_response_bytes=COMPUTE_INVENTORY_RESPONSE_BYTES
            ),
            timeout=COMPUTE_INVENTORY_REQUEST_TIMEOUT_SECONDS,
        )
        if not isinstance(raw_vms, list):
            raise ValueError("GNS3 VM inventory response must be a JSON array")
        total_count = len(raw_vms)
        model = ComputeVirtualBoxVMInfo if vm_type == "virtualbox" else ComputeVMwareVMInfo
        vms = [
            model.model_validate(item).model_dump(mode="json", exclude_none=False)
            for item in raw_vms[:COMPUTE_INVENTORY_RECORD_LIMIT]
        ]
        return bounded_compute_inventory_json(
            {
                "compute": compute,
                "vm_type": vm_type,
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
            "vms",
            vms,
            total_count,
        )
    except Exception as exc:
        return _error(
            f"Unable to read {vm_type} VM inventory",
            f"The bounded inventory read failed ({type(exc).__name__}); raw response details are omitted.",
        )
