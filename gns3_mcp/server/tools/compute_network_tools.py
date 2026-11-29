"""Read-only host network interface inventory for an explicit compute."""

import asyncio
import json
from typing import TYPE_CHECKING, Any

from pydantic import ValidationError

from error_utils import create_error_response
from models import ComputeNetworkInterfaceInfo, ErrorCode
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


def _error(message: str, details: str, code: ErrorCode = ErrorCode.GNS3_API_ERROR) -> str:
    return create_error_response(
        error=message,
        error_code=code.value,
        details=details,
        suggested_action="Use compute_inventory(action='list') to select a compute and check its connection state.",
    )


def _compute_summary(raw: Any, compute_id: str) -> dict[str, Any]:
    if not isinstance(raw, dict) or raw.get("compute_id") != compute_id:
        raise ValueError("GNS3 compute detail does not match the selected compute ID")
    connected = raw.get("connected")
    if connected not in (True, False, None):
        raise ValueError("GNS3 compute connected status must be boolean or null")
    name = raw.get("name")
    if name is not None and (not isinstance(name, str) or len(name) > 255):
        raise ValueError("GNS3 compute name exceeds the configured bound")
    return {
        "compute_id": compute_id,
        "name": name,
        "connected": connected,
        "state": "connected" if connected is True else "disconnected" if connected is False else "unknown",
    }


async def compute_network_interface_inventory_impl(
    gns3: "IGns3Client", *, compute_id: str
) -> str:
    """List safe host-interface properties from one explicit GNS3 compute."""
    if (
        not isinstance(compute_id, str)
        or not compute_id.strip()
        or len(compute_id.strip()) > 255
        or any(ord(char) < 32 for char in compute_id)
    ):
        return _error(
            "Invalid compute ID",
            "compute_id must contain 1 to 255 non-whitespace characters.",
            ErrorCode.INVALID_PARAMETER,
        )
    compute_id = compute_id.strip()

    try:
        return await asyncio.wait_for(
            _read_compute_network_interfaces(gns3, compute_id),
            timeout=COMPUTE_INVENTORY_DEADLINE_SECONDS,
        )
    except asyncio.TimeoutError:
        return _error(
            "Unable to read compute network interfaces",
            "The aggregate read deadline expired; inspect the compute before retrying.",
        )


async def _read_compute_network_interfaces(gns3: "IGns3Client", compute_id: str) -> str:
    try:
        raw_compute = await asyncio.wait_for(
            gns3.get_compute(compute_id, max_response_bytes=COMPUTE_DETAIL_RESPONSE_BYTES),
            timeout=COMPUTE_INVENTORY_REQUEST_TIMEOUT_SECONDS,
        )
        compute = _compute_summary(raw_compute, compute_id)
        if compute["connected"] is False:
            return json.dumps(
                {
                    "status": "compute_disconnected",
                    "compute": compute,
                    "interfaces": [],
                    "message": "The compute is disconnected; its host interfaces cannot be inventoried.",
                },
                indent=2,
                ensure_ascii=False,
            )
        raw_interfaces: Any = await asyncio.wait_for(
            gns3.get_compute_network_interfaces(
                compute_id, max_response_bytes=COMPUTE_INVENTORY_RESPONSE_BYTES
            ),
            timeout=COMPUTE_INVENTORY_REQUEST_TIMEOUT_SECONDS,
        )
        if not isinstance(raw_interfaces, list):
            raise ValueError("GNS3 compute network interface response must be a JSON array")
        total_count = len(raw_interfaces)
        try:
            interfaces = [
                ComputeNetworkInterfaceInfo.model_validate(item).model_dump(mode="json", exclude_none=False)
                for item in raw_interfaces[:COMPUTE_INVENTORY_RECORD_LIMIT]
            ]
        except ValidationError as exc:
            # Pydantic's default string includes the entire invalid input, which
            # may contain host IP/MAC data; emit only field names and messages.
            safe_errors = [
                {key: value for key, value in error.items() if key in {"loc", "msg", "type"}}
                for error in exc.errors(include_input=False)
            ]
            return _error(
                "GNS3 returned an invalid compute network interface record",
                json.dumps(safe_errors, ensure_ascii=False),
            )
        return bounded_compute_inventory_json(
            {
                "compute": compute,
                "inventory_note": (
                    "This is the interface list reported by the selected compute. IP addresses, MAC addresses, "
                    "and netmasks are intentionally omitted. is_bridge and link-state fields may be unknown on "
                    "older compute responses. The inventory does not prove that a host interface will remain "
                    "available when a Cloud node starts."
                ),
            },
            "interfaces",
            interfaces,
            total_count,
        )
    except Exception as exc:
        return _error(
            "Unable to read compute network interfaces",
            f"The bounded inventory read failed ({type(exc).__name__}); raw response details are omitted.",
        )
