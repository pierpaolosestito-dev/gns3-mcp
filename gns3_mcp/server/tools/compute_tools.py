"""Read-only GNS3 compute inventory and capability details."""

import json
from typing import TYPE_CHECKING, Any

from error_utils import create_error_response
from models import ComputeInfo, ErrorCode

if TYPE_CHECKING:
    from interfaces import IGns3Client


def _error(message: str, details: str, code: ErrorCode = ErrorCode.GNS3_API_ERROR) -> str:
    return create_error_response(
        error=message,
        error_code=code.value,
        details=details,
        suggested_action="Check the compute ID/name and the controller's Compute.Audit permission.",
    )


def _safe_compute(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError("GNS3 compute response must be a JSON object")
    compute_id = raw.get("compute_id")
    name = raw.get("name")
    if not isinstance(compute_id, str) or not compute_id:
        raise ValueError("GNS3 compute response must contain a compute_id string")
    if not isinstance(name, str) or not name:
        raise ValueError("GNS3 compute response must contain a name string")

    connected = raw.get("connected")
    if connected not in (True, False, None):
        raise ValueError("GNS3 compute connected status must be boolean or null")
    state = "connected" if connected is True else "disconnected" if connected is False else "unknown"
    safe = {
        "compute_id": compute_id,
        "name": name,
        "protocol": raw.get("protocol"),
        "host": raw.get("host"),
        "port": raw.get("port"),
        "auto_connect": raw.get("auto_connect"),
        "connected": connected,
        "state": state,
        "cpu_usage_percent": raw.get("cpu_usage_percent"),
        "memory_usage_percent": raw.get("memory_usage_percent"),
        "disk_usage_percent": raw.get("disk_usage_percent"),
        "has_last_error": bool(raw.get("last_error")),
        "capabilities": raw.get("capabilities"),
    }
    return ComputeInfo.model_validate(safe).model_dump(mode="json", exclude_none=False)


async def compute_inventory_impl(
    gns3: "IGns3Client",
    action: str,
    compute_id: str | None = None,
    name: str | None = None,
) -> str:
    """List known computes or inspect one compute's runtime state and capabilities."""
    if action not in {"list", "get"}:
        return _error("Invalid compute inventory action", action, ErrorCode.INVALID_PARAMETER)
    if name is not None and (not name.strip() or len(name) > 255):
        return _error("Invalid compute name", "name must contain 1 to 255 non-whitespace characters.", ErrorCode.INVALID_PARAMETER)

    if action == "list":
        if compute_id is not None:
            return _error(
                "Unexpected compute ID",
                "The list action accepts name as an optional exact filter, not compute_id.",
                ErrorCode.INVALID_PARAMETER,
            )
        try:
            raw_computes: Any = await gns3.get_computes(name=name.strip() if name else None)
            if not isinstance(raw_computes, list):
                raise ValueError("GNS3 compute inventory response must be a JSON array")
            computes = [_safe_compute(item) for item in raw_computes]
            return json.dumps(
                {
                    "action": "list",
                    "count": len(computes),
                    "computes": computes,
                    "capabilities_note": (
                        "Use action='get' for per-compute capabilities. Listing reports connected state and "
                        "resource usage when available; configured credentials are never returned."
                    ),
                },
                indent=2,
                ensure_ascii=False,
            )
        except Exception as exc:
            return _error("Failed to list GNS3 computes", str(exc))

    if not isinstance(compute_id, str) or not compute_id.strip():
        return _error(
            "Missing compute ID",
            "compute_id is required for action='get'; use the ID returned by action='list'.",
            ErrorCode.MISSING_PARAMETER,
        )
    if name is not None:
        return _error(
            "Unexpected compute name",
            "The get action accepts compute_id, not name.",
            ErrorCode.INVALID_PARAMETER,
        )
    try:
        raw_compute: Any = await gns3.get_compute(compute_id.strip())
        compute = _safe_compute(raw_compute)
        return json.dumps(
            {
                "action": "get",
                "compute": compute,
                "capabilities_available": compute["capabilities"] is not None,
                "capacity_units_note": (
                    "cpus is a core count. memory and disk_size are raw values returned by GNS3; "
                    "this tool does not infer or convert their units."
                ),
                "last_error_note": "Only has_last_error is exposed; the raw error text is omitted.",
            },
            indent=2,
            ensure_ascii=False,
        )
    except Exception as exc:
        return _error("Failed to read GNS3 compute", str(exc))
