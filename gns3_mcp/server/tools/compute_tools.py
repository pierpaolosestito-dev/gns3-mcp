"""Read-only GNS3 compute inventory and capability details."""

import asyncio
import json
from typing import TYPE_CHECKING, Any
from uuid import UUID

from error_utils import create_error_response, redacted_exception_summary
from models import ComputeInfo, ErrorCode
from tools.lab_inventory_tools import _safe_compute as _safe_lab_compute

if TYPE_CHECKING:
    from interfaces import IGns3Client


_MAX_COMPUTE_RESPONSE_BYTES = 8 * 1024 * 1024
_MAX_COMPUTE_RECORDS = 20_000
_MAX_COMPUTE_OUTPUT_BYTES = 4 * 1024 * 1024
_COMPUTE_INVENTORY_DEADLINE_SECONDS = 45
_COMPUTE_SUMMARY_FIELDS = (
    "compute_id",
    "name",
    "connected",
    "state",
    "cpu_usage_percent",
    "memory_usage_percent",
    "disk_usage_percent",
    "has_last_error",
)


def _bounded_compute_output(
    payload: dict[str, Any], *, ensure_ascii: bool, indent: int | None = None
) -> str | None:
    encoder = json.JSONEncoder(
        ensure_ascii=ensure_ascii,
        allow_nan=False,
        indent=indent,
        separators=None if indent is not None else (",", ":"),
    )
    chunks: list[str] = []
    size = 0
    for chunk in encoder.iterencode(payload):
        size += len(chunk.encode("utf-8"))
        if size > _MAX_COMPUTE_OUTPUT_BYTES:
            return None
        chunks.append(chunk)
    return "".join(chunks)


def _bounded_compute_json(payload: dict[str, Any]) -> str | None:
    return _bounded_compute_output(payload, ensure_ascii=True)


def _bounded_compute_inventory_output(payload: dict[str, Any]) -> str | None:
    return _bounded_compute_output(payload, ensure_ascii=False, indent=2)


def _compute_resource_error(action: str, exc: Exception) -> str:
    return create_error_response(
        error=f"Failed to read GNS3 compute {action}",
        error_code=ErrorCode.GNS3_API_ERROR.value,
        details=f"Controller compute {action} failed ({type(exc).__name__}); raw response details are omitted.",
        suggested_action=(
            "Check the GNS3 connection and the exact compute ID from the controller inventory. "
            "This resource reads controller-known metadata and does not connect to a compute."
        ),
        context={"scope": "controller_known_computes", "action": action},
    )


async def list_computes_resource_impl(gns3: "IGns3Client") -> str:
    """Read a bounded summary of computes known to the controller."""
    try:
        computes: Any = await gns3.get_computes(
            max_response_bytes=_MAX_COMPUTE_RESPONSE_BYTES
        )
        if not isinstance(computes, list) or any(not isinstance(item, dict) for item in computes):
            raise ValueError("GNS3 compute inventory response must be an array of objects")
        total_count = len(computes)
        summaries = []
        for item in computes[:_MAX_COMPUTE_RECORDS]:
            safe = _safe_lab_compute(item)
            summaries.append({key: safe[key] for key in _COMPUTE_SUMMARY_FIELDS})

        def payload_for(returned_count: int) -> dict[str, Any]:
            omitted_count = total_count - returned_count
            return {
                "status": "partial" if omitted_count else "available",
                "read_only": True,
                "scope": "controller_known_computes",
                "count": total_count,
                "returned_count": returned_count,
                "omitted_count": omitted_count,
                "truncated": omitted_count > 0,
                "record_limit_reached": total_count > _MAX_COMPUTE_RECORDS,
                "output_limit_reached": returned_count < len(summaries),
                "record_limit": _MAX_COMPUTE_RECORDS,
                "output_byte_limit": _MAX_COMPUTE_OUTPUT_BYTES,
                "capabilities_included": False,
                "computes": summaries[:returned_count],
            }

        complete = _bounded_compute_json(payload_for(len(summaries)))
        if complete is not None:
            return complete

        low, high = 0, len(summaries)
        best = _bounded_compute_json(payload_for(0))
        while low <= high:
            middle = (low + high) // 2
            candidate = _bounded_compute_json(payload_for(middle))
            if candidate is None:
                high = middle - 1
            else:
                best = candidate
                low = middle + 1
        if best is None:
            raise ValueError("Compute inventory summary exceeded its output budget")
        return best
    except Exception as exc:
        return _compute_resource_error("inventory read", exc)


async def get_compute_resource_impl(
    gns3: "IGns3Client", compute_id: str
) -> str:
    """Read one exact controller-known compute and its safe capabilities."""
    if (
        not isinstance(compute_id, str)
        or not compute_id
        or len(compute_id) > 255
        or compute_id != compute_id.strip()
        or any(ord(char) < 32 or ord(char) == 127 for char in compute_id)
        or "/" in compute_id
        or "\\" in compute_id
    ):
        return create_error_response(
            error="Invalid compute ID",
            error_code=ErrorCode.INVALID_PARAMETER.value,
            details="compute_id must be an exact safe ID returned by computes://.",
            suggested_action="Copy compute_id from computes:// without adding path separators or whitespace.",
            context={"scope": "controller_known_computes"},
        )

    try:
        compute: Any = await gns3.get_compute(
            compute_id, max_response_bytes=_MAX_COMPUTE_RESPONSE_BYTES
        )
        if not isinstance(compute, dict):
            raise ValueError("GNS3 compute detail response must be a JSON object")
        response_id = compute.get("compute_id")
        if not isinstance(response_id, str):
            raise ValueError("GNS3 compute detail response has no compute_id string")
        try:
            ids_match = response_id == compute_id or (
                str(UUID(response_id)) == str(UUID(compute_id))
            )
        except (ValueError, TypeError, AttributeError):
            ids_match = response_id == compute_id
        if not ids_match:
            raise ValueError("GNS3 compute detail response ID did not match the requested ID")

        safe = _safe_lab_compute(compute)
        detail = {key: safe[key] for key in (*_COMPUTE_SUMMARY_FIELDS, "capabilities")}
        payload = {
            "status": "available",
            "read_only": True,
            "scope": "controller_known_compute",
            "compute_id": response_id,
            "details_included": True,
            "capabilities_available": detail["capabilities"] is not None,
            "capacity_units_note": (
                "cpus is a core count; memory and disk_size retain the raw GNS3 values because "
                "the API does not state their units."
            ),
            "omitted_fields": [
                "host", "protocol", "port", "user", "password", "auto_connect", "last_error",
                "capabilities.ubridge_tc",
            ],
            "output_byte_limit": _MAX_COMPUTE_OUTPUT_BYTES,
            "compute": detail,
        }
        serialized = _bounded_compute_json(payload)
        if serialized is not None:
            return serialized

        summary = {key: safe[key] for key in _COMPUTE_SUMMARY_FIELDS}
        fallback = {
            "status": "partial",
            "read_only": True,
            "scope": "controller_known_compute",
            "compute_id": response_id,
            "details_included": False,
            "capabilities_available": detail["capabilities"] is not None,
            "reason": "Allowlisted compute capabilities exceeded the resource output byte limit.",
            "output_byte_limit": _MAX_COMPUTE_OUTPUT_BYTES,
            "compute": summary,
        }
        serialized_fallback = _bounded_compute_json(fallback)
        if serialized_fallback is None:
            raise ValueError("Compute summary exceeded its output budget")
        return serialized_fallback
    except Exception as exc:
        return _compute_resource_error("detail read", exc)


def _error(message: str, details: str, code: ErrorCode = ErrorCode.GNS3_API_ERROR) -> str:
    return create_error_response(
        error=message,
        error_code=code.value,
        details=details,
        suggested_action="Check the compute ID/name and the authenticated controller's access policy.",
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
        return _error(
            "Invalid compute inventory action",
            "action must be 'list' or 'get'.",
            ErrorCode.INVALID_PARAMETER,
        )
    if name is not None and (
        not isinstance(name, str)
        or not name.strip()
        or len(name) > 255
        or any(ord(char) < 32 or ord(char) == 127 for char in name)
    ):
        return _error("Invalid compute name", "name must contain 1 to 255 non-whitespace characters.", ErrorCode.INVALID_PARAMETER)

    if action == "list":
        if compute_id is not None:
            return _error(
                "Unexpected compute ID",
                "The list action accepts name as an optional exact filter, not compute_id.",
                ErrorCode.INVALID_PARAMETER,
            )
        try:
            raw_computes: Any = await asyncio.wait_for(
                gns3.get_computes(
                    name=name.strip() if name else None,
                    max_response_bytes=_MAX_COMPUTE_RESPONSE_BYTES,
                ),
                timeout=_COMPUTE_INVENTORY_DEADLINE_SECONDS,
            )
            if not isinstance(raw_computes, list):
                raise ValueError("GNS3 compute inventory response must be a JSON array")
            if len(raw_computes) > _MAX_COMPUTE_RECORDS:
                return _error(
                    "Compute inventory exceeds the record limit",
                    "The complete list contains more than 20,000 computes; no partial inventory was returned.",
                )
            computes = [_safe_compute(item) for item in raw_computes]
            output = _bounded_compute_inventory_output(
                {
                    "action": "list",
                    "count": len(computes),
                    "computes": computes,
                    "capabilities_note": (
                        "Use action='get' for per-compute capabilities. Listing reports connected state and "
                        "resource usage when available; configured credentials are never returned."
                    ),
                }
            )
            if output is None:
                return _error(
                    "Compute inventory exceeds the output limit",
                    "The complete list exceeds the 4 MiB output budget; no partial inventory was returned.",
                )
            return output
        except asyncio.TimeoutError:
            return _error(
                "Unable to list GNS3 computes",
                "The bounded compute inventory read exceeded its aggregate deadline.",
            )
        except Exception as exc:
            return _error(
                "Failed to list GNS3 computes",
                redacted_exception_summary(exc, label="GNS3 compute inventory"),
            )

    if not isinstance(compute_id, str) or not compute_id.strip():
        return _error(
            "Missing compute ID",
            "compute_id is required for action='get'; use the ID returned by action='list'.",
            ErrorCode.MISSING_PARAMETER,
        )
    if (
        len(compute_id.strip()) > 255
        or any(ord(char) < 32 or ord(char) == 127 for char in compute_id)
    ):
        return _error(
            "Invalid compute ID",
            "compute_id must contain 1 to 255 characters without control characters.",
            ErrorCode.INVALID_PARAMETER,
        )
    if name is not None:
        return _error(
            "Unexpected compute name",
            "The get action accepts compute_id, not name.",
            ErrorCode.INVALID_PARAMETER,
        )
    try:
        raw_compute: Any = await asyncio.wait_for(
            gns3.get_compute(
                compute_id.strip(), max_response_bytes=_MAX_COMPUTE_RESPONSE_BYTES
            ),
            timeout=_COMPUTE_INVENTORY_DEADLINE_SECONDS,
        )
        compute = _safe_compute(raw_compute)
        output = _bounded_compute_inventory_output(
            {
                "action": "get",
                "compute": compute,
                "capabilities_available": compute["capabilities"] is not None,
                "capacity_units_note": (
                    "cpus is a core count. memory and disk_size are raw values returned by GNS3; "
                    "this tool does not infer or convert their units."
                ),
                "last_error_note": "Only has_last_error is exposed; the raw error text is omitted.",
            }
        )
        if output is None:
            return _error(
                "Compute detail exceeds the output limit",
                "The complete compute detail exceeds the 4 MiB output budget; no partial detail was returned.",
            )
        return output
    except asyncio.TimeoutError:
        return _error(
            "Unable to read GNS3 compute",
            "The bounded compute detail read exceeded its aggregate deadline.",
        )
    except Exception as exc:
        return _error(
            "Failed to read GNS3 compute",
            redacted_exception_summary(exc, label="GNS3 compute detail"),
        )
