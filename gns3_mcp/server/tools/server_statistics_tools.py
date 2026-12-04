"""Bounded, redacted controller-wide statistics reader."""

from __future__ import annotations

import asyncio
import json
import math
from typing import TYPE_CHECKING, Any, Awaitable, Callable

from admin_profile import (
    AdminIdentityRequiredError,
    AdminProfileDisabledError,
    require_verified_superadmin,
)
from exceptions import GNS3ControllerReleaseFeatureUnsupportedError

if TYPE_CHECKING:
    from interfaces import IGns3Client


_RESPONSE_BYTES = 8 * 1024 * 1024
_RECORD_LIMIT = 20_000
_MAP_ENTRY_LIMIT = 1_024
_COVERAGE_ID_LIMIT = 256
_OUTPUT_BYTES = 4 * 1024 * 1024
_DEADLINE_SECONDS = 90.0
_COMPUTE_STAT_FIELDS = (
    "memory_total",
    "memory_free",
    "memory_used",
    "swap_total",
    "swap_free",
    "swap_used",
    "cpu_usage_percent",
    "cpu_count",
    "cpu_count_physical",
    "cpu_model",
    "memory_usage_percent",
    "swap_usage_percent",
    "disk_usage_percent",
    "disk_total",
    "disk_used",
    "disk_free",
    "load_average",
    "load_average_percent",
)
_COMPUTE_INTEGER_FIELDS = frozenset(
    field
    for field in _COMPUTE_STAT_FIELDS
    if field not in {"cpu_model", "load_average", "load_average_percent"}
)
_CONTAINER_REQUIRED_FIELDS = (
    "project_id",
    "project_name",
    "container_id",
    "status",
    "running",
)
_CONTAINER_OPTIONAL_FIELDS = (
    "active_sessions",
    "memory_limit",
    "cpu_limit",
    "pids_limit",
    "memory",
    "cpu",
    "pids",
)


class _StatisticsResponseError(ValueError):
    """The upstream statistics response violates the allowlisted schema."""


def _failure(category: str) -> str:
    return json.dumps(
        {"status": "error", "failure_category": category},
        separators=(",", ":"),
    )


def _require_int(value: Any, field: str, *, non_negative: bool = True) -> int:
    if type(value) is not int or (non_negative and value < 0):
        raise _StatisticsResponseError(f"Invalid integer field: {field}")
    return value


def _require_text(value: Any, field: str, *, allow_empty: bool = False) -> str:
    if (
        not isinstance(value, str)
        or (not allow_empty and not value)
        or len(value) > 256
    ):
        raise _StatisticsResponseError(f"Invalid text field: {field}")
    return value


def _normalize_counter_group(raw: Any, fields: tuple[str, ...]) -> dict[str, int]:
    if not isinstance(raw, dict):
        raise _StatisticsResponseError("Statistics group must be an object")
    return {field: _require_int(raw.get(field), field) for field in fields}


def _normalize_compute_statistics(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise _StatisticsResponseError("Compute statistics must be an object")
    normalized: dict[str, Any] = {}
    for field in _COMPUTE_STAT_FIELDS:
        if field not in raw:
            continue
        value = raw[field]
        if value is None:
            normalized[field] = None
        elif field in _COMPUTE_INTEGER_FIELDS:
            normalized[field] = _require_int(value, field)
        elif field == "cpu_model":
            normalized[field] = _require_text(value, field, allow_empty=True)
        else:
            if not isinstance(value, list) or len(value) > 16:
                raise _StatisticsResponseError(f"Invalid array field: {field}")
            values = []
            for item in value:
                if type(item) not in {int, float}:
                    raise _StatisticsResponseError(f"Invalid number in {field}")
                if isinstance(item, float) and not math.isfinite(item):
                    raise _StatisticsResponseError(f"Invalid number in {field}")
                values.append(item)
            normalized[field] = values
    return normalized


def _normalize_compute_record(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise _StatisticsResponseError("Compute statistics entry must be an object")
    compute_id = _require_text(raw.get("compute_id"), "compute_id")
    compute_name = _require_text(raw.get("compute_name"), "compute_name", allow_empty=True)
    return {
        "compute_id": compute_id,
        "compute_name": compute_name,
        "statistics": _normalize_compute_statistics(raw.get("statistics")),
    }


def _normalize_legacy_compute_statistics(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, list):
        raise _StatisticsResponseError("Legacy server statistics must be an array")
    compute_count = len(raw)
    computes = [
        _normalize_compute_record(item)
        for item in raw[:_RECORD_LIMIT]
    ]
    if compute_count <= _RECORD_LIMIT:
        ids = [record["compute_id"] for record in computes]
        if len(set(ids)) != len(ids):
            raise _StatisticsResponseError("Duplicate compute statistics IDs")
    return {"compute_count": compute_count, "computes": computes}


def _normalize_webwireshark_container(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise _StatisticsResponseError("Web Wireshark entry must be an object")
    normalized: dict[str, Any] = {
        "project_id": _require_text(raw.get("project_id"), "project_id"),
        "project_name": _require_text(raw.get("project_name"), "project_name", allow_empty=True),
        "container_id": _require_text(raw.get("container_id"), "container_id"),
        "status": _require_text(raw.get("status"), "status", allow_empty=True),
        "running": raw.get("running"),
    }
    if type(normalized["running"]) is not bool:
        raise _StatisticsResponseError("Web Wireshark running must be boolean")
    for field in _CONTAINER_OPTIONAL_FIELDS:
        if field not in raw:
            continue
        value = raw[field]
        if value is None:
            normalized[field] = None
        elif field in {"active_sessions", "pids"}:
            normalized[field] = _require_int(value, field)
        elif field == "pids_limit" and type(value) is int:
            normalized[field] = _require_int(value, field)
        elif field in {"memory_limit", "cpu_limit", "memory", "cpu", "pids_limit"}:
            normalized[field] = _require_text(value, field, allow_empty=True)
        else:
            raise _StatisticsResponseError(f"Invalid Web Wireshark field: {field}")
    return normalized


def _normalize_map(raw: Any, field: str) -> tuple[list[tuple[str, int]], int]:
    if not isinstance(raw, dict):
        raise _StatisticsResponseError(f"Statistics map {field} must be an object")
    keys = list(raw)
    if any(not isinstance(key, str) or not key or len(key) > 128 for key in keys):
        raise _StatisticsResponseError(f"Statistics map {field} has an invalid key")
    keys.sort()
    entries = [
        (key, _require_int(raw[key], f"{field}.{key}"))
        for key in keys[:_MAP_ENTRY_LIMIT]
    ]
    return entries, len(keys)


def _normalize_server_statistics(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise _StatisticsResponseError("Server statistics must be an object")
    uptime = (
        _require_int(raw["uptime_seconds"], "uptime_seconds")
        if "uptime_seconds" in raw
        else None
    )
    raw_computes = raw.get("computes")
    if not isinstance(raw_computes, list):
        raise _StatisticsResponseError("Compute statistics must be an array")
    compute_count = len(raw_computes)
    computes = [
        _normalize_compute_record(item)
        for item in raw_computes[:_RECORD_LIMIT]
    ]
    compute_ids_complete = compute_count <= _RECORD_LIMIT
    compute_ids: set[str] = set()
    if compute_ids_complete:
        ids = [record["compute_id"] for record in computes]
        if len(set(ids)) != len(ids):
            raise _StatisticsResponseError("Duplicate compute statistics IDs")
        compute_ids.update(ids)

    projects = _normalize_counter_group(raw.get("projects"), ("total", "opened", "closed"))
    node_raw = raw.get("nodes")
    if not isinstance(node_raw, dict):
        raise _StatisticsResponseError("Node statistics must be an object")
    node_counters = _normalize_counter_group(
        node_raw, ("total", "open_project_nodes", "closed_project_nodes")
    )
    node_types, node_type_count = _normalize_map(node_raw.get("by_type"), "by_type")
    node_statuses, node_status_count = _normalize_map(node_raw.get("by_status"), "by_status")
    links = _normalize_counter_group(raw.get("links"), ("total", "capturing"))

    web_raw = raw.get("webwireshark")
    if not isinstance(web_raw, dict):
        raise _StatisticsResponseError("Web Wireshark statistics must be an object")
    web_counters = _normalize_counter_group(
        web_raw, ("total_containers", "running_containers", "active_sessions")
    )
    raw_containers = web_raw.get("containers")
    if not isinstance(raw_containers, list):
        raise _StatisticsResponseError("Web Wireshark containers must be an array")
    container_count = len(raw_containers)
    containers = [
        _normalize_webwireshark_container(item)
        for item in raw_containers[:_RECORD_LIMIT]
    ]
    return {
        "uptime_seconds": uptime,
        "compute_count": compute_count,
        "compute_ids_complete": compute_ids_complete,
        "compute_ids": compute_ids,
        "computes": computes,
        "projects": projects,
        "node_counters": node_counters,
        "node_types": node_types,
        "node_type_count": node_type_count,
        "node_statuses": node_statuses,
        "node_status_count": node_status_count,
        "links": links,
        "web_counters": web_counters,
        "container_count": container_count,
        "containers": containers,
    }


def _normalize_compute_inventory(raw: Any) -> dict[str, tuple[str, bool | None]]:
    if (
        not isinstance(raw, list)
        or len(raw) > _RECORD_LIMIT
        or any(not isinstance(item, dict) for item in raw)
    ):
        raise _StatisticsResponseError("Compute inventory is invalid or exceeds its record cap")
    inventory: dict[str, tuple[str, bool | None]] = {}
    for item in raw:
        compute_id = _require_text(item.get("compute_id"), "compute_id")
        name = _require_text(item.get("name"), "compute_name", allow_empty=True)
        connected = item.get("connected")
        if connected is not None and type(connected) is not bool:
            raise _StatisticsResponseError("Compute connection state is invalid")
        if compute_id in inventory:
            raise _StatisticsResponseError("Compute inventory contains duplicate IDs")
        inventory[compute_id] = (name, connected)
    return inventory


async def _within_deadline(
    loader: Callable[[], Awaitable[Any]], deadline: float
) -> Any:
    remaining = deadline - asyncio.get_running_loop().time()
    if remaining <= 0:
        raise asyncio.TimeoutError
    return await asyncio.wait_for(loader(), timeout=remaining)


async def _read_compute_inventory(
    gns3: "IGns3Client", deadline: float
) -> tuple[dict[str, tuple[str, bool | None]] | None, str | None]:
    try:
        raw = await _within_deadline(
            lambda: gns3.get_computes(max_response_bytes=_RESPONSE_BYTES), deadline
        )
        return _normalize_compute_inventory(raw), None
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        return None, type(exc).__name__


def _statistics_payload(
    normalized: dict[str, Any],
    *,
    before: dict[str, tuple[str, bool | None]] | None,
    before_error: str | None,
    after: dict[str, tuple[str, bool | None]] | None,
    after_error: str | None,
    compute_output_count: int,
    container_output_count: int,
    node_type_output_count: int,
    node_status_output_count: int,
    missing_ids_output_count: int,
    unexpected_ids_output_count: int,
) -> dict[str, Any]:
    compute_total = normalized["compute_count"]
    container_total = normalized["container_count"]
    compute_ids_complete = normalized["compute_ids_complete"]
    inventory_stable = before is not None and after is not None and before == after
    inventory_status = (
        "unavailable"
        if before is None or after is None
        else "stable"
        if inventory_stable
        else "changed"
    )
    connected_count = sum(connected is True for _, connected in (before or {}).values())
    disconnected_count = sum(connected is False for _, connected in (before or {}).values())
    unknown_count = sum(connected is None for _, connected in (before or {}).values())
    stats_ids = normalized["compute_ids"]
    missing_connected = (
        sorted(
            compute_id
            for compute_id, (_, connected) in (before or {}).items()
            if connected is True and compute_id not in stats_ids
        )
        if inventory_stable and compute_ids_complete
        else None
    )
    unexpected = (
        sorted(compute_id for compute_id in stats_ids if compute_id not in (before or {}))
        if inventory_stable and compute_ids_complete
        else None
    )

    returned_compute_ids = min(missing_ids_output_count, len(missing_connected or []))
    returned_unexpected_ids = min(unexpected_ids_output_count, len(unexpected or []))
    compute_rows = normalized["computes"][:compute_output_count]
    container_rows = normalized["containers"][:container_output_count]
    node_type_rows = normalized["node_types"][:node_type_output_count]
    node_status_rows = normalized["node_statuses"][:node_status_output_count]
    missing_ids = (missing_connected or [])[:returned_compute_ids]
    unexpected_ids = (unexpected or [])[:returned_unexpected_ids]

    records = {
        "compute_statistics": {
            "total": compute_total,
            "returned": compute_output_count,
            "omitted": compute_total - compute_output_count,
        },
        "webwireshark_containers": {
            "total": container_total,
            "returned": container_output_count,
            "omitted": container_total - container_output_count,
        },
        "node_type_buckets": {
            "total": normalized["node_type_count"],
            "returned": node_type_output_count,
            "omitted": normalized["node_type_count"] - node_type_output_count,
        },
        "node_status_buckets": {
            "total": normalized["node_status_count"],
            "returned": node_status_output_count,
            "omitted": normalized["node_status_count"] - node_status_output_count,
        },
    }
    coverage = {
        "compute_inventory_status": inventory_status,
        "compute_statistics_coverage_complete": compute_ids_complete,
        "inventory_before_count": len(before) if before is not None else None,
        "inventory_after_count": len(after) if after is not None else None,
        "connected_compute_count": connected_count if before is not None else None,
        "disconnected_compute_count": disconnected_count if before is not None else None,
        "unknown_connection_state_count": unknown_count if before is not None else None,
        "missing_connected_compute_count": (
            len(missing_connected) if missing_connected is not None else None
        ),
        "missing_connected_compute_ids": missing_ids,
        "missing_connected_compute_ids_truncated": (
            len(missing_connected or []) > returned_compute_ids
        ),
        "unexpected_compute_count": len(unexpected) if unexpected is not None else None,
        "unexpected_compute_ids": unexpected_ids,
        "unexpected_compute_ids_truncated": len(unexpected or []) > returned_unexpected_ids,
        "before_failure_category": before_error,
        "after_failure_category": after_error,
    }
    complete = (
        normalized["uptime_seconds"] is not None
        and inventory_stable
        and compute_ids_complete
        and unknown_count == 0
        and not missing_connected
        and not unexpected
        and all(value["omitted"] == 0 for value in records.values())
        and compute_output_count == len(normalized["computes"])
        and container_output_count == len(normalized["containers"])
        and node_type_output_count == len(normalized["node_types"])
        and node_status_output_count == len(normalized["node_statuses"])
        and returned_compute_ids == len(missing_connected or [])
        and returned_unexpected_ids == len(unexpected or [])
    )
    return {
        "status": "complete" if complete else "partial",
        "observation": (
            "controller_global_aggregation_is_not_an_atomic_snapshot; uptime unavailable before v3.1.0a5"
            if normalized["uptime_seconds"] is None
            else "controller_global_aggregation_is_not_an_atomic_snapshot; complete means no known omissions"
        ),
        "uptime_seconds": normalized["uptime_seconds"],
        "computes": compute_rows,
        "projects": normalized["projects"],
        "nodes": {
            **normalized["node_counters"],
            "by_type": dict(node_type_rows),
            "by_status": dict(node_status_rows),
        },
        "links": normalized["links"],
        "webwireshark": {
            **normalized["web_counters"],
            "containers": container_rows,
        },
        "coverage": coverage,
        "records": records,
        "limits": {
            "response_bytes": _RESPONSE_BYTES,
            "record_limit": _RECORD_LIMIT,
            "map_entry_limit": _MAP_ENTRY_LIMIT,
            "coverage_id_limit": _COVERAGE_ID_LIMIT,
            "text_characters": 256,
            "map_key_characters": 128,
            "deadline_seconds": int(_DEADLINE_SECONDS),
            "output_bytes": _OUTPUT_BYTES,
        },
    }


def _bounded_output(
    normalized: dict[str, Any],
    *,
    before: dict[str, tuple[str, bool | None]] | None,
    before_error: str | None,
    after: dict[str, tuple[str, bool | None]] | None,
    after_error: str | None,
) -> str | None:
    counts = {
        "computes": len(normalized["computes"]),
        "containers": len(normalized["containers"]),
        "node_types": len(normalized["node_types"]),
        "node_statuses": len(normalized["node_statuses"]),
        "missing_ids": _COVERAGE_ID_LIMIT,
        "unexpected_ids": _COVERAGE_ID_LIMIT,
    }

    def encode() -> str:
        payload = _statistics_payload(
            normalized,
            before=before,
            before_error=before_error,
            after=after,
            after_error=after_error,
            compute_output_count=counts["computes"],
            container_output_count=counts["containers"],
            node_type_output_count=counts["node_types"],
            node_status_output_count=counts["node_statuses"],
            missing_ids_output_count=counts["missing_ids"],
            unexpected_ids_output_count=counts["unexpected_ids"],
        )
        return json.dumps(payload, separators=(",", ":"), ensure_ascii=True, allow_nan=False)

    while True:
        try:
            result = encode()
        except (TypeError, ValueError):
            return None
        if len(result.encode("utf-8")) <= _OUTPUT_BYTES:
            return result
        contributions = {
            "computes": normalized["computes"][: counts["computes"]],
            "containers": normalized["containers"][: counts["containers"]],
            "node_types": normalized["node_types"][: counts["node_types"]],
            "node_statuses": normalized["node_statuses"][: counts["node_statuses"]],
        }
        largest_key = None
        largest_size = 0
        for key, rows in contributions.items():
            if counts[key] <= 0:
                continue
            size = len(json.dumps(rows, separators=(",", ":"), ensure_ascii=True).encode("utf-8"))
            if size > largest_size:
                largest_key, largest_size = key, size
        for key in ("missing_ids", "unexpected_ids"):
            if counts[key] > 0:
                size = counts[key] * 256
                if size > largest_size:
                    largest_key, largest_size = key, size
        if largest_key is None:
            return None
        counts[largest_key] //= 2


def _bounded_compute_only_output(normalized: dict[str, Any]) -> str | None:
    output_count = len(normalized["computes"])
    while True:
        payload = {
            "status": "partial",
            "scope": "compute_only",
            "observation": (
                "v3_0_statistics_lists_compute_metrics_only_and_may_skip_failed_computes;"
                "_global_counts_and_uptime_unavailable"
            ),
            "computes": normalized["computes"][:output_count],
            "records": {
                "total": normalized["compute_count"],
                "returned": output_count,
                "omitted": normalized["compute_count"] - output_count,
            },
            "limits": {
                "response_bytes": _RESPONSE_BYTES,
                "record_limit": _RECORD_LIMIT,
                "text_characters": 256,
                "deadline_seconds": int(_DEADLINE_SECONDS),
                "output_bytes": _OUTPUT_BYTES,
            },
        }
        try:
            result = json.dumps(payload, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
        except (TypeError, ValueError):
            return None
        if len(result.encode("utf-8")) <= _OUTPUT_BYTES:
            return result
        if output_count == 0:
            return None
        output_count //= 2


async def server_statistics_impl(
    gns3: "IGns3Client", *, admin_profile_enabled: bool
) -> str:
    """Read and validate a bounded, controller-wide statistics snapshot."""
    deadline = asyncio.get_running_loop().time() + _DEADLINE_SECONDS
    try:
        await _within_deadline(
            lambda: require_verified_superadmin(
                gns3,
                enabled=admin_profile_enabled,
                operation="server statistics",
            ),
            deadline,
        )
    except asyncio.CancelledError:
        raise
    except AdminProfileDisabledError:
        return _failure("admin_profile_disabled")
    except AdminIdentityRequiredError:
        return _failure("superadmin_identity_required")
    except asyncio.TimeoutError:
        return _failure("deadline_exceeded")
    except Exception:
        return _failure("superadmin_identity_required")

    before, before_error = await _read_compute_inventory(gns3, deadline)
    try:
        raw = await _within_deadline(
            lambda: gns3.get_server_statistics(max_response_bytes=_RESPONSE_BYTES),
            deadline,
        )
    except asyncio.CancelledError:
        raise
    except asyncio.TimeoutError:
        return _failure("deadline_exceeded")
    except GNS3ControllerReleaseFeatureUnsupportedError:
        return _failure("unsupported_controller_release")
    except ValueError:
        return json.dumps(
            {
                "status": "invalid_response",
                "failure_category": "server_statistics_output_invalid",
            },
            separators=(",", ":"),
        )
    except Exception:
        return _failure("statistics_unavailable")
    if isinstance(raw, list):
        try:
            normalized_legacy = _normalize_legacy_compute_statistics(raw)
        except (TypeError, ValueError, OverflowError):
            return json.dumps(
                {
                    "status": "invalid_response",
                    "failure_category": "server_statistics_output_invalid",
                },
                separators=(",", ":"),
            )
        result = _bounded_compute_only_output(normalized_legacy)
        if asyncio.get_running_loop().time() > deadline:
            return _failure("deadline_exceeded")
        if result is None:
            return _failure("output_limit_exceeded")
        return result
    after, after_error = await _read_compute_inventory(gns3, deadline)

    try:
        normalized = _normalize_server_statistics(raw)
    except (TypeError, ValueError, OverflowError):
        return json.dumps(
            {
                "status": "invalid_response",
                "failure_category": "server_statistics_output_invalid",
            },
            separators=(",", ":"),
        )
    result = _bounded_output(
        normalized,
        before=before,
        before_error=before_error,
        after=after,
        after_error=after_error,
    )
    if asyncio.get_running_loop().time() > deadline:
        return _failure("deadline_exceeded")
    if result is None:
        return _failure("output_limit_exceeded")
    return result
