"""Shared output and time limits for explicit per-compute inventories."""

import json
from typing import Any


COMPUTE_INVENTORY_RESPONSE_BYTES = 8 * 1024 * 1024
COMPUTE_DETAIL_RESPONSE_BYTES = 1024 * 1024
COMPUTE_INVENTORY_RECORD_LIMIT = 20_000
COMPUTE_INVENTORY_OUTPUT_BYTES = 4 * 1024 * 1024
COMPUTE_INVENTORY_REQUEST_TIMEOUT_SECONDS = 20
COMPUTE_INVENTORY_DEADLINE_SECONDS = 45


def bounded_compute_inventory_json(
    base_payload: dict[str, Any],
    records_key: str,
    records: list[dict[str, Any]],
    total_count: int,
) -> str:
    """Serialize the largest deterministic record prefix that fits the output budget."""
    if total_count < len(records) or total_count < 0:
        raise ValueError("compute inventory record counts are inconsistent")

    def encode(returned_count: int) -> str:
        omitted_count = total_count - returned_count
        payload = {
            **base_payload,
            "status": "partial" if omitted_count else base_payload.get("status", "ok"),
            "count": total_count,
            "returned_count": returned_count,
            "omitted_count": omitted_count,
            "truncated": omitted_count > 0,
            "record_limit_reached": total_count > COMPUTE_INVENTORY_RECORD_LIMIT,
            "output_limit_reached": returned_count < len(records),
            "limits": {
                "response_bytes": COMPUTE_INVENTORY_RESPONSE_BYTES,
                "compute_response_bytes": COMPUTE_DETAIL_RESPONSE_BYTES,
                "request_timeout_seconds": COMPUTE_INVENTORY_REQUEST_TIMEOUT_SECONDS,
                "aggregate_deadline_seconds": COMPUTE_INVENTORY_DEADLINE_SECONDS,
                "records": COMPUTE_INVENTORY_RECORD_LIMIT,
                "output_bytes": COMPUTE_INVENTORY_OUTPUT_BYTES,
            },
            records_key: records[:returned_count],
        }
        return json.dumps(payload, separators=(",", ":"), ensure_ascii=True, allow_nan=False)

    low, high = 0, len(records)
    best: str | None = None
    while low <= high:
        middle = (low + high) // 2
        candidate = encode(middle)
        if len(candidate.encode("utf-8")) <= COMPUTE_INVENTORY_OUTPUT_BYTES:
            best = candidate
            low = middle + 1
        else:
            high = middle - 1
    return best or json.dumps(
        {"status": "error", "reason": "compute_inventory_output_exceeds_limit"},
        separators=(",", ":"),
    )
