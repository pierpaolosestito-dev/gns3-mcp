"""Bounded, non-causal reconciliation for uncertain template-create requests."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import TYPE_CHECKING, Any
from uuid import UUID

from error_utils import redacted_exception_summary
from operation_receipts import mark_controller_resource_mutation_readback

if TYPE_CHECKING:
    from interfaces import IGns3Client


_MAX_TEMPLATE_INVENTORY_BYTES = 1024 * 1024
_MAX_RECONCILIATION_MATCHES = 100
_MAX_TEMPLATE_NAME_CHARS = 4096
_MAX_TEMPLATE_TYPE_CHARS = 128
_UNKNOWN_OUTCOME_MESSAGE = (
    "The create request may have reached GNS3. Matching templates are observations only; "
    "inspect the inventory before deciding whether to retry."
)
_INVENTORY_UNREADABLE_MESSAGE = (
    "The bounded template inventory could not be read or validated after the create attempt."
)


def _validate_inventory_template(item: Any) -> dict[str, Any]:
    if type(item) is not dict:
        raise ValueError("template inventory record must be an object")
    if not {"template_id", "name", "version", "template_type", "builtin"}.issubset(item):
        raise ValueError("template inventory record is missing required identity fields")
    template_id = item.get("template_id")
    if not isinstance(template_id, str):
        raise ValueError("template inventory ID must be a UUID string")
    try:
        canonical_id = str(UUID(template_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("template inventory ID must be a UUID string") from exc
    if canonical_id != template_id:
        raise ValueError("template inventory ID must be canonical")
    name = item.get("name")
    version = item.get("version")
    template_type = item.get("template_type")
    builtin = item.get("builtin")
    if not isinstance(name, str) or not 1 <= len(name) <= _MAX_TEMPLATE_NAME_CHARS:
        raise ValueError("template inventory name is invalid")
    if version is not None and (
        not isinstance(version, str) or len(version) > _MAX_TEMPLATE_NAME_CHARS
    ):
        raise ValueError("template inventory version is invalid")
    if (
        not isinstance(template_type, str)
        or not 1 <= len(template_type) <= _MAX_TEMPLATE_TYPE_CHARS
    ):
        raise ValueError("template inventory type is invalid")
    if type(builtin) is not bool:
        raise ValueError("template inventory builtin flag must be boolean")
    return {
        "template_id": canonical_id,
        "name": name,
        "version": version,
        "template_type": template_type,
        "builtin": builtin,
    }


async def _observe_matching_templates(
    gns3: "IGns3Client", payload: dict[str, Any]
) -> dict[str, Any]:
    try:
        raw_templates: Any = await gns3.get_templates(
            max_response_bytes=_MAX_TEMPLATE_INVENTORY_BYTES
        )
        if not isinstance(raw_templates, list):
            raise ValueError("template inventory response must be an array")
        seen_ids: set[str] = set()
        matches: list[dict[str, Any]] = []
        for raw_template in raw_templates:
            template = _validate_inventory_template(raw_template)
            template_id = template["template_id"]
            if template_id in seen_ids:
                raise ValueError("template inventory contains duplicate IDs")
            seen_ids.add(template_id)
            if (
                template["name"] == payload.get("name")
                and template["version"] == payload.get("version")
            ):
                matches.append(template)
        matches.sort(key=lambda item: item["template_id"])
        match_count = len(matches)
        if match_count == 0:
            state = "zero_matches"
        elif match_count == 1:
            state = "one_match"
        else:
            state = "multiple_matches"
        return {
            "state": state,
            "match_count": match_count,
            "matching_templates": matches[:_MAX_RECONCILIATION_MATCHES],
            "matches_truncated": match_count > _MAX_RECONCILIATION_MATCHES,
        }
    except Exception:
        return {
            "state": "inventory_unreadable",
            "match_count": None,
            "matching_templates": [],
            "matches_truncated": False,
        }


def _validate_created_template_acknowledgement(
    created: Any, payload: dict[str, Any]
) -> dict[str, Any]:
    if not isinstance(created, dict):
        raise ValueError("GNS3 template creation response must be a JSON object")
    template_id = created.get("template_id")
    if not isinstance(template_id, str):
        raise ValueError("GNS3 template creation response is missing its template UUID")
    try:
        canonical_id = str(UUID(template_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("GNS3 template creation response has an invalid template UUID") from exc
    if canonical_id != template_id:
        raise ValueError("GNS3 template creation response has a non-canonical template UUID")
    if type(created.get("builtin")) is not bool or created["builtin"] is not False:
        raise ValueError("GNS3 created template must have builtin=false")
    for field in ("name", "version", "template_type"):
        if field not in created or created[field] != payload.get(field):
            raise ValueError(f"GNS3 created template {field} does not match the request")
    return created


async def create_template_with_reconciliation(
    gns3: "IGns3Client",
    payload: dict[str, Any],
    *,
    operation: str,
    error_label: str,
    redact_error: bool = False,
    acknowledgement_validator: Callable[[dict[str, Any]], None] | None = None,
) -> tuple[dict[str, Any] | None, str | None]:
    """Create once, or report a bounded inventory observation after an ambiguous result."""
    try:
        created = await gns3.create_template(payload)
        acknowledged = _validate_created_template_acknowledgement(created, payload)
        if acknowledgement_validator is not None:
            acknowledgement_validator(acknowledged)
        return acknowledged, None
    except Exception as exc:
        if redact_error:
            error = "The template request included sensitive configuration; exception details were redacted."
        else:
            error = redacted_exception_summary(exc, label=error_label)
        mark_controller_resource_mutation_readback("template_create")
        reconciliation = await _observe_matching_templates(gns3, payload)
        result = {
            "status": "creation_outcome_unknown",
            "operation": operation,
            "error": error,
            "reconciliation_state": reconciliation["state"],
            "matching_template_count": reconciliation["match_count"],
            "matching_templates_observed": reconciliation["matching_templates"],
            "matches_truncated": reconciliation["matches_truncated"],
            "causality_established": False,
            "message": _UNKNOWN_OUTCOME_MESSAGE,
        }
        if reconciliation["state"] == "inventory_unreadable":
            result["inventory_note"] = _INVENTORY_UNREADABLE_MESSAGE
        return None, json.dumps(
            result,
            indent=2,
            ensure_ascii=False,
        )
