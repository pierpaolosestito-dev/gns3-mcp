"""Preview, confirm, reset, and reconcile one exact GNS3 link."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import re
import secrets
from typing import Any
from uuid import UUID

from mutation_policy import MutationPolicyError, ensure_mutations_allowed
from operation_receipts import mark_link_mutation_readback
from tools.link_update_tools import (
    _LINK_UPDATE_DETAIL_MAX_BYTES,
    _LINK_UPDATE_TIMEOUT_SECONDS,
    _detail_projection,
    _read_link_update_snapshot,
    _safe_detail,
)

_LINK_RESET_KEY = secrets.token_bytes(32)
_LINK_RESET_RESPONSE_MAX_BYTES = 512 * 1024
_LINK_RESET_HTTP_TIMEOUT_SECONDS = 60.0
_LINK_RESET_DISPATCH_TIMEOUT_SECONDS = 62.0
_LINK_RESET_OUTPUT_MAX_BYTES = 64 * 1024
_HASH_TEXT = re.compile(r"^[a-fA-F0-9]{64}$")


def _canonical_uuid(value: Any, field: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field} must be a canonical UUID")
    try:
        normalized = str(UUID(value))
    except ValueError as exc:
        raise ValueError(f"{field} must be a canonical UUID") from exc
    if normalized != value:
        raise ValueError(f"{field} must be a canonical UUID")
    return normalized


def _fingerprint(plan: dict[str, Any]) -> str:
    canonical = json.dumps(
        plan,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return hmac.new(_LINK_RESET_KEY, canonical.encode("utf-8"), hashlib.sha256).hexdigest()


def _summary(detail: Any) -> dict[str, Any]:
    endpoints = detail.nodes or []
    return {
        "link_id": detail.link_id,
        "link_type": detail.link_type,
        "endpoints": [
            endpoint.model_dump(mode="json", exclude_none=True) for endpoint in endpoints
        ],
        "suspend": detail.suspend,
        "capturing": detail.capturing,
    }


def _json_result(payload: dict[str, Any]) -> str:
    encoded = json.dumps(
        payload,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    if len(encoded.encode("utf-8")) > _LINK_RESET_OUTPUT_MAX_BYTES:
        return json.dumps(
            {"status": "invalid_response", "failure_category": "link_reset_output_over_limit"},
            separators=(",", ":"),
        )
    return encoded


def _make_plan(snapshot: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    project = snapshot["project"]
    detail = snapshot["link"]
    blockers: list[str] = []
    if project["status"].casefold() not in {"open", "opened"}:
        blockers.append("The target project is not open.")
    if project["locked"] is not False:
        blockers.append("The target project is not observed as unlocked.")
    if snapshot["etag"] is None:
        blockers.append("A strong link ETag is required for the final pre-dispatch recheck.")
    plan = {
        "server": snapshot["server"],
        "project": project,
        "link": _detail_projection(detail),
        "etag": snapshot["etag"],
        "operation": "reset",
        "side_effects": [
            "GNS3 may delete and recreate the compute-side link, causing a brief outage.",
            "The reset route has no If-Match; another writer may race after the final recheck.",
            "A failed recreation can leave a partial or uncertain link state.",
        ],
    }
    return plan, blockers


def _plan_result(
    plan: dict[str, Any],
    fingerprint: str,
    *,
    status: str,
    message: str,
    blockers: list[str] | None = None,
) -> str:
    detail, _markers = _safe_detail(
        plan["link"], plan["project"]["project_id"], plan["link"]["link_id"]
    )
    return _json_result(
        {
            "status": status,
            "message": message,
            "target": {
                "project_id": plan["project"]["project_id"],
                "link_id": plan["link"]["link_id"],
            },
            "project": plan["project"],
            "link_before": _summary(detail),
            "etag_available": plan["etag"] is not None,
            "reset_semantics": plan["side_effects"],
            "blockers": blockers or [],
            "plan_sha256": fingerprint,
            "confirmation_required": status == "ready_for_confirmation",
            "next_action": (
                "Repeat with confirm=true and this exact expected_plan_sha256."
                if status == "ready_for_confirmation"
                else None
            ),
        }
    )


async def _read_snapshot(gns3: Any, project_id: str, link_id: str) -> dict[str, Any]:
    return await asyncio.wait_for(
        _read_link_update_snapshot(
            gns3,
            project_id,
            link_id,
            include_filter_capabilities=False,
        ),
        timeout=_LINK_UPDATE_TIMEOUT_SECONDS,
    )


def _same_snapshot(left: dict[str, Any], right: dict[str, Any]) -> bool:
    return (
        left["server"] == right["server"]
        and left["project"] == right["project"]
        and left["etag"] == right["etag"]
        and _detail_projection(left["link"]) == _detail_projection(right["link"])
    )


def _outcome(
    *,
    status: str,
    message: str,
    plan: dict[str, Any],
    controller_acknowledged: bool,
    response_status: int | None,
    error_type: str | None,
    observed: dict[str, Any] | None,
    readback_error_type: str | None = None,
) -> str:
    before, _markers = _safe_detail(
        plan["link"], plan["project"]["project_id"], plan["link"]["link_id"]
    )
    return _json_result(
        {
            "status": status,
            "message": message,
            "target": {
                "project_id": plan["project"]["project_id"],
                "link_id": plan["link"]["link_id"],
            },
            "link_before": _summary(before),
            "link_observed": _summary(observed["link"]) if observed is not None else None,
            "controller_acknowledged": controller_acknowledged,
            "http_status": response_status,
            "error_type": error_type,
            "readback_error_type": readback_error_type,
            "next_action": (
                "Request a fresh preview before trying again."
                if status == "failed"
                else "Inspect this exact link before retrying; no retry was sent."
                if status == "uncertain"
                else None
            ),
        }
    )


async def link_reset_plan_impl(
    gns3: Any,
    project_id: str,
    link_id: str,
    *,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview, confirm, reset once, and reconcile one exact link."""
    project_uuid = _canonical_uuid(project_id, "project_id")
    link_uuid = _canonical_uuid(link_id, "link_id")
    if type(confirm) is not bool:
        raise ValueError("confirm must be a boolean")

    try:
        snapshot = await _read_snapshot(gns3, project_uuid, link_uuid)
        if (
            snapshot["link"].project_id is not None
            and snapshot["link"].project_id != project_uuid
        ):
            raise ValueError("link project identity mismatch")
        plan, blockers = _make_plan(snapshot)
        fingerprint = _fingerprint(plan)
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        status_code = getattr(getattr(exc, "response", None), "status_code", None)
        return _json_result(
            {
                "status": "blocked",
                "failure_category": "link_reset_preflight_failed",
                "http_status": status_code,
                "error_type": type(exc).__name__,
            }
        )

    if blockers:
        return _plan_result(
            plan,
            fingerprint,
            status="blocked",
            message="No reset was sent because project state or a strong link ETag is unavailable.",
            blockers=blockers,
        )
    if not confirm:
        return _plan_result(
            plan,
            fingerprint,
            status="ready_for_confirmation",
            message="Review the exact link and reset effects, then confirm this fingerprint.",
        )
    if not isinstance(expected_plan_sha256, str) or _HASH_TEXT.fullmatch(
        expected_plan_sha256
    ) is None:
        return _plan_result(
            plan,
            fingerprint,
            status="confirmation_required",
            message="No reset was sent; provide the exact 64-character preview fingerprint.",
        )
    if not hmac.compare_digest(expected_plan_sha256.casefold(), fingerprint):
        return _plan_result(
            plan,
            fingerprint,
            status="plan_changed",
            message="Project, link, endpoint, or ETag changed; no reset was sent.",
        )

    try:
        fresh_snapshot = await _read_snapshot(gns3, project_uuid, link_uuid)
        if (
            fresh_snapshot["link"].project_id is not None
            and fresh_snapshot["link"].project_id != project_uuid
        ):
            raise ValueError("link project identity mismatch during recheck")
        fresh_plan, fresh_blockers = _make_plan(fresh_snapshot)
        fresh_fingerprint = _fingerprint(fresh_plan)
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        return _plan_result(
            plan,
            fingerprint,
            status="blocked",
            message="No reset was sent because the bounded final recheck failed.",
            blockers=[type(exc).__name__],
        )
    if fresh_blockers:
        return _plan_result(
            fresh_plan,
            fresh_fingerprint,
            status="blocked",
            message="No reset was sent because project or link preconditions changed.",
            blockers=fresh_blockers,
        )
    if not hmac.compare_digest(fresh_fingerprint, expected_plan_sha256.casefold()):
        return _plan_result(
            fresh_plan,
            fresh_fingerprint,
            status="plan_changed",
            message="Project, link, endpoint, or ETag changed during the final recheck.",
        )

    try:
        ensure_mutations_allowed("link reset")
    except MutationPolicyError:
        return _plan_result(
            fresh_plan,
            fresh_fingerprint,
            status="blocked",
            message="The mutation policy blocked the reset before dispatch.",
            blockers=["mutation_policy_read_only"],
        )
    except ValueError:
        return _plan_result(
            fresh_plan,
            fresh_fingerprint,
            status="blocked",
            message="The mutation policy configuration is invalid.",
            blockers=["invalid_mutation_policy"],
        )

    controller_acknowledged = False
    response_valid = False
    response_status: int | None = None
    error_type: str | None = None
    request_cancelled: asyncio.CancelledError | None = None
    try:
        response = await asyncio.wait_for(
            gns3.reset_link(
                project_uuid,
                link_uuid,
                max_response_bytes=_LINK_RESET_RESPONSE_MAX_BYTES,
            ),
            timeout=_LINK_RESET_DISPATCH_TIMEOUT_SECONDS,
        )
        controller_acknowledged = True
        response_status = 200
        try:
            response_detail, _markers = _safe_detail(response, project_uuid, link_uuid)
            response_valid = response_detail.project_id in (None, project_uuid)
            response_valid = response_valid and (
                _summary(response_detail)["endpoints"]
                == _summary(fresh_snapshot["link"])["endpoints"]
            )
        except Exception:
            response_valid = False
            error_type = "InvalidLinkResetResponse"
    except MutationPolicyError:
        return _plan_result(
            fresh_plan,
            fresh_fingerprint,
            status="blocked",
            message="The mutation policy blocked the reset before dispatch.",
            blockers=["mutation_policy_read_only"],
        )
    except asyncio.CancelledError as exc:
        request_cancelled = exc
        error_type = type(exc).__name__
    except Exception as exc:
        error_type = type(exc).__name__
        response_status = getattr(getattr(exc, "response", None), "status_code", None)

    readback_task = asyncio.create_task(_read_snapshot(gns3, project_uuid, link_uuid))
    mark_link_mutation_readback(None)
    try:
        observed = await asyncio.wait_for(
            asyncio.shield(readback_task), timeout=_LINK_UPDATE_TIMEOUT_SECONDS + 1
        )
    except asyncio.CancelledError as exc:
        try:
            await asyncio.wait_for(
                asyncio.shield(readback_task), timeout=_LINK_UPDATE_TIMEOUT_SECONDS + 1
            )
        except asyncio.CancelledError:
            raise
        except Exception:
            mark_link_mutation_readback(None)
        else:
            mark_link_mutation_readback(True)
        raise request_cancelled or exc
    except Exception as exc:
        if request_cancelled is not None:
            mark_link_mutation_readback(None)
            raise request_cancelled
        return _outcome(
            status="uncertain",
            message=(
                "A reset may have been applied, but bounded read-back failed; "
                "inspect the exact link."
            ),
            plan=fresh_plan,
            controller_acknowledged=controller_acknowledged,
            response_status=response_status,
            error_type=error_type,
            observed=None,
            readback_error_type=type(exc).__name__,
        )
    mark_link_mutation_readback(True)
    if request_cancelled is not None:
        raise request_cancelled

    observed_detail = observed["link"]
    same_endpoints = _summary(observed_detail)["endpoints"] == _summary(
        fresh_snapshot["link"]
    )["endpoints"]
    if controller_acknowledged and response_valid and same_endpoints:
        return _outcome(
            status="acknowledged",
            message=(
                "GNS3 acknowledged the reset and bounded read-back confirms the "
                "exact link remains present."
            ),
            plan=fresh_plan,
            controller_acknowledged=True,
            response_status=response_status,
            error_type=error_type,
            observed=observed,
        )

    unchanged = False
    try:
        unchanged = _same_snapshot(fresh_snapshot, observed)
    except Exception:
        unchanged = False
    if (
        not controller_acknowledged
        and response_status is not None
        and 400 <= response_status < 500
        and unchanged
    ):
        return _outcome(
            status="failed",
            message=(
                "GNS3 rejected the reset and read-back confirms the link is "
                "unchanged; no retry was sent."
            ),
            plan=fresh_plan,
            controller_acknowledged=False,
            response_status=response_status,
            error_type=error_type,
            observed=observed,
        )

    return _outcome(
        status="uncertain",
        message="The reset outcome is uncertain or the link changed; inspect it before retrying.",
        plan=fresh_plan,
        controller_acknowledged=controller_acknowledged,
        response_status=response_status,
        error_type=error_type,
        observed=observed,
    )
