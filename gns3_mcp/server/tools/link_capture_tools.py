"""Confirmed start/stop lifecycle for one exact GNS3 link capture."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import re
import secrets
from typing import Any, Literal
from uuid import UUID

from mutation_policy import MutationPolicyError, ensure_mutations_allowed
from operation_receipts import (
    mark_link_capture_acknowledged,
    mark_link_capture_readback,
    mark_link_capture_readback_started,
)
from tools.link_update_tools import (
    _LINK_UPDATE_TIMEOUT_SECONDS,
    _detail_projection,
    _read_link_update_snapshot,
    _safe_detail,
)

_LINK_CAPTURE_KEY = secrets.token_bytes(32)
_LINK_CAPTURE_RESPONSE_MAX_BYTES = 512 * 1024
_LINK_CAPTURE_DISPATCH_TIMEOUT_SECONDS = 62.0
_LINK_CAPTURE_OUTPUT_MAX_BYTES = 64 * 1024
_CAPTURE_FILENAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,79}\.pcap$")
_HASH_TEXT = re.compile(r"^[a-fA-F0-9]{64}$")


def _canonical_uuid(value: Any, field: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field} must be a canonical UUID")
    try:
        canonical = str(UUID(value))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError(f"{field} must be a canonical UUID") from exc
    if canonical != value:
        raise ValueError(f"{field} must be a canonical UUID")
    return canonical


def _fingerprint(plan: dict[str, Any]) -> str:
    canonical = json.dumps(
        plan,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return hmac.new(_LINK_CAPTURE_KEY, canonical.encode("utf-8"), hashlib.sha256).hexdigest()


def _capture_summary(detail: Any) -> dict[str, Any]:
    return {
        "link_id": detail.link_id,
        "link_type": detail.link_type,
        "endpoints": [
            {
                "node_id": endpoint.node_id,
                "adapter_number": endpoint.adapter_number,
                "port_number": endpoint.port_number,
            }
            for endpoint in detail.nodes or []
        ],
        "capturing": detail.capturing,
        "capture_file_name": detail.capture_file_name,
        "capture_compute_id": detail.capture_compute_id,
    }


def _capture_desired_state_observed(
    action: Literal["start", "stop"],
    observed: dict[str, Any],
    capture_file_name: str | None,
) -> bool:
    detail = observed["link"]
    if action == "start":
        return bool(
            detail.capturing is True
            and detail.capture_file_name == capture_file_name
            and isinstance(detail.capture_compute_id, str)
            and detail.capture_compute_id
        )
    return detail.capturing is False


def _json_result(payload: dict[str, Any]) -> str:
    encoded = json.dumps(
        payload,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    if len(encoded.encode("utf-8")) > _LINK_CAPTURE_OUTPUT_MAX_BYTES:
        return json.dumps(
            {"status": "invalid_response", "failure_category": "link_capture_output_over_limit"},
            separators=(",", ":"),
        )
    return encoded


def _make_plan(
    snapshot: dict[str, Any], action: Literal["start", "stop"], capture_file_name: str | None
) -> tuple[dict[str, Any], list[str]]:
    project = snapshot["project"]
    detail = snapshot["link"]
    blockers: list[str] = []
    if project["status"].casefold() not in {"open", "opened"}:
        blockers.append("The target project is not open.")
    if project["locked"] is not False:
        blockers.append("The target project is not observed as unlocked.")
    if snapshot["etag"] is None:
        blockers.append("A strong link ETag is required for the final pre-dispatch recheck.")
    if type(detail.capturing) is not bool:
        blockers.append("The link capture state is unknown.")
    elif action == "start" and detail.capturing:
        blockers.append("A capture is already active on the target link.")
    elif action == "stop" and not detail.capturing:
        blockers.append("No active capture is observed on the target link.")
    safe_capture_file_name = (
        capture_file_name
        if isinstance(capture_file_name, str)
        and len(capture_file_name) <= 85
        and _CAPTURE_FILENAME.fullmatch(capture_file_name) is not None
        else None
    )
    if action == "start" and safe_capture_file_name is None:
        blockers.append("A new safe ASCII .pcap basename is required for capture start.")

    plan = {
        "server": snapshot["server"],
        "project": project,
        "link": _detail_projection(detail),
        "etag": snapshot["etag"],
        "operation": action,
        "capture_file_name": safe_capture_file_name if action == "start" else None,
        "capture_options": {"data_link_type": "DLT_EN10MB", "wireshark": False}
        if action == "start"
        else None,
        "side_effects": [
            "Capture starts or stops on the exact GNS3 link; start may leave a remote PCAP if a later step fails.",
            "GNS3 does not accept If-Match on capture routes, so another client can race after the final recheck.",
            "GNS3 does not expose a remote capture-file collision check; choose a basename not used before.",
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
            "action": plan["operation"],
            "target": {
                "project_id": plan["project"]["project_id"],
                "link_id": plan["link"]["link_id"],
            },
            "project": plan["project"],
            "link_before": _capture_summary(detail),
            "capture_file_name_requested": plan["capture_file_name"],
            "capture_options": plan["capture_options"],
            "remote_filename_uniqueness_verified": False,
            "side_effects": plan["side_effects"],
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


def _capture_state(snapshot: dict[str, Any]) -> tuple[Any, ...]:
    detail = snapshot["link"]
    return (
        snapshot["server"],
        snapshot["project"],
        tuple(_capture_summary(detail)["endpoints"]),
        detail.capturing,
        detail.capture_file_name,
        detail.capture_compute_id,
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
    after = observed["link"] if observed is not None else None
    return _json_result(
        {
            "status": status,
            "message": message,
            "action": plan["operation"],
            "target": {
                "project_id": plan["project"]["project_id"],
                "link_id": plan["link"]["link_id"],
            },
            "link_before": _capture_summary(before),
            "link_observed": _capture_summary(after) if after is not None else None,
            "capture_file_name_requested": plan["capture_file_name"],
            "remote_filename_uniqueness_verified": False,
            "controller_acknowledged": controller_acknowledged,
            "http_status": response_status,
            "error_type": error_type,
            "readback_error_type": readback_error_type,
            "next_action": (
                "Request a fresh preview before trying again."
                if status == "failed"
                else "Inspect this exact link with link(action='detail') before retrying; no retry was sent."
                if status == "uncertain"
                else None
            ),
        }
    )


async def link_capture_plan_impl(
    gns3: Any,
    action: Literal["start", "stop"],
    project_id: str,
    link_id: str,
    *,
    capture_file_name: str | None = None,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview, confirm once, and reconcile one exact link capture action."""
    project_uuid = _canonical_uuid(project_id, "project_id")
    link_uuid = _canonical_uuid(link_id, "link_id")
    if action not in {"start", "stop"}:
        raise ValueError("action must be start or stop")
    if type(confirm) is not bool:
        raise ValueError("confirm must be a boolean")
    if action == "stop" and capture_file_name is not None:
        raise ValueError("capture_file_name is accepted only for start")

    try:
        snapshot = await _read_snapshot(gns3, project_uuid, link_uuid)
        if (
            snapshot["link"].project_id is not None
            and snapshot["link"].project_id != project_uuid
        ):
            raise ValueError("link project identity mismatch")
        plan, blockers = _make_plan(snapshot, action, capture_file_name)
        fingerprint = _fingerprint(plan)
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        status_code = getattr(getattr(exc, "response", None), "status_code", None)
        return _json_result(
            {
                "status": "blocked",
                "failure_category": "link_capture_preflight_failed",
                "http_status": status_code,
                "error_type": type(exc).__name__,
            }
        )

    if blockers:
        return _plan_result(
            plan,
            fingerprint,
            status="blocked",
            message="No capture request was sent because project, link, or filename preconditions failed.",
            blockers=blockers,
        )
    if not confirm:
        return _plan_result(
            plan,
            fingerprint,
            status="ready_for_confirmation",
            message="Review the exact link and capture effects, then confirm this fingerprint.",
        )
    if (
        not isinstance(expected_plan_sha256, str)
        or len(expected_plan_sha256) != 64
        or _HASH_TEXT.fullmatch(expected_plan_sha256) is None
    ):
        return _plan_result(
            plan,
            fingerprint,
            status="confirmation_required",
            message="No capture request was sent; provide the exact 64-character preview fingerprint.",
        )
    if not hmac.compare_digest(expected_plan_sha256.casefold(), fingerprint):
        return _plan_result(
            plan,
            fingerprint,
            status="plan_changed",
            message="Project, link, capture state, or ETag changed; no capture request was sent.",
        )

    try:
        fresh_snapshot = await _read_snapshot(gns3, project_uuid, link_uuid)
        if (
            fresh_snapshot["link"].project_id is not None
            and fresh_snapshot["link"].project_id != project_uuid
        ):
            raise ValueError("link project identity mismatch during recheck")
        fresh_plan, fresh_blockers = _make_plan(fresh_snapshot, action, capture_file_name)
        fresh_fingerprint = _fingerprint(fresh_plan)
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        return _plan_result(
            plan,
            fingerprint,
            status="blocked",
            message="No capture request was sent because the bounded final recheck failed.",
            blockers=[type(exc).__name__],
        )
    if fresh_blockers:
        return _plan_result(
            fresh_plan,
            fresh_fingerprint,
            status="blocked",
            message="No capture request was sent because project or link preconditions changed.",
            blockers=fresh_blockers,
        )
    if not hmac.compare_digest(fresh_fingerprint, expected_plan_sha256.casefold()):
        return _plan_result(
            fresh_plan,
            fresh_fingerprint,
            status="plan_changed",
            message="Project, link, capture state, or ETag changed during the final recheck.",
        )

    try:
        ensure_mutations_allowed(f"link capture {action}")
    except MutationPolicyError:
        return _plan_result(
            fresh_plan,
            fresh_fingerprint,
            status="blocked",
            message="The mutation policy blocked the capture request before dispatch.",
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
    response_valid = action == "stop"
    response_status: int | None = None
    error_type: str | None = None
    request_cancelled: asyncio.CancelledError | None = None
    try:
        if action == "start":
            response = await asyncio.wait_for(
                gns3.start_link_capture(
                    project_uuid,
                    link_uuid,
                    capture_file_name or "",
                    max_response_bytes=_LINK_CAPTURE_RESPONSE_MAX_BYTES,
                ),
                timeout=_LINK_CAPTURE_DISPATCH_TIMEOUT_SECONDS,
            )
            response_status = 201
            controller_acknowledged = True
            try:
                response_detail, _markers = _safe_detail(response, project_uuid, link_uuid)
                response_valid = (
                    response_detail.project_id in (None, project_uuid)
                    and response_detail.capturing is True
                    and response_detail.capture_file_name == capture_file_name
                    and _capture_summary(response_detail)["endpoints"]
                    == _capture_summary(fresh_snapshot["link"])["endpoints"]
                )
            except Exception:
                response_valid = False
                error_type = "InvalidLinkCaptureStartResponse"
        else:
            await asyncio.wait_for(
                gns3.stop_link_capture(project_uuid, link_uuid),
                timeout=_LINK_CAPTURE_DISPATCH_TIMEOUT_SECONDS,
            )
            response_status = 204
            controller_acknowledged = True
            response_valid = True
        if controller_acknowledged and response_valid:
            mark_link_capture_acknowledged()
    except MutationPolicyError:
        return _plan_result(
            fresh_plan,
            fresh_fingerprint,
            status="blocked",
            message="The mutation policy blocked the capture request before dispatch.",
            blockers=["mutation_policy_read_only"],
        )
    except asyncio.CancelledError as exc:
        request_cancelled = exc
        error_type = type(exc).__name__
    except Exception as exc:
        error_type = type(exc).__name__
        response_status = getattr(getattr(exc, "response", None), "status_code", None)

    mark_link_capture_readback_started()
    readback_task = asyncio.create_task(_read_snapshot(gns3, project_uuid, link_uuid))
    try:
        observed = await asyncio.wait_for(
            asyncio.shield(readback_task), timeout=_LINK_UPDATE_TIMEOUT_SECONDS + 1
        )
    except asyncio.CancelledError as exc:
        try:
            observed_after_cancel = await asyncio.wait_for(
                asyncio.shield(readback_task), timeout=_LINK_UPDATE_TIMEOUT_SECONDS + 1
            )
        except asyncio.CancelledError:
            mark_link_capture_readback(None)
            raise
        except Exception:
            mark_link_capture_readback(None)
        else:
            mark_link_capture_readback(
                _capture_desired_state_observed(
                    action, observed_after_cancel, capture_file_name
                )
            )
        raise request_cancelled or exc
    except Exception as exc:
        mark_link_capture_readback(None)
        if request_cancelled is not None:
            raise request_cancelled
        return _outcome(
            status="uncertain",
            message="The capture request may have been applied, but bounded read-back failed.",
            plan=fresh_plan,
            controller_acknowledged=controller_acknowledged,
            response_status=response_status,
            error_type=error_type,
            observed=None,
            readback_error_type=type(exc).__name__,
        )
    expected_state = _capture_desired_state_observed(
        action, observed, capture_file_name
    )
    mark_link_capture_readback(expected_state)
    if request_cancelled is not None:
        raise request_cancelled

    observed_detail = observed["link"]
    if controller_acknowledged and response_valid and expected_state:
        return _outcome(
            status="acknowledged",
            message=(
                "GNS3 acknowledged the capture start and read-back confirms the exact link, filename, and compute."
                if action == "start"
                else "GNS3 acknowledged capture stop and bounded read-back confirms capturing is false."
            ),
            plan=fresh_plan,
            controller_acknowledged=True,
            response_status=response_status,
            error_type=error_type,
            observed=observed,
        )

    if (
        not controller_acknowledged
        and response_status is not None
        and 400 <= response_status < 500
        and _capture_state(fresh_snapshot) == _capture_state(observed)
    ):
        return _outcome(
            status="failed",
            message=(
                "GNS3 rejected the capture request and read-back shows the link capture state unchanged; no retry was sent."
            ),
            plan=fresh_plan,
            controller_acknowledged=False,
            response_status=response_status,
            error_type=error_type,
            observed=observed,
        )

    return _outcome(
        status="uncertain",
        message="The capture outcome is uncertain or the observed link state differs; inspect before retrying.",
        plan=fresh_plan,
        controller_acknowledged=controller_acknowledged,
        response_status=response_status,
        error_type=error_type,
        observed=observed,
    )


def _make_viewer_restart_plan(snapshot: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    project = snapshot["project"]
    detail = snapshot["link"]
    blockers: list[str] = []
    if project["status"].casefold() not in {"open", "opened"}:
        blockers.append("The target project is not open.")
    if project["locked"] is not False:
        blockers.append("The target project is not observed as unlocked.")
    if snapshot["etag"] is None:
        blockers.append("A strong link ETag is required for the final pre-dispatch recheck.")
    if detail.capturing is not True:
        blockers.append("An active capture is not observed on the target link.")

    plan = {
        "server": snapshot["server"],
        "project": project,
        "link": _detail_projection(detail),
        "etag": snapshot["etag"],
        "operation": "restart_viewer",
        "side_effects": [
            "GNS3 will request a Web Wireshark session restart for the exact link without stopping its capture.",
            "The controller emits a WebSocket URL notification; MCP redacts that URL before buffering it.",
            "A successful controller response does not prove that a browser window opened or the WebSocket connected.",
            "The route has no If-Match condition, so another client can race after the final recheck.",
        ],
    }
    return plan, blockers


def _viewer_restart_plan_result(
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
            "action": "restart_viewer",
            "target": {
                "project_id": plan["project"]["project_id"],
                "link_id": plan["link"]["link_id"],
            },
            "project": plan["project"],
            "link_before": _capture_summary(detail),
            "controller_acknowledged": False,
            "viewer_state_verified": False,
            "browser_controlled": False,
            "ws_url_redacted": True,
            "side_effects": plan["side_effects"],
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


def _viewer_restart_outcome(
    *,
    plan: dict[str, Any],
    status: str,
    message: str,
    controller_acknowledged: bool,
    http_status: int | None,
    error_type: str | None,
) -> str:
    detail, _markers = _safe_detail(
        plan["link"], plan["project"]["project_id"], plan["link"]["link_id"]
    )
    return _json_result(
        {
            "status": status,
            "message": message,
            "action": "restart_viewer",
            "target": {
                "project_id": plan["project"]["project_id"],
                "link_id": plan["link"]["link_id"],
            },
            "link_before": _capture_summary(detail),
            "controller_acknowledged": controller_acknowledged,
            "http_status": http_status,
            "error_type": error_type,
            "viewer_state_verified": False,
            "browser_controlled": False,
            "ws_url_redacted": True,
            "next_action": (
                "Inspect this link and the viewer manually before retrying; no automatic retry was sent."
                if status == "uncertain"
                else None
            ),
        }
    )


async def link_capture_viewer_restart_impl(
    gns3: Any,
    project_id: str,
    link_id: str,
    *,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview and dispatch one confirmed Web Wireshark restart without exposing its URL."""
    project_uuid = _canonical_uuid(project_id, "project_id")
    link_uuid = _canonical_uuid(link_id, "link_id")
    if type(confirm) is not bool:
        raise ValueError("confirm must be a boolean")

    try:
        snapshot = await _read_snapshot(gns3, project_uuid, link_uuid)
        if snapshot["link"].project_id is not None and snapshot["link"].project_id != project_uuid:
            raise ValueError("link project identity mismatch")
        plan, blockers = _make_viewer_restart_plan(snapshot)
        fingerprint = _fingerprint(plan)
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        return _json_result(
            {
                "status": "blocked",
                "failure_category": "web_wireshark_restart_preflight_failed",
                "http_status": getattr(getattr(exc, "response", None), "status_code", None),
                "error_type": type(exc).__name__,
                "ws_url_redacted": True,
            }
        )

    if blockers:
        return _viewer_restart_plan_result(
            plan,
            fingerprint,
            status="blocked",
            message="No restart request was sent because the project, link, or capture preconditions failed.",
            blockers=blockers,
        )
    if not confirm:
        return _viewer_restart_plan_result(
            plan,
            fingerprint,
            status="ready_for_confirmation",
            message="Review the exact project and link, then confirm this fingerprint to restart Web Wireshark.",
        )
    if (
        not isinstance(expected_plan_sha256, str)
        or len(expected_plan_sha256) != 64
        or _HASH_TEXT.fullmatch(expected_plan_sha256) is None
    ):
        return _viewer_restart_plan_result(
            plan,
            fingerprint,
            status="confirmation_required",
            message="No restart request was sent; provide the exact 64-character preview fingerprint.",
        )
    if not hmac.compare_digest(expected_plan_sha256.casefold(), fingerprint):
        return _viewer_restart_plan_result(
            plan,
            fingerprint,
            status="plan_changed",
            message="Project, link, capture state, or ETag changed; no restart request was sent.",
        )

    try:
        fresh_snapshot = await _read_snapshot(gns3, project_uuid, link_uuid)
        if (
            fresh_snapshot["link"].project_id is not None
            and fresh_snapshot["link"].project_id != project_uuid
        ):
            raise ValueError("link project identity mismatch during recheck")
        fresh_plan, fresh_blockers = _make_viewer_restart_plan(fresh_snapshot)
        fresh_fingerprint = _fingerprint(fresh_plan)
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        return _viewer_restart_plan_result(
            plan,
            fingerprint,
            status="blocked",
            message="No restart request was sent because the bounded final recheck failed.",
            blockers=[type(exc).__name__],
        )
    if fresh_blockers:
        return _viewer_restart_plan_result(
            fresh_plan,
            fresh_fingerprint,
            status="blocked",
            message="No restart request was sent because project or capture preconditions changed.",
            blockers=fresh_blockers,
        )
    if not hmac.compare_digest(fresh_fingerprint, expected_plan_sha256.casefold()):
        return _viewer_restart_plan_result(
            fresh_plan,
            fresh_fingerprint,
            status="plan_changed",
            message="Project, link, capture state, or ETag changed during the final recheck.",
        )

    try:
        ensure_mutations_allowed("link capture Web Wireshark restart")
    except MutationPolicyError:
        return _viewer_restart_plan_result(
            fresh_plan,
            fresh_fingerprint,
            status="blocked",
            message="The mutation policy blocked the restart request before dispatch.",
            blockers=["mutation_policy_read_only"],
        )
    except ValueError:
        return _viewer_restart_plan_result(
            fresh_plan,
            fresh_fingerprint,
            status="blocked",
            message="The mutation policy configuration is invalid.",
            blockers=["invalid_mutation_policy"],
        )

    request_task = asyncio.create_task(
        gns3.restart_link_capture_viewer(
            project_uuid,
            link_uuid,
            max_response_bytes=64 * 1024,
        )
    )
    try:
        response = await asyncio.wait_for(
            asyncio.shield(request_task), timeout=_LINK_CAPTURE_DISPATCH_TIMEOUT_SECONDS
        )
    except asyncio.CancelledError as cancelled:
        try:
            await asyncio.wait_for(
                asyncio.shield(request_task), timeout=_LINK_CAPTURE_DISPATCH_TIMEOUT_SECONDS
            )
        except asyncio.CancelledError:
            raise
        except Exception:
            pass
        raise cancelled
    except MutationPolicyError:
        return _viewer_restart_plan_result(
            fresh_plan,
            fresh_fingerprint,
            status="blocked",
            message="The mutation policy blocked the restart request before dispatch.",
            blockers=["mutation_policy_read_only"],
        )
    except Exception as exc:
        if not request_task.done():
            request_task.cancel()
            await asyncio.gather(request_task, return_exceptions=True)
        return _viewer_restart_outcome(
            plan=fresh_plan,
            status="uncertain",
            message="The restart request may have been applied; inspect the link and viewer before any retry.",
            controller_acknowledged=False,
            http_status=getattr(getattr(exc, "response", None), "status_code", None),
            error_type=type(exc).__name__,
        )

    if response != {"status": "restarted"}:
        return _viewer_restart_outcome(
            plan=fresh_plan,
            status="uncertain",
            message="GNS3 did not return the exact restart acknowledgement; inspect the viewer before any retry.",
            controller_acknowledged=False,
            http_status=None,
            error_type="UnexpectedRestartResponse",
        )

    mark_link_capture_acknowledged()
    return _viewer_restart_outcome(
        plan=fresh_plan,
        status="acknowledged",
        message=(
            "GNS3 acknowledged the Web Wireshark restart. The MCP cannot verify that a browser window opened or connected."
        ),
        controller_acknowledged=True,
        http_status=200,
        error_type=None,
    )
