"""Bounded, allowlisted export of a partial live GNS3 link capture stream."""

from __future__ import annotations

import asyncio
import hmac
import json
import os
from pathlib import Path
from typing import Any
from uuid import UUID

import httpx
from mutation_policy import MutationPolicyError, ensure_mutations_allowed
from operation_receipts import active_operation_receipt
from tools.link_capture_export_tools import (
    _PcapExportLimits,
    _capture_identity,
    _cleanup_staging,
    _create_staging_file,
    _critical_io,
    _fingerprint,
    _json,
    _load_limits,
    _output_target,
    _publish_staging_file,
    _read_snapshot,
)
from tools.link_capture_tools import _HASH_TEXT, _capture_summary, _safe_detail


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


def _capture_state_key(snapshot: dict[str, Any]) -> tuple[Any, ...]:
    detail = snapshot["link"]
    return (
        snapshot["project"]["project_id"],
        detail.link_id,
        tuple(_capture_summary(detail)["endpoints"]),
        detail.capturing,
        detail.capture_file_name,
        detail.capture_compute_id,
    )


def _plan(
    snapshot: dict[str, Any], target: Path, limits: _PcapExportLimits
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
    if detail.capturing is not True:
        blockers.append("An active capture is not observed on the target link.")
    if not isinstance(detail.capture_compute_id, str) or not detail.capture_compute_id:
        blockers.append("The active capture compute is unknown.")

    plan = {
        **_capture_identity(snapshot),
        "operation": "stream_live_partial",
        "destination_identity": str(target),
        "max_bytes": limits.max_bytes,
        "timeout_seconds": limits.timeout_seconds,
        "effects": [
            "The live PCAP response is streamed to a new local allowlisted file and capped by MCP.",
            "The stream is closed at the configured byte cap or deadline; MCP does not stop packet capture.",
            "The saved artifact is always partial and its completeness is never verified.",
            "A concurrent client may stop the capture or change the link after the final recheck.",
        ],
        "caveats": [
            "GNS3 v3.1.0a7 imposes no byte limit or deadline on the controller-to-compute stream.",
            "The stream route does not expose Content-Length or a completion/read-back token.",
        ],
    }
    return plan, blockers


def _result(
    plan: dict[str, Any],
    *,
    status: str,
    message: str,
    fingerprint: str | None = None,
    blockers: list[str] | None = None,
    extra: dict[str, Any] | None = None,
) -> str:
    project_id = plan["project"]["project_id"]
    link_id = plan["link"]["link_id"]
    detail, _markers = _safe_detail(plan["link"], project_id, link_id)
    payload: dict[str, Any] = {
        "status": status,
        "message": message,
        "action": "stream",
        "target": {"project_id": project_id, "link_id": link_id},
        "project": plan["project"],
        "link_before": _capture_summary(detail),
        "output_file_name": Path(plan["destination_identity"]).name,
        "local_path_returned": False,
        "max_bytes": plan["max_bytes"],
        "timeout_seconds": plan["timeout_seconds"],
        "partial": True,
        "completeness_verified": False,
        "capture_stop_requested_by_mcp": False,
        "side_effects": plan["effects"],
        "caveats": plan["caveats"],
        "blockers": blockers or [],
        "plan_sha256": fingerprint,
        "confirmation_required": status in {"ready_for_confirmation", "confirmation_required"},
        "next_action": (
            "Repeat with confirm=true and this exact expected_plan_sha256."
            if status in {"ready_for_confirmation", "confirmation_required"}
            else "Request a fresh preview before trying again."
            if status == "plan_changed"
            else None
        ),
    }
    if extra:
        payload.update(extra)
    return _json(payload)


async def link_capture_stream_impl(
    gns3: Any,
    *,
    project_id: str,
    link_id: str,
    output_path: str,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview or save a bounded live PCAP stream as an explicitly partial artifact."""
    if type(confirm) is not bool:
        raise ValueError("confirm must be a boolean")

    try:
        project_id = _canonical_uuid(project_id, "project_id")
        link_id = _canonical_uuid(link_id, "link_id")
        limits = _load_limits()
        target = _output_target(output_path, limits)
        snapshot = await _read_snapshot(gns3, project_id, link_id)
        if snapshot["link"].project_id not in (None, project_id):
            raise ValueError("link project identity mismatch")
        plan, blockers = _plan(snapshot, target, limits)
        fingerprint = _fingerprint(plan)
    except asyncio.CancelledError:
        raise
    except PermissionError:
        return _json(
            {
                "status": "blocked",
                "failure_category": "pcap_stream_allowlist_blocked",
                "message": "Live PCAP stream export is disabled or the destination is outside its configured directory allowlist.",
                "next_action": "Configure GNS3_PCAP_EXPORT_ALLOWED_DIRS and choose a new .pcap filename inside it.",
            }
        )
    except FileExistsError:
        return _json(
            {
                "status": "destination_exists",
                "message": "The selected PCAP destination already exists; existing files are never overwritten.",
            }
        )
    except (OSError, ValueError) as exc:
        return _json(
            {
                "status": "blocked",
                "failure_category": "pcap_stream_preflight_failed",
                "error_type": type(exc).__name__,
                "message": "The output path, export configuration, or required project/link state could not be validated.",
            }
        )
    except Exception as exc:
        return _json(
            {
                "status": "blocked",
                "failure_category": "pcap_stream_state_unavailable",
                "error_type": type(exc).__name__,
                "message": "Required bounded project/link state could not be read.",
            }
        )

    if blockers:
        return _result(
            plan,
            status="blocked",
            message="No live stream was opened because project or capture preconditions failed.",
            fingerprint=fingerprint,
            blockers=blockers,
        )
    if not confirm:
        return _result(
            plan,
            status="ready_for_confirmation",
            message="Review the active link and local filename, then confirm this bounded partial PCAP stream.",
            fingerprint=fingerprint,
        )
    if (
        not isinstance(expected_plan_sha256, str)
        or len(expected_plan_sha256) != 64
        or _HASH_TEXT.fullmatch(expected_plan_sha256) is None
    ):
        return _result(
            plan,
            status="confirmation_required",
            message="No live stream was opened; provide the exact 64-character preview fingerprint.",
            fingerprint=fingerprint,
        )
    if not hmac.compare_digest(expected_plan_sha256.casefold(), fingerprint):
        return _result(
            plan,
            status="plan_changed",
            message="Project, link, capture state, limits, or destination changed; no stream was opened.",
            fingerprint=fingerprint,
        )

    try:
        rechecked_limits = _load_limits()
        rechecked_target = _output_target(output_path, rechecked_limits)
        rechecked_snapshot = await _read_snapshot(gns3, project_id, link_id)
        if rechecked_snapshot["link"].project_id not in (None, project_id):
            raise ValueError("link project identity mismatch during recheck")
        rechecked_plan, rechecked_blockers = _plan(
            rechecked_snapshot, rechecked_target, rechecked_limits
        )
        rechecked_fingerprint = _fingerprint(rechecked_plan)
    except asyncio.CancelledError:
        raise
    except FileExistsError:
        return _json(
            {
                "status": "destination_exists",
                "message": "The destination appeared after preview; no file was overwritten.",
            }
        )
    except Exception as exc:
        return _result(
            plan,
            status="blocked",
            message="No live stream was opened because the bounded final recheck failed.",
            fingerprint=fingerprint,
            blockers=[type(exc).__name__],
        )
    if rechecked_blockers:
        return _result(
            rechecked_plan,
            status="blocked",
            message="No live stream was opened because project or active-capture preconditions changed.",
            fingerprint=rechecked_fingerprint,
            blockers=rechecked_blockers,
        )
    if not hmac.compare_digest(rechecked_fingerprint, expected_plan_sha256.casefold()):
        return _result(
            rechecked_plan,
            status="plan_changed",
            message="Project, link, capture state, limits, or destination changed during recheck.",
            fingerprint=rechecked_fingerprint,
        )

    try:
        ensure_mutations_allowed("local live GNS3 link capture stream export")
    except MutationPolicyError:
        return _result(
            rechecked_plan,
            status="blocked",
            message="The mutation policy blocked local partial PCAP creation before staging.",
            fingerprint=rechecked_fingerprint,
            blockers=["mutation_policy_read_only"],
        )
    except ValueError:
        return _result(
            rechecked_plan,
            status="blocked",
            message="Mutation policy configuration is invalid.",
            fingerprint=rechecked_fingerprint,
            blockers=["invalid_mutation_policy"],
        )

    fd = -1
    staging_path: Path | None = None
    published = False
    receipt = active_operation_receipt()
    try:
        fd, staging_path = _create_staging_file(target, suffix=".pcap.stream.part")
        if receipt is not None and receipt.scope == "link_capture_export":
            receipt.mark_link_capture_export_staging(staging_path.name)
            receipt.set_link_capture_export_phase("transfer")
        with os.fdopen(fd, "wb") as destination:
            fd = -1
            byte_count, digest, termination_reason, source_error_type = (
                await gns3.stream_link_capture(
                    project_id,
                    link_id,
                    destination,
                    max_bytes=limits.max_bytes,
                    timeout=limits.timeout_seconds,
                )
            )
            await _critical_io(destination.flush)
            await _critical_io(os.fsync, destination.fileno())

        staged_size = staging_path.stat().st_size
        if staged_size != byte_count or byte_count <= 0 or not isinstance(digest, str):
            raise ValueError("staged live PCAP size or digest is invalid")
        if termination_reason not in {"byte_limit", "deadline", "upstream_eof", "upstream_error"}:
            raise ValueError("live PCAP stream returned an invalid termination reason")

        capture_active_after: bool | None = None
        capture_state_changed: bool | None = None
        capture_state_after_read = "unavailable"
        capture_compute_after: str | None = None
        after_state_error_type: str | None = None
        try:
            if receipt is not None and receipt.scope == "link_capture_export":
                receipt.set_link_capture_export_phase("post_transfer_readback")
            after_snapshot = await _read_snapshot(gns3, project_id, link_id)
            if after_snapshot["link"].project_id not in (None, project_id):
                raise ValueError("link project identity mismatch after live stream")
            after_detail = after_snapshot["link"]
            capture_active_after = after_detail.capturing
            capture_compute_after = after_detail.capture_compute_id
            capture_state_changed = _capture_state_key(snapshot) != _capture_state_key(after_snapshot)
            capture_state_after_read = "observed"
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            after_state_error_type = type(exc).__name__

        final_limits = _load_limits()
        final_target = _output_target(output_path, final_limits)
        if final_target != target or final_limits != limits:
            raise ValueError("destination or PCAP export limits changed during live stream")

        if receipt is not None and receipt.scope == "link_capture_export":
            receipt.set_link_capture_export_phase("publish")
        staged_file_removed = _publish_staging_file(staging_path, target)
        published = True
        staging_file_name = staging_path.name if not staged_file_removed else None
        staging_path = None
        truncated = termination_reason in {"byte_limit", "deadline", "upstream_error"} or (
            termination_reason == "upstream_eof" and capture_active_after is not False
        )
        warning = (
            truncated
            or capture_state_changed is True
            or capture_state_after_read != "observed"
            or not staged_file_removed
        )
        return _result(
            rechecked_plan,
            status="partial_with_warning" if warning else "partial",
            message="A bounded live PCAP artifact was saved and is marked partial; MCP did not stop the capture or verify stream completeness.",
            fingerprint=rechecked_fingerprint,
            extra={
                "local_file_published": True,
                "bytes": byte_count,
                "sha256": digest,
                "truncated": truncated,
                "termination_reason": termination_reason,
                "source_error_type": source_error_type,
                "capture_active_after": capture_active_after,
                "capture_compute_id_after": capture_compute_after,
                "capture_state_changed_during_stream": capture_state_changed,
                "capture_state_after_read": capture_state_after_read,
                "after_state_error_type": after_state_error_type,
                "staging_file_removed": staged_file_removed,
                "staging_file_name": staging_file_name,
                "manual_cleanup_required": not staged_file_removed,
            },
        )
    except asyncio.CancelledError:
        raise
    except (asyncio.TimeoutError, httpx.TimeoutException):
        cleanup_ok = _cleanup_staging(staging_path)
        staging_file_name = staging_path.name if not cleanup_ok and staging_path else None
        staging_path = None
        return _result(
            rechecked_plan,
            status="timed_out",
            message="The bounded live PCAP stream ended before any bytes could be saved; no partial file was published.",
            fingerprint=rechecked_fingerprint,
            extra={
                "local_file_published": published,
                "partial": False,
                "termination_reason": "deadline_before_data",
                "staging_file_removed": cleanup_ok,
                "staging_file_name": staging_file_name,
                "manual_cleanup_required": not cleanup_ok,
            },
        )
    except FileExistsError:
        cleanup_ok = _cleanup_staging(staging_path)
        staging_file_name = staging_path.name if not cleanup_ok and staging_path else None
        staging_path = None
        return _result(
            rechecked_plan,
            status="destination_exists",
            message="The destination appeared during the stream; no existing file was overwritten.",
            fingerprint=rechecked_fingerprint,
            extra={
                "local_file_published": False,
                "partial": False,
                "staging_file_removed": cleanup_ok,
                "staging_file_name": staging_file_name,
                "manual_cleanup_required": not cleanup_ok,
            },
        )
    except Exception as exc:
        cleanup_ok = _cleanup_staging(staging_path)
        staging_file_name = staging_path.name if not cleanup_ok and staging_path else None
        staging_path = None
        return _result(
            rechecked_plan,
            status="partial_with_warning" if published else "failed_or_uncertain",
            message=(
                "A partial file was published, but a local follow-up step needs attention."
                if published
                else "The live stream or local staging operation failed; no partial file was published."
            ),
            fingerprint=rechecked_fingerprint,
            extra={
                "error_type": type(exc).__name__,
                "local_file_published": published,
                "partial": published,
                "completeness_verified": False,
                "capture_stop_requested_by_mcp": False,
                "staging_file_removed": cleanup_ok,
                "staging_file_name": staging_file_name,
                "manual_cleanup_required": not cleanup_ok,
            },
        )
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if staging_path is not None:
            cleanup_ok = _cleanup_staging(staging_path)
            if receipt is not None and receipt.scope == "link_capture_export":
                receipt.mark_link_capture_export_cleanup(cleanup_ok)
