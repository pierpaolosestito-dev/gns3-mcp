"""Confirmed, bounded controller image catalog reconciliation jobs."""

import asyncio
import hashlib
import hmac
import json
import re
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit
from uuid import UUID

from models import ErrorCode, ImageSyncJobInfo
from mutation_policy import MutationPolicyError, ensure_mutations_allowed
from operation_receipts import active_operation_receipt

if TYPE_CHECKING:
    from interfaces import IGns3Client


_DISPATCH_TIMEOUT_SECONDS = 35.0
_DISPATCH_DRAIN_TIMEOUT_SECONDS = _DISPATCH_TIMEOUT_SECONDS + 3
_READ_TIMEOUT_SECONDS = 20.0
_STATUS_RESPONSE_BYTES = 768 * 1024
_MAX_PAGE_SIZE = 100
_MAX_RETAINED_ERRORS = 1000
_HASH_RE = re.compile(r"^[a-fA-F0-9]{64}$")
_SAFE_BASENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,254}$")
_COUNT_FIELDS = (
    "scanned",
    "added",
    "updated",
    "unchanged",
    "missing",
    "unavailable",
    "invalid",
    "deferred",
    "out_of_scope",
    "errors",
    "bytes_hashed",
)


def _json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, indent=2, ensure_ascii=False)


def _error(
    status: str,
    message: str,
    *,
    code: ErrorCode = ErrorCode.GNS3_API_ERROR,
    dispatch_state: str = "not_sent",
) -> str:
    return _json(
        {
            "status": status,
            "message": message,
            "error_code": code.value,
            "dispatch_state": dispatch_state,
            "automatic_retry": False,
        }
    )


def _controller_identity(gns3: "IGns3Client") -> tuple[str, str]:
    raw_url = getattr(gns3, "base_url", None)
    if not isinstance(raw_url, str):
        raise ValueError("The configured controller origin is unavailable")
    parsed = urlsplit(raw_url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("The configured controller origin is invalid")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("The configured controller origin is invalid") from exc
    host = parsed.hostname.casefold()
    display_host = f"[{host}]" if ":" in host else host
    origin = f"{parsed.scheme.casefold()}://{display_host}"
    if port is not None:
        origin += f":{port}"
    identity = json.dumps(
        {
            "scheme": parsed.scheme.casefold(),
            "host": host,
            "port": port,
            "path": parsed.path.rstrip("/"),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return origin, hashlib.sha256(identity.encode("utf-8")).hexdigest()


def _canonical_job_id(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError("job_id must be a canonical UUID")
    try:
        normalized = str(UUID(value))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("job_id must be a canonical UUID") from exc
    if normalized != value:
        raise ValueError("job_id must be a canonical UUID")
    return normalized


def _parse_job(raw: Any, expected_job_id: str | None = None) -> ImageSyncJobInfo:
    job = ImageSyncJobInfo.model_validate(raw, strict=True)
    normalized_job_id = _canonical_job_id(job.job_id)
    if expected_job_id is not None and normalized_job_id != expected_job_id:
        raise ValueError("GNS3 returned a different image sync job")
    return job


def _record_live_sync_job_id(job: ImageSyncJobInfo, expected_force_checksum: bool) -> None:
    if job.dry_run or job.force_checksum is not expected_force_checksum:
        return
    receipt = active_operation_receipt()
    if receipt is not None:
        receipt.set_controller_resource_job_id(job.job_id)


async def _cancel_and_consume_dispatch_task(task: asyncio.Task[Any]) -> None:
    if not task.done():
        task.cancel()
        task.add_done_callback(_consume_dispatch_task_result)
    try:
        await asyncio.wait_for(asyncio.shield(task), timeout=1.0)
    except (asyncio.CancelledError, Exception):
        pass


def _consume_dispatch_task_result(task: asyncio.Task[Any]) -> None:
    try:
        task.exception()
    except (asyncio.CancelledError, Exception):
        pass


async def _dispatch_live_sync_job(
    gns3: "IGns3Client", force_checksum: bool
) -> ImageSyncJobInfo:
    task = asyncio.create_task(
        gns3.start_image_sync_job(
            dry_run=False,
            force_checksum=force_checksum,
            timeout=_DISPATCH_TIMEOUT_SECONDS,
        )
    )
    try:
        raw: Any = await asyncio.wait_for(
            asyncio.shield(task), timeout=_DISPATCH_DRAIN_TIMEOUT_SECONDS
        )
    except asyncio.CancelledError as cancelled:
        receipt = active_operation_receipt()
        if (
            receipt is None
            or receipt.scope != "controller_resource_mutation"
            or receipt.current_action != "image_catalog_sync_start"
            or not receipt.current_dispatched
        ):
            await _cancel_and_consume_dispatch_task(task)
            raise cancelled
        try:
            raw = await asyncio.wait_for(
                asyncio.shield(task), timeout=_DISPATCH_DRAIN_TIMEOUT_SECONDS
            )
            _record_live_sync_job_id(_parse_job(raw), force_checksum)
        except asyncio.CancelledError:
            await _cancel_and_consume_dispatch_task(task)
        except Exception:
            await _cancel_and_consume_dispatch_task(task)
        raise cancelled
    except Exception:
        await _cancel_and_consume_dispatch_task(task)
        raise
    return _parse_job(raw)


def _counts(job: ImageSyncJobInfo) -> dict[str, int]:
    values = job.counts.model_dump(mode="json")
    return {key: values[key] for key in _COUNT_FIELDS}


def _plan(gns3: "IGns3Client", job: ImageSyncJobInfo) -> dict[str, Any]:
    if job.status != "completed" or not job.dry_run:
        raise ValueError("Only a completed dry-run can produce a live confirmation plan")
    count_values = _counts(job)
    if count_values["errors"] != 0 or count_values["deferred"] != 0:
        raise ValueError("The dry-run has errors or deferred files and cannot be applied")
    controller, controller_digest = _controller_identity(gns3)
    material = {
        "controller_origin_sha256": controller_digest,
        "job_id": job.job_id,
        "dry_run": job.dry_run,
        "force_checksum": job.force_checksum,
        "status": job.status,
        "counts": count_values,
    }
    canonical = json.dumps(material, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    plan_sha256 = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return {
        **material,
        "controller": controller,
        "scope": "all_controller_configured_image_roots",
        "filesystem_snapshot_guaranteed": False,
        "live_effects": [
            "Update image catalog metadata and availability from the scanned controller roots",
            "Remove legacy .md5sum sidecars for successfully inspected files",
            "Do not delete image files or catalog records outside the configured roots",
        ],
        "force_checksum_warning": (
            "May re-read and checksum every image file" if job.force_checksum else None
        ),
        "plan_sha256": plan_sha256,
    }


def _error_category(reason: str) -> str:
    text = reason.casefold()
    if "permission" in text or "denied" in text or "access is denied" in text:
        return "permission_denied"
    if "not found" in text or "no such file" in text or "cannot find" in text:
        return "not_found"
    if "checksum" in text or "md5" in text or "hash" in text:
        return "checksum_error"
    if "invalid" in text or "unsupported" in text or "format" in text:
        return "invalid_image"
    if "changed" in text or "deferred" in text:
        return "file_changed_during_scan"
    if "timed out" in text or "timeout" in text:
        return "timeout"
    return "other"


def _redact_error(path: str, reason: str) -> dict[str, Any]:
    normalized = path.replace("\\", "/")
    basename = normalized.rsplit("/", 1)[-1] if normalized else ""
    safe_basename = basename if _SAFE_BASENAME_RE.fullmatch(basename) else None
    return {
        "path_basename": safe_basename,
        "path_redacted": True,
        "error_category": _error_category(reason),
    }


def _job_result(
    job: ImageSyncJobInfo,
    *,
    offset: int,
    requested_limit: int,
    include_errors: bool,
) -> dict[str, Any]:
    count_values = _counts(job)
    errors = (
        [_redact_error(item.path, item.reason) for item in job.errors]
        if include_errors
        else []
    )
    returned = len(errors)
    available_details = min(count_values["errors"], _MAX_RETAINED_ERRORS)
    next_offset = None
    if include_errors and returned == requested_limit and offset + returned < available_details:
        next_offset = offset + returned
    return {
        "job_id": job.job_id,
        "status": job.status,
        "dry_run": job.dry_run,
        "force_checksum": job.force_checksum,
        "created_at": job.created_at,
        "updated_at": job.updated_at,
        "finished_at": job.finished_at,
        "counts": count_values,
        "errors_total": count_values["errors"],
        "errors_page": errors,
        "errors_offset": offset if include_errors else None,
        "errors_returned": returned,
        "next_offset": next_offset,
        "controller_error_details_truncated": count_values["errors"] > _MAX_RETAINED_ERRORS,
    }


async def _read_job(
    gns3: "IGns3Client", job_id: str, *, offset: int, limit: int
) -> ImageSyncJobInfo:
    raw: Any = await asyncio.wait_for(
        gns3.get_image_sync_job(
            job_id,
            offset=offset,
            limit=limit,
            max_response_bytes=_STATUS_RESPONSE_BYTES,
        ),
        timeout=_READ_TIMEOUT_SECONDS + 2,
    )
    job = _parse_job(raw, expected_job_id=job_id)
    available_details = min(job.counts.errors, _MAX_RETAINED_ERRORS)
    expected_page_size = max(0, min(limit, available_details - offset))
    if len(job.errors) != expected_page_size:
        raise ValueError("GNS3 image sync error page does not match its bounded counters")
    return job


async def image_catalog_sync_impl(
    gns3: "IGns3Client",
    *,
    action: str,
    force_checksum: bool = False,
    job_id: str | None = None,
    offset: int = 0,
    limit: int = _MAX_PAGE_SIZE,
    preview_job_id: str | None = None,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview, inspect, or confirm a controller-wide image reconciliation job."""
    if not isinstance(action, str) or action not in {"preview", "status", "start"}:
        return _error(
            "invalid_action",
            "action must be preview, status, or start.",
            code=ErrorCode.INVALID_PARAMETER,
        )
    if type(force_checksum) is not bool:
        return _error("invalid_parameters", "force_checksum must be a boolean.", code=ErrorCode.INVALID_PARAMETER)
    if type(offset) is not int or not 0 <= offset <= 100_000:
        return _error(
            "invalid_parameters",
            "offset must be an integer from 0 to 100000.",
            code=ErrorCode.INVALID_PARAMETER,
        )
    if type(limit) is not int or not 1 <= limit <= _MAX_PAGE_SIZE:
        return _error("invalid_parameters", "limit must be an integer from 1 to 100.", code=ErrorCode.INVALID_PARAMETER)
    try:
        _controller_identity(gns3)
    except ValueError:
        return _error("controller_unavailable", "A valid configured controller URL is required.")

    if action == "preview":
        if (
            job_id is not None
            or preview_job_id is not None
            or expected_plan_sha256 is not None
            or offset != 0
            or limit != _MAX_PAGE_SIZE
        ):
            return _error(
                "invalid_parameters",
                "preview accepts force_checksum only; job IDs and confirmation hashes are not allowed.",
                code=ErrorCode.INVALID_PARAMETER,
            )
        try:
            ensure_mutations_allowed("GNS3 image reconciliation dry-run job creation")
        except MutationPolicyError:
            return _error("blocked_by_policy", "GNS3_MCP_MUTATION_POLICY=read_only blocked dry-run job creation.")
        except Exception:
            return _error("policy_unavailable", "Mutation policy could not be verified; no job was submitted.")
        try:
            raw: Any = await asyncio.wait_for(
                gns3.start_image_sync_job(
                    dry_run=True,
                    force_checksum=force_checksum,
                    timeout=_DISPATCH_TIMEOUT_SECONDS,
                ),
                timeout=_DISPATCH_TIMEOUT_SECONDS + 3,
            )
            job = _parse_job(raw)
        except Exception as exc:
            return _error(
                "preview_uncertain",
                f"The dry-run POST could not be verified ({type(exc).__name__}); do not repeat it "
                "until the controller is checked.",
                dispatch_state="uncertain",
            )
        if not job.dry_run or job.force_checksum is not force_checksum:
            return _error(
                "preview_uncertain",
                "GNS3 accepted the request but returned a job that does not match the requested dry-run flags.",
                dispatch_state="accepted",
            )
        controller, _digest = _controller_identity(gns3)
        return _json(
            {
                "status": "preview_job_started",
                "message": (
                    "A controller-wide dry-run job was queued; poll its exact job_id before "
                    "confirming a live run."
                ),
                "controller": controller,
                "scope": "all_controller_configured_image_roots",
                "job": _job_result(
                    job,
                    offset=0,
                    requested_limit=0,
                    include_errors=False,
                ),
                "plan_sha256": None,
                "next_action": (
                    "Poll with action='status'. A completed, error-free dry-run returns plan_sha256 "
                    "for action='start'."
                ),
                "filesystem_snapshot_guaranteed": False,
                "force_checksum_warning": (
                    "May re-read and checksum every image file" if force_checksum else None
                ),
                "automatic_retry": False,
            }
        )

    if action == "status":
        if not isinstance(job_id, str):
            return _error("missing_job_id", "status requires a job_id UUID.", code=ErrorCode.MISSING_PARAMETER)
        if preview_job_id is not None or expected_plan_sha256 is not None or force_checksum:
            return _error(
                "invalid_parameters",
                "status accepts job_id, offset, and limit only.",
                code=ErrorCode.INVALID_PARAMETER,
            )
        try:
            canonical_id = _canonical_job_id(job_id)
        except ValueError:
            return _error("invalid_job_id", "job_id must be a canonical UUID.", code=ErrorCode.INVALID_PARAMETER)
        try:
            ensure_mutations_allowed("GNS3 image sync status read; controller may mark orphaned jobs interrupted")
        except MutationPolicyError:
            return _error("blocked_by_policy", "GNS3_MCP_MUTATION_POLICY=read_only blocked status polling.")
        except Exception:
            return _error("policy_unavailable", "Mutation policy could not be verified; no status was read.")
        try:
            job = await _read_job(gns3, canonical_id, offset=offset, limit=limit)
        except Exception as exc:
            return _error(
                "status_read_failed",
                f"The bounded job status read failed ({type(exc).__name__}).",
            )
        result: dict[str, Any] = {
            "status": "job_status",
            "controller": _controller_identity(gns3)[0],
            "job": _job_result(job, offset=offset, requested_limit=limit, include_errors=True),
            "plan_sha256": None,
            "confirmation_eligible": False,
            "automatic_retry": False,
            "polling_effect_note": (
                "The GNS3 status GET may mark an orphaned queued/running job interrupted when no job lock is active."
            ),
        }
        if job.dry_run and job.status == "completed":
            counts = _counts(job)
            if counts["errors"] == 0 and counts["deferred"] == 0:
                plan = _plan(gns3, job)
                result["plan_sha256"] = plan["plan_sha256"]
                result["confirmation_eligible"] = True
                result["confirmation_plan"] = plan
                result["next_action"] = (
                    "Review the global scope and counts, then call action='start' with this exact preview_job_id "
                    "and plan_sha256."
                )
            else:
                result["confirmation_blocked_reason"] = "dry_run_reported_errors_or_deferred_files"
        elif job.dry_run:
            result["confirmation_blocked_reason"] = "dry_run_not_completed"
        return _json(result)

    if job_id is not None or force_checksum or offset != 0 or limit != _MAX_PAGE_SIZE:
        return _error(
            "invalid_parameters",
            "start accepts preview_job_id and expected_plan_sha256 only.",
            code=ErrorCode.INVALID_PARAMETER,
        )
    if not isinstance(preview_job_id, str):
        return _error(
            "missing_preview_job_id",
            "start requires the completed dry-run preview_job_id.",
            code=ErrorCode.MISSING_PARAMETER,
        )
    try:
        canonical_preview_id = _canonical_job_id(preview_job_id)
    except ValueError:
        return _error(
            "invalid_preview_job_id",
            "preview_job_id must be a canonical UUID.",
            code=ErrorCode.INVALID_PARAMETER,
        )
    if not isinstance(expected_plan_sha256, str) or _HASH_RE.fullmatch(expected_plan_sha256) is None:
        return _error(
            "invalid_confirmation",
            "start requires the exact 64-character plan_sha256 returned for the completed dry-run.",
            code=ErrorCode.INVALID_PARAMETER,
        )

    try:
        preview = await _read_job(gns3, canonical_preview_id, offset=0, limit=1)
        plan = _plan(gns3, preview)
    except Exception as exc:
        return _error(
            "preview_not_eligible",
            f"The preview job is unavailable, incomplete, or not clean ({type(exc).__name__}); "
            "no live job was submitted.",
        )
    if not hmac.compare_digest(expected_plan_sha256.casefold(), plan["plan_sha256"]):
        return _json(
            {
                "status": "plan_changed",
                "message": (
                    "The dry-run status or counts no longer match the supplied confirmation; "
                    "nothing was submitted."
                ),
                "confirmation_plan": plan,
                "mutation_dispatched": False,
                "automatic_retry": False,
            }
        )
    try:
        ensure_mutations_allowed("GNS3 controller image catalog reconciliation")
    except MutationPolicyError:
        return _error("blocked_by_policy", "GNS3_MCP_MUTATION_POLICY=read_only blocked the live reconciliation.")
    except Exception:
        return _error("policy_unavailable", "Mutation policy could not be verified; no live job was submitted.")

    try:
        latest = await _read_job(gns3, canonical_preview_id, offset=0, limit=1)
        latest_plan = _plan(gns3, latest)
    except Exception as exc:
        return _error(
            "final_preflight_failed",
            f"The final dry-run status read failed ({type(exc).__name__}); no live job was submitted.",
        )
    if not hmac.compare_digest(latest_plan["plan_sha256"], plan["plan_sha256"]):
        return _json(
            {
                "status": "plan_changed",
                "message": "The preview changed during final preflight; nothing was submitted.",
                "confirmation_plan": latest_plan,
                "mutation_dispatched": False,
                "automatic_retry": False,
            }
        )

    try:
        live_job = await _dispatch_live_sync_job(gns3, latest.force_checksum)
    except Exception as exc:
        return _error(
            "live_dispatch_uncertain",
            f"The live POST could not be verified ({type(exc).__name__}); it may have been "
            "accepted. Do not retry automatically.",
            dispatch_state="uncertain",
        )
    if live_job.dry_run or live_job.force_checksum is not latest.force_checksum:
        return _error(
            "live_dispatch_uncertain",
            "GNS3 accepted the POST but returned a job with unexpected flags; inspect the "
            "controller before continuing.",
            dispatch_state="accepted",
        )
    _record_live_sync_job_id(live_job, latest.force_checksum)
    return _json(
        {
            "status": "live_job_started",
            "message": "One controller-wide catalog reconciliation job was accepted.",
            "controller": _controller_identity(gns3)[0],
            "scope": "all_controller_configured_image_roots",
            "confirmed_preview_job_id": canonical_preview_id,
            "confirmed_plan_sha256": latest_plan["plan_sha256"],
            "job": _job_result(
                live_job,
                offset=0,
                requested_limit=0,
                include_errors=False,
            ),
            "sidecar_effect": "The live worker may remove legacy .md5sum sidecars for successfully inspected files.",
            "automatic_retry": False,
        }
    )
