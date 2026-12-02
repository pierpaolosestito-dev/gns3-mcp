"""Bounded, allowlisted export of one stopped GNS3 link capture."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import re
import secrets
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import UUID

import httpx
from mutation_policy import MutationPolicyError, ensure_mutations_allowed
from operation_receipts import active_operation_receipt
from tools.link_update_tools import (
    _LINK_UPDATE_TIMEOUT_SECONDS,
    _detail_projection,
    _read_link_update_snapshot,
)

_PLAN_KEY = secrets.token_bytes(32)
_DEFAULT_MAX_BYTES = 20 * 1024**3
_DEFAULT_TIMEOUT_SECONDS = 1800.0
_MAX_BYTES = 100 * 1024**3
_OUTPUT_MAX_BYTES = 32 * 1024
_OUTPUT_FILENAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,119}\.pcap$", re.IGNORECASE)
_SAFE_REMOTE_CAPTURE_FILENAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,249}\.pcap$")
_WINDOWS_RESERVED_NAME = re.compile(
    r"^(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9]|LPT[1-9])(?:\..*)?$", re.IGNORECASE
)
_HASH_TEXT = re.compile(r"^[a-fA-F0-9]{64}$")


@dataclass(frozen=True)
class _PcapExportLimits:
    allowed_roots: tuple[Path, ...]
    max_bytes: int
    timeout_seconds: float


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
    return hmac.new(_PLAN_KEY, canonical.encode("utf-8"), hashlib.sha256).hexdigest()


def _load_limits() -> _PcapExportLimits:
    allowed_value = os.getenv("GNS3_PCAP_EXPORT_ALLOWED_DIRS", "").strip()
    if not allowed_value:
        raise PermissionError("GNS3_PCAP_EXPORT_ALLOWED_DIRS is not configured")
    roots: list[Path] = []
    for raw_root in allowed_value.split(os.pathsep):
        if not raw_root.strip():
            continue
        root = Path(raw_root.strip()).expanduser().resolve(strict=True)
        if not root.is_dir():
            raise ValueError("A configured PCAP export root is not a directory")
        roots.append(root)
    if not roots:
        raise PermissionError("GNS3_PCAP_EXPORT_ALLOWED_DIRS has no valid directories")

    try:
        max_bytes = int(os.getenv("GNS3_PCAP_EXPORT_MAX_BYTES", str(_DEFAULT_MAX_BYTES)))
        timeout_seconds = float(
            os.getenv("GNS3_PCAP_EXPORT_TIMEOUT", str(_DEFAULT_TIMEOUT_SECONDS))
        )
    except ValueError as exc:
        raise ValueError("PCAP export cap or timeout configuration is not numeric") from exc
    if not 1 <= max_bytes <= _MAX_BYTES:
        raise ValueError("GNS3_PCAP_EXPORT_MAX_BYTES is outside the supported range")
    if not 5 <= timeout_seconds <= 7_200:
        raise ValueError("GNS3_PCAP_EXPORT_TIMEOUT is outside the supported range")
    return _PcapExportLimits(tuple(roots), max_bytes, timeout_seconds)


def _output_target(output_path: str, limits: _PcapExportLimits) -> Path:
    if not isinstance(output_path, str) or not output_path or len(output_path) > 4096:
        raise ValueError("output_path must name one local PCAP destination")
    raw_target = Path(output_path).expanduser()
    basename = raw_target.name
    if (
        not basename
        or basename in {".", ".."}
        or basename.endswith((".", " "))
        or _OUTPUT_FILENAME.fullmatch(basename) is None
        or _WINDOWS_RESERVED_NAME.fullmatch(basename) is not None
        or any(ord(char) < 32 or ord(char) == 127 for char in basename)
    ):
        raise ValueError("output_path must end in a safe ASCII .pcap filename")
    parent = raw_target.parent.resolve(strict=True)
    if not parent.is_dir():
        raise ValueError("The PCAP export destination directory does not exist")
    if not any(parent.is_relative_to(root) for root in limits.allowed_roots):
        raise PermissionError("The destination is outside GNS3_PCAP_EXPORT_ALLOWED_DIRS")
    target = parent / basename
    if os.path.lexists(target):
        raise FileExistsError("The PCAP export destination already exists")
    return target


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


def _capture_identity(snapshot: dict[str, Any]) -> dict[str, Any]:
    detail = snapshot["link"]
    return {
        "server": snapshot["server"],
        "project": snapshot["project"],
        "link": _detail_projection(detail),
        "etag": snapshot["etag"],
    }


def _plan(
    snapshot: dict[str, Any], target: Path, limits: _PcapExportLimits
) -> tuple[dict[str, Any], list[str]]:
    project = snapshot["project"]
    detail = snapshot["link"]
    blockers: list[str] = []
    if project["status"].casefold() not in {"open", "opened"}:
        blockers.append("The target project is not open.")
    if type(detail.capturing) is not bool or detail.capturing:
        blockers.append("The target link is not observed in the stopped capture state.")
    if (
        not isinstance(detail.capture_file_name, str)
        or _SAFE_REMOTE_CAPTURE_FILENAME.fullmatch(detail.capture_file_name) is None
    ):
        blockers.append(
            "The link has no observed safe remote PCAP basename; download is blocked to avoid following an unverified server path."
        )
    plan = {
        **_capture_identity(snapshot),
        # The full destination is fingerprinted but intentionally never rendered.
        "destination_identity": str(target),
        "destination_file_name": target.name,
        "max_bytes": limits.max_bytes,
        "timeout_seconds": limits.timeout_seconds,
        "effects": [
            "Read the saved PCAP from the exact GNS3 link and create one new local file under the configured allowlist.",
            "The output is staged beside the destination, hashed, flushed, then published atomically without overwrite.",
            "The capture must remain stopped in bounded link-state reads before and after the transfer.",
        ],
        "caveats": [
            "GNS3 exposes no remote PCAP inventory or collision check; a safe observed basename does not prove the file has never been reused.",
            "The GNS3 API does not provide a conditional file read; a client may start capture after the final state check.",
            "The controller and local filesystem are not one atomic transaction; a failed transfer is not published.",
            "The remote capture path and local directory path are never returned.",
        ],
    }
    return plan, blockers


def _link_summary(snapshot: dict[str, Any]) -> dict[str, Any]:
    detail = snapshot["link"]
    return {
        "link_id": detail.link_id,
        "capturing": detail.capturing,
        "capture_file_name": detail.capture_file_name,
        "capture_compute_id": detail.capture_compute_id,
    }


def _json(payload: dict[str, Any]) -> str:
    encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    if len(encoded.encode("utf-8")) > _OUTPUT_MAX_BYTES:
        return json.dumps(
            {"status": "invalid_response", "failure_category": "pcap_export_output_over_limit"},
            separators=(",", ":"),
        )
    return encoded


def _preview(
    plan: dict[str, Any],
    snapshot: dict[str, Any],
    fingerprint: str,
    *,
    status: str,
    message: str,
    blockers: list[str],
) -> str:
    return _json(
        {
            "status": status,
            "action": "download",
            "message": message,
            "target": {
                "project_id": snapshot["project"]["project_id"],
                "link_id": snapshot["link"].link_id,
            },
            "project": {
                "project_id": snapshot["project"]["project_id"],
                "status": snapshot["project"]["status"],
                "locked": snapshot["project"]["locked"],
            },
            "capture": _link_summary(snapshot),
            "output_file_name": plan["destination_file_name"],
            "local_path_returned": False,
            "max_bytes": plan["max_bytes"],
            "timeout_seconds": plan["timeout_seconds"],
            "effects": plan["effects"],
            "caveats": plan["caveats"],
            "blockers": blockers,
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
    )


def _cleanup_staging(path: Path | None) -> bool:
    if path is None:
        return True
    try:
        path.unlink(missing_ok=True)
        return True
    except OSError:
        return False


def _create_staging_file(target: Path, *, suffix: str = ".pcap.part") -> tuple[int, Path]:
    fd, staging_name = tempfile.mkstemp(
        dir=target.parent,
        prefix=f".{target.stem}.",
        suffix=suffix,
    )
    return fd, Path(staging_name)


def _publish_staging_file(staging_path: Path, target: Path) -> bool:
    """Publish without overwriting; return whether the staging name was removed."""
    os.link(staging_path, target)
    return _cleanup_staging(staging_path)


async def _critical_io(function: Any, *args: Any) -> Any:
    task = asyncio.create_task(asyncio.to_thread(function, *args))
    try:
        return await asyncio.shield(task)
    except asyncio.CancelledError:
        try:
            await asyncio.shield(task)
        except Exception:
            pass
        raise


async def link_capture_file_export_impl(
    gns3: Any,
    *,
    project_id: str,
    link_id: str,
    output_path: str,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview or confirm one bounded, stopped-capture export to a new local file."""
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
                "failure_category": "pcap_export_allowlist_blocked",
                "message": "PCAP export is disabled or the selected destination is outside its configured directory allowlist.",
                "next_action": "Configure GNS3_PCAP_EXPORT_ALLOWED_DIRS with an existing local directory and choose a new .pcap filename inside it.",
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
                "failure_category": "pcap_export_preflight_failed",
                "error_type": type(exc).__name__,
                "message": "The output path, configuration, or required project/link state could not be validated.",
            }
        )
    except Exception as exc:
        return _json(
            {
                "status": "blocked",
                "failure_category": "pcap_export_state_unavailable",
                "error_type": type(exc).__name__,
                "message": "Required bounded project/link state could not be read.",
            }
        )

    if blockers:
        return _preview(
            plan,
            snapshot,
            fingerprint,
            status="blocked",
            message="No PCAP was downloaded because project or capture preconditions failed.",
            blockers=blockers,
        )
    if not confirm:
        return _preview(
            plan,
            snapshot,
            fingerprint,
            status="ready_for_confirmation",
            message="Review the stopped link and new local filename, then confirm this exact PCAP export.",
            blockers=[],
        )
    if (
        not isinstance(expected_plan_sha256, str)
        or len(expected_plan_sha256) != 64
        or _HASH_TEXT.fullmatch(expected_plan_sha256) is None
    ):
        return _preview(
            plan,
            snapshot,
            fingerprint,
            status="confirmation_required",
            message="No PCAP was downloaded; provide the exact 64-character preview fingerprint.",
            blockers=[],
        )
    if not hmac.compare_digest(expected_plan_sha256.casefold(), fingerprint):
        return _preview(
            plan,
            snapshot,
            fingerprint,
            status="plan_changed",
            message="Project, link, capture state, export settings, or destination changed; no download was sent.",
            blockers=[],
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
    except PermissionError:
        return _json(
            {
                "status": "blocked",
                "failure_category": "pcap_export_allowlist_blocked",
                "message": "The output directory or allowlist changed after preview; no download was sent.",
            }
        )
    except Exception as exc:
        return _json(
            {
                "status": "blocked",
                "failure_category": "pcap_export_recheck_failed",
                "error_type": type(exc).__name__,
                "message": "No PCAP request was sent because the bounded final recheck failed.",
            }
        )
    if rechecked_blockers:
        return _preview(
            rechecked_plan,
            rechecked_snapshot,
            rechecked_fingerprint,
            status="blocked",
            message="No PCAP request was sent because the capture is not observed stopped.",
            blockers=rechecked_blockers,
        )
    if not hmac.compare_digest(rechecked_fingerprint, expected_plan_sha256.casefold()):
        return _preview(
            rechecked_plan,
            rechecked_snapshot,
            rechecked_fingerprint,
            status="plan_changed",
            message="The controller state, export settings, or destination changed during recheck.",
            blockers=[],
        )

    try:
        ensure_mutations_allowed("local GNS3 link capture export")
    except MutationPolicyError:
        return _preview(
            rechecked_plan,
            rechecked_snapshot,
            rechecked_fingerprint,
            status="blocked",
            message="The mutation policy blocked local PCAP file creation before staging.",
            blockers=["mutation_policy_read_only"],
        )
    except ValueError:
        return _preview(
            rechecked_plan,
            rechecked_snapshot,
            rechecked_fingerprint,
            status="blocked",
            message="Mutation policy configuration is invalid.",
            blockers=["invalid_mutation_policy"],
        )

    fd = -1
    staging_path: Path | None = None
    published = False
    byte_count = 0
    digest: str | None = None
    try:
        fd, staging_path = _create_staging_file(target)
        receipt = active_operation_receipt()
        if receipt is not None and receipt.scope == "link_capture_export":
            receipt.mark_link_capture_export_staging(staging_path.name)
            receipt.set_link_capture_export_phase("transfer")
        with os.fdopen(fd, "wb") as destination:
            fd = -1
            byte_count, digest = await asyncio.wait_for(
                gns3.download_link_capture_file(
                    project_id,
                    link_id,
                    destination,
                    max_bytes=limits.max_bytes,
                    timeout=limits.timeout_seconds,
                ),
                timeout=limits.timeout_seconds,
            )
            await _critical_io(destination.flush)
            await _critical_io(os.fsync, destination.fileno())

        staged_size = staging_path.stat().st_size
        if staged_size != byte_count or byte_count <= 0 or digest is None:
            raise ValueError("staged PCAP size or digest is invalid")

        if receipt is not None and receipt.scope == "link_capture_export":
            receipt.set_link_capture_export_phase("post_transfer_readback")
        after_snapshot = await _read_snapshot(gns3, project_id, link_id)
        if after_snapshot["link"].project_id not in (None, project_id):
            raise ValueError("link project identity mismatch after download")
        after_plan, after_blockers = _plan(after_snapshot, target, limits)
        if after_blockers or not hmac.compare_digest(
            _fingerprint(after_plan), rechecked_fingerprint
        ):
            staged_file_removed = _cleanup_staging(staging_path)
            staging_file_name = staging_path.name if not staged_file_removed and staging_path else None
            staging_path = None
            return _json(
                {
                    "status": "state_changed",
                    "message": "The capture did not remain in the same stopped state during download; the staged PCAP was discarded.",
                    "target": {"project_id": project_id, "link_id": link_id},
                    "local_file_published": False,
                    "staged_file_removed": staged_file_removed,
                    "staging_file_name": staging_file_name,
                    "manual_cleanup_required": not staged_file_removed,
                }
            )

        final_limits = _load_limits()
        try:
            final_target = _output_target(output_path, final_limits)
        except FileExistsError:
            staged_file_removed = _cleanup_staging(staging_path)
            staging_file_name = staging_path.name if not staged_file_removed and staging_path else None
            staging_path = None
            return _json(
                {
                    "status": "destination_exists",
                    "message": "The destination appeared during download; no existing file was overwritten.",
                    "local_file_published": False,
                    "staged_file_removed": staged_file_removed,
                    "staging_file_name": staging_file_name,
                    "manual_cleanup_required": not staged_file_removed,
                }
            )
        if final_target != target or final_limits != limits:
            raise ValueError("destination or export limits changed during PCAP download")
        try:
            if receipt is not None and receipt.scope == "link_capture_export":
                receipt.set_link_capture_export_phase("publish")
            staged_file_removed = _publish_staging_file(staging_path, target)
        except FileExistsError:
            staged_file_removed = _cleanup_staging(staging_path)
            staging_file_name = staging_path.name if not staged_file_removed and staging_path else None
            staging_path = None
            return _json(
                {
                    "status": "destination_exists",
                    "message": "The destination appeared during download; no existing file was overwritten.",
                    "local_file_published": False,
                    "staged_file_removed": staged_file_removed,
                    "staging_file_name": staging_file_name,
                    "manual_cleanup_required": not staged_file_removed,
                }
            )
        published = True
        staging_file_name = staging_path.name if not staged_file_removed and staging_path else None
        staging_path = None
        return _json(
            {
                "status": "success" if staged_file_removed else "success_with_warning",
                "message": "The stopped link PCAP was downloaded, hashed, and published without overwriting an existing file.",
                "target": {"project_id": project_id, "link_id": link_id},
                "local_file_published": True,
                "output_file_name": target.name,
                "local_path_returned": False,
                "bytes": byte_count,
                "sha256": digest,
                "capture_file_name": after_snapshot["link"].capture_file_name,
                "capture_compute_id": after_snapshot["link"].capture_compute_id,
                "staging_file_removed": staged_file_removed,
                "staging_file_name": staging_file_name,
                "manual_cleanup_required": not staged_file_removed,
            }
        )
    except asyncio.CancelledError:
        raise
    except (asyncio.TimeoutError, httpx.TimeoutException):
        cleanup_ok = _cleanup_staging(staging_path)
        staging_file_name = staging_path.name if not cleanup_ok and staging_path else None
        staging_path = None
        return _json(
            {
                "status": "timed_out",
                "message": "The bounded PCAP transfer or final state read exceeded its deadline; no incomplete file was published.",
                "local_file_published": published,
                "staged_file_removed": cleanup_ok,
                "staging_file_name": staging_file_name,
                "manual_cleanup_required": not cleanup_ok,
            }
        )
    except Exception as exc:
        cleanup_ok = _cleanup_staging(staging_path)
        staging_file_name = staging_path.name if not cleanup_ok and staging_path else None
        staging_path = None
        return _json(
            {
                "status": "success_with_warning" if published else "failed_or_uncertain",
                "message": (
                    "The complete PCAP was published, but a post-publication local step needs attention."
                    if published
                    else "The PCAP stream, state recheck, or local staging operation failed; no incomplete file was published."
                ),
                "error_type": type(exc).__name__,
                "local_file_published": published,
                "staged_file_removed": cleanup_ok,
                "staging_file_name": staging_file_name,
                "manual_cleanup_required": not cleanup_ok,
            }
        )
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if staging_path is not None:
            cleanup_ok = _cleanup_staging(staging_path)
            receipt = active_operation_receipt()
            if receipt is not None and receipt.scope == "link_capture_export":
                receipt.mark_link_capture_export_cleanup(cleanup_ok)
