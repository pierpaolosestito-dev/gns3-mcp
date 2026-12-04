"""Confirmed, bounded export of one operational report to an allowlisted local directory."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import tempfile
import time
from pathlib import Path
from typing import Any
from uuid import UUID

from mutation_policy import MutationPolicyError, ensure_mutations_allowed
from operation_receipts import (
    mark_local_file_publication_outcome,
    mark_local_file_publication_started,
)
from tools.lab_report_tools import lab_report_impl

_PLAN_KEY = secrets.token_bytes(32)
_MAX_REPORT_BYTES = 1024 * 1024
_MAX_RESULT_BYTES = 16 * 1024
_COLLECTION_TIMEOUT_SECONDS = 210.0
_CONFIRMATION_DEADLINE_SECONDS = 240.0
_PREVIEW_TTL_SECONDS = 600.0
_MAX_PREVIEWS = 16
_MAX_CACHED_BYTES = 8 * 1024 * 1024
_HASH_TEXT = re.compile(r"^[a-fA-F0-9]{64}$")
_OUTPUT_FILENAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,119}\.json$", re.IGNORECASE)
_WINDOWS_RESERVED_NAME = re.compile(
    r"^(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9]|LPT[1-9])(?:\..*)?$",
    re.IGNORECASE,
)
_REPARSE_POINT = 0x400
_FILE_ATTRIBUTE = "st_file_attributes"

# The preview artifact is process-local, bounded, short-lived, and single-use.
_PREVIEW_CACHE: dict[str, dict[str, Any]] = {}


def _json(value: dict[str, Any]) -> str:
    output = json.dumps(value, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
    if len(output.encode("utf-8")) > _MAX_RESULT_BYTES:
        return json.dumps(
            {"status": "invalid_response", "failure_category": "lab_report_export_output_over_limit"},
            separators=(",", ":"),
        )
    return output


def _canonical_uuid(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError("project_id must be a canonical UUID")
    try:
        canonical = str(UUID(value))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("project_id must be a canonical UUID") from exc
    if canonical != value:
        raise ValueError("project_id must be a canonical UUID")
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


def _is_reparse(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, _FILE_ATTRIBUTE, 0) & _REPARSE_POINT
    )


def _reject_reparse_components(path: Path) -> None:
    absolute = Path(os.path.abspath(path))
    current = Path(absolute.anchor)
    for part in absolute.parts[1:]:
        current = current / part
        try:
            info = os.lstat(current)
        except OSError as exc:
            raise ValueError("A report export path component could not be inspected") from exc
        if _is_reparse(info):
            raise PermissionError("Report export paths cannot contain symlinks or reparse points")


def _load_roots() -> tuple[Path, ...]:
    raw_value = os.getenv("GNS3_LAB_REPORT_EXPORT_ALLOWED_DIRS", "").strip()
    if not raw_value:
        raise PermissionError("GNS3_LAB_REPORT_EXPORT_ALLOWED_DIRS is not configured")

    roots: list[Path] = []
    for item in raw_value.split(os.pathsep):
        if not item.strip():
            continue
        configured = Path(item.strip()).expanduser()
        _reject_reparse_components(configured)
        root = configured.resolve(strict=True)
        if not root.is_dir():
            raise ValueError("A configured report export root is not a directory")
        roots.append(root)
    if not roots:
        raise PermissionError("GNS3_LAB_REPORT_EXPORT_ALLOWED_DIRS has no valid directories")
    return tuple(roots)


def _output_target(output_path: str, roots: tuple[Path, ...]) -> tuple[Path, int, Path]:
    if not isinstance(output_path, str) or not output_path or len(output_path) > 4096:
        raise ValueError("output_path must name one local JSON report")
    raw_target = Path(output_path).expanduser()
    filename = raw_target.name
    if (
        not filename
        or filename in {".", ".."}
        or filename.endswith((".", " "))
        or _OUTPUT_FILENAME.fullmatch(filename) is None
        or _WINDOWS_RESERVED_NAME.fullmatch(filename) is not None
        or any(ord(char) < 32 or ord(char) == 127 for char in filename)
    ):
        raise ValueError("output_path must end in a safe ASCII .json filename")

    raw_parent = Path(os.path.abspath(raw_target.parent))
    _reject_reparse_components(raw_parent)
    parent = raw_parent.resolve(strict=True)
    if not parent.is_dir():
        raise ValueError("The report export destination directory does not exist")
    candidates = [
        (index, root)
        for index, root in enumerate(roots)
        if parent.is_relative_to(root)
    ]
    if not candidates:
        raise PermissionError("The report export destination is outside its configured allowlist")
    # When roots overlap, bind the preview to the most restrictive matching root.
    root_index, selected_root = max(candidates, key=lambda candidate: len(candidate[1].parts))
    target = parent / filename
    if os.path.lexists(target):
        raise FileExistsError("The report export destination already exists")
    return target, root_index, selected_root


def _semantic_hash(report_text: str) -> str:
    """Ignore collection timestamps only; all report facts and coverage remain bound."""
    document = json.loads(report_text)

    def strip_volatile(value: Any) -> Any:
        if isinstance(value, dict):
            return {
                key: strip_volatile(item)
                for key, item in value.items()
                if key not in {"generated_at", "observed_at"}
            }
        if isinstance(value, list):
            return [strip_volatile(item) for item in value]
        return value

    canonical = json.dumps(
        strip_volatile(document),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


async def _collect_report(
    app: Any, project_id: str, timeout: float
) -> tuple[str, str, dict[str, Any]]:
    if timeout <= 0:
        raise TimeoutError("The report collection deadline expired")
    report_text = await asyncio.wait_for(
        lab_report_impl(app, project_id=project_id), timeout=timeout
    )
    if not isinstance(report_text, str):
        raise ValueError("The report result is not text")
    encoded = report_text.encode("utf-8")
    if not 0 < len(encoded) <= _MAX_REPORT_BYTES:
        raise ValueError("The report is empty or exceeds the export limit")
    report = json.loads(report_text)
    if not isinstance(report, dict) or report.get("status") != "partial":
        raise ValueError("Only an available operational report can be exported")
    raw_coverage = report.get("coverage")
    raw_coverage = raw_coverage if isinstance(raw_coverage, dict) else {}
    raw_summary = report.get("summary")
    raw_summary = raw_summary if isinstance(raw_summary, dict) else {}
    partial_sources = raw_coverage.get("partial_sources")
    coverage = {
        "status": "partial",
        "partial_sources_count": len(partial_sources) if isinstance(partial_sources, list) else 0,
    }
    for key in (
        "nodes_reported", "nodes_in_manifest", "nodes_truncated",
        "links_reported", "links_in_manifest", "links_truncated",
        "snapshots_reported", "snapshots_in_manifest", "snapshots_truncated",
    ):
        value = raw_summary.get(key)
        if (type(value) is int and value >= 0) or type(value) is bool:
            coverage[key] = value
    return report_text, hashlib.sha256(encoded).hexdigest(), coverage


def _prune_cache(now: float) -> None:
    expired = [
        fingerprint
        for fingerprint, entry in _PREVIEW_CACHE.items()
        if entry["expires_at"] <= now
    ]
    for fingerprint in expired:
        _PREVIEW_CACHE.pop(fingerprint, None)


def _cache_preview(fingerprint: str, entry: dict[str, Any]) -> None:
    now = time.monotonic()
    _prune_cache(now)
    if fingerprint in _PREVIEW_CACHE:
        _PREVIEW_CACHE.pop(fingerprint)
    while len(_PREVIEW_CACHE) >= _MAX_PREVIEWS or sum(
        len(item["report_bytes"]) for item in _PREVIEW_CACHE.values()
    ) + len(entry["report_bytes"]) > _MAX_CACHED_BYTES:
        if not _PREVIEW_CACHE:
            raise ValueError("The report preview cache is full")
        oldest = min(_PREVIEW_CACHE, key=lambda key: _PREVIEW_CACHE[key]["created_at"])
        _PREVIEW_CACHE.pop(oldest, None)
    _PREVIEW_CACHE[fingerprint] = entry


def _preview_response(
    *,
    status: str,
    message: str,
    project_id: str,
    plan: dict[str, Any] | None = None,
    fingerprint: str | None = None,
) -> str:
    result: dict[str, Any] = {
        "status": status,
        "message": message,
        "project_id": project_id,
        "destination_path_returned": False,
        "existing_files_overwritten": False,
    }
    if plan is not None:
        result.update(
            {
                "report_sha256": plan["report_sha256"],
                "semantic_sha256": plan["semantic_sha256"],
                "byte_count": plan["byte_count"],
                "output_file_name": plan["destination_file_name"],
                "allowlist_root_index": plan["allowlist_root_index"],
                "max_bytes": plan["max_bytes"],
                "collection_timeout_seconds": plan["collection_timeout_seconds"],
                "deadline_seconds": plan["deadline_seconds"],
                "coverage": plan["coverage"],
            }
        )
    if fingerprint is not None:
        result["plan_hmac_sha256"] = fingerprint
    if status in {"ready_for_confirmation", "confirmation_required"}:
        result["confirmation_required"] = True
        result["preview_ttl_seconds"] = _PREVIEW_TTL_SECONDS
        result["next_action"] = "Repeat with confirm=true and this exact expected_plan_hmac_sha256."
    return _json(result)


def _publish_no_overwrite(target: Path, report_bytes: bytes) -> None:
    _reject_reparse_components(target.parent)
    if os.path.lexists(target):
        raise FileExistsError("The report export destination already exists")

    fd, staging_name = tempfile.mkstemp(
        dir=target.parent,
        prefix=f".{target.stem}.",
        suffix=".report.part",
    )
    staging = Path(staging_name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(report_bytes)
            stream.flush()
            os.fsync(stream.fileno())
        _reject_reparse_components(target.parent)
        os.link(staging, target)
    finally:
        try:
            staging.unlink(missing_ok=True)
        except OSError:
            pass


def _consume_publication_task_result(task: asyncio.Task[Any]) -> None:
    if task.cancelled():
        return
    try:
        task.exception()
    except BaseException:
        pass


def _settled_publication_outcome(task: asyncio.Task[Any]) -> str:
    if not task.done() or task.cancelled():
        return "unknown"
    try:
        task.result()
    except Exception:
        return "not_published"
    except BaseException:
        return "unknown"
    return "published"


async def _critical_io(function: Any, *args: Any) -> Any:
    task = asyncio.create_task(asyncio.to_thread(function, *args))
    try:
        result = await asyncio.shield(task)
    except asyncio.CancelledError:
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            mark_local_file_publication_outcome(_settled_publication_outcome(task))
            if not task.done():
                task.add_done_callback(_consume_publication_task_result)
            raise
        except Exception:
            mark_local_file_publication_outcome("not_published")
        else:
            mark_local_file_publication_outcome("published")
        raise
    except Exception:
        mark_local_file_publication_outcome("not_published")
        raise
    mark_local_file_publication_outcome("published")
    return result


async def lab_report_export_impl(
    app: Any,
    *,
    project_id: str,
    output_path: str,
    confirm: bool = False,
    expected_plan_hmac_sha256: str | None = None,
) -> str:
    """Preview, then publish exactly one bounded report without overwriting a file."""
    if type(confirm) is not bool:
        raise ValueError("confirm must be a boolean")
    try:
        normalized_project_id = _canonical_uuid(project_id)
        roots = _load_roots()
        target, root_index, selected_root = _output_target(output_path, roots)
    except FileExistsError:
        return _json(
            {
                "status": "destination_exists",
                "message": "The selected report destination already exists; files are never overwritten.",
                "destination_path_returned": False,
            }
        )
    except PermissionError:
        return _json(
            {
                "status": "blocked",
                "failure_category": "lab_report_export_allowlist_blocked",
                "message": "Report export is disabled or the destination is outside its configured directory allowlist.",
                "next_action": "Configure GNS3_LAB_REPORT_EXPORT_ALLOWED_DIRS and choose a new JSON filename beneath it.",
                "destination_path_returned": False,
            }
        )
    except Exception:
        return _json(
            {
                "status": "blocked",
                "failure_category": "lab_report_export_preflight_failed",
                "message": "The project UUID, destination, or local allowlist could not be validated.",
                "destination_path_returned": False,
            }
        )

    if not confirm:
        try:
            report_text, report_sha256, coverage = await _collect_report(
                app, normalized_project_id, _COLLECTION_TIMEOUT_SECONDS
            )
            report_bytes = report_text.encode("utf-8")
            plan = {
                "project_id": normalized_project_id,
                "report_sha256": report_sha256,
                "semantic_sha256": _semantic_hash(report_text),
                "byte_count": len(report_bytes),
                "coverage": coverage,
                "destination_identity": str(target),
                "destination_file_name": target.name,
                "allowlist_root_index": root_index,
                "allowlist_root_identity": str(selected_root),
                "max_bytes": _MAX_REPORT_BYTES,
                "collection_timeout_seconds": _COLLECTION_TIMEOUT_SECONDS,
                "deadline_seconds": _CONFIRMATION_DEADLINE_SECONDS,
                "preview_nonce": secrets.token_hex(16),
            }
            fingerprint = _fingerprint(plan)
            _cache_preview(
                fingerprint,
                {
                    "created_at": time.monotonic(),
                    "expires_at": time.monotonic() + _PREVIEW_TTL_SECONDS,
                    "plan": plan,
                    "report_bytes": report_bytes,
                },
            )
        except asyncio.CancelledError:
            raise
        except Exception:
            return _json(
                {
                    "status": "blocked",
                    "failure_category": "lab_report_export_collection_failed",
                    "message": "The bounded operational report could not be collected for export.",
                    "destination_path_returned": False,
                }
            )
        return _preview_response(
            status="ready_for_confirmation",
            message="Review the report hash, coverage, destination basename, and allowlist root index, then confirm.",
            project_id=normalized_project_id,
            plan=plan,
            fingerprint=fingerprint,
        )

    if (
        not isinstance(expected_plan_hmac_sha256, str)
        or _HASH_TEXT.fullmatch(expected_plan_hmac_sha256) is None
    ):
        return _preview_response(
            status="confirmation_required",
            message="No file was created; provide the exact 64-character preview fingerprint.",
            project_id=normalized_project_id,
        )
    expected_fingerprint = expected_plan_hmac_sha256.casefold()
    now = time.monotonic()
    _prune_cache(now)
    cached = _PREVIEW_CACHE.get(expected_fingerprint)
    if cached is None:
        return _json(
            {
                "status": "preview_expired_or_unavailable",
                "failure_category": "lab_report_export_preview_not_in_process_cache",
                "message": "No file was created; create a fresh preview in this MCP process.",
                "destination_path_returned": False,
            }
        )
    plan = cached["plan"]
    if not hmac.compare_digest(_fingerprint(plan), expected_fingerprint):
        _PREVIEW_CACHE.pop(expected_fingerprint, None)
        return _json(
            {
                "status": "preview_invalid",
                "failure_category": "lab_report_export_preview_integrity_failed",
                "message": "No file was created; create a new preview.",
                "destination_path_returned": False,
            }
        )
    if (
        plan["project_id"] != normalized_project_id
        or plan["destination_identity"] != str(target)
        or plan["destination_file_name"] != target.name
        or plan["allowlist_root_index"] != root_index
        or plan["allowlist_root_identity"] != str(selected_root)
    ):
        _PREVIEW_CACHE.pop(expected_fingerprint, None)
        return _preview_response(
            status="plan_changed",
            message="Project, allowlist, or destination differs from the approved preview; no file was created.",
            project_id=normalized_project_id,
        )

    try:
        ensure_mutations_allowed("local GNS3 lab report export")
    except MutationPolicyError:
        return _preview_response(
            status="blocked",
            message="The mutation policy blocked local file creation before staging.",
            project_id=normalized_project_id,
        )
    except ValueError:
        return _preview_response(
            status="blocked",
            message="The mutation policy configuration is invalid; no file was created.",
            project_id=normalized_project_id,
        )

    remaining = _CONFIRMATION_DEADLINE_SECONDS - (time.monotonic() - cached["created_at"])
    try:
        report_text, _, _ = await _collect_report(
            app,
            normalized_project_id,
            min(_COLLECTION_TIMEOUT_SECONDS, remaining),
        )
        if not hmac.compare_digest(_semantic_hash(report_text), plan["semantic_sha256"]):
            _PREVIEW_CACHE.pop(expected_fingerprint, None)
            return _preview_response(
                status="plan_changed",
                message="Report facts or coverage changed after preview; create a new preview before export.",
                project_id=normalized_project_id,
            )
    except asyncio.CancelledError:
        raise
    except Exception:
        return _preview_response(
            status="blocked",
            message="No file was created because the bounded report recheck failed or its deadline expired.",
            project_id=normalized_project_id,
        )

    try:
        final_roots = _load_roots()
        final_target, final_root_index, final_root = _output_target(output_path, final_roots)
    except FileExistsError:
        _PREVIEW_CACHE.pop(expected_fingerprint, None)
        return _json(
            {
                "status": "destination_exists",
                "message": "The destination appeared during confirmation; no existing file was overwritten.",
                "destination_path_returned": False,
            }
        )
    except Exception:
        _PREVIEW_CACHE.pop(expected_fingerprint, None)
        return _preview_response(
            status="blocked",
            message="The allowlist or destination could not be revalidated immediately before publication.",
            project_id=normalized_project_id,
        )
    if (
        str(final_target) != plan["destination_identity"]
        or final_target.name != plan["destination_file_name"]
        or final_root_index != plan["allowlist_root_index"]
        or str(final_root) != plan["allowlist_root_identity"]
    ):
        _PREVIEW_CACHE.pop(expected_fingerprint, None)
        return _preview_response(
            status="plan_changed",
            message="The allowlist or destination changed during confirmation; no file was created.",
            project_id=normalized_project_id,
        )
    try:
        ensure_mutations_allowed("local GNS3 lab report export")
    except (MutationPolicyError, ValueError):
        return _preview_response(
            status="blocked",
            message="The mutation policy blocked local file creation before staging.",
            project_id=normalized_project_id,
        )

    # Consume before dispatch: publication errors or cancellation must not be retried blindly.
    _PREVIEW_CACHE.pop(expected_fingerprint, None)
    report_bytes = cached["report_bytes"]
    try:
        mark_local_file_publication_started(final_target.name)
        await _critical_io(_publish_no_overwrite, final_target, report_bytes)
    except asyncio.CancelledError:
        raise
    except FileExistsError:
        return _json(
            {
                "status": "destination_exists",
                "message": "The destination appeared before publication; no existing file was overwritten.",
                "destination_path_returned": False,
            }
        )
    except Exception as exc:
        return _json(
            {
                "status": "outcome_uncertain",
                "failure_category": "lab_report_export_publish_failed",
                "error_type": type(exc).__name__[:80],
                "message": "Inspect the selected local directory before creating another preview; no automatic retry was attempted.",
                "destination_path_returned": False,
            }
        )

    return _json(
        {
            "status": "created",
            "message": "The exact approved report bytes were published as one new local JSON file.",
            "project_id": normalized_project_id,
            "output_file_name": target.name,
            "allowlist_root_index": root_index,
            "destination_path_returned": False,
            "byte_count": len(report_bytes),
            "report_sha256": plan["report_sha256"],
            "semantic_sha256": plan["semantic_sha256"],
            "coverage": plan["coverage"],
            "plan_hmac_sha256": expected_fingerprint,
            "existing_files_overwritten": False,
        }
    )
