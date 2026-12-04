"""Confirmed, bounded export of one GNS3 project to an allowlisted local archive."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import re
import secrets
import tempfile
import threading
from pathlib import Path
from typing import Any
from uuid import UUID
from urllib.parse import urlsplit

from error_utils import create_error_response, redacted_exception_summary
from interfaces import IGns3Client
from models import ErrorCode
from mutation_policy import MutationPolicyError, ensure_mutations_allowed
from tools.project_archive_tools import (
    _MAX_OUTPUT_BYTES,
    _MAX_TOPOLOGY_RECORDS,
    _ArchiveFailure,
    _inspect_archive,
    _Limits,
    load_project_export_limits,
)

_PLAN_KEY = secrets.token_bytes(32)
_MAX_JSON_RESPONSE_BYTES = 8 * 1024 * 1024
_MAX_PROJECT_README_BYTES = 1024 * 1024
_MAX_LINK_RECORDS = 40_000
_MAX_DRAWING_RECORDS = 10_000
_MAX_SNAPSHOT_RECORDS = 500
_STATE_READ_TIMEOUT_SECONDS = 180.0
_DEFAULT_EXPORT_TIMEOUT_SECONDS = 1800.0
_EMULATED_NODE_TYPES = frozenset(
    {"qemu", "docker", "dynamips", "vpcs", "vmware", "virtualbox", "iou"}
)
_NODE_STATES = frozenset({"stopped", "started", "suspended", "starting", "stopping"})


class _ProjectExportPreflightError(ValueError):
    pass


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


def _export_timeout_seconds() -> float:
    raw = os.getenv("GNS3_PROJECT_EXPORT_TIMEOUT", str(_DEFAULT_EXPORT_TIMEOUT_SECONDS))
    try:
        value = float(raw)
    except ValueError as exc:
        raise ValueError("Project export timeout configuration is invalid") from exc
    if not 5 <= value <= 7200:
        raise ValueError("Project export timeout configuration is out of range")
    return value


def _output_target(output_path: str, limits: _Limits) -> Path:
    if not isinstance(output_path, str) or not output_path or len(output_path) > 4096:
        raise ValueError("output_path must name one local .gns3project destination")
    raw_target = Path(output_path).expanduser()
    basename = raw_target.name
    if (
        not basename
        or basename in {".", ".."}
        or basename.endswith((".", " "))
        or raw_target.suffix.casefold() != ".gns3project"
        or any(ord(char) < 32 or ord(char) == 127 for char in basename)
    ):
        raise ValueError("output_path must end in a safe .gns3project filename")
    parent = raw_target.parent.resolve(strict=True)
    if not parent.is_dir():
        raise ValueError("The project export destination directory does not exist")
    if not any(parent.is_relative_to(root) for root in limits.allowed_roots):
        raise PermissionError("The destination is outside GNS3_PROJECT_EXPORT_ALLOWED_DIRS")
    target = parent / basename
    if os.path.lexists(target):
        raise FileExistsError("The project export destination already exists")
    return target


def _allowlist_root_index(target: Path, limits: _Limits) -> int:
    for index, root in enumerate(limits.allowed_roots):
        if target.parent.is_relative_to(root):
            return index
    raise PermissionError("The destination is outside the configured export roots")


def _public_server_origin(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        parts = urlsplit(value)
        hostname = parts.hostname
        if (
            parts.scheme not in {"http", "https"}
            or not hostname
            or parts.username is not None
            or parts.password is not None
        ):
            return None
        port = parts.port
        host = f"[{hostname}]" if ":" in hostname else hostname
        return f"{parts.scheme.casefold()}://{host}" + (f":{port}" if port else "")
    except ValueError:
        return None


def _fingerprint(value: dict[str, Any]) -> str:
    canonical = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    )
    return hmac.new(_PLAN_KEY, canonical.encode("utf-8"), hashlib.sha256).hexdigest()


def _validate_list(value: Any, label: str, maximum: int) -> list[dict[str, Any]]:
    if (
        not isinstance(value, list)
        or len(value) > maximum
        or any(not isinstance(record, dict) for record in value)
    ):
        raise _ProjectExportPreflightError(
            f"The {label} inventory is incomplete or exceeds its cap"
        )
    return value


async def _read_project_state(gns3: IGns3Client, project_id: str) -> dict[str, Any]:
    async def read_state() -> dict[str, Any]:
        projects = await gns3.get_projects(max_response_bytes=_MAX_JSON_RESPONSE_BYTES)
        if not isinstance(projects, list) or any(not isinstance(item, dict) for item in projects):
            raise _ProjectExportPreflightError("The visible project inventory is incomplete")
        matches = [item for item in projects if item.get("project_id") == project_id]
        if len(matches) != 1:
            raise _ProjectExportPreflightError(
                "The exact project UUID is missing or ambiguous in the visible inventory"
            )
        project = matches[0]
        name = project.get("name")
        status = project.get("status")
        if not isinstance(name, str) or not name or not isinstance(status, str):
            raise _ProjectExportPreflightError("The target project identity is incomplete")

        summary: dict[str, Any] = {
            "project_id": project_id,
            "project_name": name,
            "project_status": status,
            "node_count": None,
            "link_count": None,
            "drawing_count": None,
            "snapshot_count": None,
            "locked": None,
            "blockers": [],
            "state_fingerprint": None,
        }

        def add_blocker(message: str) -> None:
            if message not in summary["blockers"]:
                summary["blockers"].append(message)

        if status != "opened":
            add_blocker(
                "The project is not open; open it explicitly and request a new export preview."
            )
            return summary

        locked = await gns3.get_project_locked(project_id, max_response_bytes=1024 * 1024)
        if type(locked) is not bool:
            raise _ProjectExportPreflightError("The project lock state is unknown")
        nodes = _validate_list(
            await gns3.get_nodes(project_id, max_response_bytes=_MAX_JSON_RESPONSE_BYTES),
            "node",
            _MAX_TOPOLOGY_RECORDS,
        )
        links = _validate_list(
            await gns3.get_links(project_id, max_response_bytes=_MAX_JSON_RESPONSE_BYTES),
            "link",
            _MAX_LINK_RECORDS,
        )
        drawings = _validate_list(
            await gns3.get_drawings(project_id, max_response_bytes=_MAX_JSON_RESPONSE_BYTES),
            "drawing",
            _MAX_DRAWING_RECORDS,
        )
        snapshots = _validate_list(
            await gns3.get_snapshots(project_id, max_response_bytes=_MAX_JSON_RESPONSE_BYTES),
            "snapshot",
            _MAX_SNAPSHOT_RECORDS,
        )
        readme_exists, readme_content = await gns3.get_project_readme_state(
            project_id, max_bytes=_MAX_PROJECT_README_BYTES
        )
        if type(readme_exists) is not bool or not isinstance(readme_content, str):
            raise _ProjectExportPreflightError("The project README state is unknown")

        node_ids: set[str] = set()
        for node in nodes:
            node_id = node.get("node_id")
            node_type = node.get("node_type")
            node_status = node.get("status")
            node_locked = node.get("locked")
            try:
                canonical_node_id = _canonical_uuid(node_id, "node_id")
            except ValueError as exc:
                raise _ProjectExportPreflightError("A node identity is invalid") from exc
            if canonical_node_id in node_ids:
                raise _ProjectExportPreflightError("The node inventory contains duplicate UUIDs")
            node_ids.add(canonical_node_id)
            if not isinstance(node_type, str) or not node_type or node_status not in _NODE_STATES:
                raise _ProjectExportPreflightError("A node type or runtime state is unknown")
            if type(node_locked) is not bool:
                raise _ProjectExportPreflightError("A node lock state is unknown")
            if node_locked:
                add_blocker("At least one project node is locked.")
            if node_type.casefold() in _EMULATED_NODE_TYPES and node_status != "stopped":
                add_blocker(
                    "Every emulated node must be stopped before export; no node was stopped automatically."
                )

        for drawing in drawings:
            drawing_locked = drawing.get("locked")
            if type(drawing_locked) is not bool:
                raise _ProjectExportPreflightError("A drawing lock state is unknown")
            if drawing_locked:
                add_blocker("At least one project drawing is locked.")
        if locked:
            add_blocker("The project reports locked; unlock it and request a new preview.")

        source_state = {
            "project": project,
            "locked": locked,
            "nodes": nodes,
            "links": links,
            "drawings": drawings,
            "snapshots": snapshots,
            "readme_exists": readme_exists,
            "readme": readme_content,
        }
        try:
            state_fingerprint = _fingerprint(source_state)
        except (TypeError, ValueError) as exc:
            raise _ProjectExportPreflightError(
                "The project inventory cannot be fingerprinted safely"
            ) from exc
        summary.update(
            {
                "node_count": len(nodes),
                "link_count": len(links),
                "drawing_count": len(drawings),
                "snapshot_count": len(snapshots),
                "locked": locked,
                "state_fingerprint": state_fingerprint,
            }
        )
        return summary

    try:
        return await asyncio.wait_for(read_state(), timeout=_STATE_READ_TIMEOUT_SECONDS)
    except asyncio.TimeoutError as exc:
        raise _ProjectExportPreflightError("The bounded project-state read timed out") from exc


def _plan(
    gns3: IGns3Client,
    state: dict[str, Any],
    target: Path,
    include_images: bool,
    include_snapshots: bool,
    max_bytes: int,
    allowlist_root_index: int,
) -> tuple[dict[str, Any], str]:
    server = getattr(gns3, "base_url", None)
    if not isinstance(server, str):
        server = None
    plan = {
        "operation": "project_archive.export",
        "server": server,
        "project": {
            "project_id": state["project_id"],
            "name": state["project_name"],
            "status": state["project_status"],
            "state_fingerprint": state["state_fingerprint"],
        },
        "destination": str(target),
        "allowlist_root_index": allowlist_root_index,
        "include_images": include_images,
        "include_snapshots": include_snapshots,
        "compression": "zip",
        "max_archive_bytes": max_bytes,
    }
    return plan, _fingerprint(plan)


def _preview(
    plan: dict[str, Any],
    state: dict[str, Any],
    plan_hmac: str,
    *,
    status: str = "preview",
    message: str | None = None,
) -> str:
    result = {
        "status": status,
        "dry_run": True,
        "target": {
            "server": _public_server_origin(plan["server"]),
            "project_id": plan["project"]["project_id"],
            "project_name": plan["project"]["name"],
            "project_status": plan["project"]["status"],
            "locked": state["locked"],
            "destination_file_name": Path(plan["destination"]).name,
            "allowlist_root_index": plan["allowlist_root_index"],
            "node_count": state["node_count"],
            "link_count": state["link_count"],
            "drawing_count": state["drawing_count"],
            "snapshot_count": state["snapshot_count"],
        },
        "archive_options": {
            "compression": "ZIP_DEFLATED",
            "include_images": plan["include_images"],
            "include_snapshots": plan["include_snapshots"],
            "max_compressed_bytes": plan["max_archive_bytes"],
        },
        "blockers": state["blockers"],
        "effects": [
            "Read one exact stopped GNS3 project through GET /v3/projects/{project_id}/export.",
            "GNS3 calls project.dump() before streaming the archive, saving the current project topology server-side.",
            "Write one validated .gns3project archive inside the configured local export directory.",
            "Do not stop nodes, unlock the project, overwrite a destination, or change the selected MCP project.",
        ],
        "caveats": [
            "Images and snapshots are excluded unless their corresponding opt-in is true; included images can make the archive much larger.",
            "The controller does not cap export bytes; the MCP stops the stream at the configured limit and deletes the partial file.",
            "GNS3 cannot enumerate arbitrary project files for a complete pre-export fingerprint; the returned archive manifest reports members actually included.",
            "Controller reads are not atomic; the project state is checked before and after the export, but a short TOCTOU window remains.",
            "An interrupted request may still have performed project.dump(); no complete local archive is published.",
        ],
        "confirmation_required": True,
        "plan_hmac_sha256": plan_hmac,
        "confirmation_scope": "This process-local HMAC expires when the MCP server restarts.",
        "message": message or "No project archive has been exported.",
        "next_action": "Review the exact project, destination, inclusion options and effects, then repeat with confirm=true and this plan_hmac_sha256.",
    }
    return json.dumps(result, indent=2, ensure_ascii=False)


def _failed_result(status: str, message: str, *, details: str | None = None, **extra: Any) -> str:
    result: dict[str, Any] = {
        "status": status,
        "local_archive_published": False,
        "message": message,
        "retry_guidance": "Inspect the project and destination, then request a fresh preview before retrying.",
    }
    if details is not None:
        result["details"] = details
    result.update(extra)
    return json.dumps(result, indent=2, ensure_ascii=False)


def _remove_staging_file(
    staging_path: Path | None, *, allowlist_root_index: int | None = None
) -> dict[str, Any]:
    if staging_path is None:
        return {"staged_archive_removed": True}
    try:
        staging_path.unlink(missing_ok=True)
    except OSError:
        return {
            "staged_archive_removed": False,
            "staging_file_name": staging_path.name,
            "allowlist_root_index": allowlist_root_index,
            "manual_cleanup_required": True,
        }
    return {"staged_archive_removed": True}


async def _inspect_staged_archive(staging_path: Path, limits: _Limits) -> dict[str, Any]:
    stop = threading.Event()
    worker = asyncio.create_task(
        asyncio.to_thread(_inspect_archive, str(staging_path), limits, stop)
    )
    try:
        return await asyncio.wait_for(asyncio.shield(worker), timeout=limits.timeout_seconds + 5)
    except asyncio.TimeoutError as exc:
        stop.set()
        try:
            await asyncio.wait_for(asyncio.shield(worker), timeout=5)
        except (asyncio.TimeoutError, _ArchiveFailure, OSError, ValueError):
            pass
        raise _ArchiveFailure(
            "The exported archive did not pass bounded validation before its deadline",
            ErrorCode.TIMEOUT,
        ) from exc
    except asyncio.CancelledError:
        stop.set()
        try:
            await asyncio.shield(worker)
        except Exception:
            pass
        raise


async def project_archive_export_impl(
    gns3: IGns3Client,
    *,
    project_id: str,
    output_path: str,
    include_images: bool = False,
    include_snapshots: bool = False,
    confirm: bool = False,
    expected_plan_hmac_sha256: str | None = None,
) -> str:
    """Preview or confirm one bounded project archive export."""
    if type(include_images) is not bool or type(include_snapshots) is not bool:
        return create_error_response(
            error="Archive inclusion flags must be booleans",
            error_code=ErrorCode.INVALID_PARAMETER.value,
        )
    if type(confirm) is not bool:
        return create_error_response(
            error="confirm must be a boolean",
            error_code=ErrorCode.INVALID_PARAMETER.value,
        )
    try:
        project_id = _canonical_uuid(project_id, "project_id")
        limits = load_project_export_limits()
        timeout = _export_timeout_seconds()
        target = _output_target(output_path, limits)
        allowlist_root_index = _allowlist_root_index(target, limits)
        state = await _read_project_state(gns3, project_id)
    except PermissionError:
        return create_error_response(
            error="Project archive export is disabled or its destination is not allowed",
            error_code=ErrorCode.INVALID_PARAMETER.value,
            details="Configure GNS3_PROJECT_EXPORT_ALLOWED_DIRS with existing local directories and choose a destination inside one of them.",
        )
    except FileExistsError:
        return _failed_result(
            "destination_exists",
            "The destination already exists; project archives are never overwritten.",
        )
    except _ProjectExportPreflightError as exc:
        return _failed_result(
            "blocked", "The archive export target could not be validated; no export was started."
        )
    except (OSError, ValueError) as exc:
        return create_error_response(
            error="Project archive export configuration or target is invalid",
            error_code=ErrorCode.INVALID_PARAMETER.value,
            details=redacted_exception_summary(exc, label="Project archive export preflight"),
            suggested_action="Check the configured export directory, cap, timeout and destination filename.",
        )
    except Exception as exc:
        return _failed_result(
            "blocked",
            "Required GNS3 project state could not be read; no export was started.",
            details=f"Read failure category: {type(exc).__name__}.",
        )

    plan, plan_hmac = _plan(
        gns3,
        state,
        target,
        include_images,
        include_snapshots,
        limits.max_archive_bytes,
        allowlist_root_index,
    )
    if state["blockers"]:
        return _preview(
            plan,
            state,
            plan_hmac,
            status="blocked",
            message="No archive was exported. Resolve every blocker and request a new preview.",
        )
    if not confirm:
        return _preview(plan, state, plan_hmac)
    if expected_plan_hmac_sha256 is None:
        return _preview(
            plan,
            state,
            plan_hmac,
            status="confirmation_required",
            message="Export requires the exact process-local HMAC returned by the latest preview.",
        )
    if (
        not isinstance(expected_plan_hmac_sha256, str)
        or re.fullmatch(r"[a-fA-F0-9]{64}", expected_plan_hmac_sha256) is None
    ):
        return create_error_response(
            error="expected_plan_hmac_sha256 must be a 64-character hexadecimal value",
            error_code=ErrorCode.INVALID_PARAMETER.value,
        )
    if not hmac.compare_digest(expected_plan_hmac_sha256.casefold(), plan_hmac):
        return _preview(
            plan,
            state,
            plan_hmac,
            status="plan_changed",
            message="The project inventory, destination or options changed since preview; nothing was exported.",
        )

    try:
        ensure_mutations_allowed("local GNS3 project archive export")
    except MutationPolicyError:
        return _failed_result(
            "blocked_by_policy", "Local project archive export is blocked by mutation policy."
        )

    try:
        target_rechecked = _output_target(output_path, limits)
    except FileExistsError:
        return _failed_result(
            "destination_exists",
            "The destination appeared after preview; no file was overwritten.",
        )
    except (OSError, PermissionError, ValueError) as exc:
        return _failed_result(
            "destination_changed",
            "The destination directory or allowlist changed after preview; nothing was exported.",
            details=type(exc).__name__,
        )
    if target_rechecked != target:
        return _failed_result(
            "destination_changed",
            "The resolved destination changed after preview; request a new preview.",
        )

    try:
        confirmed_state = await _read_project_state(gns3, project_id)
    except Exception as exc:
        return _failed_result(
            "project_state_unknown",
            "The project could not be rechecked before export; no archive was started.",
            details=f"Read failure category: {type(exc).__name__}.",
        )
    if confirmed_state["blockers"]:
        return _preview(
            plan,
            confirmed_state,
            plan_hmac,
            status="blocked",
            message="The project is no longer in an exportable state; no archive was started.",
        )
    confirmed_plan, confirmed_hmac = _plan(
        gns3,
        confirmed_state,
        target,
        include_images,
        include_snapshots,
        limits.max_archive_bytes,
        _allowlist_root_index(target_rechecked, limits),
    )
    if not hmac.compare_digest(confirmed_hmac, plan_hmac):
        return _preview(
            confirmed_plan,
            confirmed_state,
            confirmed_hmac,
            status="plan_changed",
            message="Project state changed since preview; no archive was started.",
        )

    fd = -1
    staging_path: Path | None = None
    request_started = False
    published = False
    try:
        fd, temporary_name = tempfile.mkstemp(
            dir=target.parent,
            prefix=f".{target.stem}.",
            suffix=".gns3project",
        )
        staging_path = Path(temporary_name)
        with os.fdopen(fd, "wb") as destination:
            fd = -1
            request_started = True
            export_bytes, export_sha256 = await asyncio.wait_for(
                gns3.export_project_archive(
                    project_id,
                    destination,
                    include_images=include_images,
                    include_snapshots=include_snapshots,
                    max_bytes=limits.max_archive_bytes,
                    timeout=timeout,
                ),
                timeout=timeout,
            )
            destination.flush()
            os.fsync(destination.fileno())

        inspection = await _inspect_staged_archive(staging_path, limits)
        archive = inspection.get("archive")
        if (
            not isinstance(archive, dict)
            or archive.get("compressed_bytes") != export_bytes
            or archive.get("sha256") != export_sha256
        ):
            raise _ArchiveFailure("The staged archive checksum did not match the streamed bytes")
        manifest_project = inspection.get("project")
        if (
            not isinstance(manifest_project, dict)
            or manifest_project.get("project_id") != project_id
        ):
            raise _ArchiveFailure("The exported archive does not identify the requested project")

        final_state = await _read_project_state(gns3, project_id)
        if final_state["blockers"]:
            return _failed_result(
                "project_changed_during_export",
                "The project became locked, running, or unreadable during export; the staged archive was not published.",
                controller_side_effect="GNS3 may have saved the current topology with project.dump().",
                **_remove_staging_file(
                    staging_path, allowlist_root_index=plan["allowlist_root_index"]
                ),
            )
        _, final_hmac = _plan(
            gns3,
            final_state,
            target,
            include_images,
            include_snapshots,
            limits.max_archive_bytes,
            plan["allowlist_root_index"],
        )
        if not hmac.compare_digest(final_hmac, plan_hmac):
            return _failed_result(
                "project_changed_during_export",
                "The observable project inventory changed during export; the staged archive was not published.",
                project_id=project_id,
                controller_side_effect="GNS3 may have saved the current topology with project.dump().",
                **_remove_staging_file(
                    staging_path, allowlist_root_index=plan["allowlist_root_index"]
                ),
            )

        try:
            resolved_parent = target.parent.resolve(strict=True)
        except OSError as exc:
            return _failed_result(
                "destination_changed",
                "The destination directory changed during export; the archive was not published.",
                details=type(exc).__name__,
                controller_side_effect="GNS3 may have saved the current topology with project.dump().",
                **_remove_staging_file(
                    staging_path, allowlist_root_index=plan["allowlist_root_index"]
                ),
            )
        if resolved_parent != target.parent or not any(
            resolved_parent.is_relative_to(root) for root in limits.allowed_roots
        ):
            return _failed_result(
                "destination_changed",
                "The destination directory changed outside its configured allowlist; the archive was not published.",
                controller_side_effect="GNS3 may have saved the current topology with project.dump().",
                **_remove_staging_file(
                    staging_path, allowlist_root_index=plan["allowlist_root_index"]
                ),
            )
        try:
            os.link(staging_path, target)
        except FileExistsError:
            return _failed_result(
                "destination_exists",
                "The destination appeared during export; no existing file was overwritten.",
                controller_side_effect="GNS3 may have saved the current topology with project.dump().",
                **_remove_staging_file(
                    staging_path, allowlist_root_index=plan["allowlist_root_index"]
                ),
            )
        published = True
        staging_cleanup = _remove_staging_file(
            staging_path, allowlist_root_index=plan["allowlist_root_index"]
        )
        if staging_cleanup.get("staged_archive_removed"):
            staging_path = None

        result = {
            "status": "success"
            if staging_cleanup.get("staged_archive_removed")
            else "success_with_warning",
            "local_archive_published": True,
            "output_file_name": target.name,
            "allowlist_root_index": plan["allowlist_root_index"],
            "project_id": project_id,
            "project_name": state["project_name"],
            "archive": {
                "compressed_bytes": export_bytes,
                "sha256": export_sha256,
                "compression": "ZIP_DEFLATED",
                "validated_by": "project_archive C3b ZIP/ZIP64 member scanner",
            },
            "integrity": inspection.get("integrity"),
            "project_manifest": manifest_project,
            "member_summary": inspection.get("member_summary"),
            "members": inspection.get("members", []),
            "member_paths_omitted": inspection.get("member_paths_omitted", 0),
            **staging_cleanup,
            "payload_contents_exposed": False,
            "extraction_performed": False,
            "images_included": include_images,
            "snapshots_included": include_snapshots,
            "caveats": [
                "The archive records members returned by the exporter; arbitrary remote project files are not enumerable through the GNS3 API.",
                "GNS3 project.dump() saves the current topology server-side as part of its export route.",
            ],
        }
        encoded = json.dumps(result, ensure_ascii=False, indent=2, allow_nan=False)
        if len(encoded.encode("utf-8")) > _MAX_OUTPUT_BYTES:
            result["members"] = []
            result["member_paths_omitted"] += len(inspection.get("members", []))
            result["output_truncated"] = True
            encoded = json.dumps(result, ensure_ascii=False, indent=2, allow_nan=False)
        return encoded
    except asyncio.TimeoutError:
        staging_cleanup = _remove_staging_file(
            staging_path, allowlist_root_index=plan["allowlist_root_index"]
        )
        return _failed_result(
            "timed_out",
            "The bounded project export exceeded its deadline; no complete archive was published.",
            controller_side_effect="GNS3 may have saved the current topology with project.dump().",
            retry_guidance="Inspect the project and destination, then request a fresh preview before retrying.",
            **staging_cleanup,
        )
    except _ArchiveFailure as exc:
        staging_cleanup = _remove_staging_file(
            staging_path, allowlist_root_index=plan["allowlist_root_index"]
        )
        return _failed_result(
            "archive_validation_failed",
            "The streamed archive did not pass C3b integrity and manifest validation; it was not published.",
            details=redacted_exception_summary(exc, label="Project archive validation"),
            controller_side_effect="GNS3 may have saved the current topology with project.dump().",
            **staging_cleanup,
        )
    except Exception as exc:
        staging_cleanup = _remove_staging_file(
            staging_path, allowlist_root_index=plan["allowlist_root_index"]
        )
        return _failed_result(
            "success_with_warning" if published else "failed_or_uncertain",
            "The archive was published, but local staging cleanup needs attention."
            if published
            else "The export stream or local staging operation failed; no complete archive was published.",
            details=f"Failure category: {type(exc).__name__}.",
            controller_side_effect=(
                "GNS3 may have saved the current topology with project.dump()."
                if request_started
                else "No GNS3 export request was started."
            ),
            local_archive_published=published,
            output_file_name=target.name if published else None,
            allowlist_root_index=plan["allowlist_root_index"],
            **staging_cleanup,
        )
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if staging_path is not None:
            _remove_staging_file(
                staging_path, allowlist_root_index=plan["allowlist_root_index"]
            )
