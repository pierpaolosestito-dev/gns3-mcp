"""Confirmed, bounded import of one validated GNS3 archive as a new project."""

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
import time
import unicodedata
from pathlib import Path
from typing import Any, BinaryIO
from uuid import UUID, uuid4

from error_utils import create_error_response, redacted_exception_summary
from interfaces import IGns3Client
from models import ErrorCode, is_safe_project_name
from mutation_policy import MutationPolicyError, ensure_mutations_allowed
from tools.project_archive_output_models import sanitize_server_origin
from tools.project_archive_tools import (
    _ArchiveFailure,
    _MAX_CENTRAL_DIRECTORY_BYTES,
    _Limits,
    _inspect_archive,
    _load_limits,
    _open_allowed_file,
)

_PLAN_KEY = secrets.token_bytes(32)
_MAX_JSON_RESPONSE_BYTES = 8 * 1024 * 1024
_MAX_OUTPUT_BYTES = 2 * 1024 * 1024
_STATE_READ_TIMEOUT_SECONDS = 180.0
_DEFAULT_IMPORT_TIMEOUT_SECONDS = 1800.0
_MAX_PROJECTS = 20_000
_MAX_TEMPLATES = 20_000
_MAX_COMPUTES = 1_000
_SUPPORTED_FORMAT_REVISION = 10  # GNS3 v3.1.0a7 topology loader.


class _ProjectImportPreflightError(ValueError):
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


def _project_name(value: Any) -> str:
    if (
        not isinstance(value, str)
        or value != value.strip()
        or not 1 <= len(value) <= 128
        or any(unicodedata.category(char) in {"Cc", "Cf", "Cs"} for char in value)
        or not is_safe_project_name(value)
    ):
        raise ValueError("name must be a safe single filename component of 1 to 128 characters")
    return value


def _import_timeout_seconds() -> float:
    raw = os.getenv("GNS3_PROJECT_IMPORT_TIMEOUT", str(_DEFAULT_IMPORT_TIMEOUT_SECONDS))
    try:
        value = float(raw)
    except ValueError as exc:
        raise ValueError("Project import timeout configuration is invalid") from exc
    if not 5 <= value <= 7200:
        raise ValueError("Project import timeout configuration is out of range")
    return value


def _fingerprint(value: dict[str, Any]) -> str:
    canonical = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )
    return hmac.new(_PLAN_KEY, canonical.encode("utf-8"), hashlib.sha256).hexdigest()


def _archive_path(file_path: str, limits: _Limits) -> Path:
    candidate, handle, _ = _open_allowed_file(file_path, limits)
    handle.close()
    return candidate


async def _inspect_source(candidate: Path, limits: _Limits) -> dict[str, Any]:
    stop = threading.Event()
    worker = asyncio.create_task(
        asyncio.to_thread(_inspect_archive_with_snapshots, str(candidate), limits, stop)
    )
    try:
        return await asyncio.wait_for(
            asyncio.shield(worker), timeout=limits.timeout_seconds + 5
        )
    except asyncio.TimeoutError as exc:
        stop.set()
        try:
            await asyncio.wait_for(asyncio.shield(worker), timeout=5)
        except (asyncio.TimeoutError, _ArchiveFailure, OSError, ValueError):
            pass
        raise _ArchiveFailure(
            "The source archive did not pass bounded validation before its deadline",
            ErrorCode.TIMEOUT,
        ) from exc
    except asyncio.CancelledError:
        stop.set()
        try:
            await asyncio.shield(worker)
        except Exception:
            pass
        raise


def _aggregate_dependencies(manifests: list[dict[str, Any]]) -> dict[str, Any]:
    template_ids: set[str] = set()
    compute_ids: set[str] = set()
    assets: set[tuple[str, str]] = set()
    template_omitted = 0
    compute_omitted = 0
    asset_omitted = 0
    unknown_template_refs = 0
    unknown_compute_refs = 0
    for manifest in manifests:
        dependencies = manifest["dependencies"]
        template_ids.update(dependencies["template_ids"])
        compute_ids.update(dependencies["compute_ids"])
        template_omitted += dependencies["template_ids_omitted"]
        compute_omitted += dependencies["compute_ids_omitted"]
        asset_omitted += dependencies["asset_references_omitted"]
        unknown_template_refs += dependencies["unknown_template_reference_count"]
        unknown_compute_refs += dependencies["unknown_compute_reference_count"]
        assets.update(
            (item["field"], item["basename"])
            for item in dependencies["asset_basename_references"]
        )
    sorted_templates = sorted(template_ids)
    sorted_computes = sorted(compute_ids)
    sorted_assets = sorted(assets)
    template_omitted += max(0, len(sorted_templates) - 1_000)
    compute_omitted += max(0, len(sorted_computes) - 1_000)
    asset_omitted += max(0, len(sorted_assets) - 1_000)
    return {
        "template_ids": sorted_templates[:1_000],
        "template_ids_omitted": template_omitted,
        "compute_ids": sorted_computes[:1_000],
        "compute_ids_omitted": compute_omitted,
        "asset_basename_references": [
            {"field": field, "basename": basename, "availability": "not_proven_by_archive"}
            for field, basename in sorted_assets[:1_000]
        ],
        "asset_references_omitted": asset_omitted,
        "unknown_template_reference_count": unknown_template_refs,
        "unknown_compute_reference_count": unknown_compute_refs,
        "coverage": "outer project and bounded direct snapshot metadata only",
    }


def _inspect_archive_with_snapshots(
    file_path: str, limits: _Limits, stop: threading.Event
) -> dict[str, Any]:
    """Inspect root plus GNS3-supported direct snapshots under one aggregate budget."""
    deadline = time.monotonic() + limits.timeout_seconds
    with tempfile.TemporaryDirectory(prefix="gns3-mcp-snapshot-scan-") as temporary_dir:
        staging_root = Path(temporary_dir).resolve(strict=True)
        archive = _inspect_archive(
            file_path,
            limits,
            stop,
            deadline=deadline,
            snapshot_stage_dir=staging_root,
        )
        compressed_scanned = archive["archive"]["compressed_bytes"]
        uncompressed_scanned = archive["member_summary"]["total_uncompressed_bytes"]
        entries_scanned = archive["member_summary"]["entry_count"]
        central_directory_bytes_scanned = archive["member_summary"][
            "central_directory_bytes"
        ]
        snapshot_manifests = [archive["project"]]
        snapshot_reports: list[dict[str, Any]] = []
        deeper_snapshot_entry_count = 0
        nested_image_files = 0
        nested_symlink_count = 0
        snapshot_project_id_mismatches = 0
        for staged_snapshot in archive["snapshot_archives"]:
            if stop.is_set() or time.monotonic() >= deadline:
                raise _ArchiveFailure(
                    "Snapshot archive inspection exceeded its aggregate deadline",
                    ErrorCode.TIMEOUT,
                )
            snapshot_size = staged_snapshot["compressed_bytes"]
            if compressed_scanned + snapshot_size > limits.max_archive_bytes:
                raise _ArchiveFailure(
                    "Outer and nested snapshot archives exceed the shared compressed-byte budget"
                )
            remaining_entries = limits.max_entries - entries_scanned
            remaining_uncompressed = limits.max_total_bytes - uncompressed_scanned
            if remaining_entries <= 0 or remaining_uncompressed < 0:
                raise _ArchiveFailure(
                    "Outer and nested snapshot archives exceed the shared entry or uncompressed-byte budget"
                )
            remaining_seconds = deadline - time.monotonic()
            if remaining_seconds <= 0:
                raise _ArchiveFailure(
                    "Snapshot archive inspection exceeded its aggregate deadline",
                    ErrorCode.TIMEOUT,
                )
            nested_limits = _Limits(
                allowed_roots=(staging_root,),
                allowed_dirs_env=limits.allowed_dirs_env,
                max_archive_bytes=snapshot_size,
                max_member_bytes=limits.max_member_bytes,
                max_total_bytes=remaining_uncompressed,
                max_entries=remaining_entries,
                timeout_seconds=remaining_seconds,
            )
            nested = _inspect_archive(
                staged_snapshot["staged_path"],
                nested_limits,
                stop,
                deadline=deadline,
            )
            if (
                nested["archive"]["sha256"] != staged_snapshot["sha256"]
                or nested["archive"]["compressed_bytes"] != snapshot_size
            ):
                raise _ArchiveFailure("A staged snapshot archive changed during validation")
            nested_central_directory_bytes = nested["member_summary"][
                "central_directory_bytes"
            ]
            if (
                central_directory_bytes_scanned + nested_central_directory_bytes
                > _MAX_CENTRAL_DIRECTORY_BYTES
            ):
                raise _ArchiveFailure(
                    "Outer and nested snapshot archives exceed the shared 64 MiB central-directory budget"
                )
            compressed_scanned += snapshot_size
            uncompressed_scanned += nested["member_summary"]["total_uncompressed_bytes"]
            entries_scanned += nested["member_summary"]["entry_count"]
            central_directory_bytes_scanned += nested_central_directory_bytes
            snapshot_manifests.append(nested["project"])
            snapshot_project_id_mismatches += int(
                nested["project"]["project_id"] != archive["project"]["project_id"]
            )
            categories = nested["member_summary"]["categories"]
            nested_snapshot_entries = categories["snapshots"]["files"] + categories[
                "snapshots"
            ]["directories"]
            deeper_snapshot_entry_count += nested_snapshot_entries
            nested_image_files += categories["images"]["files"]
            nested_symlink_count += nested["member_summary"]["symlink_count"]
            snapshot_reports.append(
                {
                    "member_path": staged_snapshot["member_path"],
                    "sha256": staged_snapshot["sha256"],
                    "compressed_bytes": snapshot_size,
                    "project": {
                        "project_id": nested["project"]["project_id"],
                        "name": nested["project"]["name"],
                        "gns3_version": nested["project"]["gns3_version"],
                        "format_revision": nested["project"]["format_revision"],
                        "topology_counts": nested["project"]["topology_counts"],
                    },
                    "source_project_id_matches": nested["project"]["project_id"]
                    == archive["project"]["project_id"],
                    "member_summary": nested["member_summary"],
                    "deeper_snapshot_entry_count": nested_snapshot_entries,
                }
            )
        archive["snapshot_import"] = {
            "supported_direct_snapshot_count": len(snapshot_reports),
            "unsupported_outer_snapshot_entry_count": archive[
                "unsupported_snapshot_entry_count"
            ],
            "unsupported_outer_snapshot_entries": archive[
                "unsupported_snapshot_entries"
            ],
            "deeper_snapshot_entry_count": deeper_snapshot_entry_count,
            "nested_symlink_count": nested_symlink_count,
            "source_project_id_mismatch_count": snapshot_project_id_mismatches,
            "compressed_bytes_scanned_aggregate": compressed_scanned,
            "uncompressed_bytes_scanned_aggregate": uncompressed_scanned,
            "entry_count_scanned_aggregate": entries_scanned,
            "central_directory_bytes_scanned_aggregate": central_directory_bytes_scanned,
            "image_file_count_aggregate": archive["member_summary"]["categories"]["images"][
                "files"
            ]
            + nested_image_files,
            "archives": snapshot_reports,
        }
        archive["all_dependencies"] = _aggregate_dependencies(snapshot_manifests)
        archive.pop("snapshot_archives", None)
        archive.pop("unsupported_snapshot_entries", None)
        archive.pop("unsupported_snapshot_entry_count", None)
        return archive


def _validate_records(value: Any, label: str, maximum: int) -> list[dict[str, Any]]:
    if (
        not isinstance(value, list)
        or len(value) > maximum
        or any(not isinstance(record, dict) for record in value)
    ):
        raise _ProjectImportPreflightError(
            f"The bounded {label} inventory is incomplete or exceeds its record cap"
        )
    return value


async def _read_target_state(
    gns3: IGns3Client,
    *,
    new_project_id: str,
    name: str,
    inspect_images: bool,
) -> dict[str, Any]:
    async def read_state() -> dict[str, Any]:
        responses = await asyncio.gather(
            gns3.get_projects(max_response_bytes=_MAX_JSON_RESPONSE_BYTES),
            gns3.get_version(max_response_bytes=1024 * 1024),
            gns3.get_templates(max_response_bytes=_MAX_JSON_RESPONSE_BYTES),
            gns3.get_computes(max_response_bytes=_MAX_JSON_RESPONSE_BYTES),
        )
        images = None
        image_inventory_status = "not_requested"
        if inspect_images:
            try:
                image_response = await gns3.get_images(
                    max_response_bytes=_MAX_JSON_RESPONSE_BYTES
                )
                images = _validate_records(image_response, "image", 100_000)
                image_inventory_status = "observed"
            except Exception:
                image_inventory_status = "unavailable"
        projects = _validate_records(responses[0], "project", _MAX_PROJECTS)
        version = responses[1]
        templates = _validate_records(responses[2], "template", _MAX_TEMPLATES)
        computes = _validate_records(responses[3], "compute", _MAX_COMPUTES)
        if (
            not isinstance(version, dict)
            or not isinstance(version.get("version"), str)
            or not version["version"]
            or len(version["version"]) > 128
            or any(
                unicodedata.category(char) in {"Cc", "Cf", "Cs"}
                for char in version["version"]
            )
        ):
            raise _ProjectImportPreflightError("The target GNS3 version is unknown")

        project_records: list[dict[str, str]] = []
        for project in projects:
            project_id = project.get("project_id")
            project_name = project.get("name")
            status = project.get("status")
            try:
                project_id = _canonical_uuid(project_id, "project_id")
            except ValueError as exc:
                raise _ProjectImportPreflightError(
                    "The visible project inventory contains an invalid project identity"
                ) from exc
            if (
                not isinstance(project_name, str)
                or len(project_name) > 1024
                or not isinstance(status, str)
                or len(status) > 128
            ):
                raise _ProjectImportPreflightError(
                    "The visible project inventory contains incomplete project metadata"
                )
            project_records.append(
                {"project_id": project_id, "name": project_name, "status": status}
            )
        if len({record["project_id"] for record in project_records}) != len(project_records):
            raise _ProjectImportPreflightError("The target project inventory has duplicate IDs")

        template_records: list[dict[str, str]] = []
        for template in templates:
            try:
                template_id = _canonical_uuid(template.get("template_id"), "template_id")
            except ValueError as exc:
                raise _ProjectImportPreflightError(
                    "The target template inventory contains an invalid template identity"
                ) from exc
            template_name = template.get("name")
            template_type = template.get("template_type")
            if (
                not isinstance(template_name, str)
                or len(template_name) > 256
                or not isinstance(template_type, str)
                or not 1 <= len(template_type) <= 64
                or any(
                    unicodedata.category(char) in {"Cc", "Cf", "Cs"}
                    for char in template_name + template_type
                )
            ):
                raise _ProjectImportPreflightError(
                    "The target template inventory contains incomplete metadata"
                )
            template_records.append(
                {"template_id": template_id, "name": template_name, "template_type": template_type}
            )

        compute_records: list[dict[str, Any]] = []
        for compute in computes:
            compute_id = compute.get("compute_id")
            if not isinstance(compute_id, str) or not compute_id or len(compute_id) > 128:
                raise _ProjectImportPreflightError(
                    "The target compute inventory contains an invalid compute identity"
                )
            if compute_id not in {"local", "vm"}:
                try:
                    _canonical_uuid(compute_id, "compute_id")
                except ValueError as exc:
                    raise _ProjectImportPreflightError(
                        "The target compute inventory contains an invalid compute identity"
                    ) from exc
            connected = compute.get("connected")
            if connected is not None and type(connected) is not bool:
                raise _ProjectImportPreflightError(
                    "The target compute inventory contains an invalid connection state"
                )
            compute_name = compute.get("name")
            if not isinstance(compute_name, str):
                compute_name = ""
            compute_name = "".join(
                char
                for char in compute_name[:255]
                if unicodedata.category(char) not in {"Cc", "Cf", "Cs"}
            )
            state = compute.get("state")
            if state is not None and not isinstance(state, str):
                raise _ProjectImportPreflightError(
                    "The target compute inventory contains an invalid runtime state"
                )
            compute_records.append(
                {
                    "compute_id": compute_id,
                    "name": compute_name[:255],
                    "connected": connected,
                    "state": state,
                }
            )

        project_records.sort(key=lambda item: item["project_id"])
        template_records.sort(key=lambda item: item["template_id"])
        compute_records.sort(key=lambda item: item["compute_id"])
        project_id_present = any(
            record["project_id"] == new_project_id for record in project_records
        )
        name_conflicts = [
            record["project_id"]
            for record in project_records
            if record["name"].casefold() == name.casefold()
        ]
        template_ids = {record["template_id"] for record in template_records}
        if len(template_ids) != len(template_records):
            raise _ProjectImportPreflightError("The target template inventory has duplicate IDs")
        compute_ids = {record["compute_id"] for record in compute_records}
        if len(compute_ids) != len(compute_records):
            raise _ProjectImportPreflightError("The target compute inventory has duplicate IDs")

        fingerprint_payload = {
            "projects": project_records,
            "templates": template_records,
            "computes": compute_records,
            "target_version": version["version"],
            "image_inventory_count": len(images) if images is not None else None,
            "image_inventory_status": image_inventory_status,
        }
        return {
            **fingerprint_payload,
            "state_fingerprint": _fingerprint(fingerprint_payload),
            "project_id_present": project_id_present,
            "name_conflicts": name_conflicts,
            "template_ids": template_ids,
            "connected_computes": [
                record for record in compute_records if record["connected"] is True
            ],
        }

    try:
        return await asyncio.wait_for(read_state(), timeout=_STATE_READ_TIMEOUT_SECONDS)
    except asyncio.TimeoutError as exc:
        raise _ProjectImportPreflightError("The bounded target inventory read timed out") from exc


def _build_plan(
    gns3: IGns3Client,
    *,
    candidate: Path,
    archive: dict[str, Any],
    target_state: dict[str, Any],
    new_project_id: str,
    name: str,
    allow_image_import: bool,
    max_bytes: int,
    timeout: float,
) -> tuple[dict[str, Any], str, list[str]]:
    manifest = archive["project"]
    member_summary = archive["member_summary"]
    dependencies = archive["all_dependencies"]
    template_ids = dependencies["template_ids"]
    missing_templates = [
        template_id
        for template_id in template_ids
        if template_id not in target_state["template_ids"]
    ]
    snapshot_import = archive["snapshot_import"]
    blockers: list[str] = []

    def block(reason: str) -> None:
        if reason not in blockers:
            blockers.append(reason)

    if member_summary["symlink_count"] or snapshot_import["nested_symlink_count"]:
        block("The archive contains symbolic links; import is disabled for archives with symlinks.")
    if snapshot_import["unsupported_outer_snapshot_entry_count"]:
        block(
            "The archive contains snapshot paths that GNS3 does not process as a direct snapshot archive."
        )
    if snapshot_import["deeper_snapshot_entry_count"]:
        block(
            "A direct snapshot archive contains further snapshot entries; GNS3 does not recursively normalize their project and topology IDs."
        )
    if snapshot_import["source_project_id_mismatch_count"]:
        block("A snapshot archive belongs to a different source project UUID than the outer archive.")
    if manifest["format_revision"] > _SUPPORTED_FORMAT_REVISION:
        block(
            f"Archive format revision {manifest['format_revision']} is newer than the validated revision {_SUPPORTED_FORMAT_REVISION}."
        )
    if any(
        item["project"]["format_revision"] > _SUPPORTED_FORMAT_REVISION
        for item in snapshot_import["archives"]
    ):
        block(
            f"A snapshot format revision is newer than the validated revision {_SUPPORTED_FORMAT_REVISION}."
        )
    if manifest["project_id"] == new_project_id:
        block("The new project UUID must differ from the source archive project UUID.")
    if target_state["project_id_present"]:
        block("The requested new project UUID already exists on the target controller.")
    if target_state["name_conflicts"]:
        block(
            "A project already uses this name; choose a different name to prevent GNS3 from silently renaming the import."
        )
    if dependencies["unknown_template_reference_count"]:
        block("The archive contains template references that could not be resolved safely.")
    if dependencies["template_ids_omitted"]:
        block("The archive template dependency list was truncated; a complete target preflight is unavailable.")
    if missing_templates:
        block("One or more exact template UUIDs referenced by the archive are missing on the target.")
    if dependencies["unknown_compute_reference_count"]:
        block("The archive contains compute references that could not be resolved safely.")
    if snapshot_import["image_file_count_aggregate"] and not allow_image_import:
        block("The archive contains image files; explicitly set allow_image_import=true to accept controller-wide image side effects.")
    node_count = manifest["topology_counts"]["nodes"] + sum(
        item["project"]["topology_counts"]["nodes"] for item in snapshot_import["archives"]
    )
    if node_count and not target_state["connected_computes"]:
        block("The target controller reports no connected compute for the imported nodes.")

    server = getattr(gns3, "base_url", None)
    if not isinstance(server, str):
        server = None
    path_digest = hashlib.sha256(str(candidate).encode("utf-8")).hexdigest()
    plan = {
        "operation": "project_archive.import",
        "server": server,
        "source_path_sha256": path_digest,
        "archive": {
            "sha256": archive["archive"]["sha256"],
            "compressed_bytes": archive["archive"]["compressed_bytes"],
            "project": manifest,
            "member_summary": member_summary,
            "dependencies": dependencies,
            "snapshot_import": snapshot_import,
        },
        "target_state_fingerprint": target_state["state_fingerprint"],
        "new_project_id": new_project_id,
        "name": name,
        "allow_image_import": allow_image_import,
        "max_archive_bytes": max_bytes,
        "timeout_seconds": timeout,
    }
    return plan, _fingerprint(plan), blockers


def _preview(
    plan: dict[str, Any],
    target_state: dict[str, Any],
    blockers: list[str],
    plan_hmac: str,
    *,
    status: str = "preview",
    message: str | None = None,
) -> str:
    archive = plan["archive"]
    manifest = archive["project"]
    dependencies = archive["dependencies"]
    target_templates = {
        record["template_id"]: record for record in target_state["templates"]
    }
    present_templates = [
        {
            "template_id": template_id,
            "name": target_templates[template_id]["name"],
            "template_type": target_templates[template_id]["template_type"],
        }
        for template_id in dependencies["template_ids"]
        if template_id in target_templates
    ]
    asset_items = dependencies["asset_basename_references"][:100]
    target_computes = target_state["connected_computes"][:100]
    output = {
        "status": status,
        "dry_run": True,
        "source_archive": {
            "file_name": "".join(
                char
                for char in str(archive["archive"].get("file_name", ""))[:255]
                if unicodedata.category(char) not in {"Cc", "Cf", "Cs"}
            ),
            "compressed_bytes": archive["archive"]["compressed_bytes"],
            "sha256": archive["archive"]["sha256"],
            "project_id": manifest["project_id"],
            "project_name": manifest["name"],
            "gns3_version": manifest["gns3_version"],
            "format_revision": manifest["format_revision"],
            "topology_counts": manifest["topology_counts"],
            "member_summary": archive["member_summary"],
            "snapshot_import": archive["snapshot_import"],
            "local_path_exposed": False,
        },
        "proposed_project": {
            "project_id": plan["new_project_id"],
            "name": plan["name"],
            "expected_status": "closed",
            "auto_open": False,
            "auto_start": False,
        },
        "new_project_id": plan["new_project_id"],
        "target_preflight": {
            "server": sanitize_server_origin(plan["server"]),
            "gns3_version": target_state["target_version"],
            "source_version_matches_target": manifest["gns3_version"]
            == target_state["target_version"],
            "templates": {
                "required_count": len(dependencies["template_ids"])
                + dependencies["template_ids_omitted"],
                "present": present_templates[:100],
                "present_omitted": max(0, len(present_templates) - 100),
                "missing_ids": [
                    template_id
                    for template_id in dependencies["template_ids"]
                    if template_id not in target_templates
                ],
                "omitted_references": dependencies["template_ids_omitted"],
            },
            "compute_assignment": {
                "source_ids": dependencies["compute_ids"],
                "source_ids_omitted": dependencies["compute_ids_omitted"],
                "target_connected_candidates": [
                    {
                        "compute_id": item["compute_id"],
                        "name": item["name"],
                        "state": item["state"],
                    }
                    for item in target_computes
                ],
                "target_connected_candidates_omitted": max(
                    0, len(target_state["connected_computes"]) - len(target_computes)
                ),
                "assignment": "automatic_by_GNS3; the import route exposes no compute selector",
            },
            "asset_references": {
                "items": asset_items,
                "omitted_count": dependencies["asset_references_omitted"]
                + max(0, len(dependencies["asset_basename_references"]) - len(asset_items)),
                "availability": "not_proven_by_archive_or_controller_catalog",
            },
        },
        "image_import": {
            "archive_file_count": archive["snapshot_import"]["image_file_count_aggregate"],
            "explicit_opt_in": plan["allow_image_import"],
            "target_catalog_inventory_count": target_state["image_inventory_count"],
            "target_catalog_inventory_status": target_state["image_inventory_status"],
            "filesystem_collision_check": False,
            "effect": (
                "GNS3 may add missing files to its controller-wide image catalog; existing paths are not overwritten and may remain the assets in use."
            ),
        },
        "blockers": blockers,
        "effects": [
            "Send one ZIP archive to POST /v3/projects/{new_project_id}/import after explicit confirmation.",
            "GNS3 creates a new project, regenerates topology object IDs and leaves the project closed with auto-open/auto-start disabled.",
            "GNS3 rewrites each validated direct snapshot archive for the new project; nested snapshot trees are blocked.",
            "GNS3 assigns compute targets automatically and may create remote compute project directories or transfer project files.",
            "Image members are included only after allow_image_import=true; imported files can affect the controller-wide image catalog.",
            "No project is opened, no node is started, and the current MCP project selection is not changed.",
        ],
        "caveats": [
            "The route requires Project.Allocate; this preflight cannot prove the caller's effective resource-pool permission.",
            "The visible project inventory may be filtered by GNS3 permissions, so collision checks cover only projects returned to this account.",
            "The target server version is reported for review; a version mismatch is not a proof of incompatibility or compatibility.",
            "GNS3 may rename a project if another project takes the requested name after preflight; the API has no conditional name reservation.",
            "The GNS3 import route has no upload cap or transaction/rollback. MCP caps and hashes the streamed source but cannot undo partial controller or remote-compute side effects.",
            "Image catalog inventory cannot prove exact filesystem path collisions; existing files may take precedence over the archive copy.",
            "Separate project/template/compute reads are not an atomic snapshot, and compute capacity or guest readiness is not reserved or proven.",
            "If a POST times out or errors and the exact UUID is not visible, the result remains uncertain; do not retry until controller and compute side effects are inspected.",
        ],
        "confirmation_required": True,
        "plan_hmac_sha256": plan_hmac,
        "confirmation_scope": "This process-local HMAC expires when the MCP server restarts.",
        "message": message or "No project archive has been imported.",
        "required_privilege": "Project.Allocate",
        "next_action": "Review the archive, target dependencies and side effects. Repeat with the same new_project_id, name and options, confirm=true, and this plan_hmac_sha256.",
    }
    serialized = json.dumps(output, indent=2, ensure_ascii=False, allow_nan=False)
    if len(serialized.encode("utf-8")) <= _MAX_OUTPUT_BYTES:
        return serialized
    compact = {
        "status": status,
        "dry_run": True,
        "new_project_id": plan["new_project_id"],
        "project_name": plan["name"],
        "archive_sha256": archive["archive"]["sha256"],
        "format_revision": manifest["format_revision"],
        "topology_counts": manifest["topology_counts"],
        "blockers": blockers,
        "plan_hmac_sha256": plan_hmac,
        "confirmation_required": True,
        "output_truncated": True,
        "message": "The detailed preflight exceeded the output cap; no import was started.",
        "next_action": "Reduce archive dependency counts or review the archive with project_archive(action='inspect').",
    }
    return json.dumps(compact, indent=2, ensure_ascii=False, allow_nan=False)


def _result(
    status: str,
    message: str,
    *,
    retry_guidance: str,
    **extra: Any,
) -> str:
    payload = {
        "status": status,
        "message": message,
        "retry_guidance": retry_guidance,
        **extra,
    }
    return json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False)


async def _reconcile_project(
    gns3: IGns3Client, project_id: str
) -> tuple[dict[str, Any] | None, str | None]:
    deadline = time.monotonic() + 10
    last_error: str | None = None
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None, last_error or "project_uuid_not_visible"
        try:
            projects = await asyncio.wait_for(
                gns3.get_projects(max_response_bytes=_MAX_JSON_RESPONSE_BYTES),
                timeout=min(30, remaining),
            )
            if (
                not isinstance(projects, list)
                or len(projects) > _MAX_PROJECTS
                or any(not isinstance(item, dict) for item in projects)
            ):
                return None, "invalid_project_inventory"
            matches = [item for item in projects if item.get("project_id") == project_id]
            if len(matches) > 1:
                return None, "duplicate_project_uuid"
            if matches:
                project = matches[0]
                name = project.get("name")
                status = project.get("status")
                if (
                    not isinstance(name, str)
                    or any(
                        unicodedata.category(char) in {"Cc", "Cf", "Cs"} for char in name
                    )
                    or not isinstance(status, str)
                    or any(unicodedata.category(char) in {"Cc", "Cf", "Cs"} for char in status)
                ):
                    return None, "incomplete_project_identity"
                return {"project_id": project_id, "name": name, "status": status}, None
            last_error = "project_uuid_not_visible"
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            last_error = f"project_inventory_{type(exc).__name__}"
        if time.monotonic() >= deadline:
            return None, last_error
        await asyncio.sleep(min(1, max(0, deadline - time.monotonic())))


async def project_archive_import_impl(
    gns3: IGns3Client,
    *,
    file_path: str,
    name: str | None = None,
    new_project_id: str | None = None,
    allow_image_import: bool = False,
    confirm: bool = False,
    expected_plan_hmac_sha256: str | None = None,
) -> str:
    """Preview or confirm one bounded archive import as a distinct GNS3 project."""
    if type(allow_image_import) is not bool or type(confirm) is not bool:
        return create_error_response(
            error="allow_image_import and confirm must be booleans",
            error_code=ErrorCode.INVALID_PARAMETER.value,
        )
    try:
        limits = _load_limits()
        timeout = _import_timeout_seconds()
        candidate = _archive_path(file_path, limits)
        archive = await _inspect_source(candidate, limits)
        source_name = _project_name(archive["project"]["name"])
        requested_name = _project_name(source_name if name is None else name)
        target_id = str(uuid4()) if new_project_id is None else _canonical_uuid(
            new_project_id, "new_project_id"
        )
        if UUID(target_id).version != 4:
            raise ValueError("new_project_id must be a version 4 UUID")
        target_state = await _read_target_state(
            gns3,
            new_project_id=target_id,
            name=requested_name,
            inspect_images=(
                allow_image_import
                and archive["snapshot_import"]["image_file_count_aggregate"] > 0
            ),
        )
        plan, plan_hmac, blockers = _build_plan(
            gns3,
            candidate=candidate,
            archive=archive,
            target_state=target_state,
            new_project_id=target_id,
            name=requested_name,
            allow_image_import=allow_image_import,
            max_bytes=limits.max_archive_bytes,
            timeout=timeout,
        )
    except PermissionError:
        return create_error_response(
            error="Project archive import is disabled or the source path is not allowed",
            error_code=ErrorCode.INVALID_PARAMETER.value,
            details="Configure GNS3_PROJECT_ARCHIVE_ALLOWED_DIRS and choose a regular .gns3project inside it.",
        )
    except FileNotFoundError:
        return create_error_response(
            error="Project archive source was not found",
            error_code=ErrorCode.INVALID_PARAMETER.value,
        )
    except _ArchiveFailure as exc:
        return _result(
            "blocked",
            "The source archive did not pass bounded validation; no upload was started.",
            retry_guidance="Correct or replace the archive, then request a fresh preview.",
            details=redacted_exception_summary(exc, label="Project archive source validation"),
        )
    except _ProjectImportPreflightError as exc:
        return _result(
            "blocked",
            "The archive or target controller could not be preflighted safely; no upload was started.",
            retry_guidance="Resolve the inventory problem and request a fresh preview.",
            details=redacted_exception_summary(exc, label="Project archive import preflight"),
        )
    except (OSError, ValueError) as exc:
        return create_error_response(
            error="Project archive import input or configuration is invalid",
            error_code=ErrorCode.INVALID_PARAMETER.value,
            details="The source path, archive limits, timeout, UUID, or project name failed validation.",
            suggested_action="Check the configured archive directory and limits, then request a fresh preview.",
        )
    except Exception as exc:
        return _result(
            "blocked",
            "Required archive or target state could not be read; no import was started.",
            retry_guidance="Inspect controller connectivity and local archive access, then request a fresh preview.",
            details=f"Read failure category: {type(exc).__name__}.",
        )

    if blockers:
        return _preview(
            plan,
            target_state,
            blockers,
            plan_hmac,
            status="blocked",
            message="No archive was sent. Resolve every blocker and request a new preview.",
        )
    if not confirm:
        return _preview(plan, target_state, blockers, plan_hmac)
    if new_project_id is None:
        return _preview(
            plan,
            target_state,
            blockers,
            plan_hmac,
            status="confirmation_required",
            message="Confirmation must repeat the exact new_project_id returned by the preview.",
        )
    if expected_plan_hmac_sha256 is None:
        return _preview(
            plan,
            target_state,
            blockers,
            plan_hmac,
            status="confirmation_required",
            message="Import requires the exact process-local HMAC returned by the latest preview.",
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
            target_state,
            blockers,
            plan_hmac,
            status="plan_changed",
            message="The archive, controller inventory, target UUID, name or image policy changed since preview; nothing was imported.",
        )

    try:
        ensure_mutations_allowed("GNS3 project archive import")
    except MutationPolicyError:
        return _result(
            "blocked_by_policy",
            "Project archive import is blocked by mutation policy.",
            retry_guidance="Use an MCP process whose mutation policy permits project imports.",
        )

    try:
        confirmed_state = await _read_target_state(
            gns3,
            new_project_id=target_id,
            name=requested_name,
            inspect_images=(
                allow_image_import
                and archive["snapshot_import"]["image_file_count_aggregate"] > 0
            ),
        )
    except Exception as exc:
        return _result(
            "failed",
            "The target controller could not be rechecked before import; no POST was sent.",
            retry_guidance="Restore a complete controller inventory and request a new preview.",
            details=f"Read failure category: {type(exc).__name__}.",
        )
    confirmed_plan, confirmed_hmac, confirmed_blockers = _build_plan(
        gns3,
        candidate=candidate,
        archive=archive,
        target_state=confirmed_state,
        new_project_id=target_id,
        name=requested_name,
        allow_image_import=allow_image_import,
        max_bytes=limits.max_archive_bytes,
        timeout=timeout,
    )
    if confirmed_blockers or not hmac.compare_digest(confirmed_hmac, plan_hmac):
        return _preview(
            confirmed_plan,
            confirmed_state,
            confirmed_blockers,
            confirmed_hmac,
            status="plan_changed" if not confirmed_blockers else "blocked",
            message="Target state changed or a blocker appeared before import; no POST was sent.",
        )

    archive_file: BinaryIO | None = None
    request_started = False
    response_data: dict[str, Any] | None = None
    request_error: Exception | None = None
    request_cancelled: asyncio.CancelledError | None = None
    try:
        opened_candidate, archive_file, opened_stat = _open_allowed_file(file_path, limits)
        if (
            opened_candidate != candidate
            or opened_stat.st_size != archive["archive"]["compressed_bytes"]
        ):
            return _result(
                "failed",
                "The source archive changed after confirmation; no import request was sent.",
                retry_guidance="Inspect the current file and request a fresh preview.",
            )
        request_started = True
        response_data = await asyncio.wait_for(
            gns3.import_project_archive(
                target_id,
                requested_name,
                archive_file,
                archive["archive"]["compressed_bytes"],
                archive_sha256=archive["archive"]["sha256"],
                max_bytes=limits.max_archive_bytes,
                timeout=timeout,
            ),
            timeout=timeout,
        )
    except asyncio.CancelledError as exc:
        # The POST may already have reached GNS3. Preserve cancellation, but
        # first close the local source and make one bounded read-only attempt
        # to observe the exact UUID before the tool task exits.
        request_cancelled = exc
    except Exception as exc:
        request_error = exc
    finally:
        if archive_file is not None:
            archive_file.close()

    if request_cancelled is not None:
        reconciliation = asyncio.create_task(_reconcile_project(gns3, target_id))
        try:
            await asyncio.shield(reconciliation)
        except asyncio.CancelledError:
            # A second cancellation must still stop this tool. Shield keeps
            # the bounded reconciliation read alive without retrying the POST.
            raise
        raise request_cancelled

    if not request_started:
        return _result(
            "failed",
            "The import request could not be prepared; no POST was sent.",
            retry_guidance="Check the allowlisted source file and request a fresh preview.",
            details=f"Preparation failure category: {type(request_error).__name__ if request_error else 'unknown'}.",
        )

    observed_project, reconciliation_error = await _reconcile_project(gns3, target_id)
    response_project_id = (
        response_data.get("project_id") if isinstance(response_data, dict) else None
    )
    response_name = response_data.get("name") if isinstance(response_data, dict) else None
    response_matches = response_project_id == target_id and response_name == requested_name
    if observed_project is None:
        return _result(
            "uncertain",
            "The import POST ended without a matching visible project; GNS3 may still have partial controller or remote-compute side effects.",
            retry_guidance="Do not retry. Inspect the exact project UUID, controller storage and compute projects before deciding what to do.",
            requested_project_id=target_id,
            post_error_category=type(request_error).__name__ if request_error else None,
            reconciliation=reconciliation_error,
            post_response_identity_valid=response_matches,
        )

    identity_matches = observed_project["name"] == requested_name
    closed = observed_project["status"].casefold() == "closed"
    if identity_matches and closed:
        return _result(
            "created",
            "The exact new project UUID is visible and closed on the target controller.",
            retry_guidance="Do not repeat the import. Review the created project and its dependencies before opening it.",
            project=observed_project,
            response_identity_valid=response_matches,
            reconciled_after_error=request_error is not None,
            post_error_category=type(request_error).__name__ if request_error else None,
        )
    return _result(
        "partial",
        "GNS3 created the requested UUID, but the observed project name or state differs from the confirmed plan.",
        retry_guidance="Do not retry. Inspect this project and any remote-compute/image side effects before corrective action.",
        project=observed_project,
        response_identity_valid=response_matches,
        post_error_category=type(request_error).__name__ if request_error else None,
    )
