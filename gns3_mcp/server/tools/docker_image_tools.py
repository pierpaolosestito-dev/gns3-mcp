"""Tools for Docker images managed by a specific GNS3 compute."""

import asyncio
import hashlib
import json
import os
import re
import tarfile
import uuid
from pathlib import Path
from stat import S_ISREG
from typing import TYPE_CHECKING, Any, BinaryIO

from error_utils import create_error_response
from image_upload_tools import resolve_allowed_upload_file
from models import ComputeDockerImageInfo, ErrorCode

if TYPE_CHECKING:
    from interfaces import IGns3Client
    from notification_manager import NotificationManager

MAX_DOCKER_MANIFEST_BYTES = 1024 * 1024
MAX_DOCKER_ARCHIVE_PREFIX_ENTRIES = 16
MAX_DOCKER_ARCHIVE_PREFIX_BYTES = 1024 * 1024
DOCKER_IMAGE_NAME_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._/:@-]*$"


def _error(
    message: str,
    details: str,
    code: ErrorCode = ErrorCode.GNS3_API_ERROR,
    suggested_action: str | None = None,
) -> str:
    return create_error_response(
        error=message,
        error_code=code.value,
        details=details,
        suggested_action=suggested_action
        or (
            "Use compute_inventory(action='list') to find a compute ID, including 'local' when present, "
            "then check that the compute is connected and supports Docker."
        ),
    )


def _docker_pull_plan_sha256(
    compute_id: str,
    image: str,
    existing: list[ComputeDockerImageInfo],
    update_existing: bool,
) -> str:
    payload = {
        "compute_id": compute_id,
        "image": image,
        "existing_images": [
            item.model_dump(mode="json", exclude_none=False)
            for item in sorted(existing, key=lambda image: (image.image, image.id or ""))
        ],
        "update_existing": update_existing,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _hash_archive_file(image_file: BinaryIO, expected_size: int, max_bytes: int) -> str:
    stat_before = os.fstat(image_file.fileno())
    if not S_ISREG(stat_before.st_mode):
        raise ValueError("Docker archive is not a regular file")
    if stat_before.st_size <= 0 or stat_before.st_size > max_bytes:
        raise ValueError(f"Docker archive size is outside the allowed limit ({max_bytes} bytes)")
    if stat_before.st_size != expected_size:
        raise ValueError("Docker archive size changed after preview; request a new preview")

    hasher = hashlib.sha256()
    total = 0
    while chunk := image_file.read(1024 * 1024):
        total += len(chunk)
        hasher.update(chunk)
    stat_after = os.fstat(image_file.fileno())
    if total != expected_size or stat_after.st_size != expected_size:
        raise ValueError("Docker archive changed while its checksum was being calculated")
    if stat_after.st_mtime_ns != stat_before.st_mtime_ns:
        raise ValueError("Docker archive was modified while its checksum was being calculated")
    return hasher.hexdigest()


def _docker_load_plan_sha256(
    compute_id: str,
    filename: str,
    file_size: int,
    archive_sha256: str,
    existing: list[ComputeDockerImageInfo],
    archive_tags: list[str],
    allow_replace: bool,
) -> str:
    payload = {
        "compute_id": compute_id,
        "filename": filename,
        "file_size": file_size,
        "archive_sha256": archive_sha256,
        "existing_images": [
            item.model_dump(mode="json", exclude_none=False)
            for item in sorted(existing, key=lambda image: (image.image, image.id or ""))
        ],
        "archive_tags": archive_tags,
        "allow_replace": allow_replace,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _docker_delete_plan_sha256(
    compute_id: str,
    image: str,
    image_info: list[ComputeDockerImageInfo],
    referenced_templates: list[dict[str, Any]],
    force: bool,
) -> str:
    payload = {
        "compute_id": compute_id,
        "image": image,
        "image_info": [item.model_dump(mode="json", exclude_none=False) for item in image_info],
        "referenced_templates": referenced_templates,
        "force": force,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _canonical_docker_reference(image: str) -> str:
    """Match the image-name normalization used by the GNS3 3.1 controller."""
    reference = image.strip()
    if "/" in reference:
        registry, _, remainder = reference.partition("/")
        if registry == "localhost" or "." in registry or ":" in registry:
            reference = remainder
    if "@" in reference:
        repository, _, digest = reference.rpartition("@")
        if not repository:
            return reference
        repository = repository.partition(":")[0]
        canonical_repository = f"library/{repository}" if "/" not in repository else repository
        return f"{canonical_repository}@{digest}"
    repository, separator, tag = reference.rpartition(":")
    if not separator or not repository:
        repository, tag = reference, "latest"
    canonical_repository = f"library/{repository}" if "/" not in repository else repository
    return f"{canonical_repository}:{tag or 'latest'}"


def _inspect_docker_save_archive(image_file: BinaryIO) -> tuple[list[str], int]:
    """Read only Docker's bounded manifest.json, without extracting archive members."""
    image_file.seek(0)
    is_gzip = image_file.read(2) == b"\x1f\x8b"
    image_file.seek(0)
    mode = "r|gz" if is_gzip else "r|"
    manifest_data: bytes | None = None
    try:
        with tarfile.open(fileobj=image_file, mode=mode) as archive:
            for index, member in enumerate(archive, start=1):
                if index > MAX_DOCKER_ARCHIVE_PREFIX_ENTRIES:
                    raise ValueError("Docker archive manifest is too far from the start of the archive")
                if archive.offset > MAX_DOCKER_ARCHIVE_PREFIX_BYTES:
                    raise ValueError("Docker archive prefix exceeds the manifest scan limit")
                if member.size > MAX_DOCKER_ARCHIVE_PREFIX_BYTES:
                    raise ValueError("Docker archive prefix entry exceeds the manifest scan limit")
                if member.isdir():
                    continue
                if member.name not in {"manifest.json", "./manifest.json"}:
                    raise ValueError("Expected manifest.json before Docker image layer data")
                if not member.isfile():
                    raise ValueError("Docker archive manifest must be a regular file")
                if member.size <= 0 or member.size > MAX_DOCKER_MANIFEST_BYTES:
                    raise ValueError(
                        f"Docker archive manifest must be between 1 and {MAX_DOCKER_MANIFEST_BYTES} bytes"
                    )
                source = archive.extractfile(member)
                if source is None:
                    raise ValueError("Docker archive manifest could not be read")
                manifest_data = source.read(MAX_DOCKER_MANIFEST_BYTES + 1)
                if len(manifest_data) != member.size:
                    raise ValueError("Docker archive manifest ended before its declared size")
                break
    except (tarfile.TarError, EOFError, OSError) as exc:
        raise ValueError(f"Invalid or unreadable Docker save tar/gzip archive: {exc}") from exc
    finally:
        image_file.seek(0)

    if manifest_data is None:
        raise ValueError("Docker save archive does not contain a root manifest.json")
    try:
        manifest = json.loads(manifest_data)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Docker archive manifest is not valid JSON: {exc}") from exc
    if not isinstance(manifest, list) or not manifest or len(manifest) > 10000:
        raise ValueError("Docker archive manifest must contain between 1 and 10000 image entries")

    tags: set[str] = set()
    for entry in manifest:
        if not isinstance(entry, dict):
            raise ValueError("Docker archive manifest entries must be objects")
        repo_tags = entry.get("RepoTags")
        if repo_tags is None:
            continue
        if not isinstance(repo_tags, list) or any(
            not isinstance(tag, str)
            or not tag.strip()
            or ".." in tag
            or re.fullmatch(DOCKER_IMAGE_NAME_PATTERN, tag) is None
            for tag in repo_tags
        ):
            raise ValueError("Docker archive RepoTags must contain only safe Docker image references")
        tags.update(tag.strip() for tag in repo_tags)
    return sorted(tags), len(manifest)


async def docker_image_inventory_impl(gns3: "IGns3Client", compute_id: str) -> str:
    """Read Docker images on one explicitly selected compute."""
    if not isinstance(compute_id, str) or not compute_id.strip():
        return _error(
            "Missing compute ID",
            "compute_id is required; use the ID returned by compute_inventory(action='list').",
            ErrorCode.MISSING_PARAMETER,
        )
    compute_id = compute_id.strip()
    if len(compute_id) > 255 or any(ord(char) < 32 for char in compute_id):
        return _error(
            "Invalid compute ID",
            "compute_id must be at most 255 characters and contain no control characters.",
            ErrorCode.INVALID_PARAMETER,
        )

    try:
        raw_images: Any = await gns3.get_compute_docker_images(compute_id)
        if not isinstance(raw_images, list):
            raise ValueError("GNS3 Docker image inventory response must be a JSON array")
        images = [ComputeDockerImageInfo.model_validate(item) for item in raw_images]
        return json.dumps(
            {
                "scope": "compute_docker_image_inventory",
                "compute_id": compute_id,
                "count": len(images),
                "images": [item.model_dump(mode="json", exclude_none=False) for item in images],
                "metadata_note": "size is reported in bytes; created is returned as reported by GNS3.",
                "mutated": False,
            },
            indent=2,
            ensure_ascii=False,
        )
    except Exception as exc:
        return _error(
            "Failed to list Docker images on the selected compute",
            str(exc),
        )


async def docker_image_pull_impl(
    gns3: "IGns3Client",
    notifications: "NotificationManager",
    compute_id: str,
    image: str,
    confirm: bool = False,
    update_existing: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview and start a Docker pull, never treating HTTP acceptance as completion."""
    if not isinstance(compute_id, str) or not compute_id.strip() or len(compute_id) > 255:
        return _error(
            "Invalid compute ID",
            "compute_id must be a non-empty explicit ID returned by compute_inventory(action='list').",
            ErrorCode.INVALID_PARAMETER,
        )
    compute_id = compute_id.strip()
    if not isinstance(image, str) or not image.strip() or len(image) > 512:
        return _error("Invalid Docker image reference", "image must contain 1 to 512 characters.", ErrorCode.INVALID_PARAMETER)
    image = image.strip()
    if any(char.isspace() or ord(char) < 32 for char in image):
        return _error("Invalid Docker image reference", "image must not contain whitespace or control characters.", ErrorCode.INVALID_PARAMETER)
    if not isinstance(update_existing, bool) or not isinstance(confirm, bool):
        return _error("Invalid confirmation options", "confirm and update_existing must be boolean.", ErrorCode.INVALID_PARAMETER)

    try:
        raw_images: Any = await gns3.get_compute_docker_images(compute_id)
        if not isinstance(raw_images, list):
            raise ValueError("GNS3 Docker image inventory response must be a JSON array")
        inventory = [ComputeDockerImageInfo.model_validate(item) for item in raw_images]
        existing = sorted(
            (item for item in inventory if item.image == image),
            key=lambda item: (item.image, item.id or ""),
        )
    except Exception as exc:
        return _error("Unable to inspect Docker images before pull", str(exc))

    if existing and not update_existing:
        return json.dumps(
            {
                "status": "conflict",
                "compute_id": compute_id,
                "image": image,
                "existing_images": [item.model_dump(mode="json") for item in existing],
                "message": "This exact image reference is already installed; set update_existing=true to explicitly pull/update it.",
                "pull_started": False,
            },
            indent=2,
            ensure_ascii=False,
        )
    if update_existing and not existing:
        return _error(
            "Docker image is not installed",
            "update_existing=true is only valid when the exact image reference exists in the selected compute inventory.",
            ErrorCode.INVALID_PARAMETER,
        )

    plan_sha256 = _docker_pull_plan_sha256(compute_id, image, existing, update_existing)
    preview = {
        "status": "preview",
        "operation": "docker_image_pull_or_update",
        "compute_id": compute_id,
        "image": image,
        "update_existing": update_existing,
        "existing_images": [item.model_dump(mode="json") for item in existing],
        "plan_sha256": plan_sha256,
        "confirmation_required": True,
        "mutable_tag_note": "Tags can point to changed content; use a digest reference when reproducibility matters.",
    }
    if not confirm:
        preview["next_action"] = "Repeat with confirm=true and this plan_sha256 to submit the pull."
        return json.dumps(preview, indent=2, ensure_ascii=False)
    if expected_plan_sha256 != plan_sha256:
        return _error(
            "Docker pull plan changed or was not confirmed",
            "Re-run without confirm and use the current plan_sha256 after reviewing the compute, image, and existing inventory.",
            ErrorCode.INVALID_PARAMETER,
        )

    notification_status = notifications.status()
    if (
        not notification_status.get("subscribed")
        or notification_status.get("scope") != "controller"
        or not notification_status.get("connected")
    ):
        return _error(
            "Controller notifications are required before Docker pull",
            "Subscribe with notification(action='subscribe') and ensure notification(action='status') reports a connected controller scope. No pull was submitted.",
            ErrorCode.INVALID_PARAMETER,
        )

    # Prevent a stale preview from silently updating/replacing a changed reference.
    try:
        current_raw: Any = await gns3.get_compute_docker_images(compute_id)
        if not isinstance(current_raw, list):
            raise ValueError("GNS3 Docker image inventory response must be a JSON array")
        current_inventory = [ComputeDockerImageInfo.model_validate(item) for item in current_raw]
    except Exception as exc:
        return _error(
            "Unable to recheck Docker inventory before pull",
            f"No pull was submitted. Re-run the preview after the inventory is available: {exc}",
        )
        current_existing = sorted(
            (item for item in current_inventory if item.image == image),
            key=lambda item: (item.image, item.id or ""),
        )
    current_sha256 = _docker_pull_plan_sha256(compute_id, image, current_existing, update_existing)
    if current_sha256 != plan_sha256:
        return _error(
            "Docker image inventory changed after preview",
            "No pull was submitted. Re-run the preview and confirm the refreshed plan.",
            ErrorCode.INVALID_PARAMETER,
        )

    progress_id = uuid.uuid4().hex
    try:
        await gns3.pull_compute_docker_image(compute_id, image, progress_id)
        return json.dumps(
            {
                "status": "submitted",
                "compute_id": compute_id,
                "image": image,
                "progress_id": progress_id,
                "pull_completed": False,
                "message": "GNS3 accepted the request. The asynchronous pull is not yet verified as complete.",
                "next_action": "Call docker_image_pull_status with this compute_id, image, and progress_id; or inspect notification(action='read', filter_action='docker.image.pull').",
            },
            indent=2,
            ensure_ascii=False,
        )
    except Exception as exc:
        return _error(
            "Docker pull submission failed or timed out",
            f"The controller may have accepted the request before the error: {exc}. Check correlated notifications and docker_image_inventory before retrying.",
        )


async def docker_image_pull_status_impl(
    gns3: "IGns3Client",
    notifications: "NotificationManager",
    compute_id: str,
    image: str,
    progress_id: str,
    wait_seconds: float = 0,
) -> str:
    """Read one correlated pull event and verify the resulting image inventory."""
    if not isinstance(compute_id, str) or not compute_id.strip():
        return _error("Invalid compute ID", "compute_id is required.", ErrorCode.INVALID_PARAMETER)
    if not isinstance(image, str) or not image.strip():
        return _error("Invalid Docker image reference", "image is required.", ErrorCode.INVALID_PARAMETER)
    if not isinstance(progress_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{8,128}", progress_id):
        return _error("Invalid progress ID", "Use the progress_id returned by docker_image_pull.", ErrorCode.INVALID_PARAMETER)
    if isinstance(wait_seconds, bool) or not isinstance(wait_seconds, int | float) or not 0 <= wait_seconds <= 30:
        return _error("Invalid wait duration", "wait_seconds must be between 0 and 30.", ErrorCode.INVALID_PARAMETER)

    event = notifications.find_event("docker.image.pull", "progress_id", progress_id)
    deadline = asyncio.get_running_loop().time() + wait_seconds
    while event is None and asyncio.get_running_loop().time() < deadline:
        status = notifications.status()
        if not status.get("subscribed") or status.get("scope") != "controller" or not status.get("connected"):
            break
        await asyncio.sleep(min(0.25, max(0, deadline - asyncio.get_running_loop().time())))
        event = notifications.find_event("docker.image.pull", "progress_id", progress_id)

    if event is None:
        return json.dumps(
            {
                "status": "pending_or_unobserved",
                "compute_id": compute_id.strip(),
                "image": image.strip(),
                "progress_id": progress_id,
                "wait_seconds": wait_seconds,
                "message": "No matching pull event is buffered. The operation may still be running, the subscription may have started too late, or its events may have been trimmed.",
                "next_action": "Keep the controller notification subscription active and retry this status query; check docker_image_inventory before submitting another pull.",
            },
            indent=2,
            ensure_ascii=False,
        )

    payload = event.get("event") if isinstance(event.get("event"), dict) else event
    observed_compute_id = payload.get("compute_id")
    observed_image = payload.get("image")
    if observed_compute_id not in (None, compute_id.strip()) or observed_image not in (None, image.strip()):
        return json.dumps(
            {
                "status": "correlation_mismatch",
                "compute_id": compute_id.strip(),
                "image": image.strip(),
                "progress_id": progress_id,
                "event": event,
                "message": "The buffered event carries a different compute or image reference; no inventory verification was attempted.",
            },
            indent=2,
            ensure_ascii=False,
        )
    pull_state = payload.get("status") or payload.get("state") or payload.get("progress")
    terminal_state = (
        pull_state if isinstance(pull_state, str) and pull_state in {"completed", "failed"} else None
    )
    result: dict[str, Any] = {
        "status": terminal_state or "in_progress",
        "compute_id": compute_id.strip(),
        "image": image.strip(),
        "progress_id": progress_id,
        "event": event,
        "pull_completed": terminal_state == "completed",
        "inventory_verified": False,
    }

    if terminal_state == "completed":
        try:
            raw_images: Any = await gns3.get_compute_docker_images(compute_id.strip())
            if not isinstance(raw_images, list):
                raise ValueError("GNS3 Docker image inventory response must be a JSON array")
            images = [ComputeDockerImageInfo.model_validate(item) for item in raw_images]
            matches = [item for item in images if item.image == image.strip()]
            result.update(
                {
                    "inventory_verified": bool(matches),
                    "matching_images": [item.model_dump(mode="json") for item in matches],
                    "verification_note": (
                        "The exact image reference is present in the selected compute inventory."
                        if matches
                        else "GNS3 reported pull completion, but the exact requested reference was not found in the inventory."
                    ),
                }
            )
        except Exception as exc:
            result["verification_error"] = str(exc)
            result["verification_note"] = "The event reports completion, but the post-pull inventory could not be verified."
    return json.dumps(result, indent=2, ensure_ascii=False)


async def docker_image_load_impl(
    gns3: "IGns3Client",
    compute_id: str,
    file_path: str,
    confirm: bool = False,
    allow_replace: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview and stream an allowlisted Docker save archive to one compute."""
    if not isinstance(compute_id, str) or not compute_id.strip():
        return _error("Invalid compute ID", "compute_id is required.", ErrorCode.INVALID_PARAMETER)
    compute_id = compute_id.strip()
    if len(compute_id) > 255 or any(ord(char) < 32 for char in compute_id):
        return _error("Invalid compute ID", "compute_id must contain no control characters and be at most 255 characters.", ErrorCode.INVALID_PARAMETER)
    if not isinstance(file_path, str) or not file_path.strip():
        return _error("Missing Docker archive path", "file_path is required.", ErrorCode.MISSING_PARAMETER)
    if not isinstance(confirm, bool) or not isinstance(allow_replace, bool):
        return _error(
            "Invalid confirmation option",
            "confirm and allow_replace must be boolean.",
            ErrorCode.INVALID_PARAMETER,
        )

    try:
        local_path, file_size, timeout, max_bytes = resolve_allowed_upload_file(file_path)
        with local_path.open("rb") as archive_file:
            archive_sha256 = await asyncio.to_thread(_hash_archive_file, archive_file, file_size, max_bytes)
            archive_tags, archive_image_count = await asyncio.to_thread(
                _inspect_docker_save_archive,
                archive_file,
            )
    except PermissionError as exc:
        return _error(
            "Docker archive path is not allowed",
            str(exc),
            ErrorCode.INVALID_PARAMETER,
            "Configure GNS3_IMAGE_UPLOAD_ALLOWED_DIRS and keep the archive inside one of those directories.",
        )
    except (OSError, ValueError) as exc:
        return _error(
            "Docker archive preflight failed",
            str(exc),
            ErrorCode.INVALID_PARAMETER,
            "Check that file_path points to a regular, non-empty file inside GNS3_IMAGE_UPLOAD_ALLOWED_DIRS and within the configured size limit.",
        )

    try:
        raw_images: Any = await gns3.get_compute_docker_images(compute_id)
        if not isinstance(raw_images, list):
            raise ValueError("GNS3 Docker image inventory response must be a JSON array")
        existing_images = [ComputeDockerImageInfo.model_validate(item) for item in raw_images]
    except Exception as exc:
        return _error("Unable to inspect Docker inventory before archive load", str(exc))

    def _find_tag_conflicts(images: list[ComputeDockerImageInfo]) -> list[dict[str, Any]]:
        conflicts: list[dict[str, Any]] = []
        for tag in archive_tags:
            canonical_tag = _canonical_docker_reference(tag)
            for item in images:
                if _canonical_docker_reference(item.image) == canonical_tag:
                    conflicts.append(
                        {
                            "archive_tag": tag,
                            "installed_image": item.model_dump(mode="json"),
                        }
                    )
        return conflicts

    tag_conflicts = _find_tag_conflicts(existing_images)
    if allow_replace and not tag_conflicts:
        return _error(
            "No Docker tag collision to replace",
            "allow_replace=true is only valid when the archive manifest collides with an installed tag.",
            ErrorCode.INVALID_PARAMETER,
        )

    plan_sha256 = _docker_load_plan_sha256(
        compute_id,
        local_path.name,
        file_size,
        archive_sha256,
        existing_images,
        archive_tags,
        allow_replace,
    )
    preview = {
        "status": "preview",
        "operation": "docker_image_load",
        "compute_id": compute_id,
        "filename": local_path.name,
        "size_bytes": file_size,
        "archive_sha256": archive_sha256,
        "archive_image_count": archive_image_count,
        "archive_tags": archive_tags,
        "tag_conflicts": tag_conflicts,
        "allow_replace": allow_replace,
        "existing_image_count": len(existing_images),
        "max_allowed_bytes": max_bytes,
        "timeout_seconds": timeout,
        "plan_sha256": plan_sha256,
        "confirmation_required": True,
        "archive_effect_note": "The archive may add or replace Docker image tags; inspect the post-load inventory before creating templates or nodes.",
    }
    if not confirm:
        preview["next_action"] = (
            "Review archive tags and conflicts, then repeat with confirm=true and this plan_sha256. "
            "If a tag collision is shown, set allow_replace=true and request a new preview to authorize it."
        )
        return json.dumps(preview, indent=2, ensure_ascii=False)
    if tag_conflicts and not allow_replace:
        return json.dumps(
            {
                "status": "conflict",
                "compute_id": compute_id,
                "filename": local_path.name,
                "tag_conflicts": tag_conflicts,
                "message": "No archive was sent. Set allow_replace=true and request a fresh preview to explicitly authorize these tag replacements.",
            },
            indent=2,
            ensure_ascii=False,
        )
    if expected_plan_sha256 != plan_sha256:
        return _error(
            "Docker archive load plan changed or was not confirmed",
            "Re-run without confirm and use the current plan_sha256 after reviewing the file and compute.",
            ErrorCode.INVALID_PARAMETER,
        )

    try:
        current_raw: Any = await gns3.get_compute_docker_images(compute_id)
        if not isinstance(current_raw, list):
            raise ValueError("GNS3 Docker image inventory response must be a JSON array")
        current_images = [ComputeDockerImageInfo.model_validate(item) for item in current_raw]
    except Exception as exc:
        return _error("Unable to recheck Docker inventory before archive load", f"No archive was sent: {exc}")
    current_plan_sha256 = _docker_load_plan_sha256(
        compute_id,
        local_path.name,
        file_size,
        archive_sha256,
        current_images,
        archive_tags,
        allow_replace,
    )
    if current_plan_sha256 != plan_sha256:
        return _error(
            "Docker inventory changed after archive preview",
            "No archive was sent. Re-run the preview and confirm the refreshed plan.",
            ErrorCode.INVALID_PARAMETER,
        )

    try:
        with local_path.open("rb") as archive_file:
            streamed_source_sha256 = await asyncio.to_thread(
                _hash_archive_file,
                archive_file,
                file_size,
                max_bytes,
            )
            if streamed_source_sha256 != archive_sha256:
                return _error(
                    "Docker archive content changed after preview",
                    "No archive was sent. Request a fresh preview.",
                    ErrorCode.INVALID_PARAMETER,
                )
            current_archive_tags, current_image_count = await asyncio.to_thread(
                _inspect_docker_save_archive,
                archive_file,
            )
            if current_archive_tags != archive_tags or current_image_count != archive_image_count:
                return _error(
                    "Docker archive manifest changed after preview",
                    "No archive was sent. Request a fresh preview.",
                    ErrorCode.INVALID_PARAMETER,
                )
            loaded_sha256 = await gns3.load_compute_docker_image(
                compute_id,
                image_file=archive_file,
                file_size=file_size,
                timeout=timeout,
            )
        if loaded_sha256 != archive_sha256:
            return json.dumps(
                {
                    "status": "loaded_source_changed_during_stream",
                    "compute_id": compute_id,
                    "filename": local_path.name,
                    "archive_sha256_preview": archive_sha256,
                    "archive_sha256_streamed": loaded_sha256,
                    "load_completed": True,
                    "message": "GNS3 accepted the archive, but the streamed bytes no longer match the preview hash.",
                    "next_action": "Inspect docker_image_inventory and the Docker daemon before retrying.",
                },
                indent=2,
                ensure_ascii=False,
            )
    except Exception as exc:
        return _error(
            "Docker archive load failed or timed out",
            f"The compute may have received and partially loaded the archive before the error: {exc}. Inspect docker_image_inventory before retrying.",
        )

    try:
        after_raw: Any = await gns3.get_compute_docker_images(compute_id)
        if not isinstance(after_raw, list):
            raise ValueError("GNS3 Docker image inventory response must be a JSON array")
        after_images = [ComputeDockerImageInfo.model_validate(item) for item in after_raw]
        before_by_reference = {item.image: item.id for item in existing_images}
        added = [item for item in after_images if item.image not in before_by_reference]
        changed = [
            item
            for item in after_images
            if item.image in before_by_reference and item.id != before_by_reference[item.image]
        ]
        verified_tags = [
            tag
            for tag in archive_tags
            if any(
                _canonical_docker_reference(item.image) == _canonical_docker_reference(tag)
                for item in after_images
            )
        ]
        missing_tags = [tag for tag in archive_tags if tag not in verified_tags]
        return json.dumps(
            {
                "status": "loaded",
                "compute_id": compute_id,
                "filename": local_path.name,
                "size_bytes": file_size,
                "archive_sha256": archive_sha256,
                "archive_tags": archive_tags,
                "tag_conflicts": tag_conflicts,
                "archive_image_count": archive_image_count,
                "load_completed": True,
                "inventory_verified": bool(archive_tags) and not missing_tags,
                "verified_archive_tags": verified_tags,
                "missing_archive_tags": missing_tags,
                "verification_note": (
                    "Every manifest RepoTag is present on the selected compute."
                    if archive_tags and not missing_tags
                    else "The archive loaded, but not every manifest RepoTag could be verified in the compute inventory."
                    if archive_tags
                    else "The archive contains no RepoTags; only the post-load inventory snapshot is available."
                ),
                "new_references": [item.model_dump(mode="json") for item in added],
                "changed_image_ids": [item.model_dump(mode="json") for item in changed],
                "inventory_count": len(after_images),
            },
            indent=2,
            ensure_ascii=False,
        )
    except Exception as exc:
        return json.dumps(
            {
                "status": "load_accepted_unverified",
                "compute_id": compute_id,
                "filename": local_path.name,
                "size_bytes": file_size,
                "archive_sha256": archive_sha256,
                "load_completed": True,
                "inventory_verified": False,
                "verification_error": str(exc),
                "next_action": "Check docker_image_inventory before repeating the archive load.",
            },
            indent=2,
            ensure_ascii=False,
        )


async def docker_image_delete_impl(
    gns3: "IGns3Client",
    compute_id: str,
    image: str,
    confirm: bool = False,
    force: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview and safely delete one exact Docker image reference from a compute."""
    if not isinstance(compute_id, str) or not compute_id.strip():
        return _error("Invalid compute ID", "compute_id is required.", ErrorCode.INVALID_PARAMETER)
    compute_id = compute_id.strip()
    if len(compute_id) > 255 or any(ord(char) < 32 for char in compute_id):
        return _error("Invalid compute ID", "compute_id must contain no control characters and be at most 255 characters.", ErrorCode.INVALID_PARAMETER)
    if (
        not isinstance(image, str)
        or not image.strip()
        or len(image) > 512
        or ".." in image
        or re.fullmatch(DOCKER_IMAGE_NAME_PATTERN, image) is None
    ):
        return _error(
            "Invalid Docker image reference",
            "image must match a safe Docker reference and cannot contain '..'. Use the exact reference returned by docker_image_inventory.",
            ErrorCode.INVALID_PARAMETER,
        )
    image = image.strip()
    if not isinstance(confirm, bool) or not isinstance(force, bool):
        return _error("Invalid confirmation options", "confirm and force must be boolean.", ErrorCode.INVALID_PARAMETER)

    async def _read_preflight() -> tuple[list[ComputeDockerImageInfo], list[dict[str, Any]]]:
        raw_images: Any = await gns3.get_compute_docker_images(compute_id)
        raw_templates: Any = await gns3.get_templates()
        if not isinstance(raw_images, list):
            raise ValueError("GNS3 Docker image inventory response must be a JSON array")
        if not isinstance(raw_templates, list):
            raise ValueError("GNS3 template inventory response must be a JSON array")
        images = [ComputeDockerImageInfo.model_validate(item) for item in raw_images]
        exact_images = [item for item in images if item.image == image]
        if not exact_images:
            equivalent = [
                item.image
                for item in images
                if _canonical_docker_reference(item.image) == _canonical_docker_reference(image)
            ]
            if equivalent:
                raise LookupError(
                    f"Reference '{image}' is not an exact inventory value. Use one of: {', '.join(equivalent)}"
                )
            raise LookupError(f"Docker image reference '{image}' is not present on compute '{compute_id}'")

        templates: list[dict[str, Any]] = []
        for template in raw_templates:
            if not isinstance(template, dict):
                raise ValueError("GNS3 template inventory contains a non-object entry")
            if template.get("template_type") != "docker":
                continue
            template_image = template.get("image")
            if (
                isinstance(template_image, str)
                and _canonical_docker_reference(template_image) == _canonical_docker_reference(image)
            ):
                templates.append(
                    {
                        "template_id": template.get("template_id"),
                        "name": template.get("name"),
                        "image": template_image,
                    }
                )
        templates.sort(key=lambda item: (str(item.get("name") or ""), str(item.get("template_id") or "")))
        return exact_images, templates

    try:
        image_info, referenced_templates = await _read_preflight()
    except LookupError as exc:
        return json.dumps(
            {"status": "not_found", "compute_id": compute_id, "image": image, "message": str(exc)},
            indent=2,
            ensure_ascii=False,
        )
    except Exception as exc:
        return _error("Unable to inspect Docker image dependencies", str(exc))

    if force and not referenced_templates:
        return _error(
            "Force is not needed for this image",
            "force=true only overrides GNS3's template-reference guard. Request a normal preview when no template references the image.",
            ErrorCode.INVALID_PARAMETER,
        )
    if referenced_templates and not force:
        return json.dumps(
            {
                "status": "blocked_by_template_references",
                "compute_id": compute_id,
                "image": image,
                "image_info": [item.model_dump(mode="json") for item in image_info],
                "referenced_by_templates": referenced_templates,
                "force_required": True,
                "force_warning": "force=true bypasses only this template guard and can leave those templates unable to start nodes.",
                "container_guard_note": "GNS3 still rejects deletion if any Docker container, including stopped nodes, uses the image.",
                "delete_started": False,
            },
            indent=2,
            ensure_ascii=False,
        )

    plan_sha256 = _docker_delete_plan_sha256(
        compute_id,
        image,
        image_info,
        referenced_templates,
        force,
    )
    preview = {
        "status": "preview",
        "operation": "docker_image_delete",
        "compute_id": compute_id,
        "image": image,
        "image_info": [item.model_dump(mode="json") for item in image_info],
        "referenced_by_templates": referenced_templates,
        "force": force,
        "plan_sha256": plan_sha256,
        "confirmation_required": True,
        "container_guard_note": "GNS3 may reject deletion if a Docker container, including a stopped node, uses the image; force does not bypass this compute-side guard.",
        "force_warning": (
            "This deletion can leave the listed Docker templates unable to start nodes."
            if force
            else None
        ),
    }
    if not confirm:
        preview["next_action"] = "Repeat with confirm=true and this plan_sha256 to delete the image."
        return json.dumps(preview, indent=2, ensure_ascii=False)
    if expected_plan_sha256 != plan_sha256:
        return _error(
            "Docker delete plan changed or was not confirmed",
            "Re-run without confirm and use the current plan_sha256 after reviewing the compute, image, and template references.",
            ErrorCode.INVALID_PARAMETER,
        )

    try:
        current_images, current_templates = await _read_preflight()
    except Exception as exc:
        return _error(
            "Unable to recheck Docker dependencies before delete",
            f"No delete was submitted. Re-run the preview after the inventory is available: {exc}",
        )
    current_sha256 = _docker_delete_plan_sha256(
        compute_id,
        image,
        current_images,
        current_templates,
        force,
    )
    if current_sha256 != plan_sha256:
        return _error(
            "Docker image or template references changed after preview",
            "No delete was submitted. Re-run the preview and confirm the refreshed plan.",
            ErrorCode.INVALID_PARAMETER,
        )

    try:
        await gns3.delete_compute_docker_image(compute_id, image, force=force)
    except Exception as exc:
        try:
            after_error_images: Any = await gns3.get_compute_docker_images(compute_id)
            if not isinstance(after_error_images, list):
                raise ValueError("GNS3 Docker image inventory response must be a JSON array")
            remains = any(
                ComputeDockerImageInfo.model_validate(item).image == image
                for item in after_error_images
            )
        except Exception as reconcile_exc:
            return json.dumps(
                {
                    "status": "delete_outcome_unknown",
                    "compute_id": compute_id,
                    "image": image,
                    "delete_error": str(exc),
                    "reconcile_error": str(reconcile_exc),
                    "next_action": "Check docker_image_inventory before retrying; the DELETE may have completed.",
                },
                indent=2,
                ensure_ascii=False,
            )
        if not remains:
            return json.dumps(
                {
                    "status": "deleted_reconciled",
                    "compute_id": compute_id,
                    "image": image,
                    "delete_error": str(exc),
                    "inventory_verified_absent": True,
                    "message": "DELETE returned an error or timed out, but the exact image reference is absent from the compute inventory.",
                },
                indent=2,
                ensure_ascii=False,
            )
        return json.dumps(
            {
                "status": "delete_failed_or_conflicted",
                "compute_id": compute_id,
                "image": image,
                "delete_error": str(exc),
                "inventory_verified_present": True,
                "referenced_by_templates": referenced_templates,
                "container_guard_note": "GNS3 may reject images used by a container, including a stopped Docker node.",
                "next_action": "Resolve the reported template/container dependency, then request a new preview; do not retry blindly.",
            },
            indent=2,
            ensure_ascii=False,
        )

    try:
        after_raw: Any = await gns3.get_compute_docker_images(compute_id)
        if not isinstance(after_raw, list):
            raise ValueError("GNS3 Docker image inventory response must be a JSON array")
        remaining = [
            ComputeDockerImageInfo.model_validate(item)
            for item in after_raw
            if isinstance(item, dict) and item.get("image") == image
        ]
        return json.dumps(
            {
                "status": "deleted" if not remaining else "delete_accepted_unverified",
                "compute_id": compute_id,
                "image": image,
                "inventory_verified_absent": not remaining,
                "remaining_images": [item.model_dump(mode="json") for item in remaining],
                "referenced_templates": referenced_templates,
                "force": force,
                "message": (
                    "The exact image reference is absent from the selected compute inventory."
                    if not remaining
                    else "GNS3 returned success but the image reference remains in the compute inventory."
                ),
            },
            indent=2,
            ensure_ascii=False,
        )
    except Exception as exc:
        return json.dumps(
            {
                "status": "delete_accepted_unverified",
                "compute_id": compute_id,
                "image": image,
                "inventory_verified_absent": False,
                "verification_error": str(exc),
                "referenced_templates": referenced_templates,
                "force": force,
                "next_action": "Check docker_image_inventory before attempting another delete.",
            },
            indent=2,
            ensure_ascii=False,
        )
