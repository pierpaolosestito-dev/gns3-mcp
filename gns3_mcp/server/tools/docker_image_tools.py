"""Tools for Docker images managed by a specific GNS3 compute."""

import asyncio
import hashlib
import json
import math
import os
import re
import tarfile
import uuid
from pathlib import Path
from stat import S_ISREG
from typing import TYPE_CHECKING, Any, BinaryIO

from error_utils import create_error_response, redacted_exception_summary
from image_upload_tools import resolve_allowed_upload_file
from models import ComputeDockerImageInfo, ErrorCode
from operation_receipts import active_operation_receipt
from tools.compute_inventory_common import (
    COMPUTE_INVENTORY_DEADLINE_SECONDS,
    COMPUTE_INVENTORY_RECORD_LIMIT,
    COMPUTE_INVENTORY_REQUEST_TIMEOUT_SECONDS,
    COMPUTE_INVENTORY_RESPONSE_BYTES,
    bounded_compute_inventory_json,
)

if TYPE_CHECKING:
    from docker_pull_tracker import DockerPullTracker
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


def _docker_pull_inventory_fingerprint(
    images: list[ComputeDockerImageInfo], image: str
) -> tuple[str, int]:
    """Fingerprint only exact-reference records; retain neither inventory nor event payloads."""
    matches = sorted(
        (item for item in images if item.image == image),
        key=lambda item: (item.image, item.id or ""),
    )
    canonical = json.dumps(
        [item.model_dump(mode="json", exclude_none=False) for item in matches],
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest(), len(matches)


def _docker_pull_event_advisory(
    notifications: "NotificationManager", compute_id: str, image: str
) -> dict[str, Any]:
    """Return only sanitized exact-target event hints; these are not operation correlation."""
    try:
        status = notifications.status()
        if (
            not status.get("subscribed")
            or status.get("scope") != "controller"
            or not status.get("connected")
        ):
            return {
                "available": False,
                "advisory_only": True,
                "matching_event_count": 0,
                "state": "not_connected",
            }

        buffered = notifications.read(
            mode="all", filter_action="docker.image.pull", limit=100
        )
        events = buffered.get("events") if isinstance(buffered, dict) else None
        if not isinstance(events, list):
            return {
                "available": False,
                "advisory_only": True,
                "matching_event_count": 0,
                "state": "unavailable",
            }

        matches: list[tuple[str | None, str | None]] = []
        allowed_states = {
            "started",
            "pulling",
            "downloading",
            "extracting",
            "in_progress",
            "completed",
            "failed",
            "error",
            "success",
        }
        for event in events:
            if not isinstance(event, dict) or event.get("action") != "docker.image.pull":
                continue
            payload = event.get("event")
            if not isinstance(payload, dict):
                continue
            if payload.get("compute_id") != compute_id or payload.get("image") != image:
                continue
            raw_state = payload.get("status") or payload.get("state") or payload.get("progress")
            safe_state = raw_state if isinstance(raw_state, str) and raw_state in allowed_states else "unknown"
            received_at = event.get("_received_at")
            safe_received_at = received_at[:64] if isinstance(received_at, str) else None
            matches.append((safe_state, safe_received_at))

        latest_state, latest_received_at = matches[-1] if matches else (None, None)
        return {
            "available": True,
            "advisory_only": True,
            "matching_event_count": len(matches),
            "latest_state": latest_state,
            "latest_received_at": latest_received_at,
            "causal_to_operation_verified": False,
        }
    except Exception:
        return {
            "available": False,
            "advisory_only": True,
            "matching_event_count": 0,
            "state": "unavailable",
        }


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
    except (tarfile.TarError, EOFError, OSError):
        raise ValueError("Invalid or unreadable Docker save tar/gzip archive") from None
    finally:
        image_file.seek(0)

    if manifest_data is None:
        raise ValueError("Docker save archive does not contain a root manifest.json")
    try:
        manifest = json.loads(manifest_data)
    except json.JSONDecodeError:
        raise ValueError("Docker archive manifest is not valid JSON") from None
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
        return await asyncio.wait_for(
            _read_docker_image_inventory(gns3, compute_id),
            timeout=COMPUTE_INVENTORY_DEADLINE_SECONDS,
        )
    except asyncio.TimeoutError:
        return _error(
            "Failed to list Docker images on the selected compute",
            "The aggregate read deadline expired; inspect the compute before retrying.",
        )


async def _read_docker_image_inventory(gns3: "IGns3Client", compute_id: str) -> str:
    try:
        raw_images: Any = await asyncio.wait_for(
            gns3.get_compute_docker_images(
                compute_id, max_response_bytes=COMPUTE_INVENTORY_RESPONSE_BYTES
            ),
            timeout=COMPUTE_INVENTORY_REQUEST_TIMEOUT_SECONDS,
        )
        if not isinstance(raw_images, list):
            raise ValueError("GNS3 Docker image inventory response must be a JSON array")
        total_count = len(raw_images)
        images = [
            ComputeDockerImageInfo.model_validate(item).model_dump(mode="json", exclude_none=False)
            for item in raw_images[:COMPUTE_INVENTORY_RECORD_LIMIT]
        ]
        return bounded_compute_inventory_json(
            {
                "scope": "compute_docker_image_inventory",
                "compute_id": compute_id,
                "metadata_note": "size is reported in bytes; created is returned as reported by GNS3.",
                "mutated": False,
            },
            "images",
            images,
            total_count,
        )
    except Exception as exc:
        return _error(
            "Failed to list Docker images on the selected compute",
            f"The bounded inventory read failed ({type(exc).__name__}); raw response details are omitted.",
        )


async def docker_image_pull_impl(
    gns3: "IGns3Client",
    tracker: "DockerPullTracker",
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
        return _error(
            "Unable to inspect Docker images before pull",
            redacted_exception_summary(exc, label="Docker image inventory"),
        )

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

    # Prevent a stale preview from silently updating/replacing a changed reference.
    try:
        current_raw: Any = await gns3.get_compute_docker_images(compute_id)
        if not isinstance(current_raw, list):
            raise ValueError("GNS3 Docker image inventory response must be a JSON array")
        current_inventory = [ComputeDockerImageInfo.model_validate(item) for item in current_raw]
    except Exception as exc:
        return _error(
            "Unable to recheck Docker inventory before pull",
            "No pull was submitted. Re-run the preview after the inventory is available. "
            + redacted_exception_summary(exc, label="Docker image inventory"),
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

    operation_id = uuid.uuid4().hex
    initial_fingerprint, initial_match_count = _docker_pull_inventory_fingerprint(
        current_inventory, image
    )
    try:
        await tracker.create(
            operation_id,
            compute_id,
            image,
            initial_fingerprint,
            initial_match_count,
        )
    except Exception:
        return _error(
            "Unable to track Docker pull operation",
            "No pull was submitted because the local operation tracker could not record a bounded initial inventory snapshot.",
        )

    receipt = active_operation_receipt()
    if receipt is not None:
        receipt.set_controller_resource_local_operation_id(operation_id)

    try:
        await gns3.pull_compute_docker_image(compute_id, image)
        operation_tracked = await tracker.update_submission(operation_id, "submitted")
        return json.dumps(
            {
                "status": "submitted" if operation_tracked else "submitted_tracking_unavailable",
                "compute_id": compute_id,
                "image": image,
                "operation_id": operation_id,
                "pull_completed": False,
                "message": "GNS3 accepted the request. The local operation ID tracks inventory observations only and does not correlate a controller event or prove pull completion.",
                "next_action": (
                    "Call docker_image_pull_status with this compute_id, image, and operation_id to inspect bounded inventory observations."
                    if operation_tracked
                    else "The local tracker record expired or was evicted; inspect docker_image_inventory before deciding whether another pull is needed."
                ),
            },
            indent=2,
            ensure_ascii=False,
        )
    except Exception:
        await tracker.update_submission(operation_id, "submission_uncertain")
        return json.dumps(
            {
                "status": "submission_uncertain",
                "compute_id": compute_id,
                "image": image,
                "operation_id": operation_id,
                "pull_completed": False,
                "message": "The request may have reached GNS3 before the client error. Inspect docker_image_pull_status and the compute inventory before retrying.",
                "next_action": "Call docker_image_pull_status with this compute_id, image, and operation_id; do not retry blindly.",
            },
            indent=2,
            ensure_ascii=False,
        )


async def docker_image_pull_status_impl(
    gns3: "IGns3Client",
    tracker: "DockerPullTracker",
    notifications: "NotificationManager",
    compute_id: str,
    image: str,
    operation_id: str,
    wait_seconds: float = 0,
) -> str:
    """Compare exact-reference inventory to a bounded pre-pull snapshot."""
    if not isinstance(compute_id, str) or not compute_id.strip() or len(compute_id.strip()) > 255:
        return _error("Invalid compute ID", "compute_id is required.", ErrorCode.INVALID_PARAMETER)
    compute_id = compute_id.strip()
    if (
        not isinstance(image, str)
        or not image.strip()
        or len(image.strip()) > 512
        or any(char.isspace() or ord(char) < 32 for char in image)
    ):
        return _error("Invalid Docker image reference", "image must be a valid exact reference of at most 512 characters.", ErrorCode.INVALID_PARAMETER)
    image = image.strip()
    if not isinstance(operation_id, str) or not re.fullmatch(r"[0-9a-f]{32}", operation_id):
        return _error("Invalid operation ID", "Use the local operation_id returned by docker_image_pull.", ErrorCode.INVALID_PARAMETER)
    if (
        isinstance(wait_seconds, bool)
        or not isinstance(wait_seconds, int | float)
        or not 0 <= wait_seconds <= 30
        or not math.isfinite(float(wait_seconds))
    ):
        return _error("Invalid wait duration", "wait_seconds must be between 0 and 30.", ErrorCode.INVALID_PARAMETER)

    record = await tracker.get(operation_id, compute_id, image)
    if record is None:
        return json.dumps(
            {
                "status": "operation_not_found",
                "compute_id": compute_id,
                "image": image,
                "operation_id": operation_id,
                "message": "No unexpired local pull operation matches this exact operation ID, compute, and image. The tracker is process-local and bounded.",
            },
            indent=2,
            ensure_ascii=False,
        )

    loop = asyncio.get_running_loop()
    deadline = loop.time() + float(wait_seconds)
    delay = 0.25
    inventory_state = "unknown"
    observation_status = "read_error"
    match_count: int | None = None
    current_fingerprint: str | None = None
    read_error = False
    read_count = 0

    while True:
        remaining_before_read = deadline - loop.time()
        if read_count > 0 and wait_seconds > 0 and remaining_before_read <= 0:
            break
        try:
            read_timeout = (
                10.0
                if wait_seconds == 0
                else min(10.0, max(0.001, remaining_before_read))
            )
            raw_images: Any = await asyncio.wait_for(
                gns3.get_compute_docker_images(compute_id), timeout=read_timeout
            )
            read_count += 1
            if not isinstance(raw_images, list):
                raise ValueError("GNS3 Docker image inventory response must be a JSON array")
            current_inventory = [ComputeDockerImageInfo.model_validate(item) for item in raw_images]
            current_fingerprint, match_count = _docker_pull_inventory_fingerprint(current_inventory, image)
            read_error = False
            if match_count > 1 or record.initial_match_count > 1:
                observation_status = "unknown"
                inventory_state = "ambiguous"
            elif record.initial_match_count == 0 and match_count == 1:
                observation_status = "observed_present"
                inventory_state = "present"
            elif record.initial_match_count == 1 and match_count == 0:
                observation_status = "unknown"
                inventory_state = "absent_after_initial_presence"
            elif record.initial_match_count == 1 and match_count == 1 and current_fingerprint != record.initial_fingerprint:
                observation_status = "observed_changed"
                inventory_state = "present_changed"
            elif record.initial_match_count == 0 and match_count == 0:
                observation_status = "pending_or_unobserved"
                inventory_state = "absent"
            else:
                observation_status = "pending_or_unobserved"
                inventory_state = "unchanged"
        except Exception:
            read_count += 1
            observation_status = "read_error"
            inventory_state = "unknown"
            match_count = None
            current_fingerprint = None
            read_error = True

        if observation_status not in {"pending_or_unobserved", "read_error"}:
            break
        remaining = deadline - loop.time()
        if remaining <= 0:
            break
        await asyncio.sleep(min(delay, remaining))
        delay = min(2.0, delay * 2)

    await tracker.update_observation(
        operation_id,
        observed_status=observation_status,
        observed_fingerprint=current_fingerprint,
        observed_match_count=match_count,
    )
    advisory = _docker_pull_event_advisory(notifications, compute_id, image)
    previous_observation = (
        {
            "status": record.observed_status,
            "inventory_match_count": record.observed_match_count,
            "observed_at": record.observed_at,
        }
        if record.observed_status is not None
        else None
    )
    return json.dumps(
        {
            "status": observation_status,
            "compute_id": compute_id,
            "image": image,
            "operation_id": operation_id,
            "submission_status": record.submission_status,
            "inventory_state": inventory_state,
            "inventory_match_count": match_count,
            "wait_seconds": float(wait_seconds),
            "inventory_read_error": read_error,
            "previous_observation": previous_observation,
            "completion_verified": False,
            "causal_completion_verified": False,
            "message": (
                "The exact reference appeared after the initial inventory, but this observation cannot prove that this request caused it or that the pull completed."
                if observation_status == "observed_present"
                else "The exact reference changed after the initial inventory, but this observation cannot prove that this request caused the change or that the pull completed."
                if observation_status == "observed_changed"
                else "Inventory state is ambiguous; no completion claim can be made."
                if observation_status == "unknown"
                else "No distinguishable inventory transition is visible yet; the pull may still be running or its outcome may be unobservable."
                if observation_status == "pending_or_unobserved"
                else "The compute inventory could not be read; no completion claim can be made."
            ),
            "notification_advisory": advisory,
            "next_action": "Inspect docker_image_inventory and, if useful, notification(action='read', filter_action='docker.image.pull') before deciding whether another pull is needed.",
        },
        indent=2,
        ensure_ascii=False,
    )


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
            redacted_exception_summary(exc, label="Docker archive path validation"),
            ErrorCode.INVALID_PARAMETER,
            "Configure GNS3_IMAGE_UPLOAD_ALLOWED_DIRS and keep the archive inside one of those directories.",
        )
    except (OSError, ValueError) as exc:
        return _error(
            "Docker archive preflight failed",
            redacted_exception_summary(exc, label="Docker archive preflight"),
            ErrorCode.INVALID_PARAMETER,
            "Check that file_path points to a regular, non-empty file inside GNS3_IMAGE_UPLOAD_ALLOWED_DIRS and within the configured size limit.",
        )

    try:
        raw_images: Any = await gns3.get_compute_docker_images(compute_id)
        if not isinstance(raw_images, list):
            raise ValueError("GNS3 Docker image inventory response must be a JSON array")
        existing_images = [ComputeDockerImageInfo.model_validate(item) for item in raw_images]
    except Exception as exc:
        return _error(
            "Unable to inspect Docker inventory before archive load",
            redacted_exception_summary(exc, label="Docker image inventory"),
        )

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
        return _error(
            "Unable to recheck Docker inventory before archive load",
            "No archive was sent. "
            + redacted_exception_summary(exc, label="Docker image inventory"),
        )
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
            "The compute may have received and partially loaded the archive. "
            + redacted_exception_summary(exc, label="GNS3 Docker archive load")
            + ". Inspect docker_image_inventory before retrying.",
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
                "verification_error": redacted_exception_summary(
                    exc, label="Docker image inventory read-back"
                ),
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
            {
                "status": "not_found",
                "compute_id": compute_id,
                "image": image,
                "message": "The exact image reference was not found in the selected compute inventory.",
            },
            indent=2,
            ensure_ascii=False,
        )
    except Exception as exc:
        return _error(
            "Unable to inspect Docker image dependencies",
            redacted_exception_summary(exc, label="Docker image dependency preflight"),
        )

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
            "No delete was submitted. Re-run the preview after the inventory is available. "
            + redacted_exception_summary(exc, label="Docker image inventory"),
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
                    "delete_error": redacted_exception_summary(
                        exc, label="GNS3 Docker image delete"
                    ),
                    "reconcile_error": redacted_exception_summary(
                        reconcile_exc, label="Docker image inventory reconciliation"
                    ),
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
                    "delete_error": redacted_exception_summary(
                        exc, label="GNS3 Docker image delete"
                    ),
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
                "delete_error": redacted_exception_summary(
                    exc, label="GNS3 Docker image delete"
                ),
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
                "verification_error": redacted_exception_summary(
                    exc, label="Docker image inventory read-back"
                ),
                "referenced_templates": referenced_templates,
                "force": force,
                "next_action": "Check docker_image_inventory before attempting another delete.",
            },
            indent=2,
            ensure_ascii=False,
        )
