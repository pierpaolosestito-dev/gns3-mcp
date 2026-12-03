"""Controlled streaming uploads of user-provided images to GNS3."""

import asyncio
import hashlib
import hmac
import json
import math
import os
import re
import threading
from pathlib import Path
from stat import S_ISREG
from typing import TYPE_CHECKING, Any

from error_utils import create_error_response, redacted_exception_summary
from models import ErrorCode, ImageInfo
from mutation_policy import MutationPolicyError, ensure_mutations_allowed
from operation_receipts import (
    ActiveOperationReceipt,
    bounded_shielded,
    record_cancelled_operation,
    reset_active_operation_receipt,
    reset_controller_mutation_dispatch_enabled,
    set_active_operation_receipt,
    set_controller_mutation_dispatch_enabled,
)

if TYPE_CHECKING:
    from interfaces import IGns3Client

DEFAULT_MAX_UPLOAD_BYTES = 20 * 1024 * 1024 * 1024
DEFAULT_UPLOAD_TIMEOUT_SECONDS = 1800.0
_HASH_CHUNK_BYTES = 1024 * 1024
_SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")
_MD5_RE = re.compile(r"^[a-fA-F0-9]{32}$")
_UPLOAD_PLAN_VERSION = "image-upload-v1"
_UPLOAD_CANCELLATION_READBACK_SECONDS = 8.0
_INVENTORY_FINGERPRINT_FIELDS = frozenset(
    {
        "filename",
        "path",
        "reference",
        "image_type",
        "image_size",
        "checksum",
        "checksum_algorithm",
        "availability",
    }
)


def _upload_error(
    *,
    message: str,
    details: str,
    error_code: ErrorCode = ErrorCode.INVALID_PARAMETER,
    suggestion: str = "Check the upload path, size limit, and GNS3_IMAGE_UPLOAD_ALLOWED_DIRS.",
) -> str:
    return create_error_response(
        error=message,
        error_code=error_code.value,
        details=details,
        suggested_action=suggestion,
    )


def resolve_allowed_upload_file(file_path: str) -> tuple[Path, int, float, int]:
    allowed_dirs_value = os.getenv("GNS3_IMAGE_UPLOAD_ALLOWED_DIRS", "").strip()
    if not allowed_dirs_value:
        raise ValueError(
            "Image upload is disabled until GNS3_IMAGE_UPLOAD_ALLOWED_DIRS "
            "contains one or more directories"
        )

    allowed_roots: list[Path] = []
    for raw_root in allowed_dirs_value.split(os.pathsep):
        if not raw_root.strip():
            continue
        root = Path(raw_root.strip()).expanduser().resolve(strict=True)
        if not root.is_dir():
            raise ValueError(f"Configured image upload root is not a directory: {root}")
        allowed_roots.append(root)
    if not allowed_roots:
        raise ValueError("No valid image upload directories are configured")

    local_path = Path(file_path).expanduser().resolve(strict=True)
    if not local_path.is_file():
        raise ValueError("The requested image path is not a regular file")
    if not any(local_path.is_relative_to(root) for root in allowed_roots):
        raise PermissionError("The image file is outside GNS3_IMAGE_UPLOAD_ALLOWED_DIRS")

    file_size = local_path.stat().st_size
    if file_size <= 0:
        raise ValueError("The image file is empty")

    try:
        max_bytes = int(os.getenv("GNS3_IMAGE_UPLOAD_MAX_BYTES", str(DEFAULT_MAX_UPLOAD_BYTES)))
        timeout = float(
            os.getenv(
                "GNS3_IMAGE_UPLOAD_TIMEOUT",
                str(DEFAULT_UPLOAD_TIMEOUT_SECONDS),
            )
        )
    except ValueError as exc:
        raise ValueError("Image upload limit and timeout settings must be numeric") from exc
    if max_bytes <= 0 or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError(
            "Image upload limit must be greater than zero and timeout must be finite and greater than zero"
        )
    if file_size > max_bytes:
        raise ValueError(
            f"Image size {file_size} bytes exceeds GNS3_IMAGE_UPLOAD_MAX_BYTES ({max_bytes})"
        )
    return local_path, file_size, timeout, max_bytes


def _stat_identity(info: os.stat_result) -> dict[str, int]:
    return {
        "device": int(info.st_dev),
        "inode": int(info.st_ino),
        "size": int(info.st_size),
        "mtime_ns": int(getattr(info, "st_mtime_ns", info.st_mtime * 1_000_000_000)),
        "ctime_ns": int(getattr(info, "st_ctime_ns", info.st_ctime * 1_000_000_000)),
    }


def _hash_stable_upload_file_sync(
    local_path: Path,
    *,
    file_size: int,
    max_bytes: int,
    expected_identity: dict[str, int],
    stop: threading.Event,
) -> dict[str, Any]:
    path_stat = local_path.stat()
    if not S_ISREG(path_stat.st_mode):
        raise ValueError("The selected image path is not a regular file")
    initial_identity = _stat_identity(path_stat)
    if initial_identity != expected_identity:
        raise ValueError("The image file changed during upload preflight")
    if path_stat.st_size <= 0 or path_stat.st_size > max_bytes:
        raise ValueError("Image size is outside the configured upload limit")
    if path_stat.st_size != file_size:
        raise ValueError("Image size changed after the upload preview")

    sha256 = hashlib.sha256()
    md5 = hashlib.md5(usedforsecurity=False)
    bytes_hashed = 0
    with local_path.open("rb") as image_file:
        opened_stat = os.fstat(image_file.fileno())
        if not S_ISREG(opened_stat.st_mode):
            raise ValueError("The selected image path is not a regular file")
        if _stat_identity(opened_stat) != initial_identity:
            raise ValueError("The image file changed while it was being opened")
        while True:
            if stop.is_set():
                raise InterruptedError("Image hashing was cancelled")
            chunk = image_file.read(_HASH_CHUNK_BYTES)
            if not chunk:
                break
            bytes_hashed += len(chunk)
            if bytes_hashed > max_bytes:
                raise ValueError("Image size exceeds the configured upload limit")
            sha256.update(chunk)
            md5.update(chunk)

        final_identity = _stat_identity(os.fstat(image_file.fileno()))

    if bytes_hashed != file_size or final_identity != initial_identity:
        raise ValueError("The image file changed while it was being hashed")
    if _stat_identity(local_path.stat()) != initial_identity:
        raise ValueError("The image path changed while it was being hashed")
    return {
        "size_bytes": bytes_hashed,
        "file_identity": initial_identity,
        "file_sha256": sha256.hexdigest(),
        "gns3_checksum": md5.hexdigest(),
    }


async def _hash_stable_upload_file(
    local_path: Path,
    *,
    file_size: int,
    max_bytes: int,
    expected_identity: dict[str, int],
) -> dict[str, Any]:
    stop = threading.Event()
    worker = asyncio.create_task(
        asyncio.to_thread(
            _hash_stable_upload_file_sync,
            local_path,
            file_size=file_size,
            max_bytes=max_bytes,
            expected_identity=expected_identity,
            stop=stop,
        )
    )
    try:
        return await asyncio.shield(worker)
    except asyncio.CancelledError:
        stop.set()
        try:
            await asyncio.shield(worker)
        except asyncio.CancelledError:
            raise
        except Exception:
            pass
        raise


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _inventory_snapshot(existing: list[dict[str, Any]], filename: str) -> list[dict[str, Any]]:
    snapshot = [
        {key: item[key] for key in _INVENTORY_FINGERPRINT_FIELDS if key in item}
        for item in existing
        if item.get("filename") == filename
    ]
    snapshot.sort(key=_canonical_json)
    return snapshot


def _plan_sha256(
    *,
    controller: str,
    local_path: Path,
    filename: str,
    file_size: int,
    file_identity: dict[str, int],
    file_sha256: str,
    overwrite: bool,
    install_appliances: bool,
    inventory: list[dict[str, Any]],
) -> str:
    plan = {
        "version": _UPLOAD_PLAN_VERSION,
        "controller": controller,
        "file_path": str(local_path),
        "filename": filename,
        "file_size": file_size,
        "file_identity": file_identity,
        "file_sha256": file_sha256,
        "overwrite": overwrite,
        "install_appliances": install_appliances,
        "inventory": inventory,
    }
    return hashlib.sha256(_canonical_json(plan).encode("utf-8")).hexdigest()


def _safe_image_summary(image: dict[str, Any]) -> dict[str, Any]:
    summary: dict[str, Any] = {}
    for key in ("filename", "image_type", "image_size", "checksum", "checksum_algorithm", "availability"):
        value = image.get(key)
        if isinstance(value, str) and len(value) <= 256:
            summary[key] = value
        elif type(value) is int:
            summary[key] = value
    return summary


def _safe_template_results(value: Any) -> dict[str, Any] | None:
    if value is None:
        return None
    if not isinstance(value, list):
        raise ValueError("GNS3 image template results must be an array")
    results: list[dict[str, str]] = []
    counts = {"created": 0, "skipped": 0}
    for item in value:
        if not isinstance(item, dict) or item.get("status") not in counts:
            raise ValueError("GNS3 image template result is malformed")
        status = item["status"]
        counts[status] += 1
        summary = {"status": status}
        for key in ("name", "template_id", "version", "template_type"):
            field_value = item.get(key)
            if isinstance(field_value, str) and len(field_value) <= 256:
                summary[key] = field_value
        results.append(summary)
    return {"counts": counts, "results": results}


def _matching_images(
    images: list[dict[str, Any]], *, filename: str, file_size: int, md5_checksum: str
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], bool]:
    named = [image for image in images if image.get("filename") == filename]
    md5_supported = any(
        isinstance(image.get("checksum_algorithm"), str)
        and image["checksum_algorithm"].casefold() == "md5"
        for image in named
    )
    matches = [
        image
        for image in named
        if type(image.get("image_size")) is int
        and image["image_size"] == file_size
        and isinstance(image.get("checksum"), str)
        and _MD5_RE.fullmatch(image["checksum"]) is not None
        and isinstance(image.get("checksum_algorithm"), str)
        and image["checksum_algorithm"].casefold() == "md5"
        and hmac.compare_digest(image["checksum"].casefold(), md5_checksum)
    ]
    available = [
        image
        for image in matches
        if isinstance(image.get("availability"), str)
        and image["availability"].casefold() == "available"
    ]
    return matches, available, md5_supported


def _json_result(payload: dict[str, Any]) -> str:
    return json.dumps(payload, indent=2, ensure_ascii=False)


async def _reconcile_after_upload(
    gns3: "IGns3Client",
    *,
    filename: str,
    file_size: int,
    file_sha256: str,
    md5_checksum: str,
    upload_error: str,
) -> str:
    try:
        inventory = await gns3.get_images(name=filename)
        if not isinstance(inventory, list) or any(not isinstance(item, dict) for item in inventory):
            raise ValueError("GNS3 image inventory response must be an array of objects")
    except Exception as exc:
        return _json_result(
            {
                "status": "uncertain",
                "filename": filename,
                "file_sha256": file_sha256,
                "gns3_checksum": {"algorithm": "md5", "value": md5_checksum},
                "desired_state_observed": None,
                "causality_established": False,
                "upload_dispatch_attempted": True,
                "automatic_retry": False,
                "upload_error": upload_error,
                "reconciliation": {
                    "status": "unavailable",
                    "checksum_comparison_supported": False,
                    "read_error": redacted_exception_summary(exc, label="GNS3 image reconciliation"),
                },
                "next_action": (
                    "Inspect image_inventory before deciding whether to start another upload. "
                    "The MCP did not retry the request."
                ),
            }
        )

    matches, available, md5_supported = _matching_images(
        inventory, filename=filename, file_size=file_size, md5_checksum=md5_checksum
    )
    observed = bool(available)
    return _json_result(
        {
            "status": "desired_state_observed" if observed else "uncertain",
            "filename": filename,
            "file_sha256": file_sha256,
            "gns3_checksum": {"algorithm": "md5", "value": md5_checksum},
            "desired_state_observed": observed,
            "causality_established": False,
            "upload_dispatch_attempted": True,
            "automatic_retry": False,
            "upload_error": upload_error,
            "reconciliation": {
                "status": "desired_state_observed" if observed else "not_observed",
                "checksum_comparison_supported": md5_supported,
                "checksum_match_count": len(matches),
                "available_match_count": len(available),
                "observed_images": [_safe_image_summary(image) for image in inventory],
            },
            "next_action": (
                "The requested image state is present, but this read-back cannot prove this request created it."
                if observed
                else "Inspect image_inventory and the controller before deciding whether to upload again."
            ),
        }
    )


async def _record_cancelled_upload(
    gns3: "IGns3Client",
    *,
    receipt: ActiveOperationReceipt,
    filename: str,
    file_size: int,
    file_sha256: str,
    md5_checksum: str,
    readback_already_attempted: bool = False,
) -> None:
    try:
        if receipt.current_dispatched and not readback_already_attempted:
            result = await bounded_shielded(
                _reconcile_after_upload(
                    gns3,
                    filename=filename,
                    file_size=file_size,
                    file_sha256=file_sha256,
                    md5_checksum=md5_checksum,
                    upload_error="The caller cancelled the upload request.",
                ),
                _UPLOAD_CANCELLATION_READBACK_SECONDS,
            )
            if isinstance(result, str):
                try:
                    payload = json.loads(result)
                    reconciliation = payload.get("reconciliation")
                    if isinstance(reconciliation, dict):
                        readback_status = reconciliation.get("status")
                        if readback_status == "desired_state_observed":
                            receipt.mark_readback(True)
                        elif readback_status == "not_observed":
                            receipt.mark_readback(False)
                except (TypeError, ValueError):
                    pass
    except asyncio.CancelledError:
        receipt.finish("uncertain" if receipt.current_dispatched else "not_attempted")
        record_cancelled_operation(receipt)
        raise
    except Exception:
        pass

    receipt.finish("uncertain" if receipt.current_dispatched else "not_attempted")
    record_cancelled_operation(receipt)


def _changed_plan_result() -> str:
    return _json_result(
        {
            "status": "plan_changed",
            "mutation_dispatched": False,
            "automatic_retry": False,
            "message": (
                "The file identity, options, or image inventory changed after preview. "
                "No upload was attempted."
            ),
            "next_action": "Request and review a new image_upload preview before confirming.",
        }
    )


async def upload_image_impl(
    gns3: "IGns3Client",
    file_path: str,
    confirm: bool = False,
    overwrite: bool = False,
    install_appliances: bool = False,
    expected_plan_sha256: str | None = None,
    expected_file_sha256: str | None = None,
) -> str:
    """Preview or stream one allowlisted local file to the GNS3 controller."""
    try:
        local_path, file_size, timeout, max_bytes = resolve_allowed_upload_file(file_path)
        controller = getattr(gns3, "base_url", None)
        if not isinstance(controller, str) or not controller:
            raise ValueError("The configured GNS3 controller identity is unavailable")
        path_stat = local_path.stat()
        if not S_ISREG(path_stat.st_mode) or path_stat.st_size != file_size:
            raise ValueError("The image file changed during upload preflight")
        file_identity = _stat_identity(path_stat)
    except PermissionError as exc:
        return _upload_error(
            message="Image upload path is not allowed",
            details=redacted_exception_summary(exc, label="Image upload path validation"),
            error_code=ErrorCode.INVALID_PARAMETER,
        )
    except (OSError, ValueError) as exc:
        return _upload_error(
            message="Image upload preflight failed",
            details=redacted_exception_summary(exc, label="Image upload preflight"),
            error_code=ErrorCode.INVALID_PARAMETER,
        )

    filename = local_path.name
    if filename in {"", ".", ".."} or "/" in filename or "\\" in filename:
        return _upload_error(
            message="Invalid image filename",
            details="The destination name must be a plain filename without path components.",
        )

    if confirm:
        if (
            not isinstance(expected_plan_sha256, str)
            or _SHA256_RE.fullmatch(expected_plan_sha256) is None
            or not isinstance(expected_file_sha256, str)
            or _SHA256_RE.fullmatch(expected_file_sha256) is None
        ):
            return _upload_error(
                message="Image upload confirmation is incomplete",
                details="confirm=true requires the exact plan_sha256 and file_sha256 from the preview.",
                suggestion="Run image_upload without confirmation and copy both SHA-256 values into the next call.",
            )
        expected_plan_sha256 = expected_plan_sha256.casefold()
        expected_file_sha256 = expected_file_sha256.casefold()

    try:
        inventory = await gns3.get_images(name=filename)
        if not isinstance(inventory, list) or any(not isinstance(item, dict) for item in inventory):
            raise ValueError("GNS3 image inventory response must be an array of objects")
    except Exception as exc:
        return _upload_error(
            message="Unable to check for an existing image",
            details=redacted_exception_summary(exc, label="GNS3 image inventory"),
            error_code=ErrorCode.GNS3_API_ERROR,
            suggestion=(
                "No upload was attempted. Check that GET /v3/images is supported and retry "
                "after the controller inventory is available."
            ),
        )

    snapshot = _inventory_snapshot(inventory, filename)
    conflicts = [item for item in inventory if item.get("filename") == filename]

    if not confirm:
        try:
            digests = await _hash_stable_upload_file(
                local_path,
                file_size=file_size,
                max_bytes=max_bytes,
                expected_identity=file_identity,
            )
        except (OSError, ValueError, InterruptedError) as exc:
            return _upload_error(
                message="Image upload preflight failed",
                details=redacted_exception_summary(exc, label="Image content hashing"),
                error_code=ErrorCode.INVALID_PARAMETER,
            )

        matching, available, _md5_supported = _matching_images(
            conflicts,
            filename=filename,
            file_size=file_size,
            md5_checksum=digests["gns3_checksum"],
        )
        if conflicts:
            if len(available) == len(conflicts) and available and not install_appliances:
                return _json_result(
                    {
                        "status": "desired_state_observed",
                        "filename": filename,
                        "size_bytes": file_size,
                        "file_sha256": digests["file_sha256"],
                        "gns3_checksum": {
                            "algorithm": "md5",
                            "value": digests["gns3_checksum"],
                        },
                        "desired_state_observed": True,
                        "causality_established": False,
                        "mutation_dispatched": False,
                        "message": (
                            "An available image with this filename, size, and MD5 already exists; "
                            "no upload was needed."
                        ),
                    }
                )
            return _json_result(
                {
                    "status": "overwrite_unsupported" if overwrite else "conflict",
                    "filename": filename,
                    "size_bytes": file_size,
                    "file_sha256": digests["file_sha256"],
                    "gns3_checksum": {
                        "algorithm": "md5",
                        "value": digests["gns3_checksum"],
                    },
                    "existing_images": [_safe_image_summary(item) for item in conflicts],
                    "mutation_dispatched": False,
                    "overwrite_supported": False,
                    "message": (
                        "GNS3 v3.1.0a7 does not support replacing an existing image through the upload API. "
                        "No upload was attempted."
                        if overwrite
                        else "An image with this filename already exists. No upload was attempted."
                    ),
                    "next_action": (
                        "Choose a new filename or remove the existing image through a separately reviewed action."
                    ),
                    "matching_checksum_count": len(matching),
                }
            )

        plan_sha256 = _plan_sha256(
            controller=controller,
            local_path=local_path,
            filename=filename,
            file_size=file_size,
            file_identity=digests["file_identity"],
            file_sha256=digests["file_sha256"],
            overwrite=overwrite,
            install_appliances=install_appliances,
            inventory=snapshot,
        )
        preview: dict[str, Any] = {
            "status": "preview",
            "filename": filename,
            "size_bytes": file_size,
            "file_sha256": digests["file_sha256"],
            "gns3_checksum": {"algorithm": "md5", "value": digests["gns3_checksum"]},
            "overwrite_requested": overwrite,
            "overwrite_supported": False,
            "install_appliances": install_appliances,
            "existing_image_count": len(conflicts),
            "plan_sha256": plan_sha256,
            "confirmation_required": True,
        }
        preview["next_action"] = (
            "Review this file and repeat with confirm=true, this plan_sha256, and this file_sha256."
        )
        return _json_result(preview)

    assert expected_plan_sha256 is not None
    assert expected_file_sha256 is not None
    current_plan_sha256 = _plan_sha256(
        controller=controller,
        local_path=local_path,
        filename=filename,
        file_size=file_size,
        file_identity=file_identity,
        file_sha256=expected_file_sha256,
        overwrite=overwrite,
        install_appliances=install_appliances,
        inventory=snapshot,
    )
    if not hmac.compare_digest(expected_plan_sha256, current_plan_sha256):
        return _changed_plan_result()
    if conflicts:
        return _json_result(
            {
                "status": "conflict",
                "filename": filename,
                "existing_images": [_safe_image_summary(item) for item in conflicts],
                "mutation_dispatched": False,
                "message": "An image with this filename exists; the upload API cannot replace it.",
                "next_action": "Choose a new filename or remove the image through a separately reviewed action.",
            }
        )

    try:
        digests = await _hash_stable_upload_file(
            local_path,
            file_size=file_size,
            max_bytes=max_bytes,
            expected_identity=file_identity,
        )
    except (OSError, ValueError, InterruptedError) as exc:
        return _upload_error(
            message="Image file changed after confirmation",
            details=redacted_exception_summary(exc, label="Final image content check"),
            error_code=ErrorCode.INVALID_PARAMETER,
            suggestion="No upload was attempted. Request and review a fresh image_upload preview.",
        )

    if not hmac.compare_digest(digests["file_sha256"], expected_file_sha256):
        return _changed_plan_result()

    try:
        ensure_mutations_allowed("GNS3 image upload")
    except MutationPolicyError:
        return _json_result(
            {
                "status": "blocked_by_policy",
                "mutation_dispatched": False,
                "automatic_retry": False,
                "message": "GNS3_MCP_MUTATION_POLICY=read_only blocked the upload before dispatch.",
            }
        )
    except Exception:
        return _json_result(
            {
                "status": "policy_unavailable",
                "mutation_dispatched": False,
                "automatic_retry": False,
                "message": "Mutation policy could not be verified; no upload was attempted.",
            }
        )

    upload_receipt: ActiveOperationReceipt | None = None
    cancellation_receipt_recorded = False
    reconciliation_started = False
    try:
        with local_path.open("rb") as image_file:
            opened_stat = os.fstat(image_file.fileno())
            if not S_ISREG(opened_stat.st_mode) or _stat_identity(opened_stat) != digests["file_identity"]:
                return _changed_plan_result()
            upload_receipt = ActiveOperationReceipt(
                scope="image_upload", fingerprint=expected_plan_sha256
            )
            upload_receipt.begin("image_upload")
            receipt_token = set_active_operation_receipt(upload_receipt)
            dispatch_token = set_controller_mutation_dispatch_enabled(True)
            try:
                result = await gns3.upload_image(
                    image_file=image_file,
                    filename=filename,
                    file_size=file_size,
                    install_appliances=install_appliances,
                    timeout=timeout,
                    expected_sha256=digests["file_sha256"],
                    expected_md5=digests["gns3_checksum"],
                )
            finally:
                reset_controller_mutation_dispatch_enabled(dispatch_token)
                reset_active_operation_receipt(receipt_token)
        image = ImageInfo.model_validate(result)
        if (
            image.filename != filename
            or image.image_size != file_size
            or image.checksum_algorithm.casefold() != "md5"
            or not hmac.compare_digest(image.checksum.casefold(), digests["gns3_checksum"])
        ):
            reconciliation_started = True
            return await _reconcile_after_upload(
                gns3,
                filename=filename,
                file_size=file_size,
                file_sha256=digests["file_sha256"],
                md5_checksum=digests["gns3_checksum"],
                upload_error=(
                    "GNS3 returned a response whose filename, byte size, or MD5 did not match the confirmed file."
                ),
            )
        response_payload: dict[str, Any] = {
            "status": "uploaded",
            "filename": filename,
            "bytes_uploaded": file_size,
            "file_sha256": digests["file_sha256"],
            "gns3_checksum": {"algorithm": "md5", "value": digests["gns3_checksum"]},
            "install_appliances": install_appliances,
            "desired_state_observed": True,
            "causality_established": True,
            "image": _safe_image_summary(image.model_dump(mode="json")),
        }
        template_results = _safe_template_results(
            result.get("template_results") if isinstance(result, dict) else None
        )
        if template_results is not None:
            response_payload["template_results"] = template_results
        return _json_result(response_payload)
    except asyncio.CancelledError:
        if upload_receipt is not None and not cancellation_receipt_recorded:
            cancellation_receipt_recorded = True
            await _record_cancelled_upload(
                gns3,
                receipt=upload_receipt,
                filename=filename,
                file_size=file_size,
                file_sha256=digests["file_sha256"],
                md5_checksum=digests["gns3_checksum"],
                readback_already_attempted=reconciliation_started,
            )
        raise
    except MutationPolicyError:
        return _json_result(
            {
                "status": "blocked_by_policy",
                "mutation_dispatched": False,
                "automatic_retry": False,
                "message": "GNS3_MCP_MUTATION_POLICY=read_only blocked the upload before dispatch.",
            }
        )
    except Exception as exc:
        reconciliation_started = True
        try:
            return await _reconcile_after_upload(
                gns3,
                filename=filename,
                file_size=file_size,
                file_sha256=digests["file_sha256"],
                md5_checksum=digests["gns3_checksum"],
                upload_error=redacted_exception_summary(exc, label="GNS3 image upload"),
            )
        except asyncio.CancelledError:
            if upload_receipt is not None and not cancellation_receipt_recorded:
                cancellation_receipt_recorded = True
                await _record_cancelled_upload(
                    gns3,
                    receipt=upload_receipt,
                    filename=filename,
                    file_size=file_size,
                    file_sha256=digests["file_sha256"],
                    md5_checksum=digests["gns3_checksum"],
                    readback_already_attempted=True,
                )
            raise
