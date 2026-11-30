"""Controlled streaming uploads of user-provided images to GNS3."""

import json
import os
from pathlib import Path
from stat import S_ISREG
from typing import TYPE_CHECKING

from error_utils import create_error_response, redacted_exception_summary
from models import ErrorCode, ImageInfo

if TYPE_CHECKING:
    from interfaces import IGns3Client

DEFAULT_MAX_UPLOAD_BYTES = 20 * 1024 * 1024 * 1024
DEFAULT_UPLOAD_TIMEOUT_SECONDS = 1800.0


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
    if max_bytes <= 0 or timeout <= 0:
        raise ValueError("Image upload limit and timeout must be greater than zero")
    if file_size > max_bytes:
        raise ValueError(
            f"Image size {file_size} bytes exceeds GNS3_IMAGE_UPLOAD_MAX_BYTES ({max_bytes})"
        )
    return local_path, file_size, timeout, max_bytes


async def upload_image_impl(
    gns3: "IGns3Client",
    file_path: str,
    confirm: bool = False,
    overwrite: bool = False,
    install_appliances: bool = False,
) -> str:
    """Preview or stream one allowlisted local file to the GNS3 controller."""
    try:
        local_path, file_size, timeout, max_bytes = resolve_allowed_upload_file(file_path)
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

    try:
        existing = await gns3.get_images(name=filename)
        if not isinstance(existing, list):
            raise ValueError("GNS3 image inventory response must be a JSON array")
        if any(not isinstance(item, dict) for item in existing):
            raise ValueError("GNS3 image inventory contains a non-object entry")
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

    conflicts = [item for item in existing if item.get("filename") == filename]
    if conflicts and not overwrite:
        return json.dumps(
            {
                "status": "conflict",
                "filename": filename,
                "size_bytes": file_size,
                "existing_images": conflicts,
                "message": "No upload was attempted. Set overwrite=true to replace this filename.",
            },
            indent=2,
        )

    preview = {
        "status": "preview",
        "filename": filename,
        "size_bytes": file_size,
        "overwrite": overwrite,
        "install_appliances": install_appliances,
        "existing_image_count": len(conflicts),
        "confirmation_required": True,
    }
    if not confirm:
        preview["next_action"] = "Repeat with confirm=true to upload this file."
        return json.dumps(preview, indent=2)

    try:
        with local_path.open("rb") as image_file:
            opened_stat = os.fstat(image_file.fileno())
            if not S_ISREG(opened_stat.st_mode):
                raise ValueError("The selected image path is not a regular file")
            if opened_stat.st_size <= 0 or opened_stat.st_size > max_bytes:
                raise ValueError(
                    f"Image size {opened_stat.st_size} bytes is outside the allowed limit"
                )
            if opened_stat.st_size != file_size:
                raise ValueError("Image size changed after the upload preview; request a new preview")
            result = await gns3.upload_image(
                image_file=image_file,
                filename=filename,
                file_size=opened_stat.st_size,
                install_appliances=install_appliances,
                timeout=timeout,
            )
        image = ImageInfo.model_validate(result)
        return json.dumps(
            {
                "status": "uploaded",
                "filename": filename,
                "bytes_uploaded": file_size,
                "install_appliances": install_appliances,
                "image": image.model_dump(mode="json"),
            },
            indent=2,
        )
    except Exception as exc:
        return _upload_error(
            message="GNS3 image upload failed",
            details=redacted_exception_summary(exc, label="GNS3 image upload"),
            error_code=ErrorCode.GNS3_API_ERROR,
            suggestion=(
                "The controller may have received part or all of the file before the error. "
                "Run image_inventory before retrying to avoid an unintended duplicate or overwrite."
            ),
        )
