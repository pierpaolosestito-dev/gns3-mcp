"""Read IOU license text from the externally managed secret-file mount."""

from __future__ import annotations

from secret_files import (
    MAX_MOUNTED_SECRET_FILE_BYTES,
    MountedSecretFileError,
    is_valid_secret_reference,
    read_mounted_secret_file,
)


MAX_IOU_LICENSE_SECRET_BYTES = MAX_MOUNTED_SECRET_FILE_BYTES


class IOULicenseSecretProviderError(RuntimeError):
    """Safe-to-report failure while resolving an external IOU license file."""


def is_valid_iou_license_secret_ref(value: object) -> bool:
    """Accept only a mounted secret basename, never file paths or values."""
    return is_valid_secret_reference(value)


def resolve_iou_license_secret(secret_ref: str) -> str:
    """Read exact bounded UTF-8 license content without newline normalization."""
    if not is_valid_iou_license_secret_ref(secret_ref):
        raise IOULicenseSecretProviderError("IOU license secret reference is invalid.")

    try:
        value = read_mounted_secret_file(
            secret_ref,
            max_bytes=MAX_IOU_LICENSE_SECRET_BYTES,
        ).decode("utf-8", errors="strict")
    except (MountedSecretFileError, UnicodeDecodeError, ValueError):
        raise IOULicenseSecretProviderError(
            "IOU license secret is unavailable or invalid."
        ) from None

    if not value or "\x00" in value:
        raise IOULicenseSecretProviderError("IOU license secret is unavailable or invalid.")
    if any((ord(char) < 32 and char not in "\r\n\t") or ord(char) == 127 for char in value):
        raise IOULicenseSecretProviderError("IOU license secret is unavailable or invalid.")
    return value
