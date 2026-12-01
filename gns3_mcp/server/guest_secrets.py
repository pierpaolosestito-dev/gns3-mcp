"""Read externally managed guest credentials from a mounted secret directory."""

from __future__ import annotations

from secret_files import (
    MOUNTED_SECRET_DIRECTORY_ENV,
    MountedSecretFileError,
    is_valid_secret_reference,
    read_mounted_secret_file,
)


GUEST_SECRET_DIRECTORY_ENV = MOUNTED_SECRET_DIRECTORY_ENV
MAX_GUEST_SECRET_BYTES = 4096


class GuestSecretProviderError(RuntimeError):
    """A safe-to-report failure while resolving a configured guest secret."""


def is_valid_guest_secret_ref(value: object) -> bool:
    """Return whether value is a single safe secret name, never a path."""
    return is_valid_secret_reference(value)


def resolve_guest_secret(secret_ref: str) -> str:
    """Read one UTF-8 secret from the configured external read-only mount.

    The caller receives only a generic error; paths, references and secret
    contents are deliberately excluded from exceptions and diagnostics.
    """
    if not is_valid_guest_secret_ref(secret_ref):
        raise GuestSecretProviderError("Guest secret reference is invalid.")
    try:
        raw_value = read_mounted_secret_file(secret_ref, max_bytes=MAX_GUEST_SECRET_BYTES)
        value = raw_value.decode("utf-8", errors="strict")
    except (MountedSecretFileError, UnicodeDecodeError, ValueError):
        raise GuestSecretProviderError("Guest secret is unavailable or invalid.") from None

    if not value or any(char in value for char in ("\x00", "\r", "\n")):
        raise GuestSecretProviderError("Guest secret is unavailable or invalid.")
    return value
