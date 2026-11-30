"""Opt-in gate and identity verification for controller-wide admin tools."""

from __future__ import annotations

import asyncio
import os

from interfaces import IGns3Client

ADMIN_PROFILE_ENV = "GNS3_MCP_ADMIN_PROFILE_ENABLED"
DEFAULT_ADMIN_PROFILE_ENABLED = False
ADMIN_IDENTITY_RESPONSE_BYTES = 64 * 1024
ADMIN_IDENTITY_TIMEOUT_SECONDS = 10.0


class AdminProfileDisabledError(PermissionError):
    """Raised when controller-wide tools are used outside the admin profile."""


class AdminIdentityRequiredError(PermissionError):
    """Raised when the configured GNS3 identity is not verified as superadmin."""


def get_admin_profile_enabled() -> bool:
    """Parse the startup-only administrative profile toggle fail-closed."""
    default = str(DEFAULT_ADMIN_PROFILE_ENABLED).lower()
    configured = os.getenv(ADMIN_PROFILE_ENV, default).strip().lower()
    if configured not in {"true", "false"}:
        raise ValueError(f"{ADMIN_PROFILE_ENV} must be 'true' or 'false'")
    return configured == "true"


def ensure_admin_profile_enabled(enabled: bool, operation: str) -> None:
    """Require the process to have opted in before a controller-wide action."""
    if enabled is not True:
        raise AdminProfileDisabledError(
            f"Controller-wide operation '{operation}' requires {ADMIN_PROFILE_ENV}=true."
        )


async def require_verified_superadmin(
    gns3: IGns3Client, *, enabled: bool, operation: str
) -> None:
    """Require opt-in and a bounded, server-reported superadmin identity."""
    ensure_admin_profile_enabled(enabled, operation)
    try:
        current_user = await asyncio.wait_for(
            gns3.get_current_user(max_response_bytes=ADMIN_IDENTITY_RESPONSE_BYTES),
            timeout=ADMIN_IDENTITY_TIMEOUT_SECONDS,
        )
    except asyncio.CancelledError:
        raise
    except Exception:
        raise AdminIdentityRequiredError(
            "GNS3 superadmin identity could not be verified."
        ) from None
    if not isinstance(current_user, dict) or current_user.get("is_superadmin") is not True:
        raise AdminIdentityRequiredError("A verified GNS3 superadmin identity is required.")
