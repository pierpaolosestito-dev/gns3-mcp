"""Confirmed GNS3 appliance registry refresh on source-audited releases."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import re
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from exceptions import (
    GNS3ApiVersionUnsupportedError,
    GNS3ControllerReleaseFeatureUnsupportedError,
)
from mutation_policy import MutationPolicyError, ensure_mutations_allowed
from operation_receipts import active_operation_receipt

if TYPE_CHECKING:
    from interfaces import IGns3Client


_MAX_APPLIANCE_RESPONSE_BYTES = 8 * 1024 * 1024
_MAX_APPLIANCE_CANONICAL_BYTES = 64 * 1024 * 1024
_MAX_APPLIANCE_RECORDS = 20_000
_SYNC_DEADLINE_SECONDS = 40.0
_HASH_LENGTH = 64
_SCOPE = "controller_appliance_registry"
_LIVE_EFFECTS_WITH_CLEANUP = [
    "Overwrite builtin appliance definitions with registry files",
    "Remove builtin appliance definitions absent from the downloaded registry list",
    "Attempt downloads of missing custom symbols",
]
_LIVE_EFFECTS_NO_CLEANUP = [
    "Overwrite builtin appliance definitions with registry files",
    "Attempt downloads of missing custom symbols",
]
_V2_RELEASE_PATTERN = re.compile(r"^v?2\.2\.(0|[1-9][0-9]*)(?:\.(0|[1-9][0-9]*))?$")
_V3_AUDITED_RELEASE_PATTERN = re.compile(
    r"^v?(?:3\.0\.[0-6]|3\.1\.0a[1-7])$"
)
_MESSAGES = {
    "invalid_parameters": "Sync requires a fresh preview and its exact plan_sha256 confirmation.",
    "blocked_by_policy": "GNS3_MCP_MUTATION_POLICY=read_only blocked the registry refresh before dispatch.",
    "policy_unavailable": "Mutation policy could not be verified; no registry refresh was dispatched.",
    "unsupported_api_version": "The selected GNS3 API version is not audited for appliance registry refresh.",
    "unsupported_controller_release": "The GNS3 controller release is not in the source-audited allowlist.",
    "controller_unavailable": "The configured controller identity or release could not be verified.",
    "catalog_unavailable": "The bounded local appliance catalog could not be read for the preview.",
    "final_preflight_failed": "The final release or local catalog check failed; no refresh was dispatched.",
    "plan_changed": "The local catalog or controller changed; review a fresh preview before confirming.",
    "dispatch_failed": "The refresh failed before a confirmed controller dispatch was recorded.",
    "dispatch_uncertain": "The refresh may have run; inspect the controller before trying again.",
    "response_invalid": "GNS3 returned an invalid catalog response after the refresh request; completion is uncertain.",
}


class _ControllerIdentityError(ValueError):
    """The configured controller origin cannot be safely fingerprinted."""


def _json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, indent=2, ensure_ascii=False)


def _failure(
    category: str,
    *,
    request_dispatched: bool = False,
    plan_sha256: str | None = None,
) -> str:
    return _json(
        {
            "status": "error",
            "failure_category": category,
            "request_dispatched": request_dispatched,
            "automatic_retry": False,
            "message": _MESSAGES[category],
            "plan_sha256": plan_sha256,
        }
    )


def appliance_registry_sync_invalid_parameters() -> str:
    """Return the strict action-specific error for rejected sync arguments."""
    return _failure("invalid_parameters")


def _controller_identity(gns3: "IGns3Client") -> tuple[str, str]:
    raw_url = getattr(gns3, "base_url", None)
    if not isinstance(raw_url, str) or len(raw_url) > 4_096:
        raise _ControllerIdentityError("configured controller origin is unavailable")
    parsed = urlsplit(raw_url)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or len(parsed.path) > 2_048
    ):
        raise _ControllerIdentityError("configured controller origin is invalid")
    try:
        port = parsed.port
    except ValueError as exc:
        raise _ControllerIdentityError("configured controller origin is invalid") from exc
    host = parsed.hostname.casefold()
    display_host = f"[{host}]" if ":" in host else host
    controller = f"{parsed.scheme.casefold()}://{display_host}"
    if port is not None:
        controller += f":{port}"
    controller += parsed.path.rstrip("/")
    identity = json.dumps(
        {
            "scheme": parsed.scheme.casefold(),
            "host": host,
            "port": port,
            "path": parsed.path.rstrip("/"),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return controller, hashlib.sha256(identity.encode("utf-8")).hexdigest()


def _catalog_sha256(catalog: list[dict[str, Any]]) -> str:
    encoder = json.JSONEncoder(
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )
    digest = hashlib.sha256()
    total_bytes = 0
    for chunk in encoder.iterencode(catalog):
        encoded = chunk.encode("ascii", errors="strict")
        total_bytes += len(encoded)
        if total_bytes > _MAX_APPLIANCE_CANONICAL_BYTES:
            raise ValueError("canonical appliance catalog exceeds its bound")
        digest.update(encoded)
    return digest.hexdigest()


def _plan(
    *,
    controller: str,
    controller_sha256: str,
    api_version: int,
    controller_release: str,
    catalog_count: int,
    catalog_sha256: str,
) -> dict[str, Any]:
    stale_builtin_cleanup_enabled = _stale_builtin_cleanup_enabled(
        api_version, controller_release
    )
    material = {
        "scope": _SCOPE,
        "controller_origin_sha256": controller_sha256,
        "api_version": api_version,
        "controller_release": controller_release,
        "local_catalog_count": catalog_count,
        "local_catalog_sha256": catalog_sha256,
        "stale_builtin_cleanup_enabled": stale_builtin_cleanup_enabled,
    }
    canonical = json.dumps(
        material, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    )
    return {
        **material,
        "controller": controller,
        "live_effects": _live_effects(stale_builtin_cleanup_enabled),
        "plan_sha256": hashlib.sha256(canonical.encode("ascii")).hexdigest(),
    }


def _stale_builtin_cleanup_enabled(api_version: int, controller_release: str) -> bool:
    """Return whether the audited upstream manager prunes stale builtin definitions."""
    if api_version == 2:
        match = _V2_RELEASE_PATTERN.fullmatch(controller_release)
        if match is None:
            raise ValueError("controller release is invalid for the v2 cleanup profile")
        patch = int(match.group(1))
        subpatch_text = match.group(2)
        if patch > 62 or (
            subpatch_text is not None and (patch, int(subpatch_text)) not in {
                (33, 1), (35, 1), (40, 1), (44, 1), (48, 1), (56, 1), (58, 1)
            }
        ):
            raise ValueError("controller release is not in the audited v2 set")
        return patch >= 20
    if api_version == 3 and _V3_AUDITED_RELEASE_PATTERN.fullmatch(controller_release):
        return True
    raise ValueError("controller release is invalid for the appliance sync effect profile")


def _live_effects(stale_builtin_cleanup_enabled: bool) -> list[str]:
    return list(
        _LIVE_EFFECTS_WITH_CLEANUP
        if stale_builtin_cleanup_enabled
        else _LIVE_EFFECTS_NO_CLEANUP
    )


async def _read_confirmable_snapshot(
    gns3: "IGns3Client",
    *,
    refresh_release: bool = False,
) -> dict[str, Any]:
    api_version = getattr(gns3, "api_version", None)
    if type(api_version) is not int or api_version not in {2, 3}:
        raise GNS3ApiVersionUnsupportedError(-1, "appliance_registry_sync")
    feature = f"appliance_registry_sync_v{api_version}"
    if refresh_release:
        await gns3.refresh_controller_release_feature(feature)
    else:
        await gns3.require_controller_release_feature(feature)
    controller_release = await gns3.get_controller_release_version()
    if not isinstance(controller_release, str) or not controller_release or len(controller_release) > 128:
        raise ValueError("controller release is invalid")
    controller, controller_sha256 = _controller_identity(gns3)
    catalog: Any = await asyncio.wait_for(
        gns3.get_appliances(max_response_bytes=_MAX_APPLIANCE_RESPONSE_BYTES),
        timeout=_SYNC_DEADLINE_SECONDS,
    )
    if (
        not isinstance(catalog, list)
        or len(catalog) > _MAX_APPLIANCE_RECORDS
        or any(not isinstance(item, dict) for item in catalog)
    ):
        raise ValueError("local appliance catalog response is invalid")
    digest = _catalog_sha256(catalog)
    return _plan(
        controller=controller,
        controller_sha256=controller_sha256,
        api_version=api_version,
        controller_release=controller_release,
        catalog_count=len(catalog),
        catalog_sha256=digest,
    )


def _dispatched_sync() -> bool:
    receipt = active_operation_receipt()
    return bool(
        receipt is not None
        and receipt.scope == "controller_resource_mutation"
        and receipt.current_action
        in {"appliance_registry_sync_v2", "appliance_registry_sync_v3"}
        and receipt.current_dispatched
    )


async def appliance_registry_sync_impl(
    gns3: "IGns3Client",
    *,
    confirm: bool,
    expected_plan_sha256: str | None,
) -> str:
    """Preview or confirm one controller-wide registry refresh without automatic retry."""
    if type(confirm) is not bool:
        return _failure("invalid_parameters")
    if expected_plan_sha256 is not None and (
        not isinstance(expected_plan_sha256, str)
        or len(expected_plan_sha256) != _HASH_LENGTH
        or any(char not in "0123456789abcdefABCDEF" for char in expected_plan_sha256)
    ):
        return _failure("invalid_parameters")
    if confirm != (expected_plan_sha256 is not None):
        return _failure("invalid_parameters")
    try:
        plan = await _read_confirmable_snapshot(gns3)
    except GNS3ApiVersionUnsupportedError:
        return _failure("unsupported_api_version")
    except GNS3ControllerReleaseFeatureUnsupportedError:
        return _failure("unsupported_controller_release")
    except _ControllerIdentityError:
        return _failure("controller_unavailable")
    except Exception:
        return _failure("catalog_unavailable" if not confirm else "final_preflight_failed")

    if not confirm:
        return _json(
            {
                "status": "preview",
                **plan,
                "live_effects": _LIVE_EFFECTS,
                "remote_delta_available": False,
                "guest_images_downloaded": False,
                "sync_completeness_verifiable": False,
                "confirmation_required": True,
                "next_action": (
                    "Review the controller-wide effects, then repeat with confirm=true and this exact plan_sha256."
                ),
            }
        )

    assert expected_plan_sha256 is not None
    if not hmac.compare_digest(expected_plan_sha256.casefold(), plan["plan_sha256"]):
        return _failure("plan_changed", plan_sha256=plan["plan_sha256"])
    try:
        ensure_mutations_allowed("GNS3 appliance registry refresh")
    except MutationPolicyError:
        return _failure("blocked_by_policy", plan_sha256=plan["plan_sha256"])
    except Exception:
        return _failure("policy_unavailable", plan_sha256=plan["plan_sha256"])

    try:
        latest_plan = await _read_confirmable_snapshot(
            gns3, refresh_release=True
        )
    except GNS3ApiVersionUnsupportedError:
        return _failure("unsupported_api_version", plan_sha256=plan["plan_sha256"])
    except GNS3ControllerReleaseFeatureUnsupportedError:
        return _failure("unsupported_controller_release", plan_sha256=plan["plan_sha256"])
    except _ControllerIdentityError:
        return _failure("controller_unavailable", plan_sha256=plan["plan_sha256"])
    except MutationPolicyError:
        return _failure("blocked_by_policy", plan_sha256=plan["plan_sha256"])
    except Exception:
        return _failure("final_preflight_failed", plan_sha256=plan["plan_sha256"])
    if not hmac.compare_digest(latest_plan["plan_sha256"], plan["plan_sha256"]):
        return _failure("plan_changed", plan_sha256=latest_plan["plan_sha256"])

    try:
        catalog: Any = await asyncio.wait_for(
            gns3.sync_appliance_registry(), timeout=_SYNC_DEADLINE_SECONDS
        )
    except asyncio.CancelledError:
        raise
    except Exception:
        dispatched = _dispatched_sync()
        return _failure(
            "dispatch_uncertain" if dispatched else "dispatch_failed",
            request_dispatched=dispatched,
            plan_sha256=plan["plan_sha256"],
        )
    if (
        not isinstance(catalog, list)
        or len(catalog) > _MAX_APPLIANCE_RECORDS
        or any(not isinstance(item, dict) for item in catalog)
    ):
        return _failure(
            "response_invalid",
            request_dispatched=True,
            plan_sha256=plan["plan_sha256"],
        )
    return _json(
        {
            "status": "response_received",
            "scope": _SCOPE,
            "controller": plan["controller"],
            "api_version": plan["api_version"],
            "controller_release": plan["controller_release"],
            "stale_builtin_cleanup_enabled": plan[
                "stale_builtin_cleanup_enabled"
            ],
            "live_effects": plan["live_effects"],
            "plan_sha256": plan["plan_sha256"],
            "request_dispatched": True,
            "returned_catalog_count": len(catalog),
            "sync_complete_verified": False,
            "guest_images_downloaded": False,
            "automatic_retry": False,
            "message": (
                "GNS3 returned its local catalog after the refresh request. Per-file failures and remote delta are "
                "unavailable, so complete synchronization is unverified."
            ),
        }
    )
