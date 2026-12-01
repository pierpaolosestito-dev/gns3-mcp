"""Preview and confirm a controller-side IOU license replacement."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import re
import secrets
from typing import TYPE_CHECKING, Any, Awaitable, Callable
from urllib.parse import urlsplit

from admin_profile import (
    AdminIdentityRequiredError,
    AdminProfileDisabledError,
    require_verified_superadmin,
)
from iou_license_secrets import (
    IOULicenseSecretProviderError,
    is_valid_iou_license_secret_ref,
    resolve_iou_license_secret,
)
from mutation_policy import MutationPolicyError, ensure_mutations_allowed
from operation_receipts import mark_iou_license_readback

if TYPE_CHECKING:
    from interfaces import IGns3Client


_RESPONSE_BYTES = 1024 * 1024
_IDENTITY_TIMEOUT_SECONDS = 10.0
_READ_TIMEOUT_SECONDS = 20.0
_PUT_TIMEOUT_SECONDS = 25.0
_DEADLINE_SECONDS = 120.0
_OUTPUT_BYTES = 32 * 1024
_SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")
_IOU_LICENSE_PLAN_KEY = secrets.token_bytes(32)


class _ControllerLicenseStateError(ValueError):
    """The upstream IOU license response does not match the v3 schema."""


def _serialize(payload: dict[str, Any]) -> str:
    result = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
    if len(result.encode("utf-8")) > _OUTPUT_BYTES:
        return json.dumps(
            {
                "status": "output_limit_exceeded",
                "message": "The bounded IOU license result exceeded its output limit.",
                "plan": None,
                "put_attempted": False,
                "put_response_matches_target": None,
                "readback_state": "not_attempted",
                "readback_matches_target": None,
                "put_error_category": None,
                "readback_error_category": None,
                "causality_established": False,
                "disk_persistence": "unverified",
                "automatic_retry": False,
            },
            separators=(",", ":"),
        )
    return result


def _failure(status: str, message: str) -> str:
    return _serialize(
        {
            "status": status,
            "message": message,
            "plan": None,
            "put_attempted": False,
            "put_response_matches_target": None,
            "readback_state": "not_attempted",
            "readback_matches_target": None,
            "put_error_category": None,
            "readback_error_category": None,
            "causality_established": False,
            "disk_persistence": "unverified",
            "automatic_retry": False,
        }
    )


def _plan_result(status: str, message: str, plan: dict[str, Any]) -> str:
    return _serialize(
        {
            "status": status,
            "message": message,
            "plan": plan,
            "put_attempted": False,
            "put_response_matches_target": None,
            "readback_state": "not_attempted",
            "readback_matches_target": None,
            "put_error_category": None,
            "readback_error_category": None,
            "causality_established": False,
            "disk_persistence": "unverified",
            "automatic_retry": False,
        }
    )


def _controller_label(gns3: "IGns3Client") -> str:
    raw_url = getattr(gns3, "base_url", None)
    if not isinstance(raw_url, str):
        return "configured_controller"
    try:
        parsed = urlsplit(raw_url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return "configured_controller"
        hostname = parsed.hostname
        if ":" in hostname and not hostname.startswith("["):
            hostname = f"[{hostname}]"
        port = f":{parsed.port}" if parsed.port is not None else ""
        return f"{parsed.scheme}://{hostname}{port}"
    except (TypeError, ValueError):
        return "configured_controller"


def _remaining(deadline: float) -> float:
    remaining = deadline - asyncio.get_running_loop().time()
    if remaining <= 0:
        raise asyncio.TimeoutError
    return remaining


async def _within_budget(
    loader: Callable[[], Awaitable[Any]], deadline: float, timeout_seconds: float
) -> Any:
    timeout = min(timeout_seconds, _remaining(deadline))
    return await asyncio.wait_for(loader(), timeout=timeout)


async def _read_controller_state(
    gns3: "IGns3Client", deadline: float
) -> tuple[str, bool]:
    timeout = min(_READ_TIMEOUT_SECONDS, _remaining(deadline))
    raw: Any = await _within_budget(
        lambda: gns3.get_iou_license(max_response_bytes=_RESPONSE_BYTES, timeout=timeout),
        deadline,
        _READ_TIMEOUT_SECONDS,
    )
    if (
        not isinstance(raw, dict)
        or set(raw) != {"iourc_content", "license_check"}
        or type(raw.get("iourc_content")) is not str
        or type(raw.get("license_check")) is not bool
    ):
        raise _ControllerLicenseStateError("The controller IOU license state is invalid.")
    return raw["iourc_content"], raw["license_check"]


def _secret_binding(domain: bytes, material: bytes) -> str:
    return hmac.new(_IOU_LICENSE_PLAN_KEY, domain + b"\x00" + material, hashlib.sha256).hexdigest()


def _plan_fingerprint(
    plan: dict[str, Any], secret_ref: str, target_content: str, current_content: str
) -> str:
    payload = {
        "public_plan": plan,
        "target_secret_binding": _secret_binding(
            b"target",
            secret_ref.encode("ascii") + b"\x00" + target_content.encode("utf-8", errors="strict"),
        ),
        "current_controller_binding": _secret_binding(
            b"current",
            current_content.encode("utf-8", errors="strict"),
        ),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hmac.new(
        _IOU_LICENSE_PLAN_KEY,
        canonical.encode("utf-8", errors="strict"),
        hashlib.sha256,
    ).hexdigest()


async def _build_plan(
    gns3: "IGns3Client",
    *,
    secret_ref: str,
    license_check: bool,
    admin_profile_enabled: bool,
    deadline: float,
) -> tuple[dict[str, Any], str]:
    await _within_budget(
        lambda: require_verified_superadmin(
            gns3,
            enabled=admin_profile_enabled,
            operation="IOU license update",
        ),
        deadline,
        _IDENTITY_TIMEOUT_SECONDS,
    )
    current_content, current_license_check = await _read_controller_state(gns3, deadline)
    target_content = resolve_iou_license_secret(secret_ref)
    plan: dict[str, Any] = {
        "controller": _controller_label(gns3),
        "license_content_present_before": bool(current_content),
        "license_check_before": current_license_check,
        "license_content_present_target": True,
        "license_check_target": license_check,
        "secret_source": "externally_managed_mounted_secret_file",
        "required_identity": "verified GNS3 superadmin with the admin profile enabled",
        "required_mutation_policy": "allow",
        "upstream_privilege": "authenticated_user",
        "license_validity": "not_checked_by_this_operation",
        "persistence_evidence": "HTTP response and read-back do not prove disk persistence",
        "conditional_update": "GNS3 exposes no ETag or If-Match; another writer can race after the final read.",
        "effects": [
            "The controller-side license content and check flag are replaced in one PUT.",
            "Existing IOU nodes are not restarted and key validity is not verified.",
            "GNS3 may hold the target in memory even when saving the file fails.",
        ],
    }
    plan["plan_sha256"] = _plan_fingerprint(
        plan,
        secret_ref,
        target_content,
        current_content,
    )
    return plan, target_content


def _error_category(error: Exception, *, phase: str) -> str:
    if isinstance(error, asyncio.TimeoutError) or type(error).__name__ in {
        "TimeoutException",
        "ConnectTimeout",
        "ReadTimeout",
        "WriteTimeout",
        "PoolTimeout",
    }:
        return "timeout"
    return "request_error" if phase == "put" else "read_error"


async def iou_license_update_impl(
    gns3: "IGns3Client",
    *,
    secret_ref: Any,
    license_check: Any,
    admin_profile_enabled: bool,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview or perform one confirmed IOU license replacement from a mounted file."""
    if type(confirm) is not bool:
        return _failure("invalid_confirmation", "confirm must be a boolean.")
    if not confirm and expected_plan_sha256 is not None:
        return _failure(
            "invalid_confirmation",
            "expected_plan_sha256 is accepted only with confirm=True.",
        )
    if confirm and (
        not isinstance(expected_plan_sha256, str)
        or _SHA256_RE.fullmatch(expected_plan_sha256) is None
    ):
        return _failure(
            "invalid_confirmation",
            "confirm=True requires the exact 64-character fingerprint from the latest preview.",
        )
    if type(secret_ref) is not str or not is_valid_iou_license_secret_ref(secret_ref):
        return _failure(
            "invalid_request",
            "secret_ref must be a safe basename for a mounted IOU license file.",
        )
    if type(license_check) is not bool:
        return _failure("invalid_request", "license_check must be a boolean.")

    deadline = asyncio.get_running_loop().time() + _DEADLINE_SECONDS
    try:
        plan, target_content = await _build_plan(
            gns3,
            secret_ref=secret_ref,
            license_check=license_check,
            admin_profile_enabled=admin_profile_enabled,
            deadline=deadline,
        )
    except AdminProfileDisabledError:
        return _failure("admin_profile_disabled", "The controller admin profile is disabled.")
    except AdminIdentityRequiredError:
        return _failure("admin_required", "A verified GNS3 superadmin identity is required.")
    except IOULicenseSecretProviderError:
        return _failure("secret_source_unavailable", "The mounted IOU license secret is unavailable or invalid.")
    except asyncio.TimeoutError:
        return _failure("preflight_timeout", "The bounded IOU license preflight timed out.")
    except Exception:
        return _failure("preflight_failed", "The IOU license state could not be safely preflighted.")

    if not confirm:
        return _plan_result(
            "preview",
            "Review the controller, check flag, persistence limits, and exact plan fingerprint before confirming.",
            plan,
        )
    assert expected_plan_sha256 is not None
    if not hmac.compare_digest(expected_plan_sha256.casefold(), plan["plan_sha256"]):
        return _plan_result(
            "plan_changed",
            "The current secret/controller plan does not match the confirmation fingerprint.",
            plan,
        )

    try:
        ensure_mutations_allowed("GNS3 IOU license update")
    except MutationPolicyError:
        return _plan_result("blocked_by_policy", "GNS3_MCP_MUTATION_POLICY=read_only blocked the update.", plan)
    except Exception:
        return _plan_result("policy_unavailable", "Mutation policy could not be verified; no PUT was sent.", plan)

    try:
        latest, target_content = await _build_plan(
            gns3,
            secret_ref=secret_ref,
            license_check=license_check,
            admin_profile_enabled=admin_profile_enabled,
            deadline=deadline,
        )
    except AdminProfileDisabledError:
        return _plan_result(
            "admin_profile_disabled",
            "The controller admin profile is disabled; no PUT was sent.",
            plan,
        )
    except AdminIdentityRequiredError:
        return _plan_result("admin_required", "Superadmin identity could not be reverified; no PUT was sent.", plan)
    except IOULicenseSecretProviderError:
        return _plan_result(
            "secret_source_unavailable",
            "The mounted IOU license secret changed or became unavailable; no PUT was sent.",
            plan,
        )
    except asyncio.TimeoutError:
        return _plan_result("preflight_timeout", "The final IOU license preflight timed out; no PUT was sent.", plan)
    except Exception:
        return _plan_result("preflight_failed", "The final IOU license preflight failed; no PUT was sent.", plan)
    if not hmac.compare_digest(latest["plan_sha256"], plan["plan_sha256"]):
        return _plan_result(
            "plan_changed",
            "The controller or mounted secret changed after preview; no PUT was sent.",
            latest,
        )

    try:
        put_timeout = min(_PUT_TIMEOUT_SECONDS, _remaining(deadline))
    except asyncio.TimeoutError:
        return _plan_result("preflight_timeout", "The final IOU license plan expired; no PUT was sent.", latest)

    put_error: Exception | None = None
    response_matches: bool | None = None
    put_attempted = True
    try:
        response: Any = await _within_budget(
            lambda: gns3.update_iou_license(
                target_content,
                license_check,
                timeout=put_timeout,
            ),
            deadline,
            put_timeout + 1,
        )
        response_matches = (
            isinstance(response, dict)
            and set(response) == {"iourc_content", "license_check"}
            and type(response.get("iourc_content")) is str
            and type(response.get("license_check")) is bool
            and response["iourc_content"] == target_content
            and response["license_check"] is license_check
        )
    except MutationPolicyError:
        return _plan_result("blocked_by_policy", "Mutation policy blocked the PUT before dispatch.", latest)
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        put_error = exc

    observed_state: tuple[str, bool] | None = None
    readback_error_category: str | None = None
    try:
        observed_state = await _read_controller_state(gns3, deadline)
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        readback_error_category = _error_category(exc, phase="readback")

    target_state = (target_content, license_check)
    readback_matches = observed_state == target_state if observed_state is not None else None
    mark_iou_license_readback(readback_matches)
    readback_state = (
        "unknown"
        if observed_state is None
        else "target_observed"
        if readback_matches
        else "different_state_observed"
    )
    if put_error is not None:
        status = "uncertain"
        message = "The PUT outcome is uncertain; inspect the controller state and do not retry blindly."
        put_error_category = _error_category(put_error, phase="put")
    elif observed_state is None:
        status = "uncertain"
        message = "The PUT returned but one bounded controller read-back was unavailable; do not retry blindly."
        put_error_category = None
    elif response_matches is not True or readback_matches is not True:
        status = "partial"
        message = "The PUT response or controller read-back did not match the requested state."
        put_error_category = None
    else:
        status = "controller_state_observed"
        message = "The controller currently reports the requested state; disk persistence and causality are unverified."
        put_error_category = None

    return _serialize(
        {
            "status": status,
            "message": message,
            "plan": latest,
            "put_attempted": put_attempted,
            "put_response_matches_target": response_matches,
            "readback_state": readback_state,
            "readback_matches_target": readback_matches,
            "put_error_category": put_error_category,
            "readback_error_category": readback_error_category,
            "causality_established": False,
            "disk_persistence": "unverified",
            "automatic_retry": False,
        }
    )
