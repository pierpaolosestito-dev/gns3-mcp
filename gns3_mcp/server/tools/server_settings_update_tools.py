"""Preview and confirm a narrow, bounded controller-settings update."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import re
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import urlsplit

from admin_profile import (
    AdminIdentityRequiredError,
    AdminProfileDisabledError,
    require_verified_superadmin,
)
from mutation_policy import MutationPolicyError, ensure_mutations_allowed
from operation_receipts import mark_controller_settings_readback
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, ValidationError

if TYPE_CHECKING:
    from interfaces import IGns3Client


_RESPONSE_BYTES = 1024 * 1024
_IDENTITY_TIMEOUT_SECONDS = 10.0
_READ_TIMEOUT_SECONDS = 30.0
_PUT_TIMEOUT_SECONDS = 25.0
_DEADLINE_SECONDS = 120.0
_OUTPUT_BYTES = 64 * 1024
_SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")
_THEMES = (
    "Classic",
    "Affinity-square-blue",
    "Affinity-square-red",
    "Affinity-square-gray",
    "Affinity-circle-blue",
    "Affinity-circle-red",
    "Affinity-circle-gray",
)
_THEME_SET = frozenset(_THEMES)
_SETTING_FIELDS = frozenset(
    {"default_symbol_theme", "report_errors", "auto_discover_images", "image_sync_interval"}
)


class ServerSettingsPatch(BaseModel):
    """Strict input schema for the four supported non-restart settings."""

    model_config = ConfigDict(extra="forbid", strict=True)

    default_symbol_theme: Literal[
        "Classic",
        "Affinity-square-blue",
        "Affinity-square-red",
        "Affinity-square-gray",
        "Affinity-circle-blue",
        "Affinity-circle-red",
        "Affinity-circle-gray",
    ] | None = None
    report_errors: StrictBool | None = None
    auto_discover_images: StrictBool | None = None
    image_sync_interval: StrictInt | None = Field(default=None, ge=10)


class _SettingsSnapshotError(ValueError):
    """The selected fields in a settings response do not match the supported contract."""


def _failure(status: str, message: str, *, plan: dict[str, Any] | None = None) -> str:
    payload: dict[str, Any] = {
        "status": status,
        "message": message,
        "plan": plan,
        "put_attempted": False,
        "readback_state": None,
        "put_response_matches_target": None,
        "readback_matches_target": None,
        "restart_required_empty": None,
        "put_error_category": None,
        "readback_error_category": None,
        "causality_established": False,
        "automatic_retry": False,
    }
    return _serialize(payload)


def _serialize(payload: dict[str, Any]) -> str:
    result = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
    if len(result.encode("utf-8")) > _OUTPUT_BYTES:
        return _failure("output_limit_exceeded", "The bounded settings result exceeded its output limit.")
    return result


def _validated_patch(raw_patch: Any) -> dict[str, Any]:
    model = (
        raw_patch
        if isinstance(raw_patch, ServerSettingsPatch)
        else ServerSettingsPatch.model_validate(raw_patch, strict=True)
    )
    patch = model.model_dump(mode="json", exclude_unset=True)
    if not patch or set(patch) - _SETTING_FIELDS:
        raise ValueError("A non-empty supported settings patch is required")
    if any(value is None for value in patch.values()):
        raise ValueError("Null settings values are not supported")
    return patch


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


def _canonical_hash(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _remaining(deadline: float) -> float:
    remaining = deadline - asyncio.get_running_loop().time()
    if remaining <= 0:
        raise asyncio.TimeoutError
    return remaining


async def _within_budget(loader: Any, deadline: float, timeout_seconds: float) -> Any:
    timeout = min(timeout_seconds, _remaining(deadline))
    return await asyncio.wait_for(loader(), timeout=timeout)


async def _read_settings_snapshot(
    gns3: "IGns3Client", deadline: float
) -> dict[str, bool | int | str]:
    raw: Any = await _within_budget(
        lambda: gns3.get_server_settings(max_response_bytes=_RESPONSE_BYTES),
        deadline,
        _READ_TIMEOUT_SECONDS,
    )
    return _selected_values(raw)


def _update_response_state(raw: Any) -> tuple[dict[str, bool | int | str], bool]:
    values = _selected_values(raw)
    restart_required = raw.get("restart_required")
    restart_required_empty = isinstance(restart_required, list) and not restart_required
    return values, restart_required_empty


def _selected_values(raw: Any) -> dict[str, bool | int | str]:
    if not isinstance(raw, dict) or not isinstance(raw.get("Server"), dict):
        raise _SettingsSnapshotError("The settings response has no Server object")
    server = raw["Server"]
    values: dict[str, bool | int | str] = {}
    theme = server.get("default_symbol_theme")
    if not isinstance(theme, str) or theme not in _THEME_SET:
        raise _SettingsSnapshotError("The symbol theme is missing or unsupported")
    values["default_symbol_theme"] = theme
    for field in ("report_errors", "auto_discover_images"):
        value = server.get(field)
        if type(value) is not bool:
            raise _SettingsSnapshotError("A boolean settings field is missing or invalid")
        values[field] = value
    interval = server.get("image_sync_interval")
    if type(interval) is not int or interval < 10:
        raise _SettingsSnapshotError("The image sync interval is missing or invalid")
    values["image_sync_interval"] = interval
    return values


async def _build_plan(
    gns3: "IGns3Client",
    patch: dict[str, Any],
    *,
    admin_profile_enabled: bool,
    deadline: float,
) -> dict[str, Any]:
    await _within_budget(
        lambda: require_verified_superadmin(
            gns3,
            enabled=admin_profile_enabled,
            operation="controller settings update",
        ),
        deadline,
        _IDENTITY_TIMEOUT_SECONDS,
    )
    before = await _read_settings_snapshot(gns3, deadline)
    after = {**before, **patch}
    warnings = (
        [
            "Server.report_errors=true enables outbound crash reports to the GNS3 team.",
        ]
        if after["report_errors"] is True
        else []
    )
    plan: dict[str, Any] = {
        "controller": _controller_label(gns3),
        "settings_before": before,
        "settings_patch": patch,
        "settings_after": after,
        "no_change": before == after,
        "snapshot_source": "running_configuration_may_include_command_line_overrides",
        "required_identity": "verified GNS3 superadmin with the admin profile enabled",
        "required_mutation_policy": "allow",
        "upstream_privilege": "Server.Modify",
        "restart_required_expected": [],
        "warnings": warnings,
        "configuration_precedence": (
            "GNS3 may reject a field defined by a higher-priority configuration file."
        ),
        "conditional_update": "GNS3 exposes no ETag or If-Match; another writer can race after the final read.",
        "effects": [
            "The snapshot reflects running configuration and may include command-line overrides.",
            "Only the selected Server fields are sent; omitted fields remain unchanged.",
            "GNS3 persists the supplied options and reloads its running configuration.",
        ],
    }
    plan["plan_sha256"] = _canonical_hash(plan)
    return plan


def _plan_result(status: str, message: str, plan: dict[str, Any]) -> str:
    return _serialize(
        {
            "status": status,
            "message": message,
            "plan": plan,
            "put_attempted": False,
            "readback_state": None,
            "put_response_matches_target": None,
            "readback_matches_target": None,
            "restart_required_empty": None,
            "put_error_category": None,
            "readback_error_category": None,
            "causality_established": False,
            "automatic_retry": False,
        }
    )


def _error_category(error: Exception, *, phase: str) -> str:
    if isinstance(error, asyncio.TimeoutError) or type(error).__name__ in {
        "TimeoutException",
        "ConnectTimeout",
        "ReadTimeout",
        "WriteTimeout",
        "PoolTimeout",
    }:
        return "timeout"
    return "request_or_response_error" if phase == "put" else "read_error"


def _readback_state(
    observed: dict[str, bool | int | str] | None,
    before: dict[str, bool | int | str],
    target: dict[str, bool | int | str],
) -> str:
    if observed is None:
        return "unknown"
    if observed == target:
        return "target_observed"
    if observed == before:
        return "before_observed"
    return "other_state_observed"


async def server_settings_update_impl(
    gns3: "IGns3Client",
    *,
    settings_patch: Any,
    admin_profile_enabled: bool,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview or perform one confirmed partial update of allowlisted Server settings."""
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
            "confirm=True requires the exact 64-character SHA-256 from the latest preview.",
        )
    try:
        patch = _validated_patch(settings_patch)
    except (ValidationError, TypeError, ValueError):
        return _failure(
            "invalid_settings_patch",
            "Use a non-empty object with only the four supported Server fields; values cannot be null.",
        )

    deadline = asyncio.get_running_loop().time() + _DEADLINE_SECONDS
    try:
        plan = await _build_plan(
            gns3,
            patch,
            admin_profile_enabled=admin_profile_enabled,
            deadline=deadline,
        )
    except AdminProfileDisabledError:
        return _failure("admin_profile_disabled", "The controller admin profile is disabled.")
    except AdminIdentityRequiredError:
        return _failure("admin_required", "A verified GNS3 superadmin identity is required.")
    except asyncio.TimeoutError:
        return _failure("preflight_timeout", "The bounded controller settings preflight timed out.")
    except Exception:
        return _failure("preflight_failed", "Controller settings could not be safely preflighted.")

    if plan["no_change"]:
        return _plan_result("no_change", "The selected settings already match; no PUT was sent.", plan)
    if not confirm:
        return _plan_result("preview", "Review the allowlisted settings and exact plan hash before confirming.", plan)
    assert expected_plan_sha256 is not None
    if not hmac.compare_digest(expected_plan_sha256.casefold(), plan["plan_sha256"]):
        return _plan_result("plan_changed", "The current settings plan does not match the confirmation hash.", plan)

    try:
        ensure_mutations_allowed("GNS3 controller settings update")
    except MutationPolicyError:
        return _plan_result("blocked_by_policy", "GNS3_MCP_MUTATION_POLICY=read_only blocked the update.", plan)
    except Exception:
        return _plan_result("policy_unavailable", "Mutation policy could not be verified; no PUT was sent.", plan)

    try:
        latest = await _build_plan(
            gns3,
            patch,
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
    except asyncio.TimeoutError:
        return _plan_result("preflight_timeout", "The final settings preflight timed out; no PUT was sent.", plan)
    except Exception:
        return _plan_result("preflight_failed", "The final settings preflight failed; no PUT was sent.", plan)
    if not hmac.compare_digest(latest["plan_sha256"], plan["plan_sha256"]):
        return _plan_result("plan_changed", "Settings changed after preview; no PUT was sent.", latest)

    put_error: Exception | None = None
    response_values: dict[str, bool | int | str] | None = None
    restart_required_empty: bool | None = None
    put_attempted = True
    try:
        raw_response = await _within_budget(
            lambda: gns3.update_server_settings(
                {"Server": patch}, timeout=_PUT_TIMEOUT_SECONDS
            ),
            deadline,
            _PUT_TIMEOUT_SECONDS + 1,
        )
        response_values, restart_required_empty = _update_response_state(raw_response)
    except MutationPolicyError:
        return _plan_result("blocked_by_policy", "Mutation policy blocked the PUT before dispatch.", latest)
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        put_error = exc

    observed: dict[str, bool | int | str] | None = None
    readback_error_category: str | None = None
    mark_controller_settings_readback(None)
    try:
        observed = await _read_settings_snapshot(gns3, deadline)
        mark_controller_settings_readback(observed == latest["settings_after"])
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        mark_controller_settings_readback(None)
        readback_error_category = _error_category(exc, phase="readback")

    target = latest["settings_after"]
    state = _readback_state(observed, latest["settings_before"], target)
    response_matches = response_values == target if response_values is not None else None
    readback_matches = observed == target if observed is not None else None
    if put_error is not None:
        observed_effect = state in {"target_observed", "other_state_observed"}
        status = "partial" if observed is not None and observed_effect else "uncertain"
        message = "The PUT outcome was uncertain; one bounded read-back was attempted. Do not retry blindly."
        put_error_category = _error_category(put_error, phase="put")
    elif observed is None:
        status = "uncertain"
        message = "The PUT returned but target state could not be verified by read-back. Do not retry blindly."
        put_error_category = None
    elif (
        response_values != target
        or not restart_required_empty
        or observed != target
    ):
        status = "partial"
        message = "The PUT response or read-back did not verify the complete target settings."
        put_error_category = None
    else:
        status = "applied"
        message = "GNS3 returned the expected response and one read-back verified the selected target settings."
        put_error_category = None

    return _serialize(
        {
            "status": status,
            "message": message,
            "plan": latest,
            "put_attempted": put_attempted,
            "readback_state": state,
            "put_response_matches_target": response_matches,
            "readback_matches_target": readback_matches,
            "restart_required_empty": restart_required_empty,
            "put_error_category": put_error_category,
            "readback_error_category": readback_error_category,
            "causality_established": False,
            "automatic_retry": False,
        }
    )
