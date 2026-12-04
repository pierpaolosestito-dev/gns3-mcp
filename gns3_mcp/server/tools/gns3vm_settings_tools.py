"""Confirmed, superadmin-only updates of complete GNS3 VM settings."""

import asyncio
import hashlib
import hmac
import json
import re
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from models import ErrorCode, GNS3VMSettings, GNS3VMSettingsPatch
from mutation_policy import MutationPolicyError, ensure_mutations_allowed
from operation_receipts import mark_controller_resource_mutation_readback
from pydantic import ValidationError
from tools.gns3vm_tools import parse_gns3vm_engine_inventory, parse_gns3vm_vm_names

if TYPE_CHECKING:
    from interfaces import IGns3Client


_IDENTITY_RESPONSE_BYTES = 64 * 1024
_SETTINGS_RESPONSE_BYTES = 64 * 1024
_ENGINE_RESPONSE_BYTES = 128 * 1024
_VM_RESPONSE_BYTES = 512 * 1024
_READ_TIMEOUT_SECONDS = 20
_UPDATE_TIMEOUT_SECONDS = 25
_SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")
_NULLABLE_PATCH_FIELDS = {"vmname"}
_ENGINE_DEPENDENT_PATCH_FIELDS = {
    "when_exit",
    "headless",
    "allocate_vcpus_ram",
    "vcpus",
    "ram",
}


class _AdminRequiredError(PermissionError):
    """Raised when the authenticated GNS3 identity is not a verified superadmin."""


def _error(status: str, message: str, *, code: ErrorCode = ErrorCode.GNS3_API_ERROR) -> str:
    return json.dumps(
        {
            "status": status,
            "message": message,
            "error_code": code.value,
            "mutation_dispatched": False,
        },
        indent=2,
        ensure_ascii=False,
    )


def _server_label(gns3: "IGns3Client") -> str:
    raw_url = getattr(gns3, "base_url", None)
    if not isinstance(raw_url, str):
        return "configured_controller"
    try:
        parsed = urlsplit(raw_url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return "configured_controller"
        host = parsed.hostname
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        port = f":{parsed.port}" if parsed.port is not None else ""
        return f"{parsed.scheme}://{host}{port}"
    except (TypeError, ValueError):
        return "configured_controller"


async def _require_superadmin(gns3: "IGns3Client") -> None:
    current_user: Any = await asyncio.wait_for(
        gns3.get_current_user(max_response_bytes=_IDENTITY_RESPONSE_BYTES),
        timeout=_READ_TIMEOUT_SECONDS,
    )
    if not isinstance(current_user, dict) or current_user.get("is_superadmin") is not True:
        raise _AdminRequiredError("A verified GNS3 superadmin identity is required")


async def _read_settings(gns3: "IGns3Client") -> dict[str, Any]:
    raw: Any = await asyncio.wait_for(
        gns3.get_gns3vm_settings(max_response_bytes=_SETTINGS_RESPONSE_BYTES),
        timeout=_READ_TIMEOUT_SECONDS,
    )
    parsed = GNS3VMSettings.model_validate(raw, strict=True)
    return parsed.model_dump(mode="json", exclude_none=False)


def _validated_patch(raw_patch: Any) -> dict[str, Any]:
    if not isinstance(raw_patch, dict) or not raw_patch:
        raise ValueError("settings_patch must be a non-empty JSON object")
    patch_model = GNS3VMSettingsPatch.model_validate(raw_patch, strict=True)
    patch = patch_model.model_dump(mode="json", exclude_unset=True)
    if not patch:
        raise ValueError("settings_patch must contain at least one field")
    if any(value is None and key not in _NULLABLE_PATCH_FIELDS for key, value in patch.items()):
        raise ValueError("Only vmname may be cleared with null")
    return patch


def _canonical_hash(plan: dict[str, Any]) -> str:
    canonical = json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


async def _build_plan(gns3: "IGns3Client", raw_patch: Any) -> dict[str, Any]:
    await _require_superadmin(gns3)
    current = await _read_settings(gns3)
    patch = _validated_patch(raw_patch)
    proposed = GNS3VMSettings.model_validate({**current, **patch}, strict=True)
    target = proposed.model_dump(mode="json", exclude_none=False)
    no_change = current == target

    if not no_change and current["engine"] == "none":
        raise ValueError(
            "GNS3 3.1.0a7 cannot reliably update settings from engine 'none': update_settings calls "
            "current_engine().stop before replacing the settings, but no 'none' engine is implemented"
        )

    plan: dict[str, Any] = {
        "controller": _server_label(gns3),
        "settings_before": current,
        "settings_patch": patch,
        "settings_after": target,
        "no_change": no_change,
        "required_identity": "verified GNS3 superadmin",
        "upstream_route_privilege": "authenticated active user; no has_privilege check",
        "effects": [
            "On changed settings, GNS3 stops the configured VM, persists the supplied settings object, "
            "then starts it again only if enable is true",
            "A stop/start error can be returned after the new settings have already been persisted",
            "The MCP cannot verify VM runtime state from the settings response",
        ],
        "conditional_update": "GNS3 exposes no ETag or If-Match for this route",
    }

    if not no_change:
        target_engine = target["engine"]
        if target["enable"] and (target_engine == "none" or not target["vmname"]):
            raise ValueError("Enabling the GNS3 VM requires a supported engine and a selected VM name")
        if target_engine == "none":
            if any(field in patch for field in _ENGINE_DEPENDENT_PATCH_FIELDS):
                raise ValueError("Engine-dependent settings cannot be changed while engine is 'none'")
            if "vmname" in patch and target["vmname"] is not None:
                raise ValueError("A VM name cannot be selected while engine is 'none'")
            engine_info = None
        else:
            raw_engines: Any = await asyncio.wait_for(
                gns3.get_gns3vm_engines(max_response_bytes=_ENGINE_RESPONSE_BYTES),
                timeout=_READ_TIMEOUT_SECONDS,
            )
            engines = parse_gns3vm_engine_inventory(raw_engines)
            engine_info = next((item for item in engines if item["engine_id"] == target_engine), None)
            if engine_info is None:
                raise ValueError("The target engine is not reported as supported by this controller")
            supports = engine_info["supports"]
            if target["headless"] and not supports["support_headless"]:
                raise ValueError("The target engine does not support headless mode")
            if target["allocate_vcpus_ram"] and not supports["support_ram"]:
                raise ValueError("The target engine does not support vCPU/RAM allocation")
            if target["when_exit"] != "stop" and not supports["support_when_exit"]:
                raise ValueError("The target engine does not support the requested exit behavior")
            if any(field in patch for field in ("allocate_vcpus_ram", "vcpus", "ram")) and not supports["support_ram"]:
                raise ValueError("The target engine does not support the requested vCPU/RAM settings")

        verify_vm = target["engine"] != "none" and (target["enable"] or (
            target["vmname"] is not None and ("engine" in patch or "vmname" in patch)
        ))
        if verify_vm:
            assert engine_info is not None
            raw_vms: Any = await asyncio.wait_for(
                gns3.get_gns3vm_engine_vms(
                    target["engine"], max_response_bytes=_VM_RESPONSE_BYTES
                ),
                timeout=_READ_TIMEOUT_SECONDS,
            )
            vm_names = parse_gns3vm_vm_names(raw_vms)
            if target["vmname"] not in vm_names:
                raise ValueError("The selected VM name is not present in the target engine inventory")
            vm_inventory = {
                "count": len(vm_names),
                "names_sha256": _canonical_hash({"vmnames": vm_names}),
                "selected_vm_available": True,
            }
        else:
            vm_inventory = {"checked": False, "reason": "The selected VM does not need verification for this change"}
        plan["target_engine"] = (
            {
                "engine_id": engine_info["engine_id"],
                "name": engine_info["name"],
                "supports": engine_info["supports"],
            }
            if engine_info is not None
            else None
        )
        plan["vm_inventory"] = vm_inventory
    else:
        plan["target_engine"] = None
        plan["vm_inventory"] = {"checked": False, "reason": "No settings change is required"}

    plan["plan_sha256"] = _canonical_hash(plan)
    return plan


def _plan_response(plan: dict[str, Any], status: str, message: str) -> str:
    return json.dumps(
        {
            "status": status,
            "message": message,
            "plan": plan,
            "next_action": (
                "Review the complete target settings, then repeat with confirm=True and this exact plan_sha256."
                if status == "preview"
                else None
            ),
        },
        indent=2,
        ensure_ascii=False,
    )


async def _read_after_update(gns3: "IGns3Client") -> tuple[dict[str, Any] | None, str | None]:
    try:
        return await _read_settings(gns3), None
    except Exception as exc:
        return None, type(exc).__name__[:64]


def _update_result(
    *,
    status: str,
    message: str,
    plan: dict[str, Any],
    observed: dict[str, Any] | None,
    response_state: dict[str, Any] | None,
    error_type: str | None,
    readback_error: str | None,
) -> str:
    target = plan["settings_after"]
    if observed == target:
        controller_state = "target_observed"
    elif observed == plan["settings_before"]:
        controller_state = "before_observed"
    elif observed is None:
        controller_state = "unknown"
    else:
        controller_state = "other_state_observed"
    return json.dumps(
        {
            "status": status,
            "message": message,
            "plan_sha256": plan["plan_sha256"],
            "controller_settings_state": controller_state,
            "settings": observed,
            "put_response_matches_target": response_state == target if response_state is not None else None,
            "put_error_type": error_type,
            "readback_error_type": readback_error,
            "runtime_state": "not_verified",
            "automatic_retry": False,
        },
        indent=2,
        ensure_ascii=False,
    )


async def gns3vm_settings_update_impl(
    gns3: "IGns3Client",
    *,
    settings_patch: Any,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview or confirm one full-state GNS3 VM settings update."""
    if type(confirm) is not bool:
        return _error("invalid_confirmation", "confirm must be a boolean.", code=ErrorCode.INVALID_PARAMETER)
    if not confirm and expected_plan_sha256 is not None:
        return _error(
            "invalid_confirmation",
            "expected_plan_sha256 is accepted only with confirm=True.",
            code=ErrorCode.INVALID_PARAMETER,
        )
    if confirm and (
        not isinstance(expected_plan_sha256, str) or _SHA256_RE.fullmatch(expected_plan_sha256) is None
    ):
        return _error(
            "invalid_confirmation",
            "confirm=True requires the exact 64-character SHA-256 from the latest preview.",
            code=ErrorCode.INVALID_PARAMETER,
        )
    try:
        _validated_patch(settings_patch)
    except (ValidationError, ValueError):
        return _error(
            "invalid_settings_patch",
            "Use a non-empty JSON object containing only valid GNS3 VM fields; only vmname may be null.",
            code=ErrorCode.INVALID_PARAMETER,
        )

    async def build() -> dict[str, Any]:
        return await _build_plan(gns3, settings_patch)

    try:
        plan = await build()
    except _AdminRequiredError:
        return _error(
            "admin_required",
            "This GNS3 controller route lacks an upstream RBAC privilege check; MCP requires a verified superadmin.",
            code=ErrorCode.AUTH_FAILED,
        )
    except Exception as exc:
        return _error(
            "preflight_failed",
            f"The bounded settings/engine preflight failed ({type(exc).__name__}); no update was dispatched.",
        )

    if plan["no_change"]:
        return _plan_response(plan, "no_change", "The requested settings already match; no PUT was sent.")
    if not confirm:
        return _plan_response(plan, "preview", "Review the full settings and VM lifecycle effects before confirming.")
    assert expected_plan_sha256 is not None
    if not hmac.compare_digest(expected_plan_sha256.casefold(), plan["plan_sha256"]):
        return _plan_response(plan, "plan_changed", "The confirmation hash does not match the current settings plan.")

    try:
        ensure_mutations_allowed("GNS3 VM settings update")
    except MutationPolicyError:
        return _plan_response(plan, "blocked_by_policy", "GNS3_MCP_MUTATION_POLICY=read_only blocked the update.")
    except Exception:
        return _plan_response(plan, "policy_unavailable", "Mutation policy could not be verified; no update was sent.")

    try:
        latest = await build()
    except _AdminRequiredError:
        return _plan_response(
            plan,
            "admin_required",
            "Superadmin identity could not be reverified; no update was sent.",
        )
    except Exception as exc:
        return _plan_response(
            plan,
            "preflight_failed",
            f"The final bounded preflight failed ({type(exc).__name__}); no update was sent.",
        )
    if not hmac.compare_digest(latest["plan_sha256"], plan["plan_sha256"]):
        return _plan_response(latest, "plan_changed", "Settings or engine inventory changed; nothing was updated.")

    put_response: dict[str, Any] | None = None
    put_error_type: str | None = None
    try:
        raw_response: Any = await asyncio.wait_for(
            gns3.update_gns3vm_settings(latest["settings_after"], timeout=_UPDATE_TIMEOUT_SECONDS),
            timeout=_UPDATE_TIMEOUT_SECONDS + 5,
        )
        put_response = GNS3VMSettings.model_validate(raw_response, strict=True).model_dump(
            mode="json", exclude_none=False
        )
    except Exception as exc:
        put_error_type = type(exc).__name__[:64]

    mark_controller_resource_mutation_readback("gns3vm_settings_update")
    observed, readback_error = await _read_after_update(gns3)
    if put_error_type is not None:
        if observed not in (None, latest["settings_before"], latest["settings_after"]):
            return _update_result(
                status="partial",
                message=(
                    "The PUT failed and read-back found settings different from both the original and target state."
                ),
                plan=latest,
                observed=observed,
                response_state=put_response,
                error_type=put_error_type,
                readback_error=readback_error,
            )
        return _update_result(
            status="uncertain",
            message=(
                "The PUT returned an error or timed out. Read-back was attempted; do not retry until the VM "
                "and its settings have been inspected. A target settings read-back does not prove VM runtime state."
            ),
            plan=latest,
            observed=observed,
            response_state=put_response,
            error_type=put_error_type,
            readback_error=readback_error,
        )
    if put_response != latest["settings_after"] or observed != latest["settings_after"]:
        return _update_result(
            status="partial",
            message="The PUT returned, but its response and read-back did not both verify the target settings.",
            plan=latest,
            observed=observed,
            response_state=put_response,
            error_type=None,
            readback_error=readback_error,
        )
    return _update_result(
        status="applied",
        message="GNS3 returned and read-back verified the requested settings; VM runtime state is not verified.",
        plan=latest,
        observed=observed,
        response_state=put_response,
        error_type=None,
        readback_error=None,
    )
