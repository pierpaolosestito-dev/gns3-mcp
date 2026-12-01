"""Preview and confirm one globally scoped controller shutdown."""

from __future__ import annotations

import asyncio
import hmac
import json
import re
from typing import TYPE_CHECKING, Any

from admin_profile import (
    AdminIdentityRequiredError,
    AdminProfileDisabledError,
    require_verified_superadmin,
)
from mutation_policy import MutationPolicyError, ensure_mutations_allowed
from operation_receipts import active_operation_receipt
from tools.controller_project_inventory import (
    PROJECT_INVENTORY_RESPONSE_BYTES,
    ProjectInventoryLimitError,
    canonical_plan_hash,
    normalize_loaded_project_rows,
    safe_controller_label,
)
from tools.controller_shutdown_output_models import (
    CONTROLLER_SHUTDOWN_EFFECTS,
)

if TYPE_CHECKING:
    from interfaces import IGns3Client


_VERSION_RESPONSE_BYTES = 16 * 1024
_IDENTITY_TIMEOUT_SECONDS = 10.0
_READ_TIMEOUT_SECONDS = 20.0
_SHUTDOWN_TIMEOUT_SECONDS = 300.0
_DEADLINE_SECONDS = 360.0
_OUTPUT_BYTES = 512 * 1024
_SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")


class _LocalServerRequiredError(ValueError):
    """The controller version response does not assert local=true."""


class _ControllerVersionError(ValueError):
    """The controller version response does not meet the safe preview contract."""


def _fallback(status: str, message: str) -> str:
    return json.dumps(
        {
            "status": status,
            "message": message,
            "plan": None,
            "shutdown_request_dispatched": False,
            "shutdown_response": "not_attempted",
            "project_close_completion": "not_attempted",
            "process_termination": "not_attempted",
            "operation_error_category": None,
            "causality_established": False,
            "automatic_retry": False,
        },
        separators=(",", ":"),
    )


def _serialize(payload: dict[str, Any]) -> str:
    try:
        result = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
        if len(result.encode("utf-8")) > _OUTPUT_BYTES:
            return _fallback(
                "output_limit_exceeded",
                "The bounded controller shutdown result exceeded its output limit.",
            )
        return result
    except (TypeError, ValueError, UnicodeError):
        return _fallback(
            "output_invalid",
            "The controller shutdown result could not be represented safely.",
        )


def _failure(status: str, message: str) -> str:
    return _serialize(
        {
            "status": status,
            "message": message,
            "plan": None,
            "shutdown_request_dispatched": False,
            "shutdown_response": "not_attempted",
            "project_close_completion": "not_attempted",
            "process_termination": "not_attempted",
            "operation_error_category": None,
            "causality_established": False,
            "automatic_retry": False,
        }
    )


def _remaining(deadline: float) -> float:
    remaining = deadline - asyncio.get_running_loop().time()
    if remaining <= 0:
        raise asyncio.TimeoutError
    return remaining


async def _within_budget(loader: Any, deadline: float, timeout_seconds: float) -> Any:
    timeout = min(timeout_seconds, _remaining(deadline))
    return await asyncio.wait_for(loader(), timeout=timeout)


def _controller_version(raw: Any) -> str:
    if not isinstance(raw, dict):
        raise _ControllerVersionError("The controller version response is not an object")
    version = raw.get("version")
    local = raw.get("local")
    if (
        type(version) is not str
        or not version
        or len(version) > 128
        or any(ord(char) < 32 or ord(char) == 127 for char in version)
    ):
        raise _ControllerVersionError("The controller version is missing or invalid")
    try:
        version.encode("utf-8", errors="strict")
    except UnicodeError as exc:
        raise _ControllerVersionError("The controller version is not valid UTF-8") from exc
    if type(local) is not bool:
        raise _ControllerVersionError("The controller local flag is missing or invalid")
    if local is not True:
        raise _LocalServerRequiredError("The controller is not configured as local")
    return version


async def _read_projects(gns3: "IGns3Client", deadline: float) -> list[dict[str, Any]]:
    raw = await _within_budget(
        lambda: gns3.get_projects(max_response_bytes=PROJECT_INVENTORY_RESPONSE_BYTES),
        deadline,
        _READ_TIMEOUT_SECONDS,
    )
    return normalize_loaded_project_rows(raw)


async def _build_plan(
    gns3: "IGns3Client", *, admin_profile_enabled: bool, deadline: float
) -> dict[str, Any]:
    await _within_budget(
        lambda: require_verified_superadmin(
            gns3,
            enabled=admin_profile_enabled,
            operation="controller shutdown",
        ),
        deadline,
        _IDENTITY_TIMEOUT_SECONDS,
    )
    raw_version = await _within_budget(
        lambda: gns3.get_version(max_response_bytes=_VERSION_RESPONSE_BYTES),
        deadline,
        _IDENTITY_TIMEOUT_SECONDS,
    )
    version = _controller_version(raw_version)
    projects = await _read_projects(gns3, deadline)
    opened_count = sum(row["status"] == "opened" for row in projects)
    plan: dict[str, Any] = {
        "controller": safe_controller_label(gns3),
        "controller_version": version,
        "server_local": True,
        "inventory_scope": "controller_projects_at_preview_time",
        "required_identity": "admin_profile_enabled_and_verified_superadmin",
        "required_mutation_policy": "allow",
        "conditional_update": (
            "no_etag_or_if_match; project_or_local_changes_can_race_after_final_preflight"
        ),
        "project_count": len(projects),
        "opened_project_count": opened_count,
        "closed_project_count": len(projects) - opened_count,
        "projects": projects,
        "unloaded_project_files": "not_enumerated",
        "effects": list(CONTROLLER_SHUTDOWN_EFFECTS),
    }
    plan["plan_sha256"] = canonical_plan_hash(plan)
    return plan


def _plan_result(status: str, message: str, plan: dict[str, Any]) -> str:
    return _serialize(
        {
            "status": status,
            "message": message,
            "plan": plan,
            "shutdown_request_dispatched": False,
            "shutdown_response": "not_attempted",
            "project_close_completion": "not_attempted",
            "process_termination": "not_attempted",
            "operation_error_category": None,
            "causality_established": False,
            "automatic_retry": False,
        }
    )


def _error_category(error: Exception) -> str:
    if isinstance(error, asyncio.TimeoutError) or type(error).__name__ in {
        "TimeoutException",
        "ConnectTimeout",
        "ReadTimeout",
        "WriteTimeout",
        "PoolTimeout",
    }:
        return "timeout"
    return "request_error"


def _may_have_dispatched() -> bool:
    receipt = active_operation_receipt()
    if receipt is None or receipt.scope != "controller_shutdown":
        return True
    return receipt.current_dispatched


async def controller_shutdown_impl(
    gns3: "IGns3Client",
    *,
    admin_profile_enabled: bool,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview or perform one confirmed shutdown without claiming process exit."""
    if type(confirm) is not bool:
        return _failure("invalid_confirmation", "confirm must be a boolean.")
    if not confirm and expected_plan_sha256 is not None:
        return _failure(
            "invalid_confirmation",
            "expected_plan_sha256 is accepted only with confirm=True.",
        )
    if confirm and (
        type(expected_plan_sha256) is not str or _SHA256_RE.fullmatch(expected_plan_sha256) is None
    ):
        return _failure(
            "invalid_confirmation",
            "confirm=True requires the exact 64-character fingerprint from the latest preview.",
        )

    deadline = asyncio.get_running_loop().time() + _DEADLINE_SECONDS
    try:
        plan = await _build_plan(
            gns3,
            admin_profile_enabled=admin_profile_enabled,
            deadline=deadline,
        )
    except AdminProfileDisabledError:
        return _failure("admin_profile_disabled", "The controller admin profile is disabled.")
    except AdminIdentityRequiredError:
        return _failure("admin_required", "A verified GNS3 superadmin identity is required.")
    except _LocalServerRequiredError:
        return _failure(
            "local_server_required",
            "The controller does not report Server.local=true; no shutdown was sent.",
        )
    except asyncio.TimeoutError:
        return _failure("preflight_timeout", "The bounded controller shutdown preflight timed out.")
    except ProjectInventoryLimitError:
        return _failure(
            "inventory_limit_exceeded",
            "The controller project inventory exceeds the safe preview limit; no shutdown was sent.",
        )
    except Exception:
        return _failure("preflight_failed", "Controller identity, local flag, or inventory could not be verified.")

    if not confirm:
        return _plan_result(
            "preview",
            "Review the global controller shutdown and loaded-project impact before confirming.",
            plan,
        )
    assert expected_plan_sha256 is not None
    if not hmac.compare_digest(expected_plan_sha256.casefold(), plan["plan_sha256"]):
        return _plan_result(
            "plan_changed",
            "The controller shutdown plan does not match the confirmation fingerprint.",
            plan,
        )

    try:
        ensure_mutations_allowed("GNS3 controller shutdown")
    except MutationPolicyError:
        return _plan_result(
            "blocked_by_policy",
            "GNS3_MCP_MUTATION_POLICY=read_only blocked the shutdown.",
            plan,
        )
    except Exception:
        return _plan_result(
            "policy_unavailable",
            "Mutation policy could not be verified; no shutdown was sent.",
            plan,
        )

    try:
        latest = await _build_plan(
            gns3,
            admin_profile_enabled=admin_profile_enabled,
            deadline=deadline,
        )
    except AdminProfileDisabledError:
        return _plan_result(
            "admin_profile_disabled", "The controller admin profile is disabled; no shutdown was sent.", plan
        )
    except AdminIdentityRequiredError:
        return _plan_result(
            "admin_required",
            "Superadmin identity could not be reverified; no shutdown was sent.",
            plan,
        )
    except _LocalServerRequiredError:
        return _plan_result(
            "local_server_required", "Final preflight does not confirm Server.local=true; no shutdown was sent.", plan
        )
    except asyncio.TimeoutError:
        return _plan_result("preflight_timeout", "Final shutdown preflight timed out; no shutdown was sent.", plan)
    except ProjectInventoryLimitError:
        return _plan_result(
            "inventory_limit_exceeded", "Final project inventory exceeded its cap; no shutdown was sent.", plan
        )
    except Exception:
        return _plan_result("preflight_failed", "Final shutdown preflight failed; no shutdown was sent.", plan)
    if not hmac.compare_digest(latest["plan_sha256"], plan["plan_sha256"]):
        return _plan_result(
            "plan_changed",
            "Controller identity, local flag, or project inventory changed after preview; no shutdown was sent.",
            latest,
        )

    try:
        shutdown_timeout = min(_SHUTDOWN_TIMEOUT_SECONDS, _remaining(deadline))
    except asyncio.TimeoutError:
        return _plan_result(
            "preflight_timeout", "The confirmed controller shutdown plan expired; no shutdown was sent.", latest
        )

    shutdown_error: Exception | None = None
    try:
        await _within_budget(
            lambda: gns3.shutdown_controller(timeout=shutdown_timeout),
            deadline,
            shutdown_timeout + 1.0,
        )
    except MutationPolicyError as exc:
        if not _may_have_dispatched():
            return _plan_result(
                "blocked_by_policy", "Mutation policy blocked shutdown before dispatch.", latest
            )
        shutdown_error = exc
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        shutdown_error = exc

    dispatched = shutdown_error is None or _may_have_dispatched()
    if not dispatched:
        category = _error_category(shutdown_error) if shutdown_error is not None else None
        return _serialize(
            {
                "status": "request_not_sent",
                "message": (
                    "No shutdown POST dispatch was observed; inspect the error category before deciding next steps."
                ),
                "plan": latest,
                "shutdown_request_dispatched": False,
                "shutdown_response": "not_attempted",
                "project_close_completion": "not_attempted",
                "process_termination": "not_attempted",
                "operation_error_category": category,
                "causality_established": False,
                "automatic_retry": False,
            }
        )

    acknowledged = shutdown_error is None
    return _serialize(
        {
            "status": "controller_acknowledged" if acknowledged else "uncertain",
            "message": (
                (
                    "GNS3 returned the exact HTTP 204 shutdown response; project-close completion and process "
                    "termination remain unverified."
                )
                if acknowledged
                else "The shutdown POST may have been dispatched without a verified HTTP 204; do not retry blindly."
            ),
            "plan": latest,
            "shutdown_request_dispatched": True,
            "shutdown_response": "http_204_acknowledged" if acknowledged else "unknown",
            "project_close_completion": "not_verified",
            "process_termination": "not_verified",
            "operation_error_category": None if shutdown_error is None else _error_category(shutdown_error),
            "causality_established": False,
            "automatic_retry": False,
        }
    )
