"""Preview and confirm one globally scoped controller reload."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import re
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit
from uuid import UUID

from admin_profile import (
    AdminIdentityRequiredError,
    AdminProfileDisabledError,
    require_verified_superadmin,
)
from mutation_policy import MutationPolicyError, ensure_mutations_allowed
from operation_receipts import active_operation_receipt, mark_controller_reload_readback
from tools.controller_reload_output_models import (
    CONTROLLER_RELOAD_EFFECTS,
    MAX_RELOAD_PROJECTS,
)

if TYPE_CHECKING:
    from interfaces import IGns3Client


_RESPONSE_BYTES = 4 * 1024 * 1024
_IDENTITY_TIMEOUT_SECONDS = 10.0
_READ_TIMEOUT_SECONDS = 20.0
_RELOAD_TIMEOUT_SECONDS = 300.0
_DEADLINE_SECONDS = 360.0
_OUTPUT_BYTES = 512 * 1024
_PROJECT_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
_SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")


class _ProjectInventoryError(ValueError):
    """The loaded-project response does not meet the safe preview contract."""


class _ProjectInventoryLimitError(_ProjectInventoryError):
    """The controller reports more loaded projects than the bounded plan allows."""


def _fallback(status: str, message: str) -> str:
    return json.dumps(
        {
            "status": status,
            "message": message,
            "plan": None,
            "reload_request_dispatched": False,
            "reload_response": "not_attempted",
            "inventory_readback": "not_attempted",
            "inventory_after": None,
            "operation_error_category": None,
            "readback_error_category": None,
            "causality_established": False,
            "readiness": "not_verified",
            "controller_vars_persistence": "unverified",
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
                "The bounded controller reload result exceeded its output limit.",
            )
        return result
    except (TypeError, ValueError, UnicodeError):
        return _fallback(
            "output_invalid",
            "The controller reload result could not be represented safely.",
        )


def _failure(status: str, message: str) -> str:
    return _serialize(
        {
            "status": status,
            "message": message,
            "plan": None,
            "reload_request_dispatched": False,
            "reload_response": "not_attempted",
            "inventory_readback": "not_attempted",
            "inventory_after": None,
            "operation_error_category": None,
            "readback_error_category": None,
            "causality_established": False,
            "readiness": "not_verified",
            "controller_vars_persistence": "unverified",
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


def _project_rows(raw: Any) -> list[dict[str, Any]]:
    if not isinstance(raw, list):
        raise _ProjectInventoryError("The project inventory is not a list")
    if len(raw) > MAX_RELOAD_PROJECTS:
        raise _ProjectInventoryLimitError("The loaded-project inventory exceeds its cap")
    rows: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for item in raw:
        if not isinstance(item, dict):
            raise _ProjectInventoryError("A project inventory entry is not an object")
        project_id = item.get("project_id")
        if (
            type(project_id) is not str
            or _PROJECT_UUID_RE.fullmatch(project_id) is None
            or str(UUID(project_id)) != project_id
            or project_id in seen_ids
        ):
            raise _ProjectInventoryError("A project inventory ID is missing, invalid, or duplicated")
        name = item.get("name")
        if type(name) is not str or not name or len(name) > 128:
            raise _ProjectInventoryError("A project inventory name is missing or invalid")
        if any(ord(char) < 32 or ord(char) == 127 for char in name):
            raise _ProjectInventoryError("A project inventory name contains a control character")
        try:
            name_bytes = name.encode("utf-8", errors="strict")
        except UnicodeError as exc:
            raise _ProjectInventoryError("A project inventory name is not valid UTF-8") from exc
        if len(name_bytes) > 512:
            raise _ProjectInventoryError("A project inventory name exceeds its byte cap")
        status = item.get("status")
        auto_open = item.get("auto_open")
        auto_start = item.get("auto_start")
        if type(status) is not str or status not in {"opened", "closed"}:
            raise _ProjectInventoryError("A project inventory status is missing or unsupported")
        if type(auto_open) is not bool or type(auto_start) is not bool:
            raise _ProjectInventoryError("Project auto_open/auto_start flags are missing or invalid")
        rows.append(
            {
                "project_id": project_id,
                "name": name,
                "status": status,
                "auto_open": auto_open,
                "auto_start": auto_start,
            }
        )
        seen_ids.add(project_id)
    rows.sort(key=lambda row: row["project_id"])
    return rows


async def _read_project_rows(gns3: "IGns3Client", deadline: float) -> list[dict[str, Any]]:
    raw = await _within_budget(
        lambda: gns3.get_projects(max_response_bytes=_RESPONSE_BYTES),
        deadline,
        _READ_TIMEOUT_SECONDS,
    )
    return _project_rows(raw)


async def _build_plan(
    gns3: "IGns3Client", *, admin_profile_enabled: bool, deadline: float
) -> dict[str, Any]:
    await _within_budget(
        lambda: require_verified_superadmin(
            gns3,
            enabled=admin_profile_enabled,
            operation="controller reload",
        ),
        deadline,
        _IDENTITY_TIMEOUT_SECONDS,
    )
    projects = await _read_project_rows(gns3, deadline)
    opened_count = sum(row["status"] == "opened" for row in projects)
    closed_auto_open_count = sum(
        row["status"] == "closed" and row["auto_open"] for row in projects
    )
    plan: dict[str, Any] = {
        "controller": _controller_label(gns3),
        "inventory_scope": "currently_loaded_controller_projects",
        "required_identity": "admin_profile_enabled_and_verified_superadmin",
        "required_mutation_policy": "allow",
        "conditional_update": "no_etag_or_if_match; concurrent_changes_can_race_after_final_read",
        "project_count": len(projects),
        "opened_project_count": opened_count,
        "closed_project_count": len(projects) - opened_count,
        "auto_open_project_count": sum(row["auto_open"] for row in projects),
        "auto_start_project_count": sum(row["auto_start"] for row in projects),
        "closed_auto_open_project_count": closed_auto_open_count,
        "closed_auto_open_auto_start_project_count": sum(
            row["auto_open"] and row["auto_start"] and row["status"] == "closed"
            for row in projects
        ),
        "projects": projects,
        "unloaded_project_files": "not_enumerable_before_reload",
        "project_directory_state": "not_observable_through_controller_api",
        "effects": list(CONTROLLER_RELOAD_EFFECTS),
    }
    plan["plan_sha256"] = _canonical_hash(plan)
    return plan


def _plan_result(status: str, message: str, plan: dict[str, Any]) -> str:
    return _serialize(
        {
            "status": status,
            "message": message,
            "plan": plan,
            "reload_request_dispatched": False,
            "reload_response": "not_attempted",
            "inventory_readback": "not_attempted",
            "inventory_after": None,
            "operation_error_category": None,
            "readback_error_category": None,
            "causality_established": False,
            "readiness": "not_verified",
            "controller_vars_persistence": "unverified",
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
    if receipt is None or receipt.scope != "controller_reload":
        return True
    return receipt.current_dispatched


def _inventory_readback(
    rows: list[dict[str, Any]], before: list[dict[str, Any]]
) -> dict[str, Any]:
    before_by_id = {row["project_id"]: row for row in before}
    after_by_id = {row["project_id"]: row for row in rows}
    before_ids = set(before_by_id)
    after_ids = set(after_by_id)
    opened_count = sum(row["status"] == "opened" for row in rows)
    return {
        "loaded_project_count": len(rows),
        "opened_project_count": opened_count,
        "closed_project_count": len(rows) - opened_count,
        "auto_open_project_count": sum(row["auto_open"] for row in rows),
        "auto_start_project_count": sum(row["auto_start"] for row in rows),
        "inventory_matches_preview": rows == before,
        "new_project_ids": sorted(after_ids - before_ids),
        "missing_project_ids": sorted(before_ids - after_ids),
        "changed_project_ids": sorted(
            project_id
            for project_id in before_ids & after_ids
            if before_by_id[project_id] != after_by_id[project_id]
        ),
    }


async def controller_reload_impl(
    gns3: "IGns3Client",
    *,
    admin_profile_enabled: bool,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview or perform one confirmed global reload without claiming readiness."""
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
    except asyncio.TimeoutError:
        return _failure("preflight_timeout", "The bounded controller reload preflight timed out.")
    except _ProjectInventoryLimitError:
        return _failure(
            "inventory_limit_exceeded",
            "The loaded-project inventory exceeds the safe preview limit; no reload was sent.",
        )
    except Exception:
        return _failure("preflight_failed", "Controller identity or project inventory could not be verified.")

    if not confirm:
        return _plan_result(
            "preview",
            "Review the loaded-project impact and exact fingerprint before confirming the global reload.",
            plan,
        )
    assert expected_plan_sha256 is not None
    if not hmac.compare_digest(expected_plan_sha256.casefold(), plan["plan_sha256"]):
        return _plan_result(
            "plan_changed",
            "The loaded-project plan does not match the confirmation fingerprint.",
            plan,
        )

    try:
        ensure_mutations_allowed("GNS3 controller reload")
    except MutationPolicyError:
        return _plan_result(
            "blocked_by_policy",
            "GNS3_MCP_MUTATION_POLICY=read_only blocked the reload.",
            plan,
        )
    except Exception:
        return _plan_result(
            "policy_unavailable",
            "Mutation policy could not be verified; no reload was sent.",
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
            "admin_profile_disabled", "The controller admin profile is disabled; no reload was sent.", plan
        )
    except AdminIdentityRequiredError:
        return _plan_result("admin_required", "Superadmin identity could not be reverified; no reload was sent.", plan)
    except asyncio.TimeoutError:
        return _plan_result(
            "preflight_timeout",
            "Final controller reload preflight timed out; no reload was sent.",
            plan,
        )
    except _ProjectInventoryLimitError:
        return _plan_result("inventory_limit_exceeded", "Final inventory exceeded its cap; no reload was sent.", plan)
    except Exception:
        return _plan_result("preflight_failed", "Final controller reload preflight failed; no reload was sent.", plan)
    if not hmac.compare_digest(latest["plan_sha256"], plan["plan_sha256"]):
        return _plan_result(
            "plan_changed",
            "Controller identity or loaded-project state changed after preview; no reload was sent.",
            latest,
        )

    try:
        reload_timeout = min(_RELOAD_TIMEOUT_SECONDS, _remaining(deadline))
    except asyncio.TimeoutError:
        return _plan_result(
            "preflight_timeout",
            "The confirmed controller reload plan expired; no reload was sent.",
            latest,
        )

    reload_error: Exception | None = None
    try:
        await _within_budget(
            lambda: gns3.reload_controller(timeout=reload_timeout),
            deadline,
            reload_timeout + 1.0,
        )
    except MutationPolicyError as exc:
        if not _may_have_dispatched():
            return _plan_result("blocked_by_policy", "Mutation policy blocked the reload before dispatch.", latest)
        reload_error = exc
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        reload_error = exc

    dispatched = reload_error is None or _may_have_dispatched()
    if not dispatched:
        category = _error_category(reload_error) if reload_error is not None else None
        return _serialize(
            {
                "status": "request_not_sent",
                "message": "No reload POST dispatch was observed; inspect the error category before retrying.",
                "plan": latest,
                "reload_request_dispatched": False,
                "reload_response": "not_attempted",
                "inventory_readback": "not_attempted",
                "inventory_after": None,
                "operation_error_category": category,
                "readback_error_category": None,
                "causality_established": False,
                "readiness": "not_verified",
                "controller_vars_persistence": "unverified",
                "automatic_retry": False,
            }
        )

    inventory_after: dict[str, Any] | None = None
    readback_error_category: str | None = None
    mark_controller_reload_readback(None)
    try:
        rows_after = await _read_project_rows(gns3, deadline)
        inventory_after = _inventory_readback(rows_after, latest["projects"])
        mark_controller_reload_readback(inventory_after["inventory_matches_preview"])
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        mark_controller_reload_readback(None)
        readback_error_category = (
            "inventory_invalid" if isinstance(exc, _ProjectInventoryError) else _error_category(exc)
        )

    acknowledged = reload_error is None
    return _serialize(
        {
            "status": "controller_acknowledged" if acknowledged else "uncertain",
            "message": (
                "GNS3 acknowledged the reload with HTTP 204; project inventory is observation only, "
                "not proof of reload completeness or readiness."
                if acknowledged
                else "The reload may have been dispatched without a verified HTTP 204; do not retry blindly."
            ),
            "plan": latest,
            "reload_request_dispatched": True,
            "reload_response": "http_204_acknowledged" if acknowledged else "unknown",
            "inventory_readback": "observed" if inventory_after is not None else "unknown",
            "inventory_after": inventory_after,
            "operation_error_category": None if reload_error is None else _error_category(reload_error),
            "readback_error_category": readback_error_category,
            "causality_established": False,
            "readiness": "not_verified",
            "controller_vars_persistence": "unverified",
            "automatic_retry": False,
        }
    )
