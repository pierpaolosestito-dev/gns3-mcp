"""Confirmed, exact-node Dynamips Idle-PC calibration."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import re
import secrets
import time
from collections import OrderedDict
from threading import Lock
from typing import TYPE_CHECKING, Any
from uuid import UUID

from error_utils import redacted_exception_summary

if TYPE_CHECKING:
    from interfaces import IGns3Client


_NODE_BYTES = 512 * 1024
_NODE_TIMEOUT_SECONDS = 10.0
_OWNER_TIMEOUT_SECONDS = 10.0
_UPSTREAM_TIMEOUT_SECONDS = 250.0
_CALL_DEADLINE_SECONDS = 255.0
_PREVIEW_TTL_SECONDS = 300
_PREVIEW_LIMIT = 128
_OUTPUT_MAX_BYTES = 16 * 1024
_PLAN_KEY = secrets.token_bytes(32)
_PREVIEWS: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()
_PREVIEW_LOCK = Lock()
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_IDLEPC = re.compile(r"0x[0-9a-f]{8}")
_CURRENT_IDLEPC = re.compile(r"(?:0x[0-9a-fA-F]{1,8})?")
_NODE_STATES = frozenset({"started", "stopped"})
_DYNAMIPS_INTEGER_MAX = 2_147_483_647


def _json(payload: dict[str, Any]) -> str:
    payload.setdefault("atomic_node_snapshot_precondition", False)
    output = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    if len(output.encode("utf-8")) > _OUTPUT_MAX_BYTES:
        return json.dumps(
            {
                "status": "blocked",
                "operation": "dynamips_idlepc_calibrate",
                "failure_category": "output_limit",
                "controller_mutation_attempted": False,
                "automatic_retry": False,
                "causality_established": False,
                "atomic_node_snapshot_precondition": False,
                "runtime_idlepc_verified": False,
            },
            separators=(",", ":"),
        )
    return output


def _canonical_json(value: Any) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def _properties_fingerprint(properties: dict[str, Any]) -> str:
    encoded = _canonical_json(properties).encode("utf-8")
    if len(encoded) > _NODE_BYTES:
        raise ValueError("Dynamips node properties exceed the supported snapshot size")
    return hashlib.sha256(encoded).hexdigest()


def _canonical_uuid(value: Any, field: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field} must be a UUID")
    try:
        canonical = str(UUID(value))
    except (ValueError, AttributeError):
        raise ValueError(f"{field} must be a UUID") from None
    if canonical != value.casefold():
        raise ValueError(f"{field} must be a canonical UUID")
    return canonical


def _safe_text(value: Any, *, field: str, max_length: int) -> str:
    if not isinstance(value, str) or not value or len(value) > max_length:
        raise ValueError(f"Dynamips node {field} is invalid")
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ValueError(f"Dynamips node {field} is invalid")
    return value


def _optional_dynamips_integer(value: Any, field: str) -> int | None:
    if value is None:
        return None
    if type(value) is not int or not 0 <= value <= _DYNAMIPS_INTEGER_MAX:
        raise ValueError(f"Dynamips node {field} is outside the supported range")
    return value


def _node_snapshot(value: Any, project_id: str, node_id: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError("exact node detail is unavailable")
    actual_node_id = _canonical_uuid(value.get("node_id"), "node_id")
    if actual_node_id != node_id or value.get("node_type") != "dynamips":
        raise ValueError("exact target is not the requested Dynamips node")
    status = value.get("status")
    if status not in _NODE_STATES:
        raise ValueError("Dynamips node must be in a stable started or stopped state")
    name = _safe_text(value.get("name"), field="name", max_length=256)
    compute_id = _canonical_uuid(value.get("compute_id"), "compute_id")
    properties = value.get("properties")
    if not isinstance(properties, dict):
        raise ValueError("Dynamips node properties are unavailable")
    platform = _safe_text(properties.get("platform"), field="platform", max_length=64)
    image = _safe_text(properties.get("image"), field="image", max_length=4096)
    ram = properties.get("ram")
    if type(ram) is not int or not 1 <= ram <= 1_048_576:
        raise ValueError("Dynamips node RAM is outside the supported range")
    idlepc = properties.get("idlepc")
    if idlepc is not None and (
        not isinstance(idlepc, str) or _CURRENT_IDLEPC.fullmatch(idlepc) is None
    ):
        raise ValueError("Dynamips node Idle-PC property is invalid")
    idlemax = _optional_dynamips_integer(properties.get("idlemax"), "idlemax")
    idlesleep = _optional_dynamips_integer(properties.get("idlesleep"), "idlesleep")
    return {
        "project_id": project_id,
        "node_id": node_id,
        "compute_id": compute_id,
        "node_type": "dynamips",
        "name": name,
        "status": status,
        "platform": platform,
        "image": image,
        "properties_sha256": _properties_fingerprint(properties),
        "ram": ram,
        "idlepc": idlepc,
        "idlemax": idlemax,
        "idlesleep": idlesleep,
    }


async def _read_owner_and_controller(gns3: Any) -> tuple[str, str]:
    controller = getattr(gns3, "base_url", None)
    if not isinstance(controller, str) or not controller or len(controller) > 2048:
        raise ValueError("controller identity is unavailable")
    if any(ord(char) < 32 or ord(char) == 127 for char in controller):
        raise ValueError("controller identity is invalid")
    raw: Any = await asyncio.wait_for(
        gns3.get_current_user(max_response_bytes=64 * 1024),
        timeout=_OWNER_TIMEOUT_SECONDS,
    )
    if not isinstance(raw, dict) or raw.get("is_active") is not True:
        raise ValueError("active GNS3 user identity is unavailable")
    owner_user_id = _canonical_uuid(raw.get("user_id"), "user_id")
    return owner_user_id, controller


async def _read_node_snapshot(
    gns3: Any, project_id: str, node_id: str
) -> dict[str, Any]:
    raw: Any = await asyncio.wait_for(
        gns3.get_node(
            project_id,
            node_id,
            max_response_bytes=_NODE_BYTES,
            timeout=_NODE_TIMEOUT_SECONDS,
        ),
        timeout=_NODE_TIMEOUT_SECONDS + 2.0,
    )
    return _node_snapshot(raw, project_id, node_id)


def _plan_fingerprint(
    *,
    controller: str,
    owner_user_id: str,
    target: dict[str, Any],
    nonce: str,
) -> str:
    plan = {
        "version": 1,
        "operation": "dynamips_idlepc_calibrate",
        "controller": controller,
        "owner_user_id": owner_user_id,
        "target": target,
        "preview_nonce": nonce,
    }
    return hmac.new(
        _PLAN_KEY,
        _canonical_json(plan).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _store_preview(
    fingerprint: str,
    *,
    controller: str,
    owner_user_id: str,
    target: dict[str, Any],
    nonce: str,
) -> None:
    expires_at = time.monotonic() + _PREVIEW_TTL_SECONDS
    preview = {
        "controller": controller,
        "owner_user_id": owner_user_id,
        "target": dict(target),
        "preview_nonce": nonce,
    }
    with _PREVIEW_LOCK:
        now = time.monotonic()
        for key, (expiry, _value) in list(_PREVIEWS.items()):
            if expiry <= now:
                _PREVIEWS.pop(key, None)
        _PREVIEWS[fingerprint] = (expires_at, preview)
        _PREVIEWS.move_to_end(fingerprint)
        while len(_PREVIEWS) > _PREVIEW_LIMIT:
            _PREVIEWS.popitem(last=False)


def _get_preview(
    fingerprint: str,
    *,
    controller: str,
    owner_user_id: str,
    consume: bool = False,
) -> dict[str, Any] | None:
    now = time.monotonic()
    with _PREVIEW_LOCK:
        for key, (expiry, _value) in list(_PREVIEWS.items()):
            if expiry <= now:
                _PREVIEWS.pop(key, None)
        cached = _PREVIEWS.get(fingerprint)
        if cached is None:
            return None
        value = cached[1]
        if (
            not hmac.compare_digest(value["controller"], controller)
            or not hmac.compare_digest(value["owner_user_id"], owner_user_id)
        ):
            return None
        if consume:
            _PREVIEWS.pop(fingerprint, None)
        return {**value, "target": dict(value["target"])}


def _public_target(target: dict[str, Any]) -> dict[str, Any]:
    return {
        "project_id": target["project_id"],
        "node_id": target["node_id"],
        "compute_id": target["compute_id"],
        "name": target["name"],
        "node_type": target["node_type"],
        "status": target["status"],
        "platform": target["platform"],
        "image": target["image"],
        "ram": target["ram"],
        "current_idlepc": target["idlepc"],
        "idlemax": target["idlemax"],
        "idlesleep": target["idlesleep"],
    }


def _preview_result(target: dict[str, Any], fingerprint: str) -> str:
    return _json(
        {
            "status": "ready_for_confirmation",
            "operation": "dynamips_idlepc_calibrate",
            "target": _public_target(target),
            "plan_sha256": fingerprint,
            "confirmation_required": True,
            "preview_expires_in_seconds": _PREVIEW_TTL_SECONDS,
            "controller_mutation_attempted": False,
            "controller_response_received": False,
            "readback_status": "not_attempted",
            "runtime_idlepc_verified": False,
            "causality_established": False,
            "automatic_retry": False,
            "warning": (
                "GNS3 applies candidate Idle-PC values to this node while calibrating. "
                "It can start and stop a stopped node; this does not update the template. "
                "The API has no If-Match precondition for the gap after the final node check."
            ),
            "next_action": (
                "Review the exact project, node, compute, platform, image, RAM, idlemax, "
                "idlesleep and current state; "
                "repeat with confirm=true and this plan_sha256."
            ),
        }
    )


async def dynamips_idlepc_preview_impl(
    gns3: "IGns3Client", project_id: str, node_id: str
) -> str:
    """Create an owner-bound preview for one stable, exact Dynamips node."""
    try:
        project_id = _canonical_uuid(project_id, "project_id")
        node_id = _canonical_uuid(node_id, "node_id")
        owner_user_id, controller = await _read_owner_and_controller(gns3)
        target = await _read_node_snapshot(gns3, project_id, node_id)
        nonce = secrets.token_hex(16)
        fingerprint = _plan_fingerprint(
            controller=controller,
            owner_user_id=owner_user_id,
            target=target,
            nonce=nonce,
        )
        _store_preview(
            fingerprint,
            controller=controller,
            owner_user_id=owner_user_id,
            target=target,
            nonce=nonce,
        )
        return _preview_result(target, fingerprint)
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        return _json(
            {
                "status": "blocked",
                "operation": "dynamips_idlepc_calibrate",
                "failure_category": redacted_exception_summary(
                    exc, label="Dynamips Idle-PC preview"
                ),
                "controller_mutation_attempted": False,
                "automatic_retry": False,
                "causality_established": False,
                "runtime_idlepc_verified": False,
                "next_action": "Read the exact node state and request a new preview when stable.",
            }
        )


async def dynamips_idlepc_calibrate_impl(
    gns3: "IGns3Client",
    project_id: str,
    node_id: str,
    *,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview or run one confirmed side-effecting auto-Idle-PC calculation."""
    from mutation_policy import MutationPolicyError, ensure_mutations_allowed

    if type(confirm) is not bool:
        return _json(
            {
                "status": "blocked",
                "operation": "dynamips_idlepc_calibrate",
                "failure_category": "invalid_confirmation_flag",
                "controller_mutation_attempted": False,
                "automatic_retry": False,
                "causality_established": False,
                "runtime_idlepc_verified": False,
            }
        )
    try:
        project_id = _canonical_uuid(project_id, "project_id")
        node_id = _canonical_uuid(node_id, "node_id")
    except ValueError as exc:
        return _json(
            {
                "status": "blocked",
                "operation": "dynamips_idlepc_calibrate",
                "failure_category": "invalid_target_identity",
                "message": str(exc),
                "controller_mutation_attempted": False,
                "automatic_retry": False,
                "causality_established": False,
                "runtime_idlepc_verified": False,
            }
        )
    if not confirm:
        return await dynamips_idlepc_preview_impl(gns3, project_id, node_id)
    if (
        not isinstance(expected_plan_sha256, str)
        or _SHA256.fullmatch(expected_plan_sha256.casefold()) is None
    ):
        return _json(
            {
                "status": "confirmation_required",
                "operation": "dynamips_idlepc_calibrate",
                "failure_category": "invalid_or_missing_plan_hash",
                "controller_mutation_attempted": False,
                "automatic_retry": False,
                "causality_established": False,
                "runtime_idlepc_verified": False,
            }
        )
    fingerprint = expected_plan_sha256.casefold()
    try:
        owner_user_id, controller = await _read_owner_and_controller(gns3)
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        return _json(
            {
                "status": "blocked",
                "operation": "dynamips_idlepc_calibrate",
                "failure_category": redacted_exception_summary(
                    exc, label="Dynamips Idle-PC owner check"
                ),
                "controller_mutation_attempted": False,
                "automatic_retry": False,
                "causality_established": False,
                "runtime_idlepc_verified": False,
            }
        )
    cached = _get_preview(
        fingerprint,
        controller=controller,
        owner_user_id=owner_user_id,
    )
    if cached is None:
        return _json(
            {
                "status": "preview_missing_or_expired",
                "operation": "dynamips_idlepc_calibrate",
                "controller_mutation_attempted": False,
                "automatic_retry": False,
                "causality_established": False,
                "runtime_idlepc_verified": False,
                "next_action": "Request a new exact-node calibration preview.",
            }
        )
    expected_target = cached["target"]
    if (
        project_id != expected_target["project_id"]
        or node_id != expected_target["node_id"]
    ):
        return _json(
            {
                "status": "plan_changed",
                "operation": "dynamips_idlepc_calibrate",
                "controller_mutation_attempted": False,
                "automatic_retry": False,
                "causality_established": False,
                "runtime_idlepc_verified": False,
                "next_action": "Use the exact project and node UUID from the preview.",
            }
        )
    try:
        ensure_mutations_allowed("calibrate the Idle-PC of one Dynamips node")
    except MutationPolicyError:
        return _json(
            {
                "status": "blocked_by_policy",
                "operation": "dynamips_idlepc_calibrate",
                "controller_mutation_attempted": False,
                "automatic_retry": False,
                "causality_established": False,
                "runtime_idlepc_verified": False,
                "next_action": "Set GNS3_MCP_MUTATION_POLICY=allow and request a new preview.",
            }
        )
    except Exception as exc:
        return _json(
            {
                "status": "blocked",
                "operation": "dynamips_idlepc_calibrate",
                "failure_category": redacted_exception_summary(
                    exc, label="Dynamips Idle-PC policy"
                ),
                "controller_mutation_attempted": False,
                "automatic_retry": False,
                "causality_established": False,
                "runtime_idlepc_verified": False,
            }
        )
    consumed = _get_preview(
        fingerprint,
        controller=controller,
        owner_user_id=owner_user_id,
        consume=True,
    )
    if consumed is None or consumed != cached:
        return _json(
            {
                "status": "preview_missing_or_expired",
                "operation": "dynamips_idlepc_calibrate",
                "controller_mutation_attempted": False,
                "automatic_retry": False,
                "causality_established": False,
                "runtime_idlepc_verified": False,
                "next_action": "Request a new exact-node calibration preview.",
            }
        )
    expected_fingerprint = _plan_fingerprint(
        controller=controller,
        owner_user_id=owner_user_id,
        target=consumed["target"],
        nonce=consumed["preview_nonce"],
    )
    if not hmac.compare_digest(expected_fingerprint, fingerprint):
        return _json(
            {
                "status": "plan_changed",
                "operation": "dynamips_idlepc_calibrate",
                "controller_mutation_attempted": False,
                "automatic_retry": False,
                "causality_established": False,
                "runtime_idlepc_verified": False,
            }
        )
    try:
        current_target = await _read_node_snapshot(gns3, project_id, node_id)
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        return _json(
            {
                "status": "blocked",
                "operation": "dynamips_idlepc_calibrate",
                "failure_category": redacted_exception_summary(
                    exc, label="Dynamips Idle-PC final node check"
                ),
                "controller_mutation_attempted": False,
                "automatic_retry": False,
                "causality_established": False,
                "runtime_idlepc_verified": False,
                "next_action": "No calibration was requested; inspect the node and request a fresh preview.",
            }
        )
    if current_target != consumed["target"]:
        return _json(
            {
                "status": "plan_changed",
                "operation": "dynamips_idlepc_calibrate",
                "target": _public_target(current_target),
                "controller_mutation_attempted": False,
                "automatic_retry": False,
                "causality_established": False,
                "runtime_idlepc_verified": False,
                "next_action": "The node changed after preview; review a fresh preview before calibration.",
            }
        )

    try:
        idlepc = await asyncio.wait_for(
            gns3.calculate_dynamips_idlepc(
                project_id,
                node_id,
                expected_node_id=node_id,
                timeout=_UPSTREAM_TIMEOUT_SECONDS,
            ),
            timeout=_CALL_DEADLINE_SECONDS,
        )
    except asyncio.CancelledError:
        raise
    except MutationPolicyError:
        return _json(
            {
                "status": "blocked_by_policy",
                "operation": "dynamips_idlepc_calibrate",
                "target": _public_target(consumed["target"]),
                "controller_mutation_attempted": False,
                "automatic_retry": False,
                "causality_established": False,
                "runtime_idlepc_verified": False,
                "next_action": "Set GNS3_MCP_MUTATION_POLICY=allow and request a new preview.",
            }
        )
    except Exception as exc:
        return _json(
            {
                "status": "uncertain",
                "operation": "dynamips_idlepc_calibrate",
                "target": _public_target(consumed["target"]),
                "controller_mutation_attempted": True,
                "controller_response_received": False,
                "readback_status": "unknown",
                "runtime_idlepc_verified": False,
                "causality_established": False,
                "automatic_retry": False,
                "failure_category": redacted_exception_summary(
                    exc, label="Dynamips Idle-PC calibration"
                ),
                "message": (
                    "The calibration request did not return a verifiable result; "
                    "the runtime value may have changed."
                ),
                "next_action": "Inspect the exact node before considering another calibration; do not retry blindly.",
            }
        )
    if idlepc is None:
        return _json(
            {
                "status": "no_candidate",
                "operation": "dynamips_idlepc_calibrate",
                "target": _public_target(consumed["target"]),
                "idlepc": None,
                "controller_mutation_attempted": True,
                "controller_response_received": True,
                "readback_status": "not_performed",
                "runtime_idlepc_verified": False,
                "causality_established": False,
                "automatic_retry": False,
                "message": (
                    "GNS3 returned no Idle-PC candidate; the endpoint may still have changed "
                    "the runtime value while measuring."
                ),
            }
        )
    if _IDLEPC.fullmatch(idlepc) is None:
        return _json(
            {
                "status": "uncertain",
                "operation": "dynamips_idlepc_calibrate",
                "target": _public_target(consumed["target"]),
                "controller_mutation_attempted": True,
                "controller_response_received": True,
                "readback_status": "unknown",
                "runtime_idlepc_verified": False,
                "causality_established": False,
                "automatic_retry": False,
                "failure_category": "invalid_idlepc_response",
                "message": "GNS3 returned an Idle-PC value outside the supported format.",
            }
        )
    return _json(
        {
            "status": "calibrated",
            "operation": "dynamips_idlepc_calibrate",
            "target": _public_target(consumed["target"]),
            "idlepc": idlepc,
            "controller_mutation_attempted": True,
            "controller_response_received": True,
            "readback_status": "not_performed",
            "runtime_idlepc_verified": False,
            "causality_established": False,
            "automatic_retry": False,
            "message": (
                "GNS3 returned the candidate after applying it during runtime calibration. "
                "The template was not updated and no independent read-back was performed. "
                "The final node check is not atomically bound to the GET route."
            ),
            "next_action": (
                "Review the returned value and use the existing node.set or Dynamips-template tool "
                "if you want to store it explicitly."
            ),
        }
    )
