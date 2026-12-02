"""Preview support for deleting one exact controller-indexed GNS3 image."""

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
from exceptions import GNS3ImageNotFoundError

if TYPE_CHECKING:
    from interfaces import IGns3Client


_IMAGE_INVENTORY_BYTES = 8 * 1024 * 1024
_IMAGE_DETAIL_BYTES = 512 * 1024
_IMAGE_RECORD_LIMIT = 20_000
_IMAGE_READ_TIMEOUT_SECONDS = 45.0
_OWNER_READ_TIMEOUT_SECONDS = 10.0
_PREVIEW_TTL_SECONDS = 300
_PREVIEW_LIMIT = 128
_OUTPUT_MAX_BYTES = 32 * 1024
_PLAN_KEY = secrets.token_bytes(32)
_PREVIEWS: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()
_PREVIEW_LOCK = Lock()
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_IMAGE_TYPES = frozenset({"qemu", "ios", "iou"})
_AVAILABILITY = frozenset({"unknown", "available", "missing", "unavailable", "invalid"})


def _json(payload: dict[str, Any]) -> str:
    output = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    if len(output.encode("utf-8")) > _OUTPUT_MAX_BYTES:
        return json.dumps(
            {
                "status": "blocked",
                "failure_category": "output_limit",
                "controller_mutation_attempted": False,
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


def _image_snapshot(value: Any, image_path: str) -> dict[str, Any]:
    if not isinstance(value, dict) or value.get("path") != image_path:
        raise ValueError("exact image detail identity mismatch")
    filename = value.get("filename")
    image_type = value.get("image_type")
    image_size = value.get("image_size")
    checksum = value.get("checksum")
    checksum_algorithm = value.get("checksum_algorithm")
    availability = value.get("availability")
    if (
        not isinstance(filename, str)
        or not filename
        or len(filename) > 1024
        or not isinstance(image_type, str)
        or image_type not in _IMAGE_TYPES
        or type(image_size) is not int
        or image_size < 0
        or not isinstance(checksum, str)
        or len(checksum) > 256
        or not isinstance(checksum_algorithm, str)
        or not checksum_algorithm
        or len(checksum_algorithm) > 64
        or not isinstance(availability, str)
        or availability not in _AVAILABILITY
    ):
        raise ValueError("image detail did not match the supported public schema")
    return {
        "path": image_path,
        "filename": filename,
        "image_type": image_type,
        "image_size": image_size,
        "checksum": checksum,
        "checksum_algorithm": checksum_algorithm,
        "availability": availability,
    }


async def _read_owner_and_controller(gns3: Any) -> tuple[str, str]:
    controller = getattr(gns3, "base_url", None)
    if not isinstance(controller, str) or not controller or len(controller) > 2048:
        raise ValueError("controller identity is unavailable")
    if any(ord(char) < 32 or ord(char) == 127 for char in controller):
        raise ValueError("controller identity is invalid")
    raw: Any = await asyncio.wait_for(
        gns3.get_current_user(max_response_bytes=64 * 1024),
        timeout=_OWNER_READ_TIMEOUT_SECONDS,
    )
    if not isinstance(raw, dict) or raw.get("is_active") is not True:
        raise ValueError("active GNS3 user identity is unavailable")
    user_id = raw.get("user_id")
    if not isinstance(user_id, str):
        raise ValueError("GNS3 user ID is unavailable")
    try:
        canonical_user_id = str(UUID(user_id))
    except (ValueError, AttributeError):
        raise ValueError("GNS3 user ID is invalid") from None
    if canonical_user_id != user_id.casefold():
        raise ValueError("GNS3 user ID is not canonical")
    return canonical_user_id, controller


async def _read_inventory_match(gns3: Any, image_path: str) -> dict[str, Any]:
    images: Any = await asyncio.wait_for(
        gns3.get_images(max_response_bytes=_IMAGE_INVENTORY_BYTES),
        timeout=_IMAGE_READ_TIMEOUT_SECONDS,
    )
    if (
        not isinstance(images, list)
        or len(images) > _IMAGE_RECORD_LIMIT
        or any(not isinstance(item, dict) for item in images)
    ):
        raise ValueError("complete bounded image inventory is unavailable")
    matches = [item for item in images if item.get("path") == image_path]
    if len(matches) != 1:
        raise LookupError("exact path is absent or ambiguous in image inventory")
    return matches[0]


async def _read_exact_snapshot(gns3: Any, image_path: str) -> dict[str, Any]:
    inventory_image = await _read_inventory_match(gns3, image_path)
    inventory_snapshot = _image_snapshot(inventory_image, image_path)
    detail: Any = await asyncio.wait_for(
        gns3.get_image(
            image_path,
            max_response_bytes=_IMAGE_DETAIL_BYTES,
            timeout=10.0,
        ),
        timeout=12.0,
    )
    detail_snapshot = _image_snapshot(detail, image_path)
    if detail_snapshot != inventory_snapshot:
        raise ValueError("inventory and exact image detail changed during preflight")
    return detail_snapshot


async def _read_detail_snapshot(gns3: Any, image_path: str) -> dict[str, Any]:
    detail: Any = await asyncio.wait_for(
        gns3.get_image(
            image_path,
            max_response_bytes=_IMAGE_DETAIL_BYTES,
            timeout=10.0,
        ),
        timeout=12.0,
    )
    return _image_snapshot(detail, image_path)


def _plan_fingerprint(
    *,
    controller: str,
    owner_user_id: str,
    image: dict[str, Any],
    nonce: str,
) -> str:
    plan = {
        "version": 1,
        "operation": "image_delete",
        "controller": controller,
        "owner_user_id": owner_user_id,
        "image": image,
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
    image: dict[str, Any],
    nonce: str,
) -> None:
    expires_at = time.monotonic() + _PREVIEW_TTL_SECONDS
    preview = {
        "controller": controller,
        "owner_user_id": owner_user_id,
        "image": dict(image),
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
        return {
            **value,
            "image": dict(value["image"]),
        }


def _preview_result(image: dict[str, Any], fingerprint: str) -> str:
    return _json(
        {
            "status": "ready_for_confirmation",
            "operation": "image_delete",
            "image": image,
            "references_scanned": False,
            "server_reference_guard": True,
            "atomic_path_fingerprint_precondition": False,
            "warning": (
                "GNS3 blocks deletion while templates or projects reference this image. "
                "The image reference and project inventory are not exposed by the detail API; "
                "a replacement between the final MCP read and DELETE cannot be excluded."
            ),
            "plan_sha256": fingerprint,
            "confirmation_required": True,
            "preview_expires_in_seconds": _PREVIEW_TTL_SECONDS,
            "next_action": (
                "Review the exact controller path, checksum, size, type and availability; "
                "repeat with confirm=true and this plan_sha256."
            ),
            "controller_mutation_attempted": False,
        }
    )


async def image_delete_preview_impl(gns3: "IGns3Client", image_path: str) -> str:
    """Create an owner-bound preview for one exact inventory-listed image path."""
    if isinstance(image_path, str) and image_path.strip("/") == "prune":
        return _json(
            {
                "status": "blocked",
                "failure_category": "reserved_global_prune_route",
                "controller_mutation_attempted": False,
                "message": "This exact path collides with GNS3's global image-prune route.",
            }
        )
    try:
        owner_user_id, controller = await _read_owner_and_controller(gns3)
        image = await _read_exact_snapshot(gns3, image_path)
        nonce = secrets.token_hex(16)
        fingerprint = _plan_fingerprint(
            controller=controller,
            owner_user_id=owner_user_id,
            image=image,
            nonce=nonce,
        )
        _store_preview(
            fingerprint,
            controller=controller,
            owner_user_id=owner_user_id,
            image=image,
            nonce=nonce,
        )
        return _preview_result(image, fingerprint)
    except asyncio.CancelledError:
        raise
    except GNS3ImageNotFoundError:
        return _json(
            {
                "status": "not_found",
                "failure_category": "exact_image_not_found",
                "controller_mutation_attempted": False,
            }
        )
    except LookupError:
        return _json(
            {
                "status": "not_found_or_ambiguous",
                "failure_category": "exact_inventory_path_not_unique",
                "controller_mutation_attempted": False,
            }
        )
    except Exception as exc:
        return _json(
            {
                "status": "blocked",
                "failure_category": redacted_exception_summary(
                    exc, label="Image deletion preview"
                ),
                "controller_mutation_attempted": False,
            }
        )


async def image_delete_impl(
    gns3: "IGns3Client",
    image_path: str,
    *,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview or confirm one controller image deletion, then verify exact path state."""
    from mutation_policy import MutationPolicyError, ensure_mutations_allowed

    if type(confirm) is not bool:
        return _json(
            {
                "status": "blocked",
                "failure_category": "invalid_confirmation_flag",
                "controller_mutation_attempted": False,
            }
        )
    if isinstance(image_path, str) and image_path.strip("/") == "prune":
        return _json(
            {
                "status": "blocked",
                "failure_category": "reserved_global_prune_route",
                "controller_mutation_attempted": False,
                "message": "This exact path collides with GNS3's global image-prune route.",
            }
        )
    if not confirm:
        return await image_delete_preview_impl(gns3, image_path)
    if (
        not isinstance(expected_plan_sha256, str)
        or _SHA256.fullmatch(expected_plan_sha256.casefold()) is None
    ):
        return _json(
            {
                "status": "confirmation_required",
                "failure_category": "invalid_or_missing_plan_hash",
                "controller_mutation_attempted": False,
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
                "failure_category": redacted_exception_summary(
                    exc, label="Image deletion owner check"
                ),
                "controller_mutation_attempted": False,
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
                "controller_mutation_attempted": False,
                "next_action": "Request and review a new exact image_delete preview.",
            }
        )
    if image_path != cached["image"]["path"]:
        return _json(
            {
                "status": "plan_changed",
                "controller_mutation_attempted": False,
                "next_action": "Use the exact image path returned by this preview or request a new preview.",
            }
        )
    try:
        ensure_mutations_allowed("delete one GNS3 controller image")
    except MutationPolicyError:
        return _json(
            {
                "status": "blocked_by_policy",
                "controller_mutation_attempted": False,
                "next_action": "Set GNS3_MCP_MUTATION_POLICY=allow and request a fresh preview.",
            }
        )
    except Exception as exc:
        return _json(
            {
                "status": "blocked",
                "failure_category": redacted_exception_summary(
                    exc, label="Image deletion policy"
                ),
                "controller_mutation_attempted": False,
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
                "controller_mutation_attempted": False,
                "next_action": "Request and review a new exact image_delete preview.",
            }
        )
    try:
        expected_fingerprint = _plan_fingerprint(
            controller=controller,
            owner_user_id=owner_user_id,
            image=consumed["image"],
            nonce=consumed["preview_nonce"],
        )
        if not hmac.compare_digest(expected_fingerprint, fingerprint):
            return _json(
                {
                    "status": "plan_changed",
                    "controller_mutation_attempted": False,
                }
            )
        current_image = await _read_detail_snapshot(gns3, image_path)
    except asyncio.CancelledError:
        raise
    except GNS3ImageNotFoundError:
        return _json(
            {
                "status": "already_absent",
                "image": consumed["image"],
                "controller_mutation_attempted": False,
                "causality_established": False,
                "message": "The exact image path returned 404 before DELETE; no mutation was sent.",
            }
        )
    except Exception as exc:
        return _json(
            {
                "status": "blocked",
                "failure_category": redacted_exception_summary(
                    exc, label="Image deletion final recheck"
                ),
                "controller_mutation_attempted": False,
                "next_action": "No DELETE was sent. Request a new preview after the image is readable.",
            }
        )
    if current_image != consumed["image"]:
        return _json(
            {
                "status": "plan_changed",
                "image": current_image,
                "controller_mutation_attempted": False,
                "next_action": "The exact image metadata changed; review a fresh preview before deletion.",
            }
        )
    try:
        inventory_image = await _read_inventory_match(gns3, image_path)
        if _image_snapshot(inventory_image, image_path) != current_image:
            return _json(
                {
                    "status": "plan_changed",
                    "image": current_image,
                    "controller_mutation_attempted": False,
                    "next_action": "The image inventory changed after detail read; request a fresh preview.",
                }
            )
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        return _json(
            {
                "status": "blocked",
                "failure_category": redacted_exception_summary(
                    exc, label="Image deletion inventory recheck"
                ),
                "controller_mutation_attempted": False,
                "next_action": "No DELETE was sent because the final complete inventory was not verified.",
            }
        )

    acknowledged = False
    mutation_attempted = False
    dispatch_error: str | None = None
    try:
        mutation_attempted = True
        await asyncio.wait_for(gns3.delete_image(image_path, timeout=15.0), timeout=20.0)
        acknowledged = True
    except asyncio.CancelledError:
        raise
    except MutationPolicyError:
        return _json(
            {
                "status": "blocked_by_policy",
                "controller_mutation_attempted": False,
                "next_action": "Set GNS3_MCP_MUTATION_POLICY=allow and request a fresh preview.",
            }
        )
    except Exception as exc:
        dispatch_error = redacted_exception_summary(exc, label="GNS3 image DELETE")

    readback_error: str | None = None
    try:
        readback_image = await _read_detail_snapshot(gns3, image_path)
        readback_state = "present"
    except asyncio.CancelledError:
        raise
    except GNS3ImageNotFoundError:
        readback_image = None
        readback_state = "absent"
    except Exception as exc:
        readback_image = None
        readback_state = "unknown"
        readback_error = redacted_exception_summary(exc, label="GNS3 image read-back")
    else:
        readback_error = None

    if acknowledged and readback_state == "absent":
        status = "deleted"
        message = "GNS3 returned 204 and the exact image path is absent on read-back."
    elif acknowledged and readback_state == "present":
        status = "still_present_after_ack"
        message = "GNS3 returned 204, but the exact image path is present on read-back."
    elif acknowledged:
        status = "uncertain"
        message = "GNS3 returned 204, but exact image read-back failed."
    elif readback_state == "absent":
        status = "uncertain"
        message = "DELETE was not acknowledged and the image is absent; causality is unknown."
    elif readback_state == "present":
        status = "still_present"
        message = "DELETE was not acknowledged and the exact image path remains present."
    else:
        status = "uncertain"
        message = "DELETE may have taken effect, but the exact image read-back failed."
    result: dict[str, Any] = {
        "status": status,
        "operation": "image_delete",
        "image": consumed["image"],
        "controller_acknowledged": acknowledged,
        "controller_mutation_attempted": mutation_attempted,
        "readback_state": readback_state,
        "causality_established": False,
        "references_scanned": False,
        "atomic_path_fingerprint_precondition": False,
        "automatic_retry": False,
        "message": message,
        "next_action": (
            "Inspect the image and its template/project use, then request a new preview before any retry."
        ),
    }
    if dispatch_error is not None:
        result["dispatch_error"] = dispatch_error
    if readback_error is not None:
        result["readback_error"] = readback_error
    if readback_image is not None and readback_image != consumed["image"]:
        result["path_now_contains_different_image"] = True
    return _json(result)
