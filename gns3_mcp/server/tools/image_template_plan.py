"""Shared preview and confirmation flow for templates bound to one catalog image."""

import hashlib
import json
import re
from typing import TYPE_CHECKING, Any

from error_utils import create_error_response, redacted_exception_summary
from models import ErrorCode
from template_creation_reconciliation import create_template_with_reconciliation
from tools.template_output_models import _validate_template_record

if TYPE_CHECKING:
    from interfaces import IGns3Client


async def prepare_single_image_template_plan(
    gns3: "IGns3Client",
    template_type: str,
    image_type: str,
    image_path_field: str,
    image_path: str,
    payload: dict[str, Any],
    prerequisite_warning: str,
    controller_release: dict[str, Any] | None = None,
    controller_defaults: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any], str]:
    """Read image/template inventories and fingerprint a typed single-image template payload."""
    images: Any = await gns3.get_images(image_type=image_type, availability="available")
    if not isinstance(images, list) or any(not isinstance(image, dict) for image in images):
        raise ValueError(f"GNS3 {image_type} image inventory response must be an array of objects")
    matches = [
        image
        for image in images
        if image.get("path") == image_path
        and str(image.get("image_type", "")).lower() == image_type
        and str(image.get("availability", "")).lower() == "available"
    ]
    if len(matches) != 1:
        raise ValueError(
            f"{image_path_field} must exactly match one {image_type.upper()} image marked available "
            "in the controller inventory"
        )
    image = matches[0]

    templates: Any = await gns3.get_templates()
    if not isinstance(templates, list) or any(not isinstance(item, dict) for item in templates):
        raise ValueError("GNS3 template inventory response must be an array of objects")
    version = payload.get("version")
    collisions = [
        {"template_id": item.get("template_id"), "name": item.get("name"), "version": item.get("version")}
        for item in templates
        if item.get("name") == payload.get("name") and item.get("version") == version
    ]

    image_summary = {
        "path": image.get("path"),
        "filename": image.get("filename"),
        "image_size": image.get("image_size"),
        "checksum": image.get("checksum"),
        "checksum_algorithm": image.get("checksum_algorithm"),
        "image_type": image.get("image_type"),
        "availability": image.get("availability"),
    }
    identity = {
        "template": payload,
        "image": image_summary,
        "name_version_collisions": collisions,
    }
    if controller_release is not None or controller_defaults is not None:
        if not isinstance(controller_release, dict) or not isinstance(controller_defaults, dict):
            raise ValueError("controller release and defaults must be provided together")
        identity["controller_release"] = controller_release
        identity["controller_defaults"] = controller_defaults
    canonical = json.dumps(identity, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    plan_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    preview = {
        "status": "preview",
        "operation": f"create_{template_type}_template",
        "template": payload,
        "image": image_summary,
        "compute_scope": (
            "controller_inventory_only; per-compute image presence is not verified"
        ),
        "image_transfer_requested": False,
        "prerequisite_warning": prerequisite_warning,
        "name_version_collisions": collisions,
        "plan_sha256": plan_hash,
        "confirmation_required": True,
        "concurrency_note": (
            "Image and template inventories are re-read before creation; GNS3 exposes no conditional "
            "create precondition, so the controller remains authoritative if state changes before POST."
        ),
    }
    if controller_release is not None:
        preview["controller_release"] = controller_release
        preview["controller_defaults"] = controller_defaults
    return payload, preview, plan_hash


async def create_single_image_template(
    gns3: "IGns3Client",
    payload: dict[str, Any],
    preview: dict[str, Any],
    plan_hash: str,
    confirm: bool,
    expected_plan_sha256: str | None,
    template_type_label: str,
) -> str:
    """Apply the current preview only when the caller confirms its exact SHA-256 plan."""
    if preview["name_version_collisions"]:
        if (
            confirm
            and isinstance(expected_plan_sha256, str)
            and re.fullmatch(r"[a-fA-F0-9]{64}", expected_plan_sha256) is not None
            and expected_plan_sha256.lower() != plan_hash
        ):
            preview["status"] = "changed_since_preview"
            preview["next_action"] = "Review this plan and confirm again using its current plan_sha256."
        else:
            preview["status"] = "name_conflict"
            preview["message"] = "A template with this exact name and version already exists."
        return json.dumps(preview, indent=2, ensure_ascii=False)
    if not confirm:
        preview["next_action"] = (
            "Review the template and image details, then repeat with confirm=True and this plan_sha256."
        )
        return json.dumps(preview, indent=2, ensure_ascii=False)
    if expected_plan_sha256 is None:
        return create_error_response(
            error="Plan confirmation is required",
            error_code=ErrorCode.MISSING_PARAMETER.value,
            details="Pass the plan_sha256 value returned by the preview as expected_plan_sha256.",
            suggested_action="Review the preview and repeat with its plan_sha256 value.",
        )
    if re.fullmatch(r"[a-fA-F0-9]{64}", expected_plan_sha256) is None:
        return create_error_response(
            error="Invalid plan confirmation",
            error_code=ErrorCode.INVALID_PARAMETER.value,
            details="expected_plan_sha256 must be a 64-character SHA-256 value from the preview.",
            suggested_action="Copy the plan_sha256 returned by the preview.",
        )
    if expected_plan_sha256.lower() != plan_hash:
        preview["status"] = "changed_since_preview"
        preview["next_action"] = "Review this plan and confirm again using its current plan_sha256."
        return json.dumps(preview, indent=2, ensure_ascii=False)

    def validate_create_acknowledgement(created: dict[str, Any]) -> None:
        _validate_template_record(
            created,
            expected_payload=payload,
            template_type=payload["template_type"],
        )

    template, unknown_outcome = await create_template_with_reconciliation(
        gns3,
        payload,
        operation=f"create_{payload.get('template_type')}_template",
        error_label="GNS3 image-template creation",
        acknowledgement_validator=validate_create_acknowledgement,
    )
    if unknown_outcome is not None:
        return unknown_outcome
    if template is None:
        raise ValueError("Template creation returned neither a template nor an unknown outcome")
    try:
        created_output = {
            "status": "created",
            "template": template,
            "image": preview["image"],
            "compute_scope": preview["compute_scope"],
            "prerequisite_warning": preview["prerequisite_warning"],
            "image_transfer_requested": False,
        }
        for field in ("controller_release", "controller_defaults"):
            if field in preview:
                created_output[field] = preview[field]
        return json.dumps(created_output, indent=2, ensure_ascii=False)
    except Exception as exc:
        return create_error_response(
            error=f"Failed to create {template_type_label} template",
            error_code=ErrorCode.GNS3_API_ERROR.value,
            details=redacted_exception_summary(exc, label="GNS3 image-template creation"),
            suggested_action="Check GNS3's response, image state, template inventory, and required privileges.",
        )
