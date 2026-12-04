"""Create IOU templates from IOL images already indexed by GNS3."""

import re
from typing import TYPE_CHECKING, Any

from error_utils import create_error_response, redacted_exception_summary
from models import ErrorCode
from tools.image_template_plan import (
    create_single_image_template,
    prepare_single_image_template_plan,
)
from tools.iou_template_defaults import (
    build_iou_controller_default_summary,
    observe_controller_release,
)

if TYPE_CHECKING:
    from interfaces import IGns3Client


_CATEGORIES = {"router", "switch", "guest", "firewall"}
_CONSOLE_TYPES = {"telnet", "ssh", "none"}
_SAFE_FILENAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_MAX_SETTING = 1_048_576


def _error(message: str, details: str, code: ErrorCode = ErrorCode.GNS3_API_ERROR) -> str:
    return create_error_response(
        error=message,
        error_code=code.value,
        details=details,
        suggested_action=(
            "Check the IOL image inventory, IOU license configuration, template settings, and GNS3 privileges."
        ),
    )


def _validate_inputs(
    name: str,
    image_path: str,
    version: str | None,
    compute_id: str | None,
    category: str,
    usage: str,
    default_name_format: str | None,
    tags: list[str] | None,
    settings: dict[str, Any],
) -> str | None:
    if not name.strip() or len(name.strip()) > 255:
        return "name must contain 1 to 255 non-whitespace characters"
    if version is not None and len(version.strip()) > 255:
        return "version must be at most 255 characters"
    if not image_path.strip():
        return "image_path must not be empty"
    if compute_id is not None and (not compute_id.strip() or len(compute_id) > 255):
        return "compute_id must be omitted or contain 1 to 255 non-whitespace characters"
    if category not in _CATEGORIES:
        return f"category must be one of: {', '.join(sorted(_CATEGORIES))}"
    if len(usage) > 5000:
        return "usage must be at most 5000 characters"
    if default_name_format is not None and (
        not default_name_format.strip() or len(default_name_format) > 255
    ):
        return "default_name_format must contain 1 to 255 non-whitespace characters"
    if tags is not None and (
        len(tags) > 50 or any(not tag.strip() or len(tag) > 200 for tag in tags)
    ):
        return "tags must contain at most 50 non-empty strings of at most 200 characters"

    for field in ("ram", "nvram"):
        value = settings.get(field)
        if value is not None and not 1 <= value <= _MAX_SETTING:
            return f"{field} must be between 1 and {_MAX_SETTING}"
    for field in ("ethernet_adapters", "serial_adapters"):
        value = settings.get(field)
        if value is not None and not 0 <= value <= 256:
            return f"{field} must be between 0 and 256"
    if settings.get("console_type") not in (None, *_CONSOLE_TYPES):
        return f"console_type must be one of: {', '.join(sorted(_CONSOLE_TYPES))}"
    for field in ("startup_config", "private_config"):
        filename = settings.get(field)
        if filename not in (None, "") and _SAFE_FILENAME.fullmatch(filename) is None:
            return f"{field} must be a safe basename with no path separators"
    return None


def _build_iou_template_payload(
    *,
    name: str,
    image_path: str,
    version: str | None,
    compute_id: str | None,
    category: str,
    usage: str,
    default_name_format: str | None,
    tags: list[str] | None,
    settings: dict[str, Any],
) -> dict[str, Any]:
    """Build the exact normalized IOU payload shared by the runner and MCP wrapper."""
    normalized_version = version.strip() if version and version.strip() else None
    payload: dict[str, Any] = {
        "name": name.strip(),
        "version": normalized_version,
        "template_type": "iou",
        "path": image_path,
        "category": category,
        "usage": usage,
    }
    if compute_id is not None:
        payload["compute_id"] = compute_id.strip()
    if default_name_format is not None:
        payload["default_name_format"] = default_name_format
    if tags is not None:
        payload["tags"] = tags
    payload.update({field: value for field, value in settings.items() if value is not None})
    return payload


async def create_iou_template_impl(
    gns3: "IGns3Client",
    name: str,
    image_path: str,
    version: str | None = None,
    compute_id: str | None = None,
    ram: int | None = None,
    nvram: int | None = None,
    ethernet_adapters: int | None = None,
    serial_adapters: int | None = None,
    use_default_iou_values: bool | None = None,
    startup_config: str | None = None,
    private_config: str | None = None,
    l1_keepalives: bool | None = None,
    console_type: str | None = None,
    console_auto_start: bool | None = None,
    category: str = "router",
    usage: str = "",
    default_name_format: str | None = None,
    tags: list[str] | None = None,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview or create a typed IOU template from an indexed IOL image."""
    settings = {
        "ram": ram,
        "nvram": nvram,
        "ethernet_adapters": ethernet_adapters,
        "serial_adapters": serial_adapters,
        "use_default_iou_values": use_default_iou_values,
        "startup_config": startup_config,
        "private_config": private_config,
        "l1_keepalives": l1_keepalives,
        "console_type": console_type,
        "console_auto_start": console_auto_start,
    }
    validation_error = _validate_inputs(
        name,
        image_path,
        version,
        compute_id,
        category,
        usage,
        default_name_format,
        tags,
        settings,
    )
    if validation_error:
        return _error("Invalid IOU template settings", validation_error, ErrorCode.INVALID_PARAMETER)

    payload = _build_iou_template_payload(
        name=name,
        image_path=image_path,
        version=version,
        compute_id=compute_id,
        category=category,
        usage=usage,
        default_name_format=default_name_format,
        tags=tags,
        settings=settings,
    )

    try:
        controller_release = await observe_controller_release(gns3)
        controller_defaults = build_iou_controller_default_summary(payload, controller_release)
        payload, preview, plan_hash = await prepare_single_image_template_plan(
            gns3,
            template_type="iou",
            image_type="iou",
            image_path_field="image_path",
            image_path=image_path,
            payload=payload,
            prerequisite_warning=(
                "Creating this template does not validate the IOU license, executable/runtime support, "
                "or image access on the selected compute. Configure a valid .iourc/license on the GNS3 "
                "compute before expecting the node to start."
            ),
            controller_release=controller_release,
            controller_defaults=controller_defaults,
        )
        return await create_single_image_template(
            gns3, payload, preview, plan_hash, confirm, expected_plan_sha256, "IOU"
        )
    except Exception as exc:
        return _error(
            "Failed to prepare IOU template",
            redacted_exception_summary(exc, label="IOU template preflight"),
        )
