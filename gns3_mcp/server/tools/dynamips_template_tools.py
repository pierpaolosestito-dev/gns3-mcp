"""Create typed Dynamips templates from IOS images already indexed by GNS3."""

import re
from typing import TYPE_CHECKING, Any

from error_utils import create_error_response, redacted_exception_summary
from models import ErrorCode
from tools.image_template_plan import (
    create_single_image_template,
    prepare_single_image_template_plan,
)

if TYPE_CHECKING:
    from interfaces import IGns3Client


_PLATFORMS = {"c7200", "c3725", "c3745", "c3600", "c2691", "c2600", "c1700"}
_CATEGORIES = {"router", "switch", "guest", "firewall"}
_CONSOLE_TYPES = {"telnet", "ssh", "none"}
_NPE_MODELS = {"npe-100", "npe-150", "npe-175", "npe-200", "npe-225", "npe-300", "npe-400", "npe-g2"}
_MIDPLANES = {"std", "vxr"}
_SLOT_MODULES = {
    "",
    "C7200-IO-2FE",
    "C7200-IO-FE",
    "C7200-IO-GE-E",
    "NM-16ESW",
    "NM-1E",
    "NM-1FE-TX",
    "NM-4E",
    "NM-4T",
    "PA-2FE-TX",
    "PA-4E",
    "PA-4T+",
    "PA-8E",
    "PA-8T",
    "PA-A1",
    "PA-FE-TX",
    "PA-GE",
    "PA-POS-OC3",
    "C2600-MB-2FE",
    "C2600-MB-1E",
    "C1700-MB-1FE",
    "C2600-MB-2E",
    "C2600-MB-1FE",
    "C1700-MB-WIC1",
    "GT96100-FE",
    "Leopard-2FE",
}
_WICS = {"", "WIC-1ENET", "WIC-1T", "WIC-2T"}
_CHASSIS = {
    "c3600": {"3620", "3640", "3660"},
    "c2600": {"2610", "2620", "2610XM", "2620XM", "2650XM", "2621", "2611XM", "2621XM", "2651XM"},
    "c1700": {"1720", "1721", "1750", "1751", "1760"},
}
_MAX_NUMERIC_SETTING = 1_048_576
_SAFE_CONFIG_FILENAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")


def _error(message: str, details: str, code: ErrorCode = ErrorCode.GNS3_API_ERROR) -> str:
    return create_error_response(
        error=message,
        error_code=code.value,
        details=details,
        suggested_action="Check the IOS image, Dynamips platform settings, template inventory, and GNS3 privileges.",
    )


def _validate_inputs(
    name: str,
    image_path: str,
    platform: str,
    version: str | None,
    compute_id: str | None,
    category: str,
    usage: str,
    default_name_format: str | None,
    tags: list[str] | None,
    settings: dict[str, Any],
    slot_modules: dict[str, str] | None,
    wics: dict[str, str] | None,
) -> str | None:
    if not name.strip() or len(name.strip()) > 255:
        return "name must contain 1 to 255 non-whitespace characters"
    if version is not None and len(version.strip()) > 255:
        return "version must be at most 255 characters"
    if not image_path.strip():
        return "image_path must not be empty"
    if platform not in _PLATFORMS:
        return f"platform must be one of: {', '.join(sorted(_PLATFORMS))}"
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
        if value is not None and (not 1 <= value <= _MAX_NUMERIC_SETTING):
            return f"{field} must be between 1 and {_MAX_NUMERIC_SETTING}"
    for field in ("exec_area", "idlemax", "idlesleep", "disk0", "disk1"):
        value = settings.get(field)
        if value is not None and not 0 <= value <= _MAX_NUMERIC_SETTING:
            return f"{field} must be between 0 and {_MAX_NUMERIC_SETTING}"
    iomem = settings.get("iomem")
    if iomem is not None and not 0 <= iomem <= 100:
        return "iomem must be between 0 and 100"

    if settings.get("console_type") not in (None, *_CONSOLE_TYPES):
        return f"console_type must be one of: {', '.join(sorted(_CONSOLE_TYPES))}"
    if settings.get("aux_type") not in (None, *_CONSOLE_TYPES):
        return f"aux_type must be one of: {', '.join(sorted(_CONSOLE_TYPES))}"
    if settings.get("idlepc") is not None and re.fullmatch(
        r"(?:0x[0-9a-fA-F]+)?", settings["idlepc"]
    ) is None:
        return "idlepc must be empty or a hexadecimal value such as 0x60XXXXXX"
    if settings.get("mac_addr") is not None and re.fullmatch(
        r"(?:[0-9a-fA-F]{4}\.){2}[0-9a-fA-F]{4}|", settings["mac_addr"]
    ) is None:
        return "mac_addr must be empty or a Cisco dotted MAC address"
    if settings.get("system_id") is not None and len(settings["system_id"]) > 64:
        return "system_id must be at most 64 characters"
    for field in ("startup_config", "private_config"):
        filename = settings.get(field)
        if filename not in (None, "") and _SAFE_CONFIG_FILENAME.fullmatch(filename) is None:
            return f"{field} must be a safe basename with no path separators"

    if platform == "c7200":
        if settings.get("iomem") is not None or settings.get("chassis") is not None:
            return "iomem and chassis do not apply to c7200"
        if settings.get("npe") is not None and settings["npe"] not in _NPE_MODELS:
            return f"npe must be one of: {', '.join(sorted(_NPE_MODELS))}"
        if settings.get("midplane") is not None and settings["midplane"] not in _MIDPLANES:
            return f"midplane must be one of: {', '.join(sorted(_MIDPLANES))}"
    else:
        if settings.get("npe") is not None or settings.get("midplane") is not None:
            return "npe and midplane only apply to c7200"
        chassis = settings.get("chassis")
        if chassis is not None and chassis not in _CHASSIS.get(platform, set()):
            return f"chassis is not supported for platform {platform}"

    for field, value in (slot_modules or {}).items():
        if field not in {f"slot{i}" for i in range(7)} or value not in _SLOT_MODULES:
            return "slot_modules keys must be slot0 through slot6 and values must be supported Dynamips modules"
    for field, value in (wics or {}).items():
        if field not in {f"wic{i}" for i in range(3)} or value not in _WICS:
            return "wics keys must be wic0 through wic2 and values must be WIC-1ENET, WIC-1T, WIC-2T, or empty"
    return None


def _build_dynamips_template_payload(
    *,
    name: str,
    image_path: str,
    platform: str,
    version: str | None,
    compute_id: str | None,
    category: str,
    usage: str,
    default_name_format: str | None,
    tags: list[str] | None,
    settings: dict[str, Any],
    slot_modules: dict[str, str] | None,
    wics: dict[str, str] | None,
) -> dict[str, Any]:
    """Build the exact normalized Dynamips payload shared by the runner and MCP wrapper."""
    normalized_version = version.strip() if version and version.strip() else None
    payload: dict[str, Any] = {
        "name": name.strip(),
        "version": normalized_version,
        "template_type": "dynamips",
        "platform": platform,
        "image": image_path,
        "category": category,
        "usage": usage,
    }
    if default_name_format is not None:
        payload["default_name_format"] = default_name_format
    if compute_id is not None:
        payload["compute_id"] = compute_id.strip()
    if tags is not None:
        payload["tags"] = tags
    payload.update({field: value for field, value in settings.items() if value is not None})
    payload.update(slot_modules or {})
    payload.update(wics or {})
    return payload


async def create_dynamips_template_impl(
    gns3: "IGns3Client",
    name: str,
    image_path: str,
    platform: str,
    version: str | None = None,
    compute_id: str | None = None,
    ram: int | None = None,
    nvram: int | None = None,
    iomem: int | None = None,
    chassis: str | None = None,
    npe: str | None = None,
    midplane: str | None = None,
    slot_modules: dict[str, str] | None = None,
    wics: dict[str, str] | None = None,
    console_type: str | None = None,
    aux_type: str | None = None,
    mmap: bool | None = None,
    sparsemem: bool | None = None,
    exec_area: int | None = None,
    idlepc: str | None = None,
    idlemax: int | None = None,
    idlesleep: int | None = None,
    disk0: int | None = None,
    disk1: int | None = None,
    auto_delete_disks: bool | None = None,
    mac_addr: str | None = None,
    system_id: str | None = None,
    console_auto_start: bool | None = None,
    category: str = "router",
    usage: str = "",
    default_name_format: str | None = None,
    startup_config: str | None = None,
    private_config: str | None = None,
    tags: list[str] | None = None,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview or create a typed Dynamips template from an indexed IOS image."""
    settings = {
        "ram": ram,
        "nvram": nvram,
        "iomem": iomem,
        "chassis": chassis,
        "npe": npe,
        "midplane": midplane,
        "console_type": console_type,
        "aux_type": aux_type,
        "mmap": mmap,
        "sparsemem": sparsemem,
        "exec_area": exec_area,
        "idlepc": idlepc,
        "idlemax": idlemax,
        "idlesleep": idlesleep,
        "disk0": disk0,
        "disk1": disk1,
        "auto_delete_disks": auto_delete_disks,
        "mac_addr": mac_addr,
        "system_id": system_id,
        "console_auto_start": console_auto_start,
        "startup_config": startup_config,
        "private_config": private_config,
    }
    validation_error = _validate_inputs(
        name,
        image_path,
        platform,
        version,
        compute_id,
        category,
        usage,
        default_name_format,
        tags,
        settings,
        slot_modules,
        wics,
    )
    if validation_error:
        return _error("Invalid Dynamips template settings", validation_error, ErrorCode.INVALID_PARAMETER)

    payload = _build_dynamips_template_payload(
        name=name,
        image_path=image_path,
        platform=platform,
        version=version,
        compute_id=compute_id,
        category=category,
        usage=usage,
        default_name_format=default_name_format,
        tags=tags,
        settings=settings,
        slot_modules=slot_modules,
        wics=wics,
    )
    try:
        payload, preview, plan_hash = await prepare_single_image_template_plan(
            gns3,
            template_type="dynamips",
            image_type="ios",
            image_path_field="image_path",
            image_path=image_path,
            payload=payload,
            prerequisite_warning=(
                "The template refers to an IOS image. The controller verifies its image record and local file, "
                "but the selected compute's runtime and access to that file are not independently checked."
            ),
        )
        return await create_single_image_template(
            gns3, payload, preview, plan_hash, confirm, expected_plan_sha256, "Dynamips"
        )
    except Exception as exc:
        return _error(
            "Failed to prepare Dynamips template",
            redacted_exception_summary(exc, label="Dynamips template preflight"),
        )
