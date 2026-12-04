"""Read local GNS3 appliance definitions and install them as templates."""

import asyncio
import hashlib
import json
import re
from typing import TYPE_CHECKING, Any, Literal
from uuid import UUID

from error_utils import create_error_response, redacted_exception_summary
from models import (
    ErrorCode,
    ImageCompatibilityResult,
    ImageInstallResult,
)
from tools.appliance_install_output_models import (
    APPLIANCE_INSTALL_VERSION_MAX_LENGTH,
)
from tools.appliance_registry_sync_tools import (
    appliance_registry_sync_impl,
    appliance_registry_sync_invalid_parameters,
)
from tools.image_inventory_output_models import MAX_IMAGE_INVENTORY_RECORDS
from tools.lab_inventory_tools import _safe_appliance

if TYPE_CHECKING:
    from interfaces import IGns3Client


_MAX_APPLIANCE_RESPONSE_BYTES = 8 * 1024 * 1024
_MAX_APPLIANCE_RECORDS = 20_000
_MAX_APPLIANCE_OUTPUT_BYTES = 4 * 1024 * 1024
_APPLIANCE_READ_DEADLINE_SECONDS = 45.0
_MAX_APPLIANCE_SEARCH_LENGTH = 512
_APPLIANCE_DETAIL_FIELDS = frozenset(
    {
        "appliance_id", "registry_version", "builtin", "name", "category", "description",
        "vendor_name", "vendor_url", "vendor_logo_url", "documentation_url", "product_name",
        "product_url", "status", "availability", "maintainer", "maintainer_email", "usage",
        "symbol", "netmiko_device_type", "first_port_name", "port_name_format", "port_segment_size",
        "custom_adapters", "linked_clone", "tags", "images", "versions", "settings", "docker",
        "iou", "dynamips", "qemu", "installation_instructions", "default_username", "default_password",
        "filename", "version", "md5sum", "filesize", "compression", "checksum", "checksum_type",
        "compression_target", "kernel_image", "initrd", "image", "bios_image", "hda_disk_image",
        "hdb_disk_image", "hdc_disk_image", "hdd_disk_image", "cdrom_image", "cdrom2_image",
        "idlepc", "default", "inherit_default_properties", "template_type", "template_properties",
        "adapter_number", "port_name", "adapter_type", "mac_address", "default_name_format",
        "start_command", "environment", "console_type", "console_http_port", "console_http_path",
        "console_resolution", "extra_hosts", "extra_volumes", "extra_configs", "ethernet_adapters",
        "serial_adapters", "ram", "nvram", "startup_config", "chassis", "platform", "wic0", "wic1",
        "wic2", "slot0", "slot1", "slot2", "slot3", "slot4", "slot5", "slot6", "midplane", "npe",
        "adapters", "cpus", "hda_disk_interface", "hdb_disk_interface", "hdc_disk_interface",
        "cdrom_interface", "cdrom2_interface", "hdd_disk_interface", "arch", "boot_priority",
        "kernel_command_line", "kvm", "options", "cpu_throttling", "tpm", "uefi", "on_close",
        "process_priority",
    }
)


def _canonical_appliance_uuid(value: str | None) -> str | None:
    if not isinstance(value, str) or len(value) != 36:
        return None
    try:
        canonical = str(UUID(value))
    except (ValueError, TypeError, AttributeError):
        return None
    return canonical if canonical.casefold() == value.casefold() else None


def _bounded_appliance_json(payload: dict[str, Any]) -> str | None:
    encoder = json.JSONEncoder(ensure_ascii=True, allow_nan=False, separators=(",", ":"))
    chunks: list[str] = []
    size = 0
    for chunk in encoder.iterencode(payload):
        size += len(chunk.encode("utf-8"))
        if size > _MAX_APPLIANCE_OUTPUT_BYTES:
            return None
        chunks.append(chunk)
    return "".join(chunks)


def _bounded_appliance_tool_json(
    payload: dict[str, Any], *, ensure_ascii: bool
) -> str | None:
    encoder = json.JSONEncoder(
        indent=2, ensure_ascii=ensure_ascii, allow_nan=False
    )
    chunks: list[str] = []
    size = 0
    for chunk in encoder.iterencode(payload):
        size += len(chunk.encode("utf-8"))
        if size > _MAX_APPLIANCE_OUTPUT_BYTES:
            return None
        chunks.append(chunk)
    return "".join(chunks)


def _project_appliance_detail(value: Any) -> tuple[Any, int, int]:
    """Keep schema-known appliance fields while counting omitted fields and download URLs."""
    if isinstance(value, dict):
        projected: dict[str, Any] = {}
        omitted = 0
        removed_urls = 0
        for key, child in value.items():
            if not isinstance(key, str):
                omitted += 1
            elif key.casefold() in {"download_url", "direct_download_url"}:
                removed_urls += 1
            elif key not in _APPLIANCE_DETAIL_FIELDS:
                omitted += 1
            else:
                projected[key], child_omitted, child_urls = _project_appliance_detail(child)
                omitted += child_omitted
                removed_urls += child_urls
        return projected, omitted, removed_urls
    if isinstance(value, list):
        projected = []
        omitted = 0
        removed_urls = 0
        for child in value:
            safe_child, child_omitted, child_urls = _project_appliance_detail(child)
            projected.append(safe_child)
            omitted += child_omitted
            removed_urls += child_urls
        return projected, omitted, removed_urls
    if value is None or isinstance(value, str | bool | int | float):
        return value, 0, 0
    return None, 1, 0


def _appliance_resource_error(action: str, exc: Exception) -> str:
    return create_error_response(
        error=f"Failed to read GNS3 appliance {action}",
        error_code=ErrorCode.GNS3_API_ERROR.value,
        details=f"Controller appliance {action} failed ({type(exc).__name__}); raw response details are omitted.",
        suggested_action=(
            "Check the GNS3 connection, Appliance.Audit privilege, and local appliance catalog. "
            "The read never requests registry updates or appliance downloads."
        ),
        context={"scope": "local_controller_appliance_definitions", "action": action},
    )


async def list_appliances_resource_impl(gns3: "IGns3Client") -> str:
    """Read the local appliance catalog without triggering a registry update."""
    try:
        appliances: Any = await gns3.get_appliances(
            max_response_bytes=_MAX_APPLIANCE_RESPONSE_BYTES
        )
        if not isinstance(appliances, list) or any(not isinstance(item, dict) for item in appliances):
            raise ValueError("GNS3 appliance catalog response must be an array of objects")
        total_count = len(appliances)
        summaries = [_safe_appliance(item) for item in appliances[:_MAX_APPLIANCE_RECORDS]]

        def payload_for(returned_count: int) -> dict[str, Any]:
            omitted_count = total_count - returned_count
            return {
                "status": "partial" if omitted_count else "available",
                "read_only": True,
                "scope": "local_controller_appliance_definitions",
                "registry_update_requested": False,
                "count": total_count,
                "returned_count": returned_count,
                "omitted_count": omitted_count,
                "truncated": omitted_count > 0,
                "record_limit_reached": total_count > _MAX_APPLIANCE_RECORDS,
                "output_limit_reached": returned_count < len(summaries),
                "record_limit": _MAX_APPLIANCE_RECORDS,
                "output_byte_limit": _MAX_APPLIANCE_OUTPUT_BYTES,
                "appliances": summaries[:returned_count],
            }

        complete = _bounded_appliance_json(payload_for(len(summaries)))
        if complete is not None:
            return complete

        low, high = 0, len(summaries)
        best = _bounded_appliance_json(payload_for(0))
        while low <= high:
            middle = (low + high) // 2
            candidate = _bounded_appliance_json(payload_for(middle))
            if candidate is None:
                high = middle - 1
            else:
                best = candidate
                low = middle + 1
        if best is None:
            raise ValueError("Appliance catalog summary exceeded its output budget")
        return best
    except Exception as exc:
        return _appliance_resource_error("catalog read", exc)


async def get_appliance_resource_impl(
    gns3: "IGns3Client", appliance_id: str
) -> str:
    """Read one exact local appliance definition with schema and URL projection."""
    if not isinstance(appliance_id, str):
        return create_error_response(
            error="Invalid appliance ID",
            error_code=ErrorCode.INVALID_PARAMETER.value,
            details="appliance_id must be a UUID returned by the appliance catalog.",
            suggested_action="Copy appliance_id from appliances:// and use that exact UUID.",
            context={"scope": "local_controller_appliance_definitions"},
        )
    try:
        canonical_id = str(UUID(appliance_id))
    except (ValueError, TypeError, AttributeError):
        return create_error_response(
            error="Invalid appliance ID",
            error_code=ErrorCode.INVALID_PARAMETER.value,
            details="appliance_id must be a canonical UUID returned by the appliance catalog.",
            suggested_action="Copy appliance_id from appliances:// and use its exact UUID.",
            context={"scope": "local_controller_appliance_definitions"},
        )
    if canonical_id.casefold() != appliance_id.casefold():
        return create_error_response(
            error="Invalid appliance ID",
            error_code=ErrorCode.INVALID_PARAMETER.value,
            details="appliance_id must be a canonical UUID returned by the appliance catalog.",
            suggested_action="Copy appliance_id from appliances:// and use its exact UUID.",
            context={"scope": "local_controller_appliance_definitions"},
        )

    try:
        appliance: Any = await gns3.get_appliance(
            canonical_id, max_response_bytes=_MAX_APPLIANCE_RESPONSE_BYTES
        )
        if not isinstance(appliance, dict):
            raise ValueError("GNS3 appliance detail response must be a JSON object")
        response_id = appliance.get("appliance_id")
        if not isinstance(response_id, str) or str(UUID(response_id)) != canonical_id:
            raise ValueError("GNS3 appliance detail response ID did not match the requested UUID")
        detail, omitted_fields, removed_urls = _project_appliance_detail(appliance)
        payload = {
            "status": "partial" if omitted_fields or removed_urls else "available",
            "read_only": True,
            "scope": "local_controller_appliance_definition",
            "registry_update_requested": False,
            "appliance_id": canonical_id,
            "details_included": True,
            "omitted_schema_field_count": omitted_fields,
            "download_urls_removed": removed_urls > 0,
            "output_byte_limit": _MAX_APPLIANCE_OUTPUT_BYTES,
            "appliance": detail,
        }
        serialized = _bounded_appliance_json(payload)
        if serialized is not None:
            return serialized

        summary = _safe_appliance(appliance)
        fallback = {
            "status": "partial",
            "read_only": True,
            "scope": "local_controller_appliance_definition",
            "registry_update_requested": False,
            "appliance_id": canonical_id,
            "details_included": False,
            "reason": "The allowlisted definition exceeded the resource output byte limit.",
            "omitted_schema_field_count": omitted_fields,
            "download_urls_removed": removed_urls > 0,
            "output_byte_limit": _MAX_APPLIANCE_OUTPUT_BYTES,
            "appliance": summary,
        }
        serialized_fallback = _bounded_appliance_json(fallback)
        if serialized_fallback is None:
            raise ValueError("Appliance summary exceeded its output budget")
        return serialized_fallback
    except Exception as exc:
        return _appliance_resource_error("definition read", exc)


def _error(message: str, details: str, error_code: ErrorCode = ErrorCode.GNS3_API_ERROR) -> str:
    return create_error_response(
        error=message,
        error_code=error_code.value,
        details=details,
        suggested_action=(
            "Check the appliance ID/version, controller API support, and required GNS3 privileges."
        ),
    )


def _versions(appliance: dict[str, Any]) -> list[dict[str, Any]]:
    versions = appliance.get("versions", [])
    if not isinstance(versions, list):
        return []
    return [version for version in versions if isinstance(version, dict)]


def _without_download_urls(value: Any) -> Any:
    """Keep appliance metadata useful without exposing registry download URLs."""
    if isinstance(value, dict):
        return {
            key: _without_download_urls(item)
            for key, item in value.items()
            if key.casefold() not in {"download_url", "direct_download_url"}
        }
    if isinstance(value, list):
        return [_without_download_urls(item) for item in value]
    return value


def _summarize(appliance: dict[str, Any]) -> dict[str, Any]:
    category = appliance.get("category")
    if isinstance(category, dict):
        category = category.get("name", category)
    return {
        "appliance_id": appliance.get("appliance_id"),
        "name": appliance.get("name"),
        "registry_version": appliance.get("registry_version"),
        "category": category,
        "vendor_name": appliance.get("vendor_name"),
        "product_name": appliance.get("product_name"),
        "availability": appliance.get("availability"),
        "status": appliance.get("status"),
        "versions": [version.get("name") for version in _versions(appliance)],
    }


def _selected_version(
    appliance: dict[str, Any], version_name: str | None
) -> tuple[dict[str, Any] | None, list[str]]:
    versions = _versions(appliance)
    names = [str(version.get("name", "")) for version in versions]
    if not versions:
        return None, names
    if version_name is not None:
        selected = next(
            (version for version in versions if version.get("name") == version_name),
            None,
        )
        return selected, names
    if len(versions) == 1:
        return versions[0], names
    return None, names


def _required_image_names(version: dict[str, Any] | None) -> list[str]:
    if version is None:
        return []
    image_fields = {
        "kernel_image",
        "initrd",
        "image",
        "bios_image",
        "hda_disk_image",
        "hdb_disk_image",
        "hdc_disk_image",
        "hdd_disk_image",
        "cdrom_image",
        "cdrom2_image",
    }
    names: set[str] = set()

    def visit(value: Any, key: str = "") -> None:
        if isinstance(value, dict):
            filename = value.get("filename")
            if isinstance(filename, str) and filename:
                names.add(filename)
            for child_key, child in value.items():
                if child_key in image_fields and isinstance(child, str) and child:
                    names.add(child)
                else:
                    visit(child, child_key)
        elif isinstance(value, list):
            for child in value:
                visit(child, key)

    visit(version.get("images", {}))
    return sorted(names)


def _appliance_install_plan_sha256(
    gns3: "IGns3Client",
    *,
    appliance_id: str,
    requested_version: str | None,
    selected_version: dict[str, Any] | None,
    registry_version: Any,
    required_image_references: list[str],
) -> str:
    controller = getattr(gns3, "base_url", None)
    if not isinstance(controller, str) or not controller or len(controller) > 4_096:
        raise ValueError("a bounded configured controller URL is required")
    selected_name = selected_version.get("name") if selected_version is not None else None
    payload = {
        "controller": controller.rstrip("/"),
        "appliance_id": appliance_id,
        "requested_version": requested_version,
        "selected_version": selected_name,
        "registry_version": registry_version,
        "required_image_references": required_image_references,
    }
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


async def appliance_impl(
    gns3: "IGns3Client",
    action: Literal["list", "get", "install", "sync"],
    appliance_id: str | None = None,
    version: str | None = None,
    search: str | None = None,
    limit: int = 50,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """List/get local definitions, install a template, or preview/confirm registry sync."""
    if type(limit) is not int or not 1 <= limit <= 200:
        if action == "sync":
            return appliance_registry_sync_invalid_parameters()
        return _error(
            "Invalid appliance result limit",
            "limit must be between 1 and 200",
            ErrorCode.INVALID_PARAMETER,
        )
    if action == "sync":
        if (
            appliance_id is not None
            or version is not None
            or search is not None
            or limit != 50
        ):
            return appliance_registry_sync_invalid_parameters()
        return await appliance_registry_sync_impl(
            gns3,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
        )
    if action != "install" and expected_plan_sha256 is not None:
        return _error(
            "Unexpected appliance plan fingerprint",
            "expected_plan_sha256 is accepted only for action 'install'.",
            ErrorCode.INVALID_PARAMETER,
        )
    if action == "install":
        if expected_plan_sha256 is not None and (
            not isinstance(expected_plan_sha256, str)
            or re.fullmatch(r"[a-fA-F0-9]{64}", expected_plan_sha256) is None
        ):
            return _error(
                "Invalid appliance plan fingerprint",
                "expected_plan_sha256 must be the 64-character hexadecimal hash from the current preview.",
                ErrorCode.INVALID_PARAMETER,
            )
        if confirm and expected_plan_sha256 is None:
            return _error(
                "Appliance plan fingerprint required",
                "Review the install preview and pass its plan_sha256 as expected_plan_sha256.",
                ErrorCode.MISSING_PARAMETER,
            )
        if not confirm and expected_plan_sha256 is not None:
            return _error(
                "Unexpected appliance plan fingerprint",
                "Preview with confirm=false without expected_plan_sha256; use it only on confirmation.",
                ErrorCode.INVALID_PARAMETER,
            )

    if action == "list":
        if search is not None and (
            not isinstance(search, str)
            or len(search) > _MAX_APPLIANCE_SEARCH_LENGTH
            or any(ord(char) < 32 or ord(char) == 127 for char in search)
        ):
            return _error(
                "Invalid appliance search filter",
                f"search must be at most {_MAX_APPLIANCE_SEARCH_LENGTH} characters without control characters",
                ErrorCode.INVALID_PARAMETER,
            )

        async def read_appliance_list() -> str:
            appliances: Any = await gns3.get_appliances(
                max_response_bytes=_MAX_APPLIANCE_RESPONSE_BYTES
            )
            if not isinstance(appliances, list) or any(
                not isinstance(item, dict) for item in appliances
            ):
                raise ValueError("GNS3 appliance catalog response must be an array of objects")
            if len(appliances) > _MAX_APPLIANCE_RECORDS:
                raise ValueError("GNS3 appliance catalog exceeds the supported record limit")
            query = (search or "").strip().casefold()
            matching = [
                item
                for item in appliances
                if not query
                or query
                in " ".join(
                    str(item.get(field, ""))
                    for field in (
                        "name",
                        "description",
                        "vendor_name",
                        "product_name",
                        "category",
                    )
                ).casefold()
            ]
            summaries = [_summarize(item) for item in matching[:limit]]
            payload = {
                "scope": "local_controller_appliance_definitions",
                "registry_update_requested": False,
                "count": len(summaries),
                "total_matches": len(matching),
                "limit": limit,
                "search": search,
                "appliances": summaries,
            }
            serialized = _bounded_appliance_tool_json(payload, ensure_ascii=True)
            if serialized is None:
                return _error(
                    "GNS3 appliance list output exceeds the local byte limit",
                    f"The serialized result exceeded {_MAX_APPLIANCE_OUTPUT_BYTES} bytes.",
                )
            return serialized

        try:
            return await asyncio.wait_for(
                read_appliance_list(), timeout=_APPLIANCE_READ_DEADLINE_SECONDS
            )
        except Exception as exc:
            return _error(
                "Failed to list GNS3 appliances",
                redacted_exception_summary(exc, label="GNS3 appliance inventory"),
            )

    if not appliance_id:
        return _error(
            "Missing appliance_id",
            f"appliance_id is required for action '{action}'",
            ErrorCode.MISSING_PARAMETER,
        )

    if action == "get":
        canonical_id = _canonical_appliance_uuid(appliance_id)
        if canonical_id is None:
            return _error(
                "Invalid appliance ID",
                "appliance_id must be a canonical UUID returned by the appliance catalog.",
                ErrorCode.INVALID_PARAMETER,
            )

        async def read_appliance_detail() -> str:
            appliance: Any = await gns3.get_appliance(
                canonical_id, max_response_bytes=_MAX_APPLIANCE_RESPONSE_BYTES
            )
            if not isinstance(appliance, dict):
                raise ValueError("GNS3 appliance detail response must be a JSON object")
            response_id = appliance.get("appliance_id")
            if not isinstance(response_id, str) or str(UUID(response_id)) != canonical_id:
                raise ValueError("GNS3 appliance detail ID did not match the requested UUID")
            serialized = _bounded_appliance_tool_json(
                _without_download_urls(appliance), ensure_ascii=False
            )
            if serialized is None:
                return _error(
                    "GNS3 appliance definition output exceeds the local byte limit",
                    f"The serialized result exceeded {_MAX_APPLIANCE_OUTPUT_BYTES} bytes.",
                )
            return serialized

        try:
            return await asyncio.wait_for(
                read_appliance_detail(), timeout=_APPLIANCE_READ_DEADLINE_SECONDS
            )
        except Exception as exc:
            return _error(
                "Failed to read GNS3 appliance",
                redacted_exception_summary(exc, label="GNS3 appliance detail"),
            )

    canonical_id = _canonical_appliance_uuid(appliance_id)
    if canonical_id is None:
        return _error(
            "Invalid appliance ID",
            "appliance_id must be a canonical UUID returned by the appliance catalog.",
            ErrorCode.INVALID_PARAMETER,
        )
    if version is not None and (
        not isinstance(version, str)
        or len(version) > APPLIANCE_INSTALL_VERSION_MAX_LENGTH
    ):
        return _error(
            "Invalid appliance version",
            (
                "version must be at most "
                f"{APPLIANCE_INSTALL_VERSION_MAX_LENGTH} characters."
            ),
            ErrorCode.INVALID_PARAMETER,
        )

    try:
        appliance: Any = await gns3.get_appliance(
            canonical_id, max_response_bytes=_MAX_APPLIANCE_RESPONSE_BYTES
        )
        if not isinstance(appliance, dict):
            raise ValueError("GNS3 appliance detail response must be a JSON object")
        response_id = _canonical_appliance_uuid(appliance.get("appliance_id"))
        if response_id != canonical_id:
            raise ValueError("GNS3 appliance detail ID did not match the requested UUID")
    except Exception as exc:
        return _error(
            "Failed to read GNS3 appliance",
            redacted_exception_summary(exc, label="GNS3 appliance detail"),
        )

    selected, version_names = _selected_version(appliance, version)
    if version_names and selected is None:
        if version is None and len(version_names) > 1:
            return json.dumps(
                {
                    "status": "version_required",
                    "appliance": _summarize(appliance),
                    "available_versions": version_names,
                    "message": "Choose an explicit version before installing this appliance.",
                },
                indent=2,
                ensure_ascii=False,
            )
        return _error(
            "Appliance version not found",
            f"Requested version: {version}; available versions: {version_names}",
            ErrorCode.INVALID_PARAMETER,
        )

    required_images = _required_image_names(selected)
    try:
        plan_sha256 = _appliance_install_plan_sha256(
            gns3,
            appliance_id=canonical_id,
            requested_version=version,
            selected_version=selected,
            registry_version=appliance.get("registry_version"),
            required_image_references=required_images,
        )
    except (TypeError, ValueError, RecursionError):
        return _error(
            "Failed to fingerprint GNS3 appliance installation",
            "A bounded, serializable controller and appliance plan is required; no template was created.",
            ErrorCode.INVALID_PARAMETER,
        )
    preview = {
        "status": "preview",
        "appliance": _summarize(appliance),
        "selected_version": selected.get("name") if selected else version,
        "required_image_references": required_images,
        "plan_sha256": plan_sha256,
        "image_transfer_requested": False,
        "template_created": False,
        "confirmation_required": True,
    }
    if not confirm:
        preview["next_action"] = (
            "Repeat with confirm=true and expected_plan_sha256 copied from this preview "
            "to create the GNS3 template."
        )
        return json.dumps(preview, indent=2, ensure_ascii=False)

    if expected_plan_sha256 is None or expected_plan_sha256.casefold() != plan_sha256:
        return _error(
            "Appliance install plan changed",
            "No install request was sent. Review the current preview and confirm its exact plan_sha256.",
            ErrorCode.INVALID_PARAMETER,
        )

    try:
        template = await gns3.install_appliance(
            appliance_id=canonical_id,
            version=str(selected["name"]) if selected and selected.get("name") else version,
        )
        result = {
            "status": "installed",
            "appliance_id": canonical_id,
            "selected_version": selected.get("name") if selected else version,
            "plan_sha256": plan_sha256,
            "image_transfer_requested": False,
        }
        if template is None:
            result.update(
                {
                    "status": "installed_details_unavailable",
                    "template_details_available": False,
                    "controller_status": 204,
                    "message": (
                        "GNS3 completed installation but this controller release returned no template details."
                    ),
                }
            )
        else:
            result["template"] = _without_download_urls(template)
        return json.dumps(result, indent=2, ensure_ascii=False)
    except Exception as exc:
        return _error(
            "Failed to install GNS3 appliance template",
            redacted_exception_summary(exc, label="GNS3 appliance installation"),
        )


def _md5_checksums(images: list[dict[str, Any]]) -> tuple[list[str], dict[str, list[str]]]:
    names_by_checksum: dict[str, list[str]] = {}
    for image in images:
        if (
            str(image.get("availability", "")).lower() != "available"
            or str(image.get("checksum_algorithm", "")).lower() != "md5"
        ):
            continue
        checksum = image.get("checksum")
        if not isinstance(checksum, str) or re.fullmatch(r"[a-fA-F0-9]{32}", checksum) is None:
            continue
        names_by_checksum.setdefault(checksum.lower(), []).append(str(image.get("filename", "")))
    return sorted(names_by_checksum), names_by_checksum


def _image_template_install_plan_sha256(
    gns3: "IGns3Client", candidate_checksums: list[str]
) -> str:
    controller = getattr(gns3, "base_url", None)
    if not isinstance(controller, str) or not controller or len(controller) > 4_096:
        raise ValueError("a bounded configured controller URL is required")
    payload = {
        "controller": controller.rstrip("/"),
        "operation": "install_matching_image_templates",
        "candidate_checksums": sorted(set(candidate_checksums)),
    }
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


async def _image_install_preview(
    gns3: "IGns3Client",
) -> tuple[dict[str, Any], list[str]]:
    images: Any = await gns3.get_images()
    if not isinstance(images, list) or any(not isinstance(item, dict) for item in images):
        raise ValueError("GNS3 image inventory response must be an array of objects")
    if len(images) > MAX_IMAGE_INVENTORY_RECORDS:
        raise ValueError(
            "GNS3 image inventory exceeds the supported "
            f"{MAX_IMAGE_INVENTORY_RECORDS}-record limit"
        )
    checksums, names_by_checksum = _md5_checksums(images)
    if not checksums:
        return (
            {
                "status": "preview",
                "candidate_checksums": [],
                "candidates": [],
                "message": "No available images with verified MD5 checksums were found.",
                "templates_created": False,
            },
            [],
        )

    compatibility: list[dict[str, Any]] = []
    for start in range(0, len(checksums), 1000):
        batch = checksums[start : start + 1000]
        raw_results = await gns3.check_image_compatibility(batch)
        if not isinstance(raw_results, list):
            raise ValueError("GNS3 compatibility response must be a JSON array")
        compatibility.extend(raw_results)

    results = [ImageCompatibilityResult.model_validate(item) for item in compatibility]
    candidates = []
    candidate_checksums = []
    for result in results:
        if not result.matches:
            continue
        checksum = result.checksum.lower()
        candidate_checksums.append(checksum)
        candidates.append(
            {
                "checksum": checksum,
                "filenames": names_by_checksum.get(checksum, []),
                "appliance_matches": [
                    match.model_dump(mode="json") for match in result.matches
                ],
            }
        )
    normalized_candidates = sorted(set(candidate_checksums))
    try:
        plan_sha256 = _image_template_install_plan_sha256(gns3, normalized_candidates)
    except (TypeError, ValueError, RecursionError) as exc:
        raise ValueError("GNS3 image-template plan could not be fingerprinted") from exc
    return (
        {
            "status": "preview",
            "scope": "all_currently_available_controller_images",
            "candidate_checksums": normalized_candidates,
            "candidate_count": len(candidates),
            "candidates": candidates[:100],
            "truncated": len(candidates) > 100,
            "plan_sha256": plan_sha256,
            "templates_created": False,
            "note": (
                "Confirmation calls GNS3's global image installer to create templates for "
                "all matching available images. Some controller releases return "
                "per-template results; older releases return only 204 with no item details."
            ),
        },
        normalized_candidates,
    )


async def install_image_templates_impl(
    gns3: "IGns3Client",
    confirm: bool = False,
    expected_checksums: list[str] | None = None,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview or install templates matching images already present in GNS3."""
    if expected_plan_sha256 is not None and (
        not isinstance(expected_plan_sha256, str)
        or re.fullmatch(r"[a-fA-F0-9]{64}", expected_plan_sha256) is None
    ):
        return _error(
            "Invalid plan fingerprint",
            "expected_plan_sha256 must be the 64-character hexadecimal hash from the current preview.",
            ErrorCode.INVALID_PARAMETER,
        )
    if confirm and expected_plan_sha256 is None:
        return _error(
            "Plan fingerprint required",
            "Review the current candidate preview and pass its plan_sha256 as expected_plan_sha256.",
            ErrorCode.MISSING_PARAMETER,
        )
    if not confirm and expected_plan_sha256 is not None:
        return _error(
            "Unexpected plan fingerprint",
            "Preview with confirm=false without expected_plan_sha256; use it only on confirmation.",
            ErrorCode.INVALID_PARAMETER,
        )
    if expected_checksums is not None and (
        not isinstance(expected_checksums, list)
        or len(expected_checksums) > MAX_IMAGE_INVENTORY_RECORDS
    ):
        return _error(
            "Invalid checksum confirmation",
            (
                "expected_checksums must be a list with no more than "
                f"{MAX_IMAGE_INVENTORY_RECORDS} entries."
            ),
            ErrorCode.INVALID_PARAMETER,
        )
    try:
        preview, candidate_checksums = await _image_install_preview(gns3)
    except Exception as exc:
        return _error(
            "Failed to prepare image template installation",
            redacted_exception_summary(exc, label="GNS3 image-template preview"),
        )

    if not candidate_checksums:
        return json.dumps(preview, indent=2, ensure_ascii=False)
    if not confirm:
        preview["confirmation_required"] = True
        preview["next_action"] = (
            "Review candidate_checksums and plan_sha256; repeat with confirm=true, "
            "the same expected_checksums, and expected_plan_sha256 to install matching templates."
        )
        return json.dumps(preview, indent=2, ensure_ascii=False)

    if expected_checksums is None:
        return _error(
            "Expected checksum confirmation is required",
            "Pass the candidate_checksums from the preview as expected_checksums.",
            ErrorCode.MISSING_PARAMETER,
        )
    normalized_expected = {
        checksum.lower()
        for checksum in expected_checksums
        if (
            isinstance(checksum, str)
            and len(checksum) == 32
            and re.fullmatch(r"[a-fA-F0-9]{32}", checksum)
        )
    }
    checksums_changed = len(normalized_expected) != len(expected_checksums) or normalized_expected != set(
        candidate_checksums
    )
    plan_changed = (
        expected_plan_sha256 is None
        or expected_plan_sha256.casefold() != preview["plan_sha256"]
    )
    if checksums_changed or plan_changed:
        preview["status"] = "changed_since_preview"
        preview["confirmation_required"] = True
        preview["next_action"] = (
            "Review the current candidates and plan_sha256 and confirm the new checksum set."
        )
        return json.dumps(preview, indent=2, ensure_ascii=False)

    try:
        result: Any = await gns3.install_image_templates()
        if result is None:
            return json.dumps(
                {
                    "status": "completed_details_unavailable",
                    "plan_sha256": preview["plan_sha256"],
                    "controller_status": 204,
                    "result_details_available": False,
                    "created": None,
                    "skipped": None,
                    "message": (
                        "GNS3 completed the image-template request but did not return per-template results."
                    ),
                },
                indent=2,
                ensure_ascii=False,
            )
        installed = ImageInstallResult.model_validate(result)
        return json.dumps(
            {
                "status": "completed",
                "plan_sha256": preview["plan_sha256"],
                "created": [item.model_dump(mode="json") for item in installed.created],
                "skipped": [item.model_dump(mode="json") for item in installed.skipped],
            },
            indent=2,
            ensure_ascii=False,
        )
    except Exception as exc:
        return _error(
            "GNS3 image template installation failed",
            redacted_exception_summary(exc, label="GNS3 image-template installation"),
        )
