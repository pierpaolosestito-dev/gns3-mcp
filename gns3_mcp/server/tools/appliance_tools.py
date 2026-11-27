"""Read local GNS3 appliance definitions and install them as templates."""

import json
import re
from typing import TYPE_CHECKING, Any, Literal

from error_utils import create_error_response
from models import (
    ErrorCode,
    ImageCompatibilityResult,
    ImageInstallResult,
)

if TYPE_CHECKING:
    from interfaces import IGns3Client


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


async def appliance_impl(
    gns3: "IGns3Client",
    action: Literal["list", "get", "install"],
    appliance_id: str | None = None,
    version: str | None = None,
    search: str | None = None,
    limit: int = 50,
    confirm: bool = False,
) -> str:
    """List/get locally known appliance definitions or preview/install a template."""
    if not 1 <= limit <= 200:
        return _error(
            "Invalid appliance result limit",
            "limit must be between 1 and 200",
            ErrorCode.INVALID_PARAMETER,
        )

    if action == "list":
        try:
            appliances: Any = await gns3.get_appliances()
            if not isinstance(appliances, list):
                raise ValueError("GNS3 appliance catalog response must be a JSON array")
            query = (search or "").strip().casefold()
            matching = [
                item
                for item in appliances
                if isinstance(item, dict)
                and (
                    not query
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
                )
            ]
            summaries = [_summarize(item) for item in matching[:limit]]
            return json.dumps(
                {
                    "scope": "local_controller_appliance_definitions",
                    "registry_update_requested": False,
                    "count": len(summaries),
                    "total_matches": len(matching),
                    "limit": limit,
                    "search": search,
                    "appliances": summaries,
                },
                indent=2,
            )
        except Exception as exc:
            return _error("Failed to list GNS3 appliances", str(exc))

    if not appliance_id:
        return _error(
            "Missing appliance_id",
            f"appliance_id is required for action '{action}'",
            ErrorCode.MISSING_PARAMETER,
        )

    try:
        appliance: Any = await gns3.get_appliance(appliance_id)
        if not isinstance(appliance, dict):
            raise ValueError("GNS3 appliance detail response must be a JSON object")
    except Exception as exc:
        return _error("Failed to read GNS3 appliance", str(exc))

    if action == "get":
        return json.dumps(_without_download_urls(appliance), indent=2, ensure_ascii=False)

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
    preview = {
        "status": "preview",
        "appliance": _summarize(appliance),
        "selected_version": selected.get("name") if selected else version,
        "required_image_references": required_images,
        "image_transfer_requested": False,
        "template_created": False,
        "confirmation_required": True,
    }
    if not confirm:
        preview["next_action"] = "Repeat with confirm=true to create the GNS3 template."
        return json.dumps(preview, indent=2, ensure_ascii=False)

    try:
        template = await gns3.install_appliance(
            appliance_id=appliance_id,
            version=str(selected["name"]) if selected and selected.get("name") else version,
        )
        return json.dumps(
            {
                "status": "installed",
                "appliance_id": appliance_id,
                "selected_version": selected.get("name") if selected else version,
                "image_transfer_requested": False,
                "template": _without_download_urls(template),
            },
            indent=2,
            ensure_ascii=False,
        )
    except Exception as exc:
        return _error("Failed to install GNS3 appliance template", str(exc))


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


async def _image_install_preview(
    gns3: "IGns3Client",
) -> tuple[dict[str, Any], list[str]]:
    images: Any = await gns3.get_images()
    if not isinstance(images, list) or any(not isinstance(item, dict) for item in images):
        raise ValueError("GNS3 image inventory response must be an array of objects")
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
    return (
        {
            "status": "preview",
            "scope": "all_currently_available_controller_images",
            "candidate_checksums": sorted(set(candidate_checksums)),
            "candidate_count": len(candidates),
            "candidates": candidates[:100],
            "truncated": len(candidates) > 100,
            "templates_created": False,
            "note": (
                "Confirmation will call GNS3's global image installer, which creates templates "
                "for all matching available images and reports skipped candidates."
            ),
        },
        sorted(set(candidate_checksums)),
    )


async def install_image_templates_impl(
    gns3: "IGns3Client",
    confirm: bool = False,
    expected_checksums: list[str] | None = None,
) -> str:
    """Preview or install templates matching images already present in GNS3."""
    try:
        preview, candidate_checksums = await _image_install_preview(gns3)
    except Exception as exc:
        return _error("Failed to prepare image template installation", str(exc))

    if not candidate_checksums:
        return json.dumps(preview, indent=2, ensure_ascii=False)
    if not confirm:
        preview["confirmation_required"] = True
        preview["next_action"] = (
            "Review candidate_checksums and repeat with confirm=true and the same "
            "expected_checksums to install matching templates."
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
        if isinstance(checksum, str) and re.fullmatch(r"[a-fA-F0-9]{32}", checksum)
    }
    if len(normalized_expected) != len(expected_checksums) or normalized_expected != set(
        candidate_checksums
    ):
        preview["status"] = "changed_since_preview"
        preview["confirmation_required"] = True
        preview["next_action"] = "Review the current candidates and confirm this new checksum set."
        return json.dumps(preview, indent=2, ensure_ascii=False)

    try:
        result: Any = await gns3.install_image_templates()
        installed = ImageInstallResult.model_validate(result)
        return json.dumps(
            {
                "status": "completed",
                "created": [item.model_dump(mode="json") for item in installed.created],
                "skipped": [item.model_dump(mode="json") for item in installed.skipped],
            },
            indent=2,
            ensure_ascii=False,
        )
    except Exception as exc:
        return _error("GNS3 image template installation failed", str(exc))
