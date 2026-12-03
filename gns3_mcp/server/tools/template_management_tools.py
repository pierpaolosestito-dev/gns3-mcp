"""Create QEMU templates from images already indexed by GNS3."""

import hashlib
import json
import re
from typing import TYPE_CHECKING, Any
from uuid import UUID

import httpx

from error_utils import create_error_response, redacted_exception_summary
from models import ErrorCode
from mutation_policy import MutationPolicyError, ensure_mutations_allowed
from operation_receipts import mark_controller_resource_mutation_readback
from template_creation_reconciliation import create_template_with_reconciliation
from tools.template_manage_output_models import TemplateManageSummaryOutput
from tools.template_output_models import _strict_json_equal, _validate_template_record

if TYPE_CHECKING:
    from interfaces import IGns3Client


_CATEGORIES = {"router", "switch", "guest", "firewall"}
_TEMPLATE_MANAGE_READBACK_BYTES = 1024 * 1024
_MAX_TEMPLATE_DUPLICATE_MATCHES = 100
_UNKNOWN_UPDATE_OUTCOME_MESSAGE = (
    "The update request may have reached GNS3. The current read-back is an observation only "
    "and does not establish which actor made the change."
)
_UNKNOWN_DELETE_OUTCOME_MESSAGE = (
    "The delete request may have reached GNS3. The current read-back is an observation only "
    "and does not establish which actor removed the template."
)
_UNKNOWN_DUPLICATE_OUTCOME_MESSAGE = (
    "The duplicate request may have reached GNS3. New matching IDs are observations only; "
    "they do not establish which actor created them. Inspect the inventory before retrying."
)
_DUPLICATE_INVENTORY_UNREADABLE_MESSAGE = (
    "The bounded template inventory could not be read or validated for duplicate reconciliation."
)
_QEMU_PLATFORMS = {
    "aarch64",
    "alpha",
    "arm",
    "cris",
    "i386",
    "lm32",
    "m68k",
    "microblaze",
    "microblazeel",
    "mips",
    "mips64",
    "mips64el",
    "mipsel",
    "moxie",
    "or32",
    "ppc",
    "ppc64",
    "ppcemb",
    "s390x",
    "sh4",
    "sh4eb",
    "sparc",
    "sparc64",
    "tricore",
    "unicore32",
    "x86_64",
    "xtensa",
    "xtensaeb",
}
_QEMU_ADAPTER_TYPES = {
    "e1000",
    "i82550",
    "i82551",
    "i82557a",
    "i82557b",
    "i82557c",
    "i82558a",
    "i82558b",
    "i82559a",
    "i82559b",
    "i82559c",
    "i82559er",
    "i82562",
    "i82801",
    "igb",
    "ne2k_pci",
    "pcnet",
    "rtl8139",
    "virtio",
    "virtio-net-pci",
    "vmxnet3",
}
_QEMU_CONSOLES = {"telnet", "ssh", "vnc", "spice", "spice+agent", "none"}
_QEMU_DISK_INTERFACES = {
    "ide",
    "sata",
    "nvme",
    "scsi",
    "sd",
    "mtd",
    "floppy",
    "pflash",
    "virtio",
    "none",
}
_QEMU_CDROM_INTERFACES = {"ide", "sata"}
_QEMU_BOOT_PRIORITIES = {"c", "d", "n", "cn", "cd", "dn", "dc", "nc", "nd"}


def _error(message: str, details: str, code: ErrorCode = ErrorCode.GNS3_API_ERROR) -> str:
    return create_error_response(
        error=message,
        error_code=code.value,
        details=details,
        suggested_action="Check the template ID, required privileges, supported settings, and preview.",
    )


def _validate_inputs(
    name: str,
    image_paths: dict[str, str | None],
    version: str | None,
    kernel_command_line: str,
    ram: int,
    cpus: int,
    adapters: int,
    category: str,
    platform: str,
    adapter_type: str,
    console_type: str,
    disk_interfaces: dict[str, str | None],
    cdrom_interfaces: dict[str, str | None],
    boot_priority: str,
    usage: str,
    tags: list[str] | None,
) -> str | None:
    if not name.strip():
        return "name must contain at least one non-whitespace character"
    if len(name.strip()) > 255:
        return "name must be at most 255 characters"
    if version is not None and len(version.strip()) > 255:
        return "version must be at most 255 characters"
    if len(usage) > 5000:
        return "usage must be at most 5000 characters"
    if len(kernel_command_line) > 4096:
        return "kernel_command_line must be at most 4096 characters"
    if not any(path for path in image_paths.values()):
        return "provide at least one available QEMU image path for a disk or boot slot"
    if any(path is not None and not path.strip() for path in image_paths.values()):
        return "image paths must be non-empty when supplied"
    if not 1 <= ram <= 1_048_576:
        return "ram must be between 1 and 1048576 MB"
    if not 1 <= cpus <= 255:
        return "cpus must be between 1 and 255"
    if not 0 <= adapters <= 275:
        return "adapters must be between 0 and 275"
    if category not in _CATEGORIES:
        return f"category must be one of: {', '.join(sorted(_CATEGORIES))}"
    if platform not in _QEMU_PLATFORMS:
        return "platform is not a QEMU platform supported by GNS3 API v3.1.0a7"
    if adapter_type not in _QEMU_ADAPTER_TYPES:
        return "adapter_type is not supported by GNS3 API v3.1.0a7"
    if console_type not in _QEMU_CONSOLES:
        return f"console_type must be one of: {', '.join(sorted(_QEMU_CONSOLES))}"
    for field, interface in disk_interfaces.items():
        if interface is not None and interface not in _QEMU_DISK_INTERFACES:
            return f"{field} must be one of: {', '.join(sorted(_QEMU_DISK_INTERFACES))}"
    for field, interface in cdrom_interfaces.items():
        if interface is not None and interface not in _QEMU_CDROM_INTERFACES:
            return f"{field} must be one of: {', '.join(sorted(_QEMU_CDROM_INTERFACES))}"
    if boot_priority not in _QEMU_BOOT_PRIORITIES:
        return f"boot_priority must be one of: {', '.join(sorted(_QEMU_BOOT_PRIORITIES))}"
    if tags is not None:
        if len(tags) > 50 or any(not tag.strip() or len(tag) > 200 for tag in tags):
            return "tags must contain at most 50 non-empty strings of at most 200 characters"
    return None


async def _prepare_plan(
    gns3: "IGns3Client",
    name: str,
    image_paths: dict[str, str | None],
    version: str | None,
    ram: int,
    cpus: int,
    adapters: int,
    adapter_type: str,
    platform: str,
    console_type: str,
    disk_interfaces: dict[str, str | None],
    cdrom_interfaces: dict[str, str | None],
    boot_priority: str,
    kernel_command_line: str,
    uefi: bool | None,
    tpm: bool | None,
    linked_clone: bool,
    category: str,
    usage: str,
    tags: list[str] | None,
) -> tuple[dict[str, Any], dict[str, Any], str | None]:
    images: Any = await gns3.get_images(image_type="qemu", availability="available")
    if not isinstance(images, list) or any(not isinstance(image, dict) for image in images):
        raise ValueError("GNS3 QEMU image inventory response must be an array of objects")
    images_by_path: dict[str, dict[str, Any]] = {}
    for slot, image_path in image_paths.items():
        if image_path is None:
            continue
        image_matches = [
            image
            for image in images
            if image.get("path") == image_path
            and str(image.get("image_type", "")).lower() == "qemu"
            and str(image.get("availability", "")).lower() == "available"
        ]
        if len(image_matches) != 1:
            raise ValueError(
                f"{slot} must exactly match one QEMU image marked available in the controller inventory"
            )
        image = image_matches[0]
        record = images_by_path.setdefault(
            image_path,
            {
                "path": image.get("path"),
                "filename": image.get("filename"),
                "image_size": image.get("image_size"),
                "checksum": image.get("checksum"),
                "checksum_algorithm": image.get("checksum_algorithm"),
                "slots": [],
            },
        )
        record["slots"].append(slot)

    templates: Any = await gns3.get_templates()
    if not isinstance(templates, list) or any(not isinstance(item, dict) for item in templates):
        raise ValueError("GNS3 template inventory response must be an array of objects")

    normalized_name = name.strip()
    normalized_version = version.strip() if version and version.strip() else None
    collisions = [
        {
            "template_id": item.get("template_id"),
            "name": item.get("name"),
            "version": item.get("version"),
        }
        for item in templates
        if item.get("name") == normalized_name and item.get("version") == normalized_version
    ]

    payload = _build_qemu_template_payload(
        name=name,
        image_paths=image_paths,
        version=version,
        ram=ram,
        cpus=cpus,
        adapters=adapters,
        adapter_type=adapter_type,
        platform=platform,
        console_type=console_type,
        disk_interfaces=disk_interfaces,
        cdrom_interfaces=cdrom_interfaces,
        boot_priority=boot_priority,
        kernel_command_line=kernel_command_line,
        uefi=uefi,
        tpm=tpm,
        linked_clone=linked_clone,
        category=category,
        usage=usage,
        tags=tags,
    )

    identity = {
        "payload": payload,
        "images": sorted(images_by_path.values(), key=lambda item: item["path"]),
        "name_version_collisions": collisions,
    }
    canonical = json.dumps(identity, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    plan_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    preview = {
        "status": "preview",
        "operation": "create_qemu_template",
        "template": payload,
        "images": identity["images"],
        "compute_scope": "not_verified_by_controller_image_inventory",
        "image_transfer_requested": False,
        "name_version_collisions": collisions,
        "plan_sha256": plan_hash,
        "confirmation_required": True,
    }
    return payload, preview, plan_hash


def _build_qemu_template_payload(
    *,
    name: str,
    image_paths: dict[str, str | None],
    version: str | None,
    ram: int,
    cpus: int,
    adapters: int,
    adapter_type: str,
    platform: str,
    console_type: str,
    disk_interfaces: dict[str, str | None],
    cdrom_interfaces: dict[str, str | None],
    boot_priority: str,
    kernel_command_line: str,
    uefi: bool | None,
    tpm: bool | None,
    linked_clone: bool,
    category: str,
    usage: str,
    tags: list[str] | None,
) -> dict[str, Any]:
    """Build the exact normalized QEMU payload used by planning and output validation."""
    normalized_name = name.strip()
    normalized_version = version.strip() if version and version.strip() else None
    payload: dict[str, Any] = {
        "name": normalized_name,
        "version": normalized_version,
        "template_type": "qemu",
        "category": category,
        "ram": ram,
        "cpus": cpus,
        "maxcpus": cpus,
        "adapters": adapters,
        "adapter_type": adapter_type,
        "platform": platform,
        "console_type": console_type,
        "boot_priority": boot_priority,
        "linked_clone": linked_clone,
        "usage": usage,
    }
    payload.update({slot: value for slot, value in image_paths.items() if value is not None})
    payload.update({field: value for field, value in disk_interfaces.items() if value is not None})
    payload.update({field: value for field, value in cdrom_interfaces.items() if value is not None})
    if kernel_command_line:
        payload["kernel_command_line"] = kernel_command_line
    if uefi is not None:
        payload["uefi"] = uefi
    if tpm is not None:
        payload["tpm"] = tpm
    if tags is not None:
        payload["tags"] = tags
    return payload


async def create_qemu_template_impl(
    gns3: "IGns3Client",
    name: str,
    hda_disk_image_path: str | None = None,
    hdb_disk_image_path: str | None = None,
    hdc_disk_image_path: str | None = None,
    hdd_disk_image_path: str | None = None,
    cdrom_image_path: str | None = None,
    cdrom2_image_path: str | None = None,
    kernel_image_path: str | None = None,
    initrd_path: str | None = None,
    bios_image_path: str | None = None,
    version: str | None = None,
    ram: int = 1024,
    cpus: int = 1,
    adapters: int = 2,
    adapter_type: str = "e1000",
    platform: str = "x86_64",
    console_type: str = "telnet",
    hda_disk_interface: str = "ide",
    hdb_disk_interface: str | None = None,
    hdc_disk_interface: str | None = None,
    hdd_disk_interface: str | None = None,
    cdrom_interface: str | None = None,
    cdrom2_interface: str | None = None,
    boot_priority: str = "c",
    kernel_command_line: str = "",
    uefi: bool | None = None,
    tpm: bool | None = None,
    linked_clone: bool = True,
    category: str = "guest",
    usage: str = "",
    tags: list[str] | None = None,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview or create a QEMU template referencing an indexed controller image."""
    image_paths = {
        "hda_disk_image": hda_disk_image_path,
        "hdb_disk_image": hdb_disk_image_path,
        "hdc_disk_image": hdc_disk_image_path,
        "hdd_disk_image": hdd_disk_image_path,
        "cdrom_image": cdrom_image_path,
        "cdrom2_image": cdrom2_image_path,
        "kernel_image": kernel_image_path,
        "initrd": initrd_path,
        "bios_image": bios_image_path,
    }
    disk_interfaces = {
        "hda_disk_interface": hda_disk_interface,
        "hdb_disk_interface": hdb_disk_interface,
        "hdc_disk_interface": hdc_disk_interface,
        "hdd_disk_interface": hdd_disk_interface,
    }
    cdrom_interfaces = {
        "cdrom_interface": cdrom_interface,
        "cdrom2_interface": cdrom2_interface,
    }
    validation_error = _validate_inputs(
        name,
        image_paths,
        version,
        kernel_command_line,
        ram,
        cpus,
        adapters,
        category,
        platform,
        adapter_type,
        console_type,
        disk_interfaces,
        cdrom_interfaces,
        boot_priority,
        usage,
        tags,
    )
    if validation_error:
        return _error(
            "Invalid QEMU template settings", validation_error, ErrorCode.INVALID_PARAMETER
        )

    try:
        payload, preview, plan_hash = await _prepare_plan(
            gns3,
            name,
            image_paths,
            version,
            ram,
            cpus,
            adapters,
            adapter_type,
            platform,
            console_type,
            disk_interfaces,
            cdrom_interfaces,
            boot_priority,
            kernel_command_line,
            uefi,
            tpm,
            linked_clone,
            category,
            usage,
            tags,
        )
    except Exception as exc:
        return _error(
            "Failed to prepare QEMU template",
            redacted_exception_summary(exc, label="QEMU template preflight"),
        )

    if preview["name_version_collisions"]:
        if (
            confirm
            and isinstance(expected_plan_sha256, str)
            and re.fullmatch(r"[a-fA-F0-9]{64}", expected_plan_sha256) is not None
            and expected_plan_sha256.lower() != plan_hash
        ):
            preview["status"] = "changed_since_preview"
            preview["next_action"] = "Review this plan and confirm again using its new plan_sha256."
        else:
            preview["status"] = "name_conflict"
            preview["message"] = "A template with this exact name and version already exists."
        return json.dumps(preview, indent=2, ensure_ascii=False)

    if not confirm:
        preview["next_action"] = (
            "Review the settings and repeat with confirm=True and the same plan_sha256."
        )
        return json.dumps(preview, indent=2, ensure_ascii=False)

    if expected_plan_sha256 is None:
        return _error(
            "Plan confirmation is required",
            "Pass the plan_sha256 value returned by the preview as expected_plan_sha256.",
            ErrorCode.MISSING_PARAMETER,
        )
    if re.fullmatch(r"[a-fA-F0-9]{64}", expected_plan_sha256) is None:
        return _error(
            "Invalid plan confirmation",
            "expected_plan_sha256 must be a 64-character SHA-256 value from the preview.",
            ErrorCode.INVALID_PARAMETER,
        )
    if expected_plan_sha256.lower() != plan_hash:
        preview["status"] = "changed_since_preview"
        preview["next_action"] = "Review this plan and confirm again using its new plan_sha256."
        return json.dumps(preview, indent=2, ensure_ascii=False)

    def validate_create_acknowledgement(created: dict[str, Any]) -> None:
        _validate_template_record(created, expected_payload=payload, template_type="qemu")

    template, unknown_outcome = await create_template_with_reconciliation(
        gns3,
        payload,
        operation="create_qemu_template",
        error_label="GNS3 QEMU template creation",
        acknowledgement_validator=validate_create_acknowledgement,
    )
    if unknown_outcome is not None:
        return unknown_outcome
    if template is None:
        raise ValueError("Template creation returned neither a template nor an unknown outcome")
    try:
        return json.dumps(
            {
                "status": "created",
                "template": template,
                "images": preview["images"],
                "compute_scope": preview["compute_scope"],
                "image_transfer_requested": False,
            },
            indent=2,
            ensure_ascii=False,
        )
    except Exception as exc:
        return _error(
            "Failed to create QEMU template",
            redacted_exception_summary(exc, label="GNS3 QEMU template creation"),
        )


def _template_summary(template: dict[str, Any]) -> dict[str, Any]:
    fields = (
        "template_id",
        "name",
        "version",
        "template_type",
        "compute_id",
        "builtin",
        "updated_at",
    )
    return {field: template.get(field) for field in fields}


def _validated_manage_summary(template: Any, *, template_id: str) -> dict[str, Any]:
    if type(template) is not dict:
        raise ValueError("GNS3 template response must be a JSON object")
    if template.get("template_id") != template_id:
        raise ValueError("GNS3 template response does not match the requested template ID")
    if type(template.get("builtin")) is not bool:
        raise ValueError("GNS3 template builtin flag must be boolean")
    summary = TemplateManageSummaryOutput.model_validate(
        _template_summary(template), strict=True
    )
    return summary.model_dump(mode="json", exclude_none=False)


def _validate_update_acknowledgement(
    template: Any, *, template_id: str, changes: dict[str, Any]
) -> dict[str, Any]:
    summary = _validated_manage_summary(template, template_id=template_id)
    if summary["builtin"] is not False:
        raise ValueError("GNS3 update acknowledgement identifies a built-in template")
    for field, expected in changes.items():
        if field not in template or not _strict_json_equal(template[field], expected):
            raise ValueError("GNS3 update acknowledgement does not preserve the requested changes")
    return summary


async def _read_template_after_manage_error(
    gns3: "IGns3Client", template_id: str
) -> tuple[str, dict[str, Any] | None, dict[str, Any] | None]:
    try:
        template: Any = await gns3.get_template(
            template_id, max_response_bytes=_TEMPLATE_MANAGE_READBACK_BYTES
        )
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 404:
            return "target_missing", None, None
        return "read_back_unavailable", None, None
    except Exception:
        return "read_back_unavailable", None, None
    try:
        summary = _validated_manage_summary(template, template_id=template_id)
    except Exception:
        return "read_back_unavailable", None, None
    return "target_present", summary, template


async def _unknown_update_outcome(
    gns3: "IGns3Client",
    template_id: str,
    changes: dict[str, Any],
    error: Exception,
) -> str:
    mark_controller_resource_mutation_readback("template_update")
    state, summary, template = await _read_template_after_manage_error(gns3, template_id)
    if state == "target_missing":
        reconciliation_state = "target_missing"
    elif state == "read_back_unavailable":
        reconciliation_state = "read_back_unavailable"
    else:
        try:
            desired_state_observed = template is not None and all(
                field in template and _strict_json_equal(template[field], expected)
                for field, expected in changes.items()
            )
        except Exception:
            desired_state_observed = False
            state = "read_back_unavailable"
            summary = None
        if desired_state_observed:
            reconciliation_state = "desired_state_observed"
        elif state == "target_present":
            reconciliation_state = "desired_state_not_observed"
        else:
            reconciliation_state = "read_back_unavailable"
    return json.dumps(
        {
            "status": "update_outcome_unknown",
            "operation": "update",
            "template_id": template_id,
            "changes": changes,
            "reconciliation_state": reconciliation_state,
            "observed_template": summary,
            "causality_established": False,
            "error": redacted_exception_summary(error, label="GNS3 template update"),
            "message": _UNKNOWN_UPDATE_OUTCOME_MESSAGE,
        },
        indent=2,
        ensure_ascii=False,
    )


async def _unknown_delete_outcome(
    gns3: "IGns3Client", template_id: str, error: Exception
) -> str:
    mark_controller_resource_mutation_readback("template_delete")
    state, summary, _ = await _read_template_after_manage_error(gns3, template_id)
    reconciliation_state = {
        "target_missing": "target_absent",
        "target_present": "target_present",
        "read_back_unavailable": "read_back_unavailable",
    }[state]
    return json.dumps(
        {
            "status": "delete_outcome_unknown",
            "operation": "delete",
            "template_id": template_id,
            "reconciliation_state": reconciliation_state,
            "observed_template": summary,
            "image_files_pruned": False,
            "causality_established": False,
            "error": redacted_exception_summary(error, label="GNS3 template deletion"),
            "message": _UNKNOWN_DELETE_OUTCOME_MESSAGE,
        },
        indent=2,
        ensure_ascii=False,
    )


async def _read_template_inventory_snapshot(
    gns3: "IGns3Client",
) -> dict[str, dict[str, Any]]:
    raw_templates: Any = await gns3.get_templates(
        max_response_bytes=_TEMPLATE_MANAGE_READBACK_BYTES
    )
    if type(raw_templates) is not list:
        raise ValueError("GNS3 template inventory must be an array")
    snapshot: dict[str, dict[str, Any]] = {}
    for template in raw_templates:
        if type(template) is not dict:
            raise ValueError("GNS3 template inventory record must be an object")
        raw_template_id = template.get("template_id")
        if not isinstance(raw_template_id, str):
            raise ValueError("GNS3 template inventory ID must be a UUID")
        try:
            template_id = str(UUID(raw_template_id))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("GNS3 template inventory ID must be a UUID") from exc
        if template_id != raw_template_id:
            raise ValueError("GNS3 template inventory ID must be canonical")
        if template_id in snapshot:
            raise ValueError("GNS3 template inventory contains duplicate IDs")
        snapshot[template_id] = _validated_manage_summary(
            template, template_id=template_id
        )
    return snapshot


def _validate_duplicate_acknowledgement(
    template: Any,
    *,
    source_id: str,
    source_summary: dict[str, Any],
) -> dict[str, Any]:
    if type(template) is not dict:
        raise ValueError("GNS3 template duplicate response must be an object")
    raw_template_id = template.get("template_id")
    if not isinstance(raw_template_id, str):
        raise ValueError("GNS3 duplicate response is missing its template UUID")
    try:
        template_id = str(UUID(raw_template_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("GNS3 duplicate response has an invalid template UUID") from exc
    if template_id != raw_template_id or template_id == source_id:
        raise ValueError("GNS3 duplicate response must have a distinct canonical UUID")
    summary = _validated_manage_summary(template, template_id=template_id)
    if summary["builtin"] is not False:
        raise ValueError("GNS3 duplicate response must identify a non-built-in template")
    for field in ("name", "version", "template_type", "compute_id"):
        if not _strict_json_equal(summary[field], source_summary[field]):
            raise ValueError("GNS3 duplicate response does not match the source template")
    return summary


def _duplicate_identity_matches(
    candidate: dict[str, Any], source_summary: dict[str, Any]
) -> bool:
    return all(
        _strict_json_equal(candidate[field], source_summary[field])
        for field in ("name", "version", "template_type", "compute_id")
    ) and candidate["builtin"] is False


async def _unknown_duplicate_outcome(
    gns3: "IGns3Client",
    source_id: str,
    source_summary: dict[str, Any],
    before_ids: set[str],
    error: Exception,
) -> str:
    mark_controller_resource_mutation_readback("template_duplicate")
    try:
        after = await _read_template_inventory_snapshot(gns3)
        matches = [
            summary
            for template_id, summary in after.items()
            if template_id not in before_ids
            and _duplicate_identity_matches(summary, source_summary)
        ]
        matches.sort(key=lambda summary: summary["template_id"])
        match_count: int | None = len(matches)
        if match_count == 0:
            state = "zero_matches"
        elif match_count == 1:
            state = "one_match"
        else:
            state = "multiple_matches"
        observed = matches[:_MAX_TEMPLATE_DUPLICATE_MATCHES]
        matches_truncated = match_count > _MAX_TEMPLATE_DUPLICATE_MATCHES
    except Exception:
        state = "inventory_unreadable"
        match_count = None
        observed = []
        matches_truncated = False
    result: dict[str, Any] = {
        "status": "duplicate_outcome_unknown",
        "operation": "duplicate",
        "template_id": source_id,
        "source": source_summary,
        "reconciliation_state": state,
        "matching_template_count": match_count,
        "matching_templates_observed": observed,
        "matches_truncated": matches_truncated,
        "causality_established": False,
        "error": redacted_exception_summary(error, label="GNS3 template duplication"),
        "message": _UNKNOWN_DUPLICATE_OUTCOME_MESSAGE,
    }
    if state == "inventory_unreadable":
        result["inventory_note"] = _DUPLICATE_INVENTORY_UNREADABLE_MESSAGE
    return json.dumps(result, indent=2, ensure_ascii=False)


def _validate_update(changes: dict[str, Any]) -> str | None:
    if not changes:
        return "Provide at least one supported metadata field to update"
    name = changes.get("name")
    if name is not None and (not name.strip() or len(name.strip()) > 255):
        return "name must contain 1 to 255 non-whitespace characters"
    if "version" in changes and changes["version"] is not None and len(changes["version"]) > 255:
        return "version must be at most 255 characters"
    if "usage" in changes and len(changes["usage"]) > 5000:
        return "usage must be at most 5000 characters"
    device_type = changes.get("netmiko_device_type")
    if device_type is not None and re.fullmatch(r"[a-z0-9_]*", device_type) is None:
        return "netmiko_device_type may contain only lowercase letters, digits, and underscores"
    tags = changes.get("tags")
    if tags is not None and (
        len(tags) > 50 or any(not tag.strip() or len(tag) > 200 for tag in tags)
    ):
        return "tags must contain at most 50 non-empty strings of at most 200 characters"
    return None


def _build_template_manage_changes(
    *,
    name: str | None,
    version: str | None,
    category: str | None,
    usage: str | None,
    netmiko_device_type: str | None,
    tags: list[str] | None,
) -> dict[str, Any]:
    """Normalize update changes exactly as the runner and public output parser expect."""
    return {
        key: value
        for key, value in {
            "name": name.strip() if name is not None else None,
            "version": version,
            "category": category,
            "usage": usage,
            "netmiko_device_type": netmiko_device_type,
            "tags": tags,
        }.items()
        if value is not None
    }


def _mutation_preview(
    action: str,
    template_id: str,
    template: dict[str, Any],
    changes: dict[str, Any],
    name_version_conflicts: list[dict[str, Any]] | None = None,
) -> tuple[dict[str, Any], str]:
    identity = {
        "action": action,
        "template_id": template_id,
        "template": template,
        "changes": changes,
        "prune_images": False,
    }
    if name_version_conflicts is not None:
        identity["name_version_conflicts"] = name_version_conflicts
    canonical = json.dumps(identity, sort_keys=True, separators=(",", ":"), default=str)
    plan_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    preview: dict[str, Any] = {
        "status": "preview",
        "operation": action,
        "template": _template_summary(template),
        "changes": changes,
        "plan_sha256": plan_hash,
        "confirmation_required": True,
        "concurrency_note": (
            "The template is re-read before the mutation, but the GNS3 API exposes no conditional "
            "write precondition; a narrow race remains between that read and the request."
        ),
    }
    if action == "duplicate":
        preview["note"] = (
            "GNS3 duplicates the current settings under a new ID; the name may remain identical."
        )
    elif action == "delete":
        preview["image_files_pruned"] = False
        preview["template_usage_guard"] = (
            "No separate read-only usage endpoint is exposed. The GNS3 3.1 controller delete "
            "service checks project references and can reject deletion if a project uses this template."
        )
    if name_version_conflicts is not None:
        preview["conflicts"] = name_version_conflicts
    return preview, plan_hash


async def _template_name_version_conflicts(
    gns3: "IGns3Client",
    template_id: str,
    name: Any,
    version: Any,
) -> list[dict[str, Any]]:
    templates: Any = await gns3.get_templates()
    if not isinstance(templates, list) or any(not isinstance(item, dict) for item in templates):
        raise ValueError("GNS3 template inventory response must be an array of objects")
    return [
        _template_summary(item)
        for item in templates
        if item.get("template_id") != template_id
        and item.get("name") == name
        and item.get("version") == version
    ]


async def manage_template_impl(
    gns3: "IGns3Client",
    action: str,
    template_id: str,
    name: str | None = None,
    version: str | None = None,
    category: str | None = None,
    usage: str | None = None,
    netmiko_device_type: str | None = None,
    tags: list[str] | None = None,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview or apply typed metadata updates, duplication, and template deletion."""
    if action not in {"update", "duplicate", "delete"}:
        return _error("Invalid template action", action, ErrorCode.INVALID_PARAMETER)
    try:
        normalized_id = str(UUID(template_id))
    except (TypeError, ValueError, AttributeError):
        return _error(
            "Invalid template ID",
            "template_id must be a UUID returned by the GNS3 template inventory.",
            ErrorCode.INVALID_PARAMETER,
        )

    changes = _build_template_manage_changes(
        name=name,
        version=version,
        category=category,
        usage=usage,
        netmiko_device_type=netmiko_device_type,
        tags=tags,
    )
    if action == "update":
        validation_error = _validate_update(changes)
        if validation_error:
            return _error("Invalid template update", validation_error, ErrorCode.INVALID_PARAMETER)
    elif changes:
        return _error(
            "Unexpected template update fields",
            "Only action='update' accepts metadata fields.",
            ErrorCode.INVALID_PARAMETER,
        )

    try:
        template: Any = await gns3.get_template(normalized_id)
        if not isinstance(template, dict):
            raise ValueError("GNS3 template response must be a JSON object")
        if template.get("template_id") != normalized_id:
            raise ValueError("GNS3 template detail does not match the requested template ID")
        if type(template.get("builtin")) is not bool:
            raise ValueError("GNS3 template builtin flag must be boolean")
        if template.get("builtin"):
            return _error(
                "Built-in templates cannot be changed",
                "GNS3 protects built-in templates from update, duplication, and deletion.",
                ErrorCode.INVALID_PARAMETER,
            )

        conflicts: list[dict[str, Any]] | None = None
        if action == "update" and ("name" in changes or "version" in changes):
            target_name = changes.get("name", template.get("name"))
            target_version = changes.get("version", template.get("version"))
            conflicts = await _template_name_version_conflicts(
                gns3, normalized_id, target_name, target_version
            )
        preview, plan_hash = _mutation_preview(
            action, normalized_id, template, changes, conflicts
        )
        if conflicts:
            if (
                confirm
                and isinstance(expected_plan_sha256, str)
                and re.fullmatch(r"[a-fA-F0-9]{64}", expected_plan_sha256) is not None
                and expected_plan_sha256.lower() != plan_hash
            ):
                preview["status"] = "changed_since_preview"
                preview["next_action"] = (
                    "Review this current template state and confirm again using its plan_sha256."
                )
            else:
                preview["status"] = "name_conflict"
                preview["message"] = "Another template already has this exact name and version."
            return json.dumps(preview, indent=2, ensure_ascii=False)

        if not confirm:
            preview["next_action"] = (
                "Review the operation and repeat with confirm=True and the same plan_sha256."
            )
            return json.dumps(preview, indent=2, ensure_ascii=False)

        if expected_plan_sha256 is None:
            return _error(
                "Plan confirmation is required",
                "Pass the plan_sha256 value returned by the preview as expected_plan_sha256.",
                ErrorCode.MISSING_PARAMETER,
            )
        if re.fullmatch(r"[a-fA-F0-9]{64}", expected_plan_sha256) is None:
            return _error(
                "Invalid plan confirmation",
                "expected_plan_sha256 must be a 64-character SHA-256 value from the preview.",
                ErrorCode.INVALID_PARAMETER,
            )

        current: Any = await gns3.get_template(normalized_id)
        if not isinstance(current, dict):
            raise ValueError("GNS3 template response must be a JSON object")
        if current.get("template_id") != normalized_id:
            raise ValueError("GNS3 template detail does not match the requested template ID")
        if type(current.get("builtin")) is not bool:
            raise ValueError("GNS3 template builtin flag must be boolean")
        if current.get("builtin"):
            return _error(
                "Built-in templates cannot be changed",
                "The template became built-in or changed type after the preview.",
                ErrorCode.INVALID_PARAMETER,
            )
        current_conflicts: list[dict[str, Any]] | None = None
        if action == "update" and ("name" in changes or "version" in changes):
            target_name = changes.get("name", current.get("name"))
            target_version = changes.get("version", current.get("version"))
            current_conflicts = await _template_name_version_conflicts(
                gns3, normalized_id, target_name, target_version
            )
        current_preview, current_hash = _mutation_preview(
            action, normalized_id, current, changes, current_conflicts
        )
        if expected_plan_sha256.lower() != current_hash:
            current_preview["status"] = "changed_since_preview"
            current_preview["next_action"] = (
                "Review this current template state and confirm again using its plan_sha256."
            )
            return json.dumps(current_preview, indent=2, ensure_ascii=False)
        if current_conflicts:
            current_preview["status"] = "name_conflict"
            current_preview["message"] = "Another template already has this exact name and version."
            return json.dumps(current_preview, indent=2, ensure_ascii=False)

        if action == "update":
            ensure_mutations_allowed("GNS3 operation 'update_template'")
            try:
                result = await gns3.update_template(normalized_id, changes)
                summary = _validate_update_acknowledgement(
                    result, template_id=normalized_id, changes=changes
                )
            except MutationPolicyError:
                raise
            except Exception as exc:
                return await _unknown_update_outcome(
                    gns3, normalized_id, changes, exc
                )
            return json.dumps(
                {"status": "updated", "template": summary, "changes": changes},
                indent=2,
                ensure_ascii=False,
            )
        if action == "duplicate":
            source_summary = _validated_manage_summary(
                current, template_id=normalized_id
            )
            try:
                before_snapshot = await _read_template_inventory_snapshot(gns3)
            except Exception as exc:
                return _error(
                    "Template duplication was not dispatched",
                    "The bounded template inventory could not be validated before the duplicate request. "
                    "No duplicate request was sent. "
                    + redacted_exception_summary(
                        exc, label="GNS3 template inventory before duplication"
                    ),
                )
            before_source = before_snapshot.get(normalized_id)
            if before_source is None or not _strict_json_equal(
                before_source, source_summary
            ):
                return _error(
                    "Template duplication was not dispatched",
                    "The bounded template inventory did not contain the confirmed source summary. "
                    "The source may have changed or disappeared, so no duplicate request was sent.",
                )
            before_ids = set(before_snapshot)
            ensure_mutations_allowed("GNS3 operation 'duplicate_template'")
            try:
                result = await gns3.duplicate_template(normalized_id)
                duplicate_summary = _validate_duplicate_acknowledgement(
                    result,
                    source_id=normalized_id,
                    source_summary=source_summary,
                )
            except MutationPolicyError:
                raise
            except Exception as exc:
                return await _unknown_duplicate_outcome(
                    gns3, normalized_id, source_summary, before_ids, exc
                )
            return json.dumps(
                {
                    "status": "duplicated",
                    "source": source_summary,
                    "template": duplicate_summary,
                },
                indent=2,
                ensure_ascii=False,
            )

        ensure_mutations_allowed("GNS3 operation 'delete_template'")
        try:
            delete_result = await gns3.delete_template(normalized_id, prune_images=False)
            if delete_result is not None:
                raise ValueError("GNS3 template delete acknowledgement must be empty")
        except MutationPolicyError:
            raise
        except Exception as exc:
            return await _unknown_delete_outcome(gns3, normalized_id, exc)
        return json.dumps(
            {
                "status": "deleted",
                "template": _template_summary(current),
                "image_files_pruned": False,
                "template_usage_guard": preview["template_usage_guard"],
            },
            indent=2,
            ensure_ascii=False,
        )
    except Exception as exc:
        return _error(
            "Failed to manage GNS3 template",
            redacted_exception_summary(exc, label="GNS3 template operation"),
        )
