"""Create QEMU templates from images already indexed by GNS3."""

import hashlib
import json
import re
from typing import TYPE_CHECKING, Any
from uuid import UUID

from error_utils import create_error_response, redacted_exception_summary
from models import ErrorCode
from template_creation_reconciliation import create_template_with_reconciliation
from tools.template_output_models import _validate_template_record

if TYPE_CHECKING:
    from interfaces import IGns3Client


_CATEGORIES = {"router", "switch", "guest", "firewall"}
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
    payload.update(
        {slot: image["path"] for slot, image in image_paths.items() if image is not None}
    )
    payload.update(
        {field: value for field, value in disk_interfaces.items() if value is not None}
    )
    payload.update(
        {field: value for field, value in cdrom_interfaces.items() if value is not None}
    )
    if kernel_command_line:
        payload["kernel_command_line"] = kernel_command_line
    if uefi is not None:
        payload["uefi"] = uefi
    if tpm is not None:
        payload["tpm"] = tpm
    if tags is not None:
        payload["tags"] = tags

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

    changes = {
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
            result = await gns3.update_template(normalized_id, changes)
            if not isinstance(result, dict):
                raise ValueError("GNS3 template update response must be a JSON object")
            return json.dumps(
                {"status": "updated", "template": _template_summary(result), "changes": changes},
                indent=2,
                ensure_ascii=False,
            )
        if action == "duplicate":
            result = await gns3.duplicate_template(normalized_id)
            if not isinstance(result, dict):
                raise ValueError("GNS3 template duplication response must be a JSON object")
            return json.dumps(
                {
                    "status": "duplicated",
                    "source": _template_summary(current),
                    "template": _template_summary(result),
                },
                indent=2,
                ensure_ascii=False,
            )

        await gns3.delete_template(normalized_id, prune_images=False)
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
