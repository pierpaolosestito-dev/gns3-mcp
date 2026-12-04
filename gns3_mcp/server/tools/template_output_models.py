"""Strict bounded output models for GNS3 template creation tools."""

import hashlib
import json
import math
import re
from datetime import datetime
from typing import Annotated, Any, Literal, Union
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictInt,
    StrictStr,
    TypeAdapter,
    ValidationError,
    field_validator,
    model_validator,
)
from tools.template_creation_output_models import (
    TemplateCreationOutcomeUnknownOutput,
    validate_creation_outcome_unknown,
)
from tools.iou_template_defaults import build_iou_controller_default_summary


_MAX_TEMPLATE_OUTPUT_BYTES = 16 * 1024 * 1024
_MAX_TEMPLATE_OUTPUT_DEPTH = 64
_MAX_TEMPLATE_OUTPUT_JSON_VALUES = 1_000_000
_MAX_TEMPLATE_OUTPUT_ARRAY_ITEMS = 200_000
_MAX_TEMPLATE_OUTPUT_OBJECT_KEYS = 512
_MAX_TEMPLATE_OUTPUT_TEXT_BYTES = 4 * 1024 * 1024
_SHA256_PATTERN = re.compile(r"^[a-fA-F0-9]{64}$")
_TEMPLATE_CATEGORIES = {"router", "switch", "guest", "firewall"}

_QEMU_IMAGE_SLOTS = {
    "hda_disk_image",
    "hdb_disk_image",
    "hdc_disk_image",
    "hdd_disk_image",
    "cdrom_image",
    "cdrom2_image",
    "kernel_image",
    "initrd",
    "bios_image",
}
_TEMPLATE_COMMON_FIELDS = {
    "template_id",
    "template_type",
    "name",
    "version",
    "category",
    "default_name_format",
    "symbol",
    "compute_id",
    "usage",
    "netmiko_device_type",
    "tags",
    "appliance_metadata",
    "created_at",
    "updated_at",
    "builtin",
}
_TEMPLATE_SETTING_FIELDS = {
    "qemu": {
        *_QEMU_IMAGE_SLOTS,
        "qemu_path",
        "platform",
        "linked_clone",
        "ram",
        "cpus",
        "maxcpus",
        "adapters",
        "adapter_type",
        "mac_address",
        "first_port_name",
        "port_name_format",
        "port_segment_size",
        "console_type",
        "console_auto_start",
        "aux_type",
        "boot_priority",
        "hda_disk_interface",
        "hdb_disk_interface",
        "hdc_disk_interface",
        "hdd_disk_interface",
        "cdrom_interface",
        "cdrom2_interface",
        "kernel_command_line",
        "legacy_networking",
        "replicate_network_connection_state",
        "tpm",
        "uefi",
        "create_config_disk",
        "on_close",
        "cpu_throttling",
        "process_priority",
        "options",
        "custom_adapters",
    },
    "dynamips": {
        "platform",
        "image",
        "mmap",
        "exec_area",
        "mac_addr",
        "system_id",
        "startup_config",
        "private_config",
        "idlepc",
        "idlemax",
        "idlesleep",
        "disk0",
        "disk1",
        "auto_delete_disks",
        "wic0",
        "wic1",
        "wic2",
        "slot0",
        "slot1",
        "slot2",
        "slot3",
        "slot4",
        "slot5",
        "slot6",
        "console_type",
        "console_auto_start",
        "aux_type",
        "ram",
        "nvram",
        "iomem",
        "npe",
        "midplane",
        "sparsemem",
        "chassis",
    },
    "iou": {
        "path",
        "ethernet_adapters",
        "serial_adapters",
        "ram",
        "nvram",
        "use_default_iou_values",
        "startup_config",
        "private_config",
        "l1_keepalives",
        "console_type",
        "console_auto_start",
    },
    "vpcs": {"base_script_file", "console_type", "console_auto_start"},
    "ethernet_hub": {"ports_mapping"},
    "ethernet_switch": {"ports_mapping", "console_type"},
    "cloud": {
        "ports_mapping",
        "remote_console_host",
        "remote_console_port",
        "remote_console_type",
        "remote_console_http_path",
    },
    "virtualbox": {
        "vmname",
        "ram",
        "linked_clone",
        "adapters",
        "use_any_adapter",
        "adapter_type",
        "first_port_name",
        "port_name_format",
        "port_segment_size",
        "headless",
        "on_close",
        "console_type",
        "console_auto_start",
        "custom_adapters",
    },
    "vmware": {
        "vmx_path",
        "linked_clone",
        "first_port_name",
        "port_name_format",
        "port_segment_size",
        "adapters",
        "adapter_type",
        "use_any_adapter",
        "headless",
        "on_close",
        "console_type",
        "console_auto_start",
        "custom_adapters",
    },
}
_TEMPLATE_STRING_SETTINGS = {
    "qemu": {
        "qemu_path",
        "platform",
        "adapter_type",
        "mac_address",
        "first_port_name",
        "port_name_format",
        "console_type",
        "aux_type",
        "boot_priority",
        "hda_disk_interface",
        "hdb_disk_interface",
        "hdc_disk_interface",
        "hdd_disk_interface",
        "cdrom_interface",
        "cdrom2_interface",
        "hda_disk_image",
        "hdb_disk_image",
        "hdc_disk_image",
        "hdd_disk_image",
        "cdrom_image",
        "cdrom2_image",
        "kernel_image",
        "initrd",
        "bios_image",
        "kernel_command_line",
        "on_close",
        "process_priority",
        "options",
    },
    "dynamips": {
        "platform",
        "image",
        "mac_addr",
        "system_id",
        "startup_config",
        "private_config",
        "idlepc",
        "console_type",
        "aux_type",
        "npe",
        "midplane",
        "chassis",
        *(f"slot{i}" for i in range(7)),
        *(f"wic{i}" for i in range(3)),
    },
    "iou": {"path", "startup_config", "private_config", "console_type"},
    "vpcs": {"base_script_file", "console_type"},
    "ethernet_hub": set(),
    "ethernet_switch": {"console_type"},
    "cloud": {"remote_console_host", "remote_console_type", "remote_console_http_path"},
    "virtualbox": {
        "vmname",
        "adapter_type",
        "first_port_name",
        "port_name_format",
        "on_close",
        "console_type",
    },
    "vmware": {
        "vmx_path",
        "adapter_type",
        "first_port_name",
        "port_name_format",
        "on_close",
        "console_type",
    },
}
_TEMPLATE_BOOL_SETTINGS = {
    "qemu": {
        "linked_clone",
        "console_auto_start",
        "legacy_networking",
        "replicate_network_connection_state",
        "tpm",
        "uefi",
        "create_config_disk",
    },
    "dynamips": {"mmap", "auto_delete_disks", "console_auto_start", "sparsemem"},
    "iou": {"use_default_iou_values", "l1_keepalives", "console_auto_start"},
    "vpcs": {"console_auto_start"},
    "ethernet_hub": set(),
    "ethernet_switch": set(),
    "cloud": set(),
    "virtualbox": {"linked_clone", "use_any_adapter", "headless", "console_auto_start"},
    "vmware": {"linked_clone", "use_any_adapter", "headless", "console_auto_start"},
}
_TEMPLATE_INT_SETTINGS = {
    "qemu": {"ram", "cpus", "maxcpus", "adapters", "port_segment_size", "cpu_throttling"},
    "dynamips": {"exec_area", "idlemax", "idlesleep", "disk0", "disk1", "ram", "nvram", "iomem"},
    "iou": {"ethernet_adapters", "serial_adapters", "ram", "nvram"},
    "vpcs": set(),
    "ethernet_hub": set(),
    "ethernet_switch": set(),
    "cloud": {"remote_console_port"},
    "virtualbox": {"ram", "adapters", "port_segment_size"},
    "vmware": {"adapters", "port_segment_size"},
}

_IMAGE_COMPUTE_SCOPE = "controller_inventory_only; per-compute image presence is not verified"
_IMAGE_CONCURRENCY_NOTE = (
    "Image and template inventories are re-read before creation; GNS3 exposes no conditional "
    "create precondition, so the controller remains authoritative if state changes before POST."
)
_SINGLE_IMAGE_WARNINGS = {
    "dynamips": (
        "The template refers to an IOS image. The controller verifies its image record and local file, "
        "but the selected compute's runtime and access to that file are not independently checked."
    ),
    "iou": (
        "Creating this template does not validate the IOU license, executable/runtime support, "
        "or image access on the selected compute. Configure a valid .iourc/license on the GNS3 "
        "compute before expecting the node to start."
    ),
}


class _TemplateOutputModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class TemplateErrorResponseOutput(_TemplateOutputModel):
    """The legacy ErrorResponse shape emitted by template creator helpers."""

    error: Annotated[StrictStr, Field(min_length=1, max_length=1024)]
    error_code: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    details: Annotated[StrictStr, Field(max_length=8192)]
    suggested_action: Annotated[StrictStr, Field(max_length=2048)]
    context: None
    field: None
    operation_index: None
    server_version: Annotated[StrictStr, Field(max_length=128)]
    timestamp: Annotated[StrictStr, Field(min_length=20, max_length=64)]

    @field_validator("timestamp")
    @classmethod
    def require_timestamp_with_timezone(cls, value: str) -> str:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("template error timestamp must be ISO-8601") from exc
        if parsed.tzinfo is None:
            raise ValueError("template error timestamp must include a timezone")
        return value


class TemplateInvalidResponseOutput(_TemplateOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["template_output_invalid"]


class TemplateInvalidRequestOutput(_TemplateOutputModel):
    status: Literal["invalid_request"]
    message: Annotated[StrictStr, Field(min_length=1, max_length=2048)]


class TemplateCollisionOutput(_TemplateOutputModel):
    template_id: Annotated[StrictStr, Field(max_length=128)] | None
    name: Annotated[StrictStr, Field(max_length=255)] | None
    version: Annotated[StrictStr, Field(max_length=255)] | None


class TemplateApplianceMetadataOutput(_TemplateOutputModel):
    appliance_id: StrictStr | None = None
    description: StrictStr | None = None
    vendor_name: StrictStr | None = None
    vendor_url: StrictStr | None = None
    vendor_logo_url: StrictStr | None = None
    documentation_url: StrictStr | None = None
    product_name: StrictStr | None = None
    product_url: StrictStr | None = None
    status: StrictStr | None = None
    availability: StrictStr | None = None
    maintainer: StrictStr | None = None
    maintainer_email: StrictStr | None = None
    installation_instructions: StrictStr | None = None
    default_username: StrictStr | None = None
    default_password: StrictStr | None = None


class QemuCustomAdapterOutput(_TemplateOutputModel):
    adapter_number: StrictInt
    port_name: StrictStr | None = None
    adapter_type: StrictStr | None = None
    mac_address: Annotated[
        StrictStr, Field(pattern=r"^([0-9a-fA-F]{2}[:]){5}([0-9a-fA-F]{2})$")
    ] | None = None


class QemuTemplateImageOutput(_TemplateOutputModel):
    path: Annotated[StrictStr, Field(min_length=1, max_length=4096)]
    filename: Annotated[StrictStr, Field(min_length=1, max_length=4096)]
    image_size: Annotated[StrictInt, Field(ge=0)]
    checksum: Annotated[StrictStr, Field(max_length=512)]
    checksum_algorithm: Annotated[StrictStr, Field(max_length=128)]
    slots: list[Literal[
        "hda_disk_image",
        "hdb_disk_image",
        "hdc_disk_image",
        "hdd_disk_image",
        "cdrom_image",
        "cdrom2_image",
        "kernel_image",
        "initrd",
        "bios_image",
    ]] = Field(min_length=1, max_length=9)

    @model_validator(mode="after")
    def require_unique_slots(self) -> "QemuTemplateImageOutput":
        if len(self.slots) != len(set(self.slots)):
            raise ValueError("QEMU template image slots must be unique")
        return self


class SingleImageReferenceOutput(_TemplateOutputModel):
    path: Annotated[StrictStr, Field(min_length=1, max_length=4096)]
    filename: Annotated[StrictStr, Field(min_length=1, max_length=4096)]
    image_size: Annotated[StrictInt, Field(ge=0)]
    checksum: Annotated[StrictStr, Field(max_length=512)]
    checksum_algorithm: Annotated[StrictStr, Field(max_length=128)]
    image_type: Literal["ios", "iou"]
    availability: Literal["available"]


def _validate_template_record(
    template: dict[str, Any], *, expected_payload: dict[str, Any], template_type: str
) -> None:
    if template_type not in _TEMPLATE_SETTING_FIELDS:
        raise ValueError("template type is not supported by this parser")
    if len(template) > _MAX_TEMPLATE_OUTPUT_OBJECT_KEYS:
        raise ValueError("template record has too many properties")
    allowed = _TEMPLATE_COMMON_FIELDS | _TEMPLATE_SETTING_FIELDS[template_type] | set(expected_payload)
    if set(template) - allowed:
        raise ValueError("template record contains unsupported properties")
    for key, expected_value in expected_payload.items():
        if key not in template or not _strict_json_equal(template[key], expected_value):
            raise ValueError("created template does not preserve the requested setting")

    required = {"template_id", "template_type", "name", "category", "symbol", "builtin"}
    if not required.issubset(template):
        raise ValueError("created template is missing required controller identity")
    try:
        template_id = str(UUID(template["template_id"]))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("created template ID must be a UUID") from exc
    if template_id != template["template_id"]:
        raise ValueError("created template ID must be canonical")
    if template["template_type"] != template_type or template["builtin"] is not False:
        raise ValueError("created template type or builtin state does not match the request")
    if not isinstance(template["name"], str) or not 1 <= len(template["name"]) <= 255:
        raise ValueError("created template name is invalid")
    if template["category"] not in _TEMPLATE_CATEGORIES:
        raise ValueError("created template category is invalid")
    if not isinstance(template["symbol"], str) or not template["symbol"]:
        raise ValueError("created template symbol is invalid")

    for key in ("version", "default_name_format", "compute_id", "usage", "netmiko_device_type"):
        if key in template and template[key] is not None and not isinstance(template[key], str):
            raise ValueError(f"created template {key} must be a string or null")
    if "tags" in template and template["tags"] is not None:
        if not isinstance(template["tags"], list) or any(not isinstance(tag, str) for tag in template["tags"]):
            raise ValueError("created template tags must be strings")
    if "appliance_metadata" in template and template["appliance_metadata"] is not None:
        TypeAdapter(TemplateApplianceMetadataOutput).validate_python(
            template["appliance_metadata"], strict=True
        )
    for key in ("created_at", "updated_at"):
        value = template.get(key)
        if value is not None:
            if not isinstance(value, str):
                raise ValueError("created template timestamps must be strings")
            try:
                datetime.fromisoformat(value.replace("Z", "+00:00"))
            except ValueError as exc:
                raise ValueError("created template timestamps must be ISO-8601") from exc

    for key in _TEMPLATE_STRING_SETTINGS[template_type]:
        if key in template and template[key] is not None and not isinstance(template[key], str):
            raise ValueError(f"created template setting {key} must be a string")
    for key in _TEMPLATE_BOOL_SETTINGS[template_type]:
        if key in template and type(template[key]) is not bool:
            raise ValueError(f"created template setting {key} must be boolean")
    for key in _TEMPLATE_INT_SETTINGS[template_type]:
        if key in template and type(template[key]) is not int:
            raise ValueError(f"created template setting {key} must be an integer")
    if "custom_adapters" in template and template["custom_adapters"] is not None:
        custom_adapters = template["custom_adapters"]
        if not isinstance(custom_adapters, list) or len(custom_adapters) > 275:
            raise ValueError("created template custom_adapters must be a bounded array")
        TypeAdapter(list[QemuCustomAdapterOutput]).validate_python(custom_adapters, strict=True)


class QemuTemplatePlanOutput(_TemplateOutputModel):
    status: Literal["preview", "name_conflict", "changed_since_preview"]
    operation: Literal["create_qemu_template"]
    template: dict[str, Any] = Field(max_length=_MAX_TEMPLATE_OUTPUT_OBJECT_KEYS)
    images: list[QemuTemplateImageOutput] = Field(max_length=9)
    compute_scope: Literal["not_verified_by_controller_image_inventory"]
    image_transfer_requested: Literal[False]
    name_version_collisions: list[TemplateCollisionOutput] = Field(
        max_length=_MAX_TEMPLATE_OUTPUT_ARRAY_ITEMS
    )
    plan_sha256: Annotated[StrictStr, Field(pattern=_SHA256_PATTERN.pattern)]
    confirmation_required: Literal[True]
    message: StrictStr | None = None
    next_action: StrictStr | None = None

    @model_validator(mode="after")
    def validate_qemu_plan_fieldset(self) -> "QemuTemplatePlanOutput":
        fields = set(self.model_fields_set)
        required = {
            "status",
            "operation",
            "template",
            "images",
            "compute_scope",
            "image_transfer_requested",
            "name_version_collisions",
            "plan_sha256",
            "confirmation_required",
        }
        expected = {
            "preview": required | {"next_action"},
            "name_conflict": required | {"message"},
            "changed_since_preview": required | {"next_action"},
        }[self.status]
        if fields != expected:
            raise ValueError("QEMU template plan field-set does not match its status")
        if self.status == "name_conflict":
            if not self.name_version_collisions or self.message != (
                "A template with this exact name and version already exists."
            ):
                raise ValueError("QEMU template name conflict requires a matching collision")
        elif self.status == "preview" and self.name_version_collisions:
            raise ValueError("QEMU template preview cannot report name collisions")
        return self


class QemuTemplateCreatedOutput(_TemplateOutputModel):
    status: Literal["created"]
    template: dict[str, Any] = Field(max_length=_MAX_TEMPLATE_OUTPUT_OBJECT_KEYS)
    images: list[QemuTemplateImageOutput] = Field(max_length=9)
    compute_scope: Literal["not_verified_by_controller_image_inventory"]
    image_transfer_requested: Literal[False]


class SingleImageTemplatePlanOutput(_TemplateOutputModel):
    status: Literal["preview", "name_conflict", "changed_since_preview"]
    operation: Literal["create_dynamips_template", "create_iou_template"]
    template: dict[str, Any] = Field(max_length=_MAX_TEMPLATE_OUTPUT_OBJECT_KEYS)
    image: SingleImageReferenceOutput
    compute_scope: Literal[
        "controller_inventory_only; per-compute image presence is not verified"
    ]
    image_transfer_requested: Literal[False]
    prerequisite_warning: Annotated[StrictStr, Field(max_length=2048)]
    name_version_collisions: list[TemplateCollisionOutput] = Field(
        max_length=_MAX_TEMPLATE_OUTPUT_ARRAY_ITEMS
    )
    plan_sha256: Annotated[StrictStr, Field(pattern=_SHA256_PATTERN.pattern)]
    confirmation_required: Literal[True]
    concurrency_note: Literal[_IMAGE_CONCURRENCY_NOTE]
    controller_release: dict[str, Any] | None = None
    controller_defaults: dict[str, Any] | None = None
    message: StrictStr | None = None
    next_action: StrictStr | None = None

    @model_validator(mode="after")
    def validate_single_image_plan_fieldset(self) -> "SingleImageTemplatePlanOutput":
        fields = set(self.model_fields_set)
        required = {
            "status",
            "operation",
            "template",
            "image",
            "compute_scope",
            "image_transfer_requested",
            "prerequisite_warning",
            "name_version_collisions",
            "plan_sha256",
            "confirmation_required",
            "concurrency_note",
        }
        if self.operation == "create_iou_template":
            required |= {"controller_release", "controller_defaults"}
        elif self.controller_release is not None or self.controller_defaults is not None:
            raise ValueError("Dynamips template plan cannot include IOU release defaults")
        expected = {
            "preview": required | {"next_action"},
            "name_conflict": required | {"message"},
            "changed_since_preview": required | {"next_action"},
        }[self.status]
        if fields != expected:
            raise ValueError("single-image template plan field-set does not match its status")
        if self.status == "name_conflict":
            if not self.name_version_collisions or self.message != (
                "A template with this exact name and version already exists."
            ):
                raise ValueError("single-image template conflict requires a matching collision")
        elif self.status == "preview" and self.name_version_collisions:
            raise ValueError("single-image preview cannot report name collisions")
        return self


class SingleImageTemplateCreatedOutput(_TemplateOutputModel):
    status: Literal["created"]
    template: dict[str, Any] = Field(max_length=_MAX_TEMPLATE_OUTPUT_OBJECT_KEYS)
    image: SingleImageReferenceOutput
    compute_scope: Literal[
        "controller_inventory_only; per-compute image presence is not verified"
    ]
    prerequisite_warning: Annotated[StrictStr, Field(max_length=2048)]
    image_transfer_requested: Literal[False]
    controller_release: dict[str, Any] | None = None
    controller_defaults: dict[str, Any] | None = None


QemuTemplateCreateOutput = Union[
    QemuTemplatePlanOutput,
    QemuTemplateCreatedOutput,
    TemplateCreationOutcomeUnknownOutput,
    TemplateErrorResponseOutput,
    TemplateInvalidResponseOutput,
]
SingleImageTemplateCreateOutput = Union[
    SingleImageTemplatePlanOutput,
    SingleImageTemplateCreatedOutput,
    TemplateCreationOutcomeUnknownOutput,
    TemplateErrorResponseOutput,
    TemplateInvalidRequestOutput,
    TemplateInvalidResponseOutput,
]

_TEMPLATE_ERROR_ADAPTER = TypeAdapter(TemplateErrorResponseOutput)
_QEMU_TEMPLATE_ADAPTERS = {
    "preview": TypeAdapter(QemuTemplatePlanOutput),
    "name_conflict": TypeAdapter(QemuTemplatePlanOutput),
    "changed_since_preview": TypeAdapter(QemuTemplatePlanOutput),
    "created": TypeAdapter(QemuTemplateCreatedOutput),
    "creation_outcome_unknown": TypeAdapter(TemplateCreationOutcomeUnknownOutput),
}
_SINGLE_IMAGE_TEMPLATE_ADAPTERS = {
    "invalid_request": TypeAdapter(TemplateInvalidRequestOutput),
    "preview": TypeAdapter(SingleImageTemplatePlanOutput),
    "name_conflict": TypeAdapter(SingleImageTemplatePlanOutput),
    "changed_since_preview": TypeAdapter(SingleImageTemplatePlanOutput),
    "created": TypeAdapter(SingleImageTemplateCreatedOutput),
    "creation_outcome_unknown": TypeAdapter(TemplateCreationOutcomeUnknownOutput),
}
_INVALID_TEMPLATE_OUTPUT = TemplateInvalidResponseOutput(
    status="invalid_response", failure_category="template_output_invalid"
)


def _reject_duplicate_template_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("template output contains duplicate JSON keys")
        result[key] = value
    return result


def _reject_template_json_constant(value: str) -> None:
    raise ValueError(f"template output contains non-standard JSON constant {value}")


def _validate_template_json_tree(root: dict[str, Any]) -> None:
    stack: list[tuple[Any, int]] = [(root, 1)]
    value_count = 0
    while stack:
        value, depth = stack.pop()
        value_count += 1
        if value_count > _MAX_TEMPLATE_OUTPUT_JSON_VALUES:
            raise ValueError("template output contains too many JSON values")
        if depth > _MAX_TEMPLATE_OUTPUT_DEPTH:
            raise ValueError("template output is nested too deeply")
        if isinstance(value, dict):
            if len(value) > _MAX_TEMPLATE_OUTPUT_OBJECT_KEYS and depth > 1:
                raise ValueError("template output object has too many keys")
            for key, child in value.items():
                if not isinstance(key, str) or len(key) > 1024:
                    raise ValueError("template output contains an invalid key")
                if len(key.encode("utf-8")) > _MAX_TEMPLATE_OUTPUT_TEXT_BYTES:
                    raise ValueError("template output key exceeds its byte limit")
                stack.append((child, depth + 1))
        elif isinstance(value, list):
            if len(value) > _MAX_TEMPLATE_OUTPUT_ARRAY_ITEMS:
                raise ValueError("template output array has too many items")
            stack.extend((child, depth + 1) for child in value)
        elif isinstance(value, str):
            if len(value.encode("utf-8")) > _MAX_TEMPLATE_OUTPUT_TEXT_BYTES:
                raise ValueError("template output string exceeds its byte limit")
        elif isinstance(value, float) and not math.isfinite(value):
            raise ValueError("template output contains a non-finite number")
        elif value is not None and type(value) not in {bool, int, float}:
            raise ValueError("template output contains a non-JSON value")


def _parse_template_json(value: str) -> dict[str, Any]:
    if not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_TEMPLATE_OUTPUT_BYTES:
        raise ValueError("template output exceeds its byte limit")
    payload = json.loads(
        value,
        object_pairs_hook=_reject_duplicate_template_keys,
        parse_constant=_reject_template_json_constant,
    )
    if not isinstance(payload, dict):
        raise ValueError("template output must be a JSON object")
    _validate_template_json_tree(payload)
    return payload


def _validate_expected_payload(payload: dict[str, Any], template_type: str) -> None:
    if type(payload) is not dict or len(payload) > _MAX_TEMPLATE_OUTPUT_OBJECT_KEYS:
        raise ValueError("expected template payload must be a bounded object")
    if template_type not in _TEMPLATE_SETTING_FIELDS:
        raise ValueError("expected template type is unsupported")
    _validate_template_json_tree(payload)
    if payload.get("template_type") != template_type:
        raise ValueError("expected template payload has a different template type")
    if not isinstance(payload.get("name"), str) or not payload["name"]:
        raise ValueError("expected template payload must include its name")


def _validate_template_payload_echo(template: dict[str, Any], payload: dict[str, Any], template_type: str) -> None:
    _validate_template_record(template, expected_payload=payload, template_type=template_type)


def _validate_qemu_images(
    images: list[QemuTemplateImageOutput], expected_payload: dict[str, Any]
) -> list[dict[str, Any]]:
    expected_by_path: dict[str, list[str]] = {}
    ordered_slots = [
        "hda_disk_image",
        "hdb_disk_image",
        "hdc_disk_image",
        "hdd_disk_image",
        "cdrom_image",
        "cdrom2_image",
        "kernel_image",
        "initrd",
        "bios_image",
    ]
    for slot in ordered_slots:
        path = expected_payload.get(slot)
        if path is not None:
            if not isinstance(path, str) or not path:
                raise ValueError("QEMU template image slot must contain a non-empty image path")
            expected_by_path.setdefault(path, []).append(slot)
    ordered_paths = sorted(expected_by_path)
    if len(images) != len(ordered_paths):
        raise ValueError("QEMU template image catalog does not match the requested slots")
    output: list[dict[str, Any]] = []
    for image, path in zip(images, ordered_paths):
        if image.path != path or image.slots != expected_by_path[path]:
            raise ValueError("QEMU template image reference does not match the requested slots")
        output.append(image.model_dump(mode="json"))
    return output


def _check_collisions(
    collisions: list[TemplateCollisionOutput], *, payload: dict[str, Any]
) -> None:
    expected_name = payload["name"]
    expected_version = payload.get("version")
    for item in collisions:
        if item.name != expected_name or item.version != expected_version:
            raise ValueError("template collision does not match the requested name and version")


def _canonical_json(value: Any) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def _strict_json_equal(left: Any, right: Any) -> bool:
    return _canonical_json(left) == _canonical_json(right)


def _canonical_sha256(value: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical_json(value).encode("utf-8")).hexdigest()


def _validate_qemu_template_plan_hash(
    output: QemuTemplatePlanOutput | QemuTemplateCreatedOutput,
    expected_payload: dict[str, Any],
    collisions: list[TemplateCollisionOutput],
) -> str:
    images = _validate_qemu_images(output.images, expected_payload)
    return _canonical_sha256(
        {
            "payload": expected_payload,
            "images": images,
            "name_version_collisions": [item.model_dump(mode="json") for item in collisions],
        }
    )


def structure_qemu_template_create_output(
    value: str,
    *,
    expected_payload: dict[str, Any],
    confirm: bool,
    expected_plan_sha256: str | None,
) -> QemuTemplateCreateOutput:
    """Validate QEMU template create output and bind it to its normalized request."""
    try:
        payload = _parse_template_json(value)
        status = payload.get("status")
        if status is None:
            return _TEMPLATE_ERROR_ADAPTER.validate_python(payload, strict=True)
        if status not in _QEMU_TEMPLATE_ADAPTERS:
            raise ValueError("QEMU template output status is unsupported")
        result = _QEMU_TEMPLATE_ADAPTERS[status].validate_python(payload, strict=True)
        if isinstance(result, TemplateInvalidResponseOutput):
            return result
        if type(confirm) is not bool:
            raise ValueError("confirm must be a boolean")
        _validate_expected_payload(expected_payload, "qemu")
        if isinstance(result, TemplateCreationOutcomeUnknownOutput):
            return validate_creation_outcome_unknown(
                result,
                expected_payload=expected_payload,
                operation="create_qemu_template",
                confirm=confirm,
                expected_plan_sha256=expected_plan_sha256,
            )
        if isinstance(result, QemuTemplatePlanOutput):
            if not _strict_json_equal(result.template, expected_payload):
                raise ValueError("QEMU template plan does not match the requested settings")
            _check_collisions(result.name_version_collisions, payload=expected_payload)
            actual_hash = _validate_qemu_template_plan_hash(
                result, expected_payload, result.name_version_collisions
            )
            if result.plan_sha256 != actual_hash:
                raise ValueError("QEMU template plan digest does not match its payload and images")
            if result.status == "preview" and confirm:
                raise ValueError("QEMU preview requires confirm=false")
            if result.status == "name_conflict":
                if not result.name_version_collisions:
                    raise ValueError("QEMU name conflict requires a matching inventory record")
            elif result.status == "changed_since_preview":
                if (
                    not confirm
                    or not isinstance(expected_plan_sha256, str)
                    or _SHA256_PATTERN.fullmatch(expected_plan_sha256) is None
                    or expected_plan_sha256.casefold() == actual_hash.casefold()
                ):
                    raise ValueError("QEMU changed plan does not match confirmation state")
            elif result.status == "preview" and result.name_version_collisions:
                raise ValueError("QEMU preview cannot contain name collisions")
            return result

        actual_hash = _validate_qemu_template_plan_hash(result, expected_payload, [])
        _validate_template_payload_echo(result.template, expected_payload, "qemu")
        if (
            not confirm
            or not isinstance(expected_plan_sha256, str)
            or _SHA256_PATTERN.fullmatch(expected_plan_sha256) is None
            or expected_plan_sha256.casefold() != actual_hash.casefold()
        ):
            raise ValueError("QEMU template creation does not match confirmation state")
        return result
    except (TypeError, ValueError, OverflowError, UnicodeEncodeError, ValidationError, RecursionError):
        return _INVALID_TEMPLATE_OUTPUT


def structure_single_image_template_create_output(
    value: str,
    *,
    template_type: Literal["dynamips", "iou"],
    expected_payload: dict[str, Any],
    image_path: str,
    confirm: bool,
    expected_plan_sha256: str | None,
) -> SingleImageTemplateCreateOutput:
    """Validate Dynamips/IOU create output from their shared single-image planner."""
    try:
        payload = _parse_template_json(value)
        status = payload.get("status")
        if status is None:
            return _TEMPLATE_ERROR_ADAPTER.validate_python(payload, strict=True)
        if status not in _SINGLE_IMAGE_TEMPLATE_ADAPTERS:
            raise ValueError("single-image template output status is unsupported")
        result = _SINGLE_IMAGE_TEMPLATE_ADAPTERS[status].validate_python(payload, strict=True)
        if isinstance(result, (TemplateInvalidRequestOutput, TemplateInvalidResponseOutput)):
            return result
        if type(confirm) is not bool:
            raise ValueError("confirm must be a boolean")
        _validate_expected_payload(expected_payload, template_type)
        if isinstance(result, TemplateCreationOutcomeUnknownOutput):
            return validate_creation_outcome_unknown(
                result,
                expected_payload=expected_payload,
                operation=f"create_{template_type}_template",
                confirm=confirm,
                expected_plan_sha256=expected_plan_sha256,
            )
        if isinstance(result, SingleImageTemplatePlanOutput):
            if result.operation != f"create_{template_type}_template":
                raise ValueError("single-image template operation does not match its type")
            if not _strict_json_equal(result.template, expected_payload):
                raise ValueError("single-image template plan does not match requested settings")
            image = result.image
            image_field = "image" if template_type == "dynamips" else "path"
            if (
                image.path != image_path
                or expected_payload.get(image_field) != image_path
                or image.image_type != template_type_to_image_type(template_type)
            ):
                raise ValueError("single-image template reference does not match the request")
            if result.prerequisite_warning != _SINGLE_IMAGE_WARNINGS[template_type]:
                raise ValueError("single-image template warning does not match its type")
            _check_collisions(result.name_version_collisions, payload=expected_payload)
            identity = {
                "template": expected_payload,
                "image": image.model_dump(mode="json"),
                "name_version_collisions": [
                    item.model_dump(mode="json") for item in result.name_version_collisions
                ],
            }
            identity.update(
                _validate_single_image_release_context(result, expected_payload, template_type)
            )
            actual_hash = _canonical_sha256(identity)
            if result.plan_sha256 != actual_hash:
                raise ValueError("single-image template plan digest does not match its inputs")
            if result.status == "preview" and (confirm or result.name_version_collisions):
                raise ValueError("single-image preview does not match its confirmation state")
            if result.status == "name_conflict" and not result.name_version_collisions:
                raise ValueError("single-image conflict requires a matching inventory record")
            if result.status == "changed_since_preview" and (
                not confirm
                or not isinstance(expected_plan_sha256, str)
                or _SHA256_PATTERN.fullmatch(expected_plan_sha256) is None
                or expected_plan_sha256.casefold() == actual_hash.casefold()
            ):
                raise ValueError("single-image changed plan does not match confirmation state")
            return result

        if result.prerequisite_warning != _SINGLE_IMAGE_WARNINGS[template_type]:
            raise ValueError("single-image creation warning does not match its type")
        image_field = "image" if template_type == "dynamips" else "path"
        if result.image.path != image_path or expected_payload.get(image_field) != image_path:
            raise ValueError("single-image created template does not match its image reference")
        _validate_template_record(
            result.template, expected_payload=expected_payload, template_type=template_type
        )
        identity = {
            "template": expected_payload,
            "image": result.image.model_dump(mode="json"),
            "name_version_collisions": [],
        }
        identity.update(
            _validate_single_image_release_context(result, expected_payload, template_type)
        )
        actual_hash = _canonical_sha256(identity)
        if (
            not confirm
            or not isinstance(expected_plan_sha256, str)
            or _SHA256_PATTERN.fullmatch(expected_plan_sha256) is None
            or expected_plan_sha256.casefold() != actual_hash.casefold()
        ):
            raise ValueError("single-image creation does not match confirmation state")
        return result
    except (TypeError, ValueError, OverflowError, UnicodeEncodeError, ValidationError, RecursionError):
        return _INVALID_TEMPLATE_OUTPUT


def template_type_to_image_type(template_type: Literal["dynamips", "iou"]) -> Literal["ios", "iou"]:
    return "ios" if template_type == "dynamips" else "iou"


def _validate_single_image_release_context(
    result: SingleImageTemplatePlanOutput | SingleImageTemplateCreatedOutput,
    expected_payload: dict[str, Any],
    template_type: Literal["dynamips", "iou"],
) -> dict[str, Any]:
    release_fields = {"controller_release", "controller_defaults"}
    present = result.model_fields_set & release_fields
    if template_type == "dynamips":
        if present:
            raise ValueError("Dynamips template output cannot include IOU release defaults")
        return {}
    if present != release_fields:
        raise ValueError("IOU template output requires controller release and defaults")
    controller_release = result.controller_release
    controller_defaults = result.controller_defaults
    if not isinstance(controller_release, dict) or not isinstance(controller_defaults, dict):
        raise ValueError("IOU controller release context is invalid")
    expected_defaults = build_iou_controller_default_summary(expected_payload, controller_release)
    if not _strict_json_equal(controller_defaults, expected_defaults):
        raise ValueError("IOU controller defaults do not match the observed release")
    return {
        "controller_release": controller_release,
        "controller_defaults": controller_defaults,
    }
