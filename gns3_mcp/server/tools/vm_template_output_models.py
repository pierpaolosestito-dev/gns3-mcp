"""Strict bounded output models for VirtualBox and VMware template creation."""

from __future__ import annotations

from typing import Annotated, Any, Literal, Union

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StrictStr,
    TypeAdapter,
    ValidationError,
    model_validator,
)

from tools.template_output_models import (
    TemplateCollisionOutput,
    TemplateErrorResponseOutput,
    TemplateInvalidResponseOutput,
    _INVALID_TEMPLATE_OUTPUT,
    _SHA256_PATTERN,
    _TEMPLATE_CATEGORIES,
    _TEMPLATE_ERROR_ADAPTER,
    _canonical_sha256,
    _parse_template_json,
    _strict_json_equal,
    _validate_template_record,
    _validate_template_json_tree,
)
from tools.template_creation_output_models import (
    TemplateCreationOutcomeUnknownOutput,
    validate_creation_outcome_unknown,
)


_MAX_VM_TEMPLATE_COLLISIONS = 200_000
_MAX_VIRTUALBOX_ADAPTERS = 36
_MAX_VMWARE_ADAPTERS = 10
_MAX_CUSTOM_ADAPTER_TEXT = 128
_VM_TEMPLATE_CONCURRENCY_NOTE = (
    "The compute inventory is checked again before POST; GNS3 exposes no conditional create precondition."
)
_VM_TEMPLATE_NOT_FOUND_MESSAGE = (
    "The exact VM reference was not found in the selected compute inventory."
)
_VM_TEMPLATE_CONFLICT_MESSAGE = "A template with this exact name and version already exists."
_VM_TEMPLATE_PREVIEW_NEXT_ACTION = (
    "Review compute, VM reference and settings; repeat with confirm=True and this plan_sha256."
)
_VM_TEMPLATE_STALE_NEXT_ACTION = (
    "Review the refreshed state and confirm again using its plan_sha256."
)
_VIRTUALBOX_INVALID_REQUEST_MESSAGE = "VirtualBox adapters do not match the supported schema."
_VMWARE_INVALID_REQUEST_MESSAGE = "VMware adapters do not match the supported schema."
_VIRTUALBOX_CREATED_NOTE = (
    "The VM was present immediately before template creation; later removal or runtime failure remains possible."
)
_VMWARE_CREATED_NOTE = _VIRTUALBOX_CREATED_NOTE
_VM_REFERENCE_FIELDS = {"virtualbox": "vmname", "vmware": "vmx_path"}
_VM_OPERATIONS = {
    "virtualbox": "create_virtualbox_template",
    "vmware": "create_vmware_template",
}
_VM_CUSTOM_ADAPTER_LIMITS = {
    "virtualbox": _MAX_VIRTUALBOX_ADAPTERS,
    "vmware": _MAX_VMWARE_ADAPTERS,
}
_VM_TEMPLATE_DEFAULTS: dict[str, dict[str, Any]] = {
    "virtualbox": {
        "default_name_format": "{name}-{0}",
        "tags": [],
        "symbol": "vbox_guest",
        "ram": 256,
        "linked_clone": False,
        "adapters": 1,
        "use_any_adapter": False,
        "adapter_type": "Intel PRO/1000 MT Desktop (82540EM)",
        "first_port_name": "",
        "port_name_format": "Ethernet{0}",
        "port_segment_size": 0,
        "headless": False,
        "on_close": "power_off",
        "console_type": "none",
        "console_auto_start": False,
        "custom_adapters": [],
    },
    "vmware": {
        "default_name_format": "{name}-{0}",
        "tags": [],
        "symbol": "vmware_guest",
        "linked_clone": False,
        "adapters": 1,
        "adapter_type": "e1000",
        "use_any_adapter": False,
        "first_port_name": "",
        "port_name_format": "Ethernet{0}",
        "port_segment_size": 0,
        "headless": False,
        "on_close": "power_off",
        "console_type": "none",
        "console_auto_start": False,
        "custom_adapters": [],
    },
}
_VM_TEMPLATE_SETTING_FIELDS = {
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
        "adapters",
        "adapter_type",
        "use_any_adapter",
        "first_port_name",
        "port_name_format",
        "port_segment_size",
        "headless",
        "on_close",
        "console_type",
        "console_auto_start",
        "custom_adapters",
    },
}
_VM_TEMPLATE_COMMON_PAYLOAD_FIELDS = {
    "name",
    "version",
    "template_type",
    "compute_id",
    "category",
    "usage",
    "default_name_format",
    "tags",
}


class _VMTemplateOutputModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class VMTemplateInvalidRequestOutput(_VMTemplateOutputModel):
    status: Literal["invalid_request"]
    message: StrictStr


class VMTemplateNotFoundOutput(_VMTemplateOutputModel):
    status: Literal["vm_not_found_on_compute"]
    compute_id: Annotated[StrictStr, Field(min_length=1, max_length=255)]
    vm_type: Literal["virtualbox", "vmware"]
    vm_reference: Annotated[StrictStr, Field(min_length=1, max_length=4096)]
    message: Literal[_VM_TEMPLATE_NOT_FOUND_MESSAGE]


class VMTemplateComputeOutput(_VMTemplateOutputModel):
    compute_id: Annotated[StrictStr, Field(min_length=1, max_length=255)]
    name: Annotated[StrictStr, Field(max_length=255)] | None
    connected: StrictBool | None
    vm_type_capability: Literal["supported", "unsupported", "unknown"]


class VirtualBoxVerifiedVMOutput(_VMTemplateOutputModel):
    vmname: Annotated[StrictStr, Field(min_length=1, max_length=512)]
    ram: Annotated[StrictInt, Field(ge=0)]


class VMwareVerifiedVMOutput(_VMTemplateOutputModel):
    vmname: Annotated[StrictStr, Field(min_length=1, max_length=512)]
    vmx_path: Annotated[StrictStr, Field(min_length=1, max_length=4096)]


class VMTemplatePlanOutput(_VMTemplateOutputModel):
    status: Literal["preview", "name_conflict", "changed_since_preview"]
    operation: Literal["create_virtualbox_template", "create_vmware_template"]
    template: dict[str, Any]
    compute: VMTemplateComputeOutput
    verified_vm: dict[str, Any]
    vm_reference_field: Literal["vmname", "vmx_path"]
    name_version_collisions: list[TemplateCollisionOutput] = Field(
        max_length=_MAX_VM_TEMPLATE_COLLISIONS
    )
    schema_defaults_note: Annotated[StrictStr, Field(max_length=2048)]
    plan_sha256: Annotated[StrictStr, Field(pattern=_SHA256_PATTERN.pattern)]
    confirmation_required: Literal[True]
    concurrency_note: Literal[_VM_TEMPLATE_CONCURRENCY_NOTE]
    message: StrictStr | None = None
    next_action: StrictStr | None = None

    @model_validator(mode="after")
    def validate_status_fieldset(self) -> "VMTemplatePlanOutput":
        fields = set(self.model_fields_set)
        required = {
            "status",
            "operation",
            "template",
            "compute",
            "verified_vm",
            "vm_reference_field",
            "name_version_collisions",
            "schema_defaults_note",
            "plan_sha256",
            "confirmation_required",
            "concurrency_note",
        }
        extra = {
            "preview": {"next_action"},
            "name_conflict": {"message"},
            "changed_since_preview": {"next_action"},
        }[self.status]
        if fields != required | extra:
            raise ValueError("VM template plan field-set does not match its status")
        if self.status == "name_conflict":
            if not self.name_version_collisions or self.message != _VM_TEMPLATE_CONFLICT_MESSAGE:
                raise ValueError("VM template conflict requires a matching collision")
        elif self.status == "preview":
            if self.name_version_collisions or self.next_action != _VM_TEMPLATE_PREVIEW_NEXT_ACTION:
                raise ValueError("VM template preview does not match its state")
        elif self.next_action != _VM_TEMPLATE_STALE_NEXT_ACTION:
            raise ValueError("Changed VM template plan requires the refreshed-state action")
        return self


class VMTemplateCreatedOutput(_VMTemplateOutputModel):
    status: Literal["created"]
    template: dict[str, Any]
    compute: VMTemplateComputeOutput
    verified_vm: dict[str, Any]
    plan_sha256: Annotated[StrictStr, Field(pattern=_SHA256_PATTERN.pattern)]
    vm_existence_note: Literal[_VIRTUALBOX_CREATED_NOTE]


VMTemplateCreateOutput = Union[
    VMTemplateInvalidRequestOutput,
    VMTemplateNotFoundOutput,
    VMTemplatePlanOutput,
    VMTemplateCreatedOutput,
    TemplateCreationOutcomeUnknownOutput,
    TemplateErrorResponseOutput,
    TemplateInvalidResponseOutput,
]

_VM_TEMPLATE_OUTPUT_ADAPTERS = {
    "invalid_request": TypeAdapter(VMTemplateInvalidRequestOutput),
    "vm_not_found_on_compute": TypeAdapter(VMTemplateNotFoundOutput),
    "preview": TypeAdapter(VMTemplatePlanOutput),
    "name_conflict": TypeAdapter(VMTemplatePlanOutput),
    "changed_since_preview": TypeAdapter(VMTemplatePlanOutput),
    "created": TypeAdapter(VMTemplateCreatedOutput),
    "creation_outcome_unknown": TypeAdapter(TemplateCreationOutcomeUnknownOutput),
}
_VM_TEMPLATE_INVALID_REQUEST_MESSAGES = {
    "virtualbox": _VIRTUALBOX_INVALID_REQUEST_MESSAGE,
    "vmware": _VMWARE_INVALID_REQUEST_MESSAGE,
}
_VM_TEMPLATE_SCHEMA_NOTES = {
    "virtualbox": (
        "Omitted fields use GNS3 3.1 schema defaults. In particular, the schema's RAM default is 256 MB; "
        "the compute inventory RAM value is displayed as raw data and is not copied automatically."
    ),
    "vmware": (
        "Omitted fields use GNS3 3.1 schema defaults. vmx_path is copied exactly from the selected compute "
        "inventory; it is not resolved or opened on the MCP host."
    ),
}


def _validate_payload(payload: object, vm_type: str) -> dict[str, Any]:
    if vm_type not in _VM_TEMPLATE_SETTING_FIELDS or type(payload) is not dict:
        raise ValueError("expected VM template payload has an invalid shape")
    if len(payload) > 512:
        raise ValueError("expected VM template payload has too many fields")
    _validate_template_json_tree(payload)
    allowed = _VM_TEMPLATE_COMMON_PAYLOAD_FIELDS | _VM_TEMPLATE_SETTING_FIELDS[vm_type]
    if set(payload) - allowed:
        raise ValueError("expected VM template payload contains unsupported fields")
    reference_field = _VM_REFERENCE_FIELDS[vm_type]
    required = {"name", "version", "template_type", "compute_id", reference_field, "category", "usage"}
    if not required.issubset(payload) or payload.get("template_type") != vm_type:
        raise ValueError("expected VM template payload is incomplete")
    for field, maximum in (("name", 255), ("compute_id", 255), (reference_field, 4096)):
        value = payload.get(field)
        if not isinstance(value, str) or not 1 <= len(value) <= maximum or value != value.strip():
            raise ValueError(f"expected VM template {field} is invalid")
        if any(ord(char) < 32 for char in value):
            raise ValueError(f"expected VM template {field} contains a control character")
    if vm_type == "virtualbox" and len(payload[reference_field]) > 255:
        raise ValueError("expected VirtualBox VM name exceeds its runner limit")
    version = payload.get("version")
    if version is not None and (
        not isinstance(version, str) or not version or len(version) > 255 or version != version.strip()
    ):
        raise ValueError("expected VM template version is invalid")
    if payload.get("category") not in _TEMPLATE_CATEGORIES:
        raise ValueError("expected VM template category is invalid")
    usage = payload.get("usage")
    if not isinstance(usage, str) or len(usage) > 5000 or "\x00" in usage:
        raise ValueError("expected VM template usage is invalid")
    tags = payload.get("tags")
    if tags is not None and (
        not isinstance(tags, list)
        or len(tags) > 50
        or any(not isinstance(tag, str) or not tag.strip() or len(tag) > 200 for tag in tags)
    ):
        raise ValueError("expected VM template tags are invalid")
    for field in ("default_name_format", "first_port_name", "port_name_format"):
        value = payload.get(field)
        if value is not None and (
            not isinstance(value, str)
            or len(value) > 255
            or any(ord(char) < 32 for char in value)
        ):
            raise ValueError(f"expected VM template {field} is invalid")
    for field in ("linked_clone", "use_any_adapter", "headless", "console_auto_start"):
        value = payload.get(field)
        if value is not None and type(value) is not bool:
            raise ValueError(f"expected VM template {field} must be boolean")
    for field in ("adapters", "port_segment_size"):
        value = payload.get(field)
        if value is not None and type(value) is not int:
            raise ValueError(f"expected VM template {field} must be an integer")
    adapter_count = payload.get("adapters")
    maximum_adapters = _VM_CUSTOM_ADAPTER_LIMITS[vm_type]
    if adapter_count is not None and not 0 <= adapter_count <= maximum_adapters:
        raise ValueError("expected VM template adapter count is invalid")
    segment_size = payload.get("port_segment_size")
    if segment_size is not None and not 0 <= segment_size <= 65535:
        raise ValueError("expected VM template port segment size is invalid")
    if vm_type == "virtualbox":
        ram = payload.get("ram")
        if ram is not None and (type(ram) is not int or not 1 <= ram <= 1_048_576):
            raise ValueError("expected VirtualBox RAM is invalid")
        adapter_type = payload.get("adapter_type")
        if adapter_type is not None and adapter_type not in {
            "PCnet-PCI II (Am79C970A)",
            "PCNet-FAST III (Am79C973)",
            "Intel PRO/1000 MT Desktop (82540EM)",
            "Intel PRO/1000 T Server (82543GC)",
            "Intel PRO/1000 MT Server (82545EM)",
            "Paravirtualized Network (virtio-net)",
        }:
            raise ValueError("expected VirtualBox adapter type is invalid")
        if payload.get("console_type") is not None and payload["console_type"] not in {
            "telnet", "ssh", "none"
        }:
            raise ValueError("expected VirtualBox console type is invalid")
    else:
        adapter_type = payload.get("adapter_type")
        if adapter_type is not None and adapter_type not in {
            "default", "e1000", "e1000e", "flexible", "vlance", "vmxnet", "vmxnet2", "vmxnet3"
        }:
            raise ValueError("expected VMware adapter type is invalid")
        if payload.get("console_type") is not None and payload["console_type"] not in {
            "telnet", "ssh", "none"
        }:
            raise ValueError("expected VMware console type is invalid")
    if payload.get("on_close") is not None and payload["on_close"] not in {
        "power_off", "shutdown_signal", "save_vm_state"
    }:
        raise ValueError("expected VM template close action is invalid")
    custom_adapters = payload.get("custom_adapters")
    if custom_adapters is not None:
        _validate_custom_adapters(custom_adapters, vm_type)
    return payload


def _validate_custom_adapters(value: object, vm_type: str) -> None:
    maximum = _VM_CUSTOM_ADAPTER_LIMITS[vm_type]
    if not isinstance(value, list) or len(value) > maximum:
        raise ValueError("VM custom adapters exceed their family limit")
    numbers: list[int] = []
    for item in value:
        if type(item) is not dict or set(item) - {
            "adapter_number", "port_name", "adapter_type", "mac_address"
        }:
            raise ValueError("VM custom adapter has an invalid field set")
        number = item.get("adapter_number")
        if type(number) is not int or not 0 <= number < maximum:
            raise ValueError("VM custom adapter number is invalid")
        numbers.append(number)
        for field in ("port_name", "adapter_type"):
            text = item.get(field)
            if text is not None and (
                not isinstance(text, str)
                or len(text) > _MAX_CUSTOM_ADAPTER_TEXT
                or any(ord(char) < 32 for char in text)
            ):
                raise ValueError("VM custom adapter text is invalid")
        mac = item.get("mac_address")
        if mac is not None and (
            not isinstance(mac, str)
            or len(mac) != 17
            or any(
                mac[index] not in "0123456789abcdefABCDEF"
                for index in range(17)
                if index % 3 != 2
            )
            or any(mac[index] != ":" for index in (2, 5, 8, 11, 14))
        ):
            raise ValueError("VM custom adapter MAC address is invalid")
    if len(numbers) != len(set(numbers)):
        raise ValueError("VM custom adapter numbers must be unique")


def _validate_compute_and_vm(
    compute: VMTemplateComputeOutput, verified_vm: dict[str, Any], *, vm_type: str, payload: dict[str, Any]
) -> tuple[dict[str, Any], dict[str, Any]]:
    compute_data = compute.model_dump(mode="json", exclude_none=False)
    if compute.compute_id != payload["compute_id"]:
        raise ValueError("VM template compute does not match the requested target")
    if compute.connected is False or compute.vm_type_capability == "unsupported":
        raise ValueError("VM template plan reports an unusable compute")
    if vm_type == "virtualbox":
        vm_model = TypeAdapter(VirtualBoxVerifiedVMOutput).validate_python(verified_vm, strict=True)
    else:
        vm_model = TypeAdapter(VMwareVerifiedVMOutput).validate_python(verified_vm, strict=True)
    vm_data = vm_model.model_dump(mode="json", exclude_none=False)
    reference_field = _VM_REFERENCE_FIELDS[vm_type]
    if vm_data.get(reference_field) != payload[reference_field]:
        raise ValueError("verified VM does not match the exact requested reference")
    return compute_data, vm_data


def _validate_collisions(
    collisions: list[TemplateCollisionOutput], *, payload: dict[str, Any]
) -> list[dict[str, Any]]:
    records = [item.model_dump(mode="json", exclude_none=False) for item in collisions]
    if any(item.name != payload["name"] or item.version != payload["version"] for item in collisions):
        raise ValueError("VM template collision does not match the requested name and version")
    order = [str(item.template_id or "") for item in collisions]
    if order != sorted(order):
        raise ValueError("VM template collisions are not in canonical order")
    return records


def _validate_vm_template_plan_digest(
    *,
    plan_sha256: str,
    payload: dict[str, Any],
    compute: dict[str, Any],
    verified_vm: dict[str, Any],
    collisions: list[dict[str, Any]],
) -> str:
    digest = _canonical_sha256(
        {
            "payload": payload,
            "compute": compute,
            "vm_inventory": [verified_vm],
            "name_version_collisions": collisions,
        }
    )
    if plan_sha256 != digest:
        raise ValueError("VM template plan digest does not match its identity snapshot")
    return digest


def _custom_adapters_match(actual: object, expected: object, vm_type: str) -> bool:
    if not isinstance(actual, list) or not isinstance(expected, list) or len(actual) != len(expected):
        return False
    allowed = {"adapter_number", "port_name", "adapter_type", "mac_address"}
    for actual_item, expected_item in zip(actual, expected):
        if type(actual_item) is not dict or type(expected_item) is not dict:
            return False
        if set(actual_item) - allowed or any(
            key not in actual_item or not _strict_json_equal(actual_item[key], value)
            for key, value in expected_item.items()
        ):
            return False
        if any(
            key not in expected_item and actual_item[key] is not None
            for key in set(actual_item) - set(expected_item)
        ):
            return False
    try:
        _validate_custom_adapters(actual, vm_type)
    except (TypeError, ValueError):
        return False
    return True


def _validate_created_template(
    template: dict[str, Any], *, payload: dict[str, Any], vm_type: str
) -> None:
    if type(template) is not dict:
        raise ValueError("created VM template must be an object")
    expected = dict(payload)
    expected_custom = expected.pop("custom_adapters", None)
    _validate_template_record(template, expected_payload=expected, template_type=vm_type)
    if template.get("appliance_metadata") is not None:
        raise ValueError("created VM template contains unrequested appliance metadata")
    for field, maximum in (
        ("version", 255),
        ("default_name_format", 255),
        ("compute_id", 255),
        ("usage", 5000),
        ("netmiko_device_type", 128),
    ):
        value = template.get(field)
        if value is not None and len(value) > maximum:
            raise ValueError(f"created VM template {field} exceeds its size limit")
    if template.get("netmiko_device_type") is not None and template["netmiko_device_type"] and any(
        char not in "abcdefghijklmnopqrstuvwxyz0123456789_"
        for char in template["netmiko_device_type"]
    ):
        raise ValueError("created VM template Netmiko device type is invalid")
    tags = template.get("tags")
    if tags is not None and (
        not isinstance(tags, list)
        or len(tags) > 50
        or any(not isinstance(tag, str) or len(tag) > 200 for tag in tags)
    ):
        raise ValueError("created VM template tags are invalid")
    if template.get("symbol") != _VM_TEMPLATE_DEFAULTS[vm_type]["symbol"]:
        raise ValueError("created VM template symbol does not match the controller family default")
    for key, default in _VM_TEMPLATE_DEFAULTS[vm_type].items():
        if key == "symbol":
            continue
        if key in expected or key not in template:
            continue
        actual = template[key]
        if key == "custom_adapters":
            if not _custom_adapters_match(actual, default, vm_type):
                raise ValueError("created VM template custom-adapter default is invalid")
        elif not _strict_json_equal(actual, default):
            raise ValueError(f"created VM template default {key} does not match GNS3 3.1")
    if expected_custom is not None:
        actual_custom = template.get("custom_adapters")
        if not _custom_adapters_match(actual_custom, expected_custom, vm_type):
            raise ValueError("created VM custom adapters do not match the request")
    elif "custom_adapters" in template and not _custom_adapters_match(
        template["custom_adapters"], [], vm_type
    ):
        raise ValueError("created VM template default custom adapters are invalid")


def _validate_not_found(
    result: VMTemplateNotFoundOutput, *, vm_type: str, payload: dict[str, Any]
) -> VMTemplateNotFoundOutput:
    if (
        result.vm_type != vm_type
        or result.compute_id != payload.get("compute_id")
        or result.vm_reference != payload.get(_VM_REFERENCE_FIELDS[vm_type])
    ):
        raise ValueError("VM-not-found result does not match the requested compute and reference")
    return result


def structure_vm_template_create_output(
    value: str,
    *,
    vm_type: str,
    expected_payload: dict[str, Any],
    confirm: bool,
    expected_plan_sha256: str | None,
) -> VMTemplateCreateOutput:
    """Validate VirtualBox/VMware template output against the normalized request and confirmation."""
    try:
        if vm_type not in _VM_TEMPLATE_SETTING_FIELDS:
            raise ValueError("VM template type is unsupported")
        parsed = _parse_template_json(value)
        status = parsed.get("status")
        if status == "invalid_request":
            result = _VM_TEMPLATE_OUTPUT_ADAPTERS[status].validate_python(parsed, strict=True)
            if result.message != _VM_TEMPLATE_INVALID_REQUEST_MESSAGES[vm_type]:
                raise ValueError("VM invalid-request output does not match its wrapper family")
            return result
        if status is None:
            return _TEMPLATE_ERROR_ADAPTER.validate_python(parsed, strict=True)
        if status not in _VM_TEMPLATE_OUTPUT_ADAPTERS:
            raise ValueError("VM template output status is unsupported")
        if type(confirm) is not bool:
            raise ValueError("confirm must be a boolean")
        if expected_plan_sha256 is not None and (
            not isinstance(expected_plan_sha256, str)
            or _SHA256_PATTERN.fullmatch(expected_plan_sha256) is None
        ):
            raise ValueError("expected VM template digest must be SHA-256")
        payload = _validate_payload(expected_payload, vm_type)
        result = _VM_TEMPLATE_OUTPUT_ADAPTERS[status].validate_python(parsed, strict=True)
        if isinstance(result, VMTemplateNotFoundOutput):
            return _validate_not_found(result, vm_type=vm_type, payload=payload)
        operation = _VM_OPERATIONS[vm_type]
        if isinstance(result, TemplateCreationOutcomeUnknownOutput):
            return validate_creation_outcome_unknown(
                result,
                expected_payload=payload,
                operation=operation,
                confirm=confirm,
                expected_plan_sha256=expected_plan_sha256,
            )
        if isinstance(result, VMTemplatePlanOutput):
            if result.operation != operation or not _strict_json_equal(result.template, payload):
                raise ValueError("VM template plan does not match the requested operation and settings")
            if result.schema_defaults_note != _VM_TEMPLATE_SCHEMA_NOTES[vm_type]:
                raise ValueError("VM template plan has an unexpected schema-defaults note")
            if result.vm_reference_field != _VM_REFERENCE_FIELDS[vm_type]:
                raise ValueError("VM template plan reports the wrong VM reference field")
            compute, verified_vm = _validate_compute_and_vm(
                result.compute, result.verified_vm, vm_type=vm_type, payload=payload
            )
            collisions = _validate_collisions(result.name_version_collisions, payload=payload)
            digest = _validate_vm_template_plan_digest(
                plan_sha256=result.plan_sha256,
                payload=payload,
                compute=compute,
                verified_vm=verified_vm,
                collisions=collisions,
            )
            if result.status == "preview" and confirm:
                raise ValueError("VM template preview requires confirm=false")
            if result.status == "name_conflict" and not collisions:
                raise ValueError("VM template name conflict requires an observed collision")
            if result.status == "changed_since_preview" and (
                not confirm
                or not isinstance(expected_plan_sha256, str)
                or expected_plan_sha256.casefold() == digest.casefold()
            ):
                raise ValueError("changed VM template plan does not match confirmation state")
            return result
        if isinstance(result, VMTemplateCreatedOutput):
            _validate_created_template(result.template, payload=payload, vm_type=vm_type)
            compute, verified_vm = _validate_compute_and_vm(
                result.compute, result.verified_vm, vm_type=vm_type, payload=payload
            )
            if result.vm_existence_note != _VM_TEMPLATE_CREATED_NOTE:
                raise ValueError("created VM template has an unexpected inventory-scope note")
            digest = _validate_vm_template_plan_digest(
                plan_sha256=result.plan_sha256,
                payload=payload,
                compute=compute,
                verified_vm=verified_vm,
                collisions=[],
            )
            if (
                not confirm
                or not isinstance(expected_plan_sha256, str)
                or expected_plan_sha256.casefold() != digest.casefold()
            ):
                raise ValueError("created VM template does not match confirmation state")
            return result
        return result
    except (
        AttributeError,
        KeyError,
        TypeError,
        ValueError,
        OverflowError,
        UnicodeEncodeError,
        ValidationError,
        RecursionError,
    ):
        return _INVALID_TEMPLATE_OUTPUT
