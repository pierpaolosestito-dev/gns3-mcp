"""Strict bounded outputs for Docker template creation."""

from __future__ import annotations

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
    StrictBool,
    StrictFloat,
    StrictInt,
    StrictStr,
    TypeAdapter,
    ValidationError,
    field_validator,
    model_serializer,
    model_validator,
)

from tools.template_output_models import (
    TemplateApplianceMetadataOutput,
    TemplateErrorResponseOutput,
    TemplateInvalidResponseOutput,
    _INVALID_TEMPLATE_OUTPUT,
    _SHA256_PATTERN,
    _TEMPLATE_COMMON_FIELDS,
    _TEMPLATE_CATEGORIES,
    _TEMPLATE_ERROR_ADAPTER,
    _canonical_sha256,
    _parse_template_json,
    _strict_json_equal,
    _validate_template_json_tree,
)
from tools.template_creation_output_models import (
    TemplateCreationOutcomeUnknownOutput,
    validate_creation_outcome_unknown,
)


_MAX_DOCKER_TEMPLATE_COLLISIONS = 200_000
_MAX_DOCKER_TEMPLATE_ADAPTERS = 100
_MAX_DOCKER_TEMPLATE_VOLUMES = 100
_MAX_DOCKER_TEMPLATE_TEXT_BYTES = 16 * 1024
_MAX_DOCKER_TEMPLATE_EXTRA_CONFIGS = 100
_MAX_DOCKER_TEMPLATE_CONFIG_BYTES = 1_048_576
_MAX_DOCKER_TEMPLATE_SETTING = 1_048_576
_DOCKER_MAC_PATTERN = re.compile(r"^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$|^$")
_DOCKER_RESOLUTION_PATTERN = re.compile(r"^[0-9]{1,5}x[0-9]{1,5}$")
_DOCKER_PLAN_SHA256_PATTERN = re.compile(r"^[a-fA-F0-9]{64}$")
_DOCKER_IMAGE_NOT_INSTALLED_MESSAGE = (
    "The exact image reference was not found in the selected compute inventory."
)
_DOCKER_IMAGE_VERIFICATION = "exact reference observed in the selected compute inventory"
_DOCKER_ENVIRONMENT_NOTE = (
    "Environment values, Docker start_command and injected config contents are included in the plan "
    "hash and stored on the template, but redacted from tool output."
)
_DOCKER_CONFIGURATION_NOTE = (
    "Environment values, Docker start_command and injected config contents were redacted from this response."
)
_DOCKER_COMPUTE_UNKNOWN_NOTE = (
    "A missing Docker capability report is unknown; exact image inventory on the selected compute was still queried."
)
_DOCKER_PREVIEW_NEXT_ACTION = (
    "Review the compute, image and settings, then repeat with confirm=True and this plan_sha256."
)
_DOCKER_STALE_NEXT_ACTION = (
    "Review this refreshed preview and confirm again using its current plan_sha256."
)
_DOCKER_NAME_CONFLICT_MESSAGE = "A template with this exact name and version already exists."
_DOCKER_NESTED_INVALID_REQUEST_MESSAGE = (
    "Docker nested settings do not match the supported schema."
)
_DOCKER_SETTING_FIELDS = {
    "image",
    "adapters",
    "mac_address",
    "console_type",
    "aux_type",
    "console_auto_start",
    "console_http_port",
    "console_http_path",
    "console_resolution",
    "extra_hosts",
    "extra_volumes",
    "memory",
    "cpus",
    "custom_adapters",
}
_DOCKER_SAFE_SUMMARY_FIELDS = {
    "environment_summary",
    "extra_configs_summary",
    "start_command_summary",
}
_DOCKER_SECRET_TEMPLATE_FIELDS = {"environment", "extra_configs", "start_command"}
_DOCKER_EXPECTED_PAYLOAD_FIELDS = _DOCKER_SETTING_FIELDS | _DOCKER_SECRET_TEMPLATE_FIELDS | {
    "name",
    "version",
    "template_type",
    "compute_id",
    "category",
    "usage",
    "default_name_format",
    "tags",
}


class _DockerTemplateOutputModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, hide_input_in_errors=True)

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        serialized = handler(self)
        if not isinstance(serialized, dict):
            return serialized
        return {key: value for key, value in serialized.items() if key in self.model_fields_set}


class DockerTemplateInvalidRequestOutput(_DockerTemplateOutputModel):
    status: Literal["invalid_request"]
    message: Literal[_DOCKER_NESTED_INVALID_REQUEST_MESSAGE]


class DockerTemplateImageNotInstalledOutput(_DockerTemplateOutputModel):
    status: Literal["image_not_installed_on_compute"]
    compute_id: Annotated[StrictStr, Field(min_length=1, max_length=255)]
    image: Annotated[StrictStr, Field(min_length=1, max_length=512)]
    message: Literal[_DOCKER_IMAGE_NOT_INSTALLED_MESSAGE]


class DockerTemplateComputeOutput(_DockerTemplateOutputModel):
    compute_id: Annotated[StrictStr, Field(min_length=1, max_length=255)]
    name: Annotated[StrictStr, Field(max_length=255)] | None
    connected: StrictBool | None
    docker_capability: Literal["supported", "unsupported", "unknown"]


class DockerTemplateImageInfoOutput(_DockerTemplateOutputModel):
    image: Annotated[StrictStr, Field(min_length=1, max_length=1024)]
    id: Annotated[StrictStr, Field(max_length=256)] | None
    size: StrictInt | None
    created: StrictInt | Annotated[StrictStr, Field(max_length=128)] | None

    @field_validator("size")
    @classmethod
    def validate_size(cls, value: int | None) -> int | None:
        if value is not None and value < 0:
            raise ValueError("Docker template image size cannot be negative")
        return value


class DockerTemplateCollisionOutput(_DockerTemplateOutputModel):
    template_id: Annotated[StrictStr, Field(max_length=128)] | None
    name: Annotated[StrictStr, Field(max_length=255)] | None
    version: Annotated[StrictStr, Field(max_length=255)] | None
    template_type: Annotated[StrictStr, Field(max_length=128)] | None


class DockerTemplateEnvironmentSummaryOutput(_DockerTemplateOutputModel):
    configured: StrictBool
    entry_count: Annotated[StrictInt, Field(ge=0, le=_MAX_DOCKER_TEMPLATE_TEXT_BYTES)]
    variable_names: list[Annotated[StrictStr, Field(max_length=1024)]] | None = Field(
        default=None, max_length=_MAX_DOCKER_TEMPLATE_TEXT_BYTES
    )

    @model_validator(mode="after")
    def validate_summary_fields(self) -> "DockerTemplateEnvironmentSummaryOutput":
        if self.configured != ("variable_names" in self.model_fields_set):
            raise ValueError("Docker environment summary fields do not match configured state")
        if self.variable_names is not None and self.variable_names != sorted(set(self.variable_names)):
            raise ValueError("Docker environment variable names must be sorted and unique")
        return self


class DockerTemplateStartCommandSummaryOutput(_DockerTemplateOutputModel):
    provided: StrictBool
    length_chars: Annotated[StrictInt, Field(ge=0, le=4096)]

    @model_validator(mode="after")
    def validate_summary_fields(self) -> "DockerTemplateStartCommandSummaryOutput":
        if self.provided != (self.length_chars > 0):
            raise ValueError("Docker start command summary fields are inconsistent")
        return self


class DockerTemplateExtraConfigSummaryOutput(_DockerTemplateOutputModel):
    target: Annotated[StrictStr, Field(min_length=1, max_length=4096)]
    content_bytes: Annotated[StrictInt, Field(ge=0, le=_MAX_DOCKER_TEMPLATE_CONFIG_BYTES)]
    content_sha256: Annotated[StrictStr, Field(pattern=_SHA256_PATTERN.pattern)]


class DockerTemplatePlanOutput(_DockerTemplateOutputModel):
    status: Literal["preview", "name_conflict", "changed_since_preview"]
    operation: Literal["create_docker_template"]
    template: dict[str, Any]
    compute: DockerTemplateComputeOutput
    image: DockerTemplateImageInfoOutput
    image_transfer_requested: Literal[False]
    image_verification: Literal[_DOCKER_IMAGE_VERIFICATION]
    name_version_collisions: list[DockerTemplateCollisionOutput] = Field(
        max_length=_MAX_DOCKER_TEMPLATE_COLLISIONS
    )
    plan_sha256: Annotated[StrictStr, Field(pattern=_SHA256_PATTERN.pattern)]
    confirmation_required: Literal[True]
    environment_note: Literal[_DOCKER_ENVIRONMENT_NOTE]
    compute_note: Literal["", _DOCKER_COMPUTE_UNKNOWN_NOTE]
    message: Literal[_DOCKER_NAME_CONFLICT_MESSAGE] | None = None
    next_action: Annotated[StrictStr, Field(max_length=2048)] | None = None

    @model_validator(mode="after")
    def validate_plan_fieldset(self) -> "DockerTemplatePlanOutput":
        fields = set(self.model_fields_set)
        common = {
            "status",
            "operation",
            "template",
            "compute",
            "image",
            "image_transfer_requested",
            "image_verification",
            "name_version_collisions",
            "plan_sha256",
            "confirmation_required",
            "environment_note",
            "compute_note",
        }
        status_fields = {
            "preview": {"next_action"},
            "name_conflict": {"message"},
            "changed_since_preview": {"next_action"},
        }[self.status]
        if fields != common | status_fields:
            raise ValueError("Docker template plan field-set does not match its status")
        if self.status == "name_conflict":
            if not self.name_version_collisions or self.message != _DOCKER_NAME_CONFLICT_MESSAGE:
                raise ValueError("Docker template conflict requires a matching collision")
        elif self.status == "preview":
            if self.name_version_collisions or self.next_action != _DOCKER_PREVIEW_NEXT_ACTION:
                raise ValueError("Docker template preview does not match its state")
        elif self.next_action != _DOCKER_STALE_NEXT_ACTION:
            raise ValueError("Changed Docker template plan requires the refreshed-state action")
        return self


class DockerTemplateCreatedOutput(_DockerTemplateOutputModel):
    status: Literal["created"]
    template: dict[str, Any]
    compute: DockerTemplateComputeOutput
    image: Annotated[StrictStr, Field(min_length=1, max_length=512)]
    image_transfer_requested: Literal[False]
    plan_sha256: Annotated[StrictStr, Field(pattern=_SHA256_PATTERN.pattern)]
    configuration_note: Literal[_DOCKER_CONFIGURATION_NOTE]


DockerTemplateCreateOutput = Union[
    DockerTemplateInvalidRequestOutput,
    DockerTemplateImageNotInstalledOutput,
    DockerTemplatePlanOutput,
    DockerTemplateCreatedOutput,
    TemplateCreationOutcomeUnknownOutput,
    TemplateErrorResponseOutput,
    TemplateInvalidResponseOutput,
]


_DOCKER_TEMPLATE_OUTPUT_ADAPTERS = {
    "invalid_request": TypeAdapter(DockerTemplateInvalidRequestOutput),
    "image_not_installed_on_compute": TypeAdapter(DockerTemplateImageNotInstalledOutput),
    "preview": TypeAdapter(DockerTemplatePlanOutput),
    "name_conflict": TypeAdapter(DockerTemplatePlanOutput),
    "changed_since_preview": TypeAdapter(DockerTemplatePlanOutput),
    "created": TypeAdapter(DockerTemplateCreatedOutput),
    "creation_outcome_unknown": TypeAdapter(TemplateCreationOutcomeUnknownOutput),
}


def _environment_summary(value: str | None) -> dict[str, Any]:
    if not value:
        return {"configured": False, "entry_count": 0}
    entries = [line for line in value.splitlines() if line.strip()]
    names = sorted(
        {
            line.split("=", 1)[0].strip()
            for line in entries
            if "=" in line and line.split("=", 1)[0].strip()
        }
    )
    return {"configured": True, "entry_count": len(entries), "variable_names": names}


def _extra_configs_summary(value: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    summaries: list[dict[str, Any]] = []
    for item in value or []:
        content = item.get("content", "")
        encoded = content.encode("utf-8", errors="strict")
        summaries.append(
            {
                "target": item["target"],
                "content_bytes": len(encoded),
                "content_sha256": hashlib.sha256(encoded).hexdigest(),
            }
        )
    return summaries


def _start_command_summary(value: str | None) -> dict[str, Any]:
    if value is None:
        return {"provided": False, "length_chars": 0}
    if not isinstance(value, str) or len(value) > 4096 or "\x00" in value:
        raise ValueError("expected Docker template start command is invalid")
    return {"provided": bool(value), "length_chars": len(value)}


def _safe_expected_settings(payload: dict[str, Any]) -> dict[str, Any]:
    safe = dict(payload)
    environment = safe.pop("environment", None)
    extra_configs = safe.pop("extra_configs", None)
    start_command = safe.pop("start_command", None)
    safe["environment_summary"] = _environment_summary(environment)
    safe["extra_configs_summary"] = _extra_configs_summary(extra_configs)
    safe["start_command_summary"] = _start_command_summary(start_command)
    return safe


def _validate_expected_payload(payload: object) -> dict[str, Any]:
    if type(payload) is not dict or set(payload) - _DOCKER_EXPECTED_PAYLOAD_FIELDS:
        raise ValueError("expected Docker template payload has an invalid shape")
    _validate_template_json_tree(payload)
    required = {"name", "version", "template_type", "compute_id", "image", "category", "usage"}
    if not required.issubset(payload) or payload.get("template_type") != "docker":
        raise ValueError("expected Docker template payload is incomplete")
    for field, maximum in (("name", 255), ("compute_id", 255), ("image", 512)):
        value = payload.get(field)
        if not isinstance(value, str) or not 1 <= len(value) <= maximum or value != value.strip():
            raise ValueError(f"expected Docker template {field} is invalid")
        if any(ord(char) < 32 for char in value):
            raise ValueError(f"expected Docker template {field} contains a control character")
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/:@-]{0,511}", payload["image"]) is None or ".." in payload["image"]:
        raise ValueError("expected Docker template image reference is invalid")
    version = payload.get("version")
    if version is not None and (
        not isinstance(version, str) or not version or len(version) > 255 or version != version.strip()
    ):
        raise ValueError("expected Docker template version is invalid")
    if payload.get("category") not in _TEMPLATE_CATEGORIES:
        raise ValueError("expected Docker template category is invalid")
    if (
        not isinstance(payload.get("usage"), str)
        or len(payload["usage"]) > 5000
        or "\x00" in payload["usage"]
    ):
        raise ValueError("expected Docker template usage is invalid")
    default_name_format = payload.get("default_name_format")
    if default_name_format is not None and (
        not isinstance(default_name_format, str)
        or not default_name_format.strip()
        or len(default_name_format) > 255
        or any(ord(char) < 32 for char in default_name_format)
    ):
        raise ValueError("expected Docker template default name format is invalid")
    tags = payload.get("tags")
    if tags is not None and (
        not isinstance(tags, list)
        or len(tags) > 50
        or any(not isinstance(tag, str) or not tag.strip() or len(tag) > 200 for tag in tags)
    ):
        raise ValueError("expected Docker template tags are invalid")
    adapters = payload.get("adapters")
    if adapters is not None and (type(adapters) is not int or not 0 <= adapters <= 100):
        raise ValueError("expected Docker template adapter count is invalid")
    memory = payload.get("memory")
    if memory is not None and (type(memory) is not int or not 0 <= memory <= _MAX_DOCKER_TEMPLATE_SETTING):
        raise ValueError("expected Docker template memory is invalid")
    cpus = payload.get("cpus")
    if cpus is not None and (
        type(cpus) not in {int, float} or not math.isfinite(cpus) or not 0 <= cpus <= 1024
    ):
        raise ValueError("expected Docker template CPU setting is invalid")
    mac_address = payload.get("mac_address")
    if mac_address is not None and (
        not isinstance(mac_address, str) or _DOCKER_MAC_PATTERN.fullmatch(mac_address) is None
    ):
        raise ValueError("expected Docker template MAC address is invalid")
    start_command = payload.get("start_command")
    if start_command is not None and (
        not isinstance(start_command, str) or len(start_command) > 4096 or "\x00" in start_command
    ):
        raise ValueError("expected Docker template start command is invalid")
    console_type = payload.get("console_type")
    if console_type is not None and console_type not in {"telnet", "vnc", "http", "https", "none"}:
        raise ValueError("expected Docker template console type is invalid")
    auto_start = payload.get("console_auto_start")
    if auto_start is not None and type(auto_start) is not bool:
        raise ValueError("expected Docker template auto-start flag is invalid")
    http_port = payload.get("console_http_port")
    if http_port is not None and (type(http_port) is not int or not 1 <= http_port <= 65535):
        raise ValueError("expected Docker template HTTP console port is invalid")
    http_path = payload.get("console_http_path")
    if http_path is not None and (
        not isinstance(http_path, str) or not http_path or len(http_path) > 2048 or "\x00" in http_path
    ):
        raise ValueError("expected Docker template HTTP console path is invalid")
    resolution = payload.get("console_resolution")
    if resolution is not None and (
        not isinstance(resolution, str) or _DOCKER_RESOLUTION_PATTERN.fullmatch(resolution) is None
    ):
        raise ValueError("expected Docker template console resolution is invalid")
    aux_type = payload.get("aux_type")
    if aux_type is not None and aux_type not in {"telnet", "ssh", "none"}:
        raise ValueError("expected Docker template auxiliary console type is invalid")
    extra_hosts = payload.get("extra_hosts")
    if extra_hosts is not None and (
        not isinstance(extra_hosts, str)
        or len(extra_hosts.encode("utf-8")) > _MAX_DOCKER_TEMPLATE_TEXT_BYTES
        or "\x00" in extra_hosts
    ):
        raise ValueError("expected Docker template extra hosts are invalid")
    environment = payload.get("environment")
    if environment is not None and (
        not isinstance(environment, str)
        or len(environment.encode("utf-8")) > _MAX_DOCKER_TEMPLATE_TEXT_BYTES
    ):
        raise ValueError("expected Docker environment is invalid")
    extra_configs = payload.get("extra_configs")
    if extra_configs is not None:
        if not isinstance(extra_configs, list) or len(extra_configs) > _MAX_DOCKER_TEMPLATE_EXTRA_CONFIGS:
            raise ValueError("expected Docker extra configs are invalid")
        total_bytes = 0
        targets: set[str] = set()
        for item in extra_configs:
            if type(item) is not dict or set(item) - {"target", "content"}:
                raise ValueError("expected Docker extra config has an invalid shape")
            target = item.get("target")
            content = item.get("content", "")
            if not isinstance(target, str) or not target or not isinstance(content, str):
                raise ValueError("expected Docker extra config is invalid")
            if (
                not target.startswith("/")
                or target.endswith("/")
                or ".." in target.split("/")
                or len(target) > 4096
                or "\x00" in target
                or "\x00" in content
                or target in targets
            ):
                raise ValueError("expected Docker extra config target or content is invalid")
            targets.add(target)
            total_bytes += len(content.encode("utf-8"))
        if total_bytes > _MAX_DOCKER_TEMPLATE_CONFIG_BYTES:
            raise ValueError("expected Docker extra configs exceed their byte limit")
    volumes = payload.get("extra_volumes")
    if volumes is not None and (
        not isinstance(volumes, list)
        or len(volumes) > _MAX_DOCKER_TEMPLATE_VOLUMES
        or any(
            not isinstance(volume, str)
            or not volume.startswith("/")
            or not volume.strip()
            or ".." in volume
            or len(volume) > 2048
            or "\x00" in volume
            for volume in volumes
        )
    ):
        raise ValueError("expected Docker template volumes are invalid")
    custom_adapters = payload.get("custom_adapters")
    if custom_adapters is not None:
        _validate_created_custom_adapters(custom_adapters)
    return payload


def _validate_compute_and_image(
    compute: DockerTemplateComputeOutput,
    image: DockerTemplateImageInfoOutput,
    *,
    expected_payload: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    compute_data = compute.model_dump(mode="json", exclude_none=False)
    image_data = image.model_dump(mode="json", exclude_none=False)
    if compute.compute_id != expected_payload["compute_id"]:
        raise ValueError("Docker template compute does not match the requested target")
    if compute.connected is False or compute.docker_capability == "unsupported":
        raise ValueError("Docker template plan reports an unusable compute")
    if image.image != expected_payload["image"]:
        raise ValueError("Docker template image does not match the exact requested reference")
    return compute_data, image_data


def _validate_collisions(
    collisions: list[DockerTemplateCollisionOutput], *, payload: dict[str, Any]
) -> list[dict[str, Any]]:
    records = [item.model_dump(mode="json", exclude_none=False) for item in collisions]
    if any(item.name != payload["name"] or item.version != payload["version"] for item in collisions):
        raise ValueError("Docker template collision does not match the requested name and version")
    sort_keys = [str(item.template_id or "") for item in collisions]
    if sort_keys != sorted(sort_keys):
        raise ValueError("Docker template collisions are not in canonical order")
    return records


def _validate_docker_plan_digest(
    plan: DockerTemplatePlanOutput,
    *,
    payload: dict[str, Any],
    compute: dict[str, Any],
    image: dict[str, Any],
    collisions: list[dict[str, Any]],
) -> str:
    digest = _canonical_sha256(
        {
            "payload": payload,
            "compute": compute,
            "image_inventory": [image],
            "name_version_collisions": collisions,
        }
    )
    if plan.plan_sha256 != digest:
        raise ValueError("Docker template plan digest does not match its identity snapshot")
    return digest


def _validate_created_custom_adapters(value: object) -> None:
    if not isinstance(value, list) or len(value) > _MAX_DOCKER_TEMPLATE_ADAPTERS:
        raise ValueError("created Docker custom adapters must be a bounded array")
    numbers: list[int] = []
    for item in value:
        if type(item) is not dict or set(item) - {
            "adapter_number",
            "port_name",
            "adapter_type",
            "mac_address",
        }:
            raise ValueError("created Docker custom adapter has an invalid shape")
        number = item.get("adapter_number")
        if type(number) is not int or not 0 <= number < _MAX_DOCKER_TEMPLATE_ADAPTERS:
            raise ValueError("created Docker custom adapter number is invalid")
        numbers.append(number)
        for field in ("port_name", "adapter_type"):
            text = item.get(field)
            if text is not None and (
                not isinstance(text, str) or len(text) > 128 or any(ord(char) < 32 for char in text)
            ):
                raise ValueError("created Docker custom adapter text is invalid")
        mac = item.get("mac_address")
        if mac is not None and (
            not isinstance(mac, str) or re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", mac) is None
        ):
            raise ValueError("created Docker custom adapter MAC address is invalid")
    if len(numbers) != len(set(numbers)):
        raise ValueError("created Docker custom adapter numbers must be unique")


def _validate_created_docker_template(
    template: dict[str, Any], *, expected_payload: dict[str, Any]
) -> None:
    if type(template) is not dict or len(template) > 512:
        raise ValueError("created Docker template must be a bounded object")
    if _DOCKER_SECRET_TEMPLATE_FIELDS & set(template):
        raise ValueError("created Docker template exposes a secret configuration field")
    allowed = _TEMPLATE_COMMON_FIELDS | _DOCKER_SETTING_FIELDS | _DOCKER_SAFE_SUMMARY_FIELDS
    if set(template) - allowed:
        raise ValueError("created Docker template contains unsupported properties")
    required = {"template_id", "template_type", "name", "category", "symbol", "builtin", "image"}
    if not required.issubset(template):
        raise ValueError("created Docker template is missing required identity or image fields")
    template_id = template.get("template_id")
    try:
        canonical_id = str(UUID(template_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("created Docker template ID must be a UUID") from exc
    if canonical_id != template_id:
        raise ValueError("created Docker template ID must be canonical")
    if template.get("template_type") != "docker" or template.get("builtin") is not False:
        raise ValueError("created Docker template identity does not match the request")
    name = template.get("name")
    category = template.get("category")
    symbol = template.get("symbol")
    if not isinstance(name, str) or not 1 <= len(name) <= 255 or category not in _TEMPLATE_CATEGORIES:
        raise ValueError("created Docker template name or category is invalid")
    if not isinstance(symbol, str) or not symbol or len(symbol) > 4096:
        raise ValueError("created Docker template symbol is invalid")

    for field in ("version", "default_name_format", "compute_id", "usage", "netmiko_device_type"):
        value = template.get(field)
        if field in template and value is not None and not isinstance(value, str):
            raise ValueError(f"created Docker template {field} must be text or null")
        if isinstance(value, str) and len(value) > (5000 if field == "usage" else 255):
            raise ValueError(f"created Docker template {field} exceeds its size limit")
    if "netmiko_device_type" in template and template["netmiko_device_type"] is not None and re.fullmatch(
        r"[a-z0-9_]+", template["netmiko_device_type"]
    ) is None:
        raise ValueError("created Docker Netmiko device type is invalid")
    tags = template.get("tags")
    if tags is not None and (
        not isinstance(tags, list)
        or len(tags) > 50
        or any(not isinstance(tag, str) or len(tag) > 200 for tag in tags)
    ):
        raise ValueError("created Docker template tags are invalid")
    metadata = template.get("appliance_metadata")
    if metadata is not None:
        TypeAdapter(TemplateApplianceMetadataOutput).validate_python(metadata, strict=True)
    for field in ("created_at", "updated_at"):
        value = template.get(field)
        if value is not None:
            if not isinstance(value, str):
                raise ValueError("created Docker template timestamps must be strings")
            try:
                parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            except ValueError as exc:
                raise ValueError("created Docker template timestamps must be ISO-8601") from exc
            if parsed.tzinfo is None:
                raise ValueError("created Docker template timestamps must include a timezone")

    image = template.get("image")
    if not isinstance(image, str) or not 1 <= len(image) <= 1024:
        raise ValueError("created Docker template image is invalid")
    mac_address = template.get("mac_address")
    if mac_address is not None and (
        not isinstance(mac_address, str) or _DOCKER_MAC_PATTERN.fullmatch(mac_address) is None
    ):
        raise ValueError("created Docker template MAC address is invalid")
    for field, maximum in (("extra_hosts", _MAX_DOCKER_TEMPLATE_TEXT_BYTES), ("console_http_path", 2048)):
        value = template.get(field)
        if value is not None and (not isinstance(value, str) or len(value.encode("utf-8")) > maximum):
            raise ValueError(f"created Docker template {field} is invalid")
    if template.get("console_http_path") is not None and not template["console_http_path"]:
        raise ValueError("created Docker template HTTP path cannot be empty")
    if template.get("console_type") is not None and template["console_type"] not in {
        "telnet", "vnc", "http", "https", "none"
    }:
        raise ValueError("created Docker template console type is invalid")
    if template.get("aux_type") is not None and template["aux_type"] not in {"telnet", "ssh", "none"}:
        raise ValueError("created Docker template auxiliary type is invalid")
    resolution = template.get("console_resolution")
    if resolution is not None and (
        not isinstance(resolution, str) or _DOCKER_RESOLUTION_PATTERN.fullmatch(resolution) is None
    ):
        raise ValueError("created Docker template console resolution is invalid")
    for field in ("adapters", "memory", "console_http_port"):
        value = template.get(field)
        if value is not None and type(value) is not int:
            raise ValueError(f"created Docker template {field} must be an integer")
    if template.get("adapters") is not None and not 0 <= template["adapters"] <= 100:
        raise ValueError("created Docker template adapter count is invalid")
    if template.get("memory") is not None and not 0 <= template["memory"] <= _MAX_DOCKER_TEMPLATE_SETTING:
        raise ValueError("created Docker template memory setting is invalid")
    if template.get("console_http_port") is not None and not 1 <= template["console_http_port"] <= 65535:
        raise ValueError("created Docker template HTTP console port is invalid")
    auto_start = template.get("console_auto_start")
    if auto_start is not None and type(auto_start) is not bool:
        raise ValueError("created Docker template auto-start flag must be boolean")
    cpus = template.get("cpus")
    if cpus is not None and (
        type(cpus) not in {int, float} or not math.isfinite(cpus) or not 0 <= cpus <= 1024
    ):
        raise ValueError("created Docker template CPU setting is invalid")
    volumes = template.get("extra_volumes")
    if volumes is not None and (
        not isinstance(volumes, list)
        or len(volumes) > _MAX_DOCKER_TEMPLATE_VOLUMES
        or any(not isinstance(path, str) or len(path) > 2048 for path in volumes)
    ):
        raise ValueError("created Docker template volumes are invalid")
    if "custom_adapters" in template:
        _validate_created_custom_adapters(template["custom_adapters"])

    expected_safe = _safe_expected_settings(expected_payload)
    for key, expected_value in expected_safe.items():
        if key not in template:
            raise ValueError(f"created Docker template is missing requested field {key}")
        actual = template[key]
        if key == "custom_adapters":
            _validate_created_custom_adapters(actual)
            if not _custom_adapters_match(actual, expected_value):
                raise ValueError("created Docker custom adapters do not match the request")
        elif not _strict_json_equal(actual, expected_value):
            raise ValueError(f"created Docker template field {key} does not match the request")

    environment_summary = template.get("environment_summary")
    TypeAdapter(DockerTemplateEnvironmentSummaryOutput).validate_python(
        environment_summary, strict=True
    )
    start_command_summary = template.get("start_command_summary")
    TypeAdapter(DockerTemplateStartCommandSummaryOutput).validate_python(
        start_command_summary, strict=True
    )
    extra_configs_summary = template.get("extra_configs_summary")
    TypeAdapter(
        list[DockerTemplateExtraConfigSummaryOutput]
    ).validate_python(extra_configs_summary, strict=True)
    if not _strict_json_equal(environment_summary, expected_safe["environment_summary"]):
        raise ValueError("created Docker environment summary does not match the request")
    if not _strict_json_equal(extra_configs_summary, expected_safe["extra_configs_summary"]):
        raise ValueError("created Docker config summary does not match the request")
    if not _strict_json_equal(start_command_summary, expected_safe["start_command_summary"]):
        raise ValueError("created Docker start command summary does not match the request")


def _custom_adapters_match(actual: object, expected: object) -> bool:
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
    return True


def structure_docker_template_create_output(
    value: str,
    *,
    expected_payload: dict[str, Any] | None,
    confirm: bool,
    expected_plan_sha256: str | None,
) -> DockerTemplateCreateOutput:
    """Validate Docker template create output without returning secret request values."""
    try:
        parsed = _parse_template_json(value)
        status = parsed.get("status")
        if status == "invalid_request":
            return _DOCKER_TEMPLATE_OUTPUT_ADAPTERS[status].validate_python(parsed, strict=True)
        if status is None:
            return _TEMPLATE_ERROR_ADAPTER.validate_python(parsed, strict=True)
        if status not in _DOCKER_TEMPLATE_OUTPUT_ADAPTERS:
            raise ValueError("Docker template output status is unsupported")
        result = _DOCKER_TEMPLATE_OUTPUT_ADAPTERS[status].validate_python(parsed, strict=True)
        if isinstance(result, TemplateCreationOutcomeUnknownOutput):
            payload = _validate_expected_payload(expected_payload)
            return validate_creation_outcome_unknown(
                result,
                expected_payload=payload,
                operation="create_docker_template",
                confirm=confirm,
                expected_plan_sha256=expected_plan_sha256,
            )
        if isinstance(result, DockerTemplateImageNotInstalledOutput):
            payload = _validate_expected_payload(expected_payload)
            if result.compute_id != payload["compute_id"] or result.image != payload["image"]:
                raise ValueError("missing-image output does not match the requested compute and image")
            return result

        if type(confirm) is not bool:
            raise ValueError("Docker template confirmation must be boolean")
        if expected_plan_sha256 is not None and (
            not isinstance(expected_plan_sha256, str)
            or _DOCKER_PLAN_SHA256_PATTERN.fullmatch(expected_plan_sha256) is None
        ):
            raise ValueError("Docker template confirmation digest must be SHA-256")
        payload = _validate_expected_payload(expected_payload)

        if isinstance(result, DockerTemplatePlanOutput):
            if not _strict_json_equal(result.template, _safe_expected_settings(payload)):
                raise ValueError("Docker template plan does not match the requested settings")
            compute, image = _validate_compute_and_image(
                result.compute, result.image, expected_payload=payload
            )
            collisions = _validate_collisions(result.name_version_collisions, payload=payload)
            expected_compute_note = (
                _DOCKER_COMPUTE_UNKNOWN_NOTE
                if result.compute.docker_capability == "unknown"
                else ""
            )
            if result.compute_note != expected_compute_note:
                raise ValueError("Docker template capability note does not match compute evidence")
            actual_hash = _validate_docker_plan_digest(
                result,
                payload=payload,
                compute=compute,
                image=image,
                collisions=collisions,
            )
            if result.status == "preview" and confirm:
                raise ValueError("Docker template preview requires confirm=false")
            if result.status == "changed_since_preview" and (
                not confirm
                or not isinstance(expected_plan_sha256, str)
                or expected_plan_sha256.casefold() == actual_hash.casefold()
            ):
                raise ValueError("changed Docker template plan does not match confirmation state")
            return result

        if isinstance(result, DockerTemplateCreatedOutput):
            if not confirm or not isinstance(expected_plan_sha256, str):
                raise ValueError("created Docker template is not bound to a confirmed plan")
            if result.plan_sha256.casefold() != expected_plan_sha256.casefold():
                raise ValueError("created Docker template digest does not match the confirmed plan")
            _validate_created_docker_template(result.template, expected_payload=payload)
            if result.compute.compute_id != payload["compute_id"]:
                raise ValueError("created Docker template compute does not match the request")
            if result.compute.connected is False or result.compute.docker_capability == "unsupported":
                raise ValueError("created Docker template reports an unusable compute")
            if result.image != payload["image"]:
                raise ValueError("created Docker template image does not match the request")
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
