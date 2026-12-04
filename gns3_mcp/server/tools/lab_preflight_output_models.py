"""Strict structured results for bounded node prerequisite preflight."""

from __future__ import annotations

import json
import math
from typing import Annotated, Literal, Union

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    StrictInt,
    StrictStr,
    TypeAdapter,
    ValidationError,
    model_validator,
)

from models import ErrorResponse


_MAX_OUTPUT_BYTES = 4 * 1024 * 1024
_MAX_SOURCE_RECORDS = 640_000
_MAX_TREE_DEPTH = 32
_MAX_TREE_VALUES = 1_000_000
_CHECK_EXTRA_FIELDS = {
    "cloud_interface_mapping": {frozenset(), frozenset({"reason"}), frozenset({"verified_interfaces", "warnings"})},
    "cloud_interfaces": {frozenset({"compute_id"})},
    "cloud_udp_peer_reachability": {frozenset()},
    "compute_asset_inventory": {frozenset({"asset_type", "compute_id"})},
    "compute_asset_present": {
        frozenset({"asset_type", "reference", "compute_id"}),
        frozenset({"asset_type", "reference", "compute_id", "match_count"}),
    },
    "compute_asset_reference": {frozenset({"asset_type", "compute_id"})},
    "compute_connected": {frozenset()},
    "compute_exists": {frozenset({"compute_id"}), frozenset({"compute_name"})},
    "controller_image_available": {
        frozenset({"slot", "path"}),
        frozenset({"slot", "path", "image_type"}),
        frozenset({"slot", "path", "image_type", "availability"}),
        frozenset({"slot", "path", "image_type", "checksum"}),
        frozenset({"slot", "path", "image_type", "match_count"}),
        frozenset({"slot", "path", "compute_id", "emulator"}),
        frozenset({"slot", "path", "image_type", "compute_id", "emulator"}),
        frozenset(
            {"slot", "path", "image_type", "match_count", "compute_id", "emulator"}
        ),
    },
    "controller_image_reference": {frozenset({"template_type"})},
    "cpu_resource_context": {frozenset({"template_cpu_settings", "compute_total_cpus"})},
    "external_asset_requirement": {frozenset({"template_type"})},
    "iou_runtime_license": {frozenset()},
    "memory_headroom": {
        frozenset(
            {
                "template_ram",
                "template_ram_unit",
                "compute_memory_raw",
                "compute_memory_usage_percent",
            }
        )
    },
    "node_type_capability": {frozenset(), frozenset({"template_type"})},
    "non_docker_image_on_compute": {frozenset({"slot", "compute_id"})},
    "template_default_compute": {frozenset({"template_compute_id", "selected_compute_id"})},
    "template_exists": {frozenset(), frozenset({"template_name", "template_type"})},
}
_INTERPRETATION_LIMITS = (
    "The tool checks current prerequisites and does not create/open projects, nodes, links, or templates.",
    "prerequisites_observed is not a guarantee that a node will start, stay running, or be guest-configured.",
    (
        "On v3, non-Docker image catalogs are controller-scoped and do not prove file presence on a compute; "
        "on v2, per-compute filename inventory does not prove readability or checksum."
    ),
    "Compute usage percentages and raw memory/disk capabilities do not identify reserved or free capacity.",
    "A separate link preflight checks current-project nodes and ports; this tool does not validate topology links.",
)


def _validate_tree(value: object) -> None:
    stack: list[tuple[object, int]] = [(value, 0)]
    count = 0
    while stack:
        current, depth = stack.pop()
        count += 1
        if depth > _MAX_TREE_DEPTH or count > _MAX_TREE_VALUES:
            raise ValueError("lab preflight JSON tree exceeds its structural limits")
        if current is None or type(current) in {bool, int}:
            continue
        if type(current) is float:
            if not math.isfinite(current):
                raise ValueError("lab preflight JSON numbers must be finite")
            continue
        if type(current) is str:
            continue
        if type(current) is list:
            stack.extend((item, depth + 1) for item in current)
            continue
        if type(current) is dict:
            for key, item in current.items():
                if type(key) is not str or len(key) > _MAX_OUTPUT_BYTES:
                    raise ValueError("lab preflight JSON key exceeds its structural limit")
                stack.append((item, depth + 1))
            continue
        raise ValueError("lab preflight output must contain JSON values only")


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"unsupported JSON constant: {value}")


class _LabPreflightOutputModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )


class LabPreflightCheckOutput(_LabPreflightOutputModel):
    __pydantic_extra__: dict[Annotated[StrictStr, Field(max_length=128)], JsonValue] = Field(
        init=False
    )

    model_config = ConfigDict(
        extra="allow", strict=True, frozen=True, hide_input_in_errors=True
    )

    check: Annotated[StrictStr, Field(min_length=1, max_length=64)]
    status: Literal["pass", "blocked", "unknown", "not_applicable"]
    evidence: Literal["observed", "estimated", "unknown"]
    message: Annotated[StrictStr, Field(min_length=1, max_length=2_048)]

    @model_validator(mode="after")
    def validate_check_details(self) -> "LabPreflightCheckOutput":
        allowed = _CHECK_EXTRA_FIELDS.get(self.check)
        extra_keys = frozenset(self.__pydantic_extra__ or {})
        if allowed is None or extra_keys not in allowed:
            raise ValueError("candidate check name or detail fields are not recognized")
        return self


class LabPreflightTemplateOutput(_LabPreflightOutputModel):
    template_id: Annotated[StrictStr, Field(min_length=1, max_length=255)]
    name: Annotated[StrictStr, Field(max_length=512)] | None = None
    template_type: Annotated[StrictStr, Field(max_length=128)] | None = None
    category: Annotated[StrictStr, Field(max_length=128)] | None = None
    compute_id: Annotated[StrictStr, Field(max_length=255)] | None = None
    builtin: JsonValue | None = None
    version: JsonValue | None = None
    safe_properties: dict[
        Annotated[StrictStr, Field(max_length=256)], JsonValue
    ] = Field(max_length=32)
    asset_references: dict[
        Annotated[StrictStr, Field(max_length=256)], JsonValue
    ] = Field(max_length=14)
    ports_mapping: list[
        dict[Annotated[StrictStr, Field(max_length=128)], JsonValue]
    ] | None = Field(default=None, max_length=64)

    @model_validator(mode="after")
    def validate_projection_keys(self) -> "LabPreflightTemplateOutput":
        safe_keys = {
            "ram", "cpus", "maxcpus", "adapters", "ethernet_adapters", "serial_adapters",
            "hda_disk_image", "hdb_disk_image", "hdc_disk_image", "hdd_disk_image",
            "cdrom_image", "cdrom2_image", "cdrom_image2", "kernel_image", "initrd",
            "bios_image", "path", "image", "vmname", "vmx_path", "base_script_file",
            "platform", "console_type", "linked_clone",
        }
        image_keys = {
            "hda_disk_image", "hdb_disk_image", "hdc_disk_image", "hdd_disk_image",
            "cdrom_image", "cdrom2_image", "cdrom_image2", "kernel_image", "initrd",
            "bios_image", "path", "image", "vmname", "vmx_path",
        }
        mapping_keys = {"port_number", "name", "type", "vlan", "ethertype", "interface", "bridge"}
        if (
            set(self.safe_properties) - safe_keys
            or set(self.asset_references) - image_keys
            or any(set(item) - mapping_keys for item in self.ports_mapping or [])
        ):
            raise ValueError("template projection contains an unrecognized key")
        return self


class LabPreflightCandidateOutput(_LabPreflightOutputModel):
    index: StrictInt = Field(ge=0, lt=32)
    node_name: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    template_id: Annotated[StrictStr, Field(min_length=1, max_length=255)]
    compute_id: Annotated[StrictStr, Field(min_length=1, max_length=255)]
    template: LabPreflightTemplateOutput | None
    configured_resources: dict[
        Literal["cpus", "maxcpus", "ram"], JsonValue
    ]
    compute_reported_resources: dict[
        Literal["cpus", "memory", "disk_size", "cpu_usage_percent", "memory_usage_percent"],
        JsonValue,
    ] | None
    checks: list[LabPreflightCheckOutput] = Field(max_length=64)
    status: Literal["blocked", "unknown", "prerequisites_observed"]
    runtime_readiness: Literal["not_proven"]

    @model_validator(mode="after")
    def validate_candidate_status(self) -> "LabPreflightCandidateOutput":
        expected = (
            "blocked"
            if any(check.status == "blocked" for check in self.checks)
            else "unknown"
            if any(check.status == "unknown" for check in self.checks)
            else "prerequisites_observed"
        )
        if self.status != expected:
            raise ValueError("candidate status does not match its prerequisite checks")
        return self


class LabPreflightSourceSummaryOutput(_LabPreflightOutputModel):
    status: Literal["observed", "error", "unsupported", "not_requested"]
    evidence: Literal["observed", "unknown"]
    observed_at: Annotated[StrictStr, Field(max_length=64)] | None = None
    api: Annotated[StrictStr, Field(max_length=512)] | None = None
    scope: Annotated[StrictStr, Field(max_length=512)] | None = None
    count: StrictInt | None = Field(default=None, ge=0, le=_MAX_SOURCE_RECORDS)
    error_type: Annotated[StrictStr, Field(max_length=128)] | None = None
    message: Annotated[StrictStr, Field(max_length=2_048)] | None = None

    @model_validator(mode="after")
    def validate_error_source(self) -> "LabPreflightSourceSummaryOutput":
        if self.status == "error" and (self.error_type is None or self.message is None):
            raise ValueError("error source must include fixed error metadata")
        return self


class LabPreflightSourcesOutput(_LabPreflightOutputModel):
    templates: LabPreflightSourceSummaryOutput
    images: LabPreflightSourceSummaryOutput
    compute_details: dict[Annotated[StrictStr, Field(max_length=255)], LabPreflightSourceSummaryOutput] = Field(
        max_length=32
    )
    compute_assets: dict[Annotated[StrictStr, Field(max_length=512)], LabPreflightSourceSummaryOutput] = Field(
        max_length=32
    )


class LabPreflightCandidateCheckSummaryOutput(_LabPreflightOutputModel):
    check: Annotated[StrictStr, Field(min_length=1, max_length=64)]
    status: Literal["pass", "blocked", "unknown", "not_applicable"]
    evidence: Literal["observed", "estimated", "unknown"]


class LabPreflightCandidateSummaryOutput(_LabPreflightOutputModel):
    index: StrictInt = Field(ge=0, lt=32)
    node_name: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    template_id: Annotated[StrictStr, Field(min_length=1, max_length=255)]
    compute_id: Annotated[StrictStr, Field(min_length=1, max_length=255)]
    status: Literal["blocked", "unknown", "prerequisites_observed"]
    check_count: StrictInt = Field(ge=0, le=64)
    check_summaries: list[LabPreflightCandidateCheckSummaryOutput] = Field(max_length=64)
    check_details_omitted: Literal[True]

    @model_validator(mode="after")
    def validate_summary_counts(self) -> "LabPreflightCandidateSummaryOutput":
        if self.check_count != len(self.check_summaries):
            raise ValueError("candidate check count must match the complete summary")
        expected = (
            "blocked"
            if any(check.status == "blocked" for check in self.check_summaries)
            else "unknown"
            if any(check.status == "unknown" for check in self.check_summaries)
            else "prerequisites_observed"
        )
        if self.status != expected:
            raise ValueError("candidate summary status does not match its checks")
        return self


class LabPreflightAvailableOutput(_LabPreflightOutputModel):
    status: Literal["partial", "blocked", "completed"]
    read_only: Literal[True]
    collected_at: Annotated[StrictStr, Field(max_length=64)]
    candidates: list[LabPreflightCandidateOutput] = Field(min_length=1, max_length=32)
    sources: LabPreflightSourcesOutput
    interpretation_limits: list[Annotated[StrictStr, Field(max_length=512)]] = Field(
        min_length=5, max_length=5
    )

    @model_validator(mode="after")
    def validate_candidate_coverage(self) -> "LabPreflightAvailableOutput":
        if [item.index for item in self.candidates] != list(range(len(self.candidates))):
            raise ValueError("candidate indexes must preserve input order")
        names = [item.node_name.casefold() for item in self.candidates]
        if len(names) != len(set(names)):
            raise ValueError("candidate names must be case-insensitively unique")
        unknown = any(
            check.status == "unknown" for item in self.candidates for check in item.checks
        )
        blocked = any(item.status == "blocked" for item in self.candidates)
        expected = "partial" if unknown else "blocked" if blocked else "completed"
        if self.status != expected or tuple(self.interpretation_limits) != _INTERPRETATION_LIMITS:
            raise ValueError("overall status or interpretation limits are inconsistent")
        return self


class LabPreflightOutputLimitOutput(_LabPreflightOutputModel):
    status: Literal["partial"]
    read_only: Literal[True]
    collected_at: Annotated[StrictStr, Field(max_length=64)]
    output_truncated: Literal[True]
    output_byte_limit: Literal[_MAX_OUTPUT_BYTES]
    candidates: list[LabPreflightCandidateSummaryOutput] = Field(min_length=1, max_length=32)
    sources: LabPreflightSourcesOutput
    interpretation_limits: list[Annotated[StrictStr, Field(max_length=512)]] = Field(
        min_length=5, max_length=5
    )

    @model_validator(mode="after")
    def validate_summary_coverage(self) -> "LabPreflightOutputLimitOutput":
        if [item.index for item in self.candidates] != list(range(len(self.candidates))):
            raise ValueError("candidate indexes must preserve input order")
        names = [item.node_name.casefold() for item in self.candidates]
        if len(names) != len(set(names)):
            raise ValueError("candidate names must be case-insensitively unique")
        if tuple(self.interpretation_limits) != _INTERPRETATION_LIMITS:
            raise ValueError("interpretation limits are not recognized")
        return self


class LabPreflightInvalidResponseOutput(_LabPreflightOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["lab_preflight_output_invalid"]


LabPreflightOutput = Union[
    LabPreflightAvailableOutput,
    LabPreflightOutputLimitOutput,
    ErrorResponse,
    LabPreflightInvalidResponseOutput,
]
_LAB_PREFLIGHT_OUTPUT_ADAPTER = TypeAdapter(LabPreflightOutput)


def structure_lab_preflight_output(value: str) -> LabPreflightOutput:
    """Validate bounded node-preflight JSON without echoing unknown payloads."""
    try:
        if not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_OUTPUT_BYTES:
            raise ValueError
        payload = json.loads(value, parse_constant=_reject_json_constant)
        _validate_tree(payload)
        return _LAB_PREFLIGHT_OUTPUT_ADAPTER.validate_python(payload, strict=True)
    except (TypeError, ValueError, ValidationError, RecursionError, UnicodeError):
        return LabPreflightInvalidResponseOutput(
            status="invalid_response",
            failure_category="lab_preflight_output_invalid",
        )
