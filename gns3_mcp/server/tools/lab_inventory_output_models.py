"""Strict structured outputs for the bounded aggregate lab inventory."""

from __future__ import annotations

import json
import math
from datetime import datetime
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
_MAX_TREE_DEPTH = 32
_MAX_TREE_VALUES = 1_000_000
_MAX_TREE_STRING = _MAX_OUTPUT_BYTES
_SOURCE_KEYS = frozenset(
    {
        "projects",
        "templates",
        "images",
        "appliances",
        "computes",
        "project_topology",
        "selected_compute",
        "docker_images",
        "virtualbox_vms",
        "vmware_vms",
        "network_interfaces",
    }
)
_INTERPRETATION_LIMITS = (
    (
        "Controller-level non-Docker image inventory does not prove that a file is present "
        "or readable on a selected compute."
    ),
    (
        "Compute CPU/memory/disk usage and reported capabilities do not reserve resources "
        "or guarantee capacity for a new node."
    ),
    (
        "A listed template, image, VM, or interface does not prove that a node will boot "
        "or that its guest software is ready."
    ),
    "Port occupancy is derived from the links read in this snapshot; it can change immediately after collection.",
    "The tool does not open/close projects, create nodes or links, or change compute/image/template state.",
)


def _validate_tree(value: object) -> None:
    stack: list[tuple[object, int]] = [(value, 0)]
    count = 0
    while stack:
        current, depth = stack.pop()
        count += 1
        if depth > _MAX_TREE_DEPTH or count > _MAX_TREE_VALUES:
            raise ValueError("lab inventory JSON tree exceeds its structural limits")
        if current is None or type(current) in {bool, int}:
            continue
        if type(current) is float:
            if not math.isfinite(current):
                raise ValueError("lab inventory JSON numbers must be finite")
            continue
        if type(current) is str:
            if len(current) > _MAX_TREE_STRING:
                raise ValueError("lab inventory JSON string exceeds its structural limit")
            continue
        if type(current) is list:
            stack.extend((item, depth + 1) for item in current)
            continue
        if type(current) is dict:
            for key, item in current.items():
                if type(key) is not str or len(key) > _MAX_OUTPUT_BYTES:
                    raise ValueError("lab inventory JSON key exceeds its structural limit")
                stack.append((item, depth + 1))
            continue
        raise ValueError("lab inventory output must contain JSON values only")


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"unsupported JSON constant: {value}")


class _LabInventoryOutputModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )


class LabInventoryTargetOutput(_LabInventoryOutputModel):
    project_id: Annotated[StrictStr, Field(max_length=255)] | None
    project_selection: Literal["explicit", "current", "none"]
    compute_id: Annotated[StrictStr, Field(max_length=255)] | None
    compute_scope: Literal["explicit_only", "not_requested"]


class LabInventoryEvidenceLegendOutput(_LabInventoryOutputModel):
    observed: Literal["Returned directly by the named GNS3 API at collection time."]
    derived: Literal["Calculated from observed records, such as port occupancy from current links."]
    estimated: Literal["No estimates are made in this inventory response."]
    unknown: Literal["Not reported, not requested, or unavailable from the API response."]


class LabInventorySourceOutput(_LabInventoryOutputModel):
    status: Literal[
        "observed",
        "error",
        "unsupported",
        "not_checked",
        "not_requested",
        "not_found",
        "ambiguous",
        "partial",
    ]
    evidence: Literal["observed", "unknown"]
    observed_at: Annotated[StrictStr, Field(max_length=64)] | None = None
    api: Annotated[StrictStr, Field(max_length=512)] | None = None
    scope: Annotated[StrictStr, Field(max_length=512)] | None = None
    count: StrictInt | None = Field(default=None, ge=0, le=20_000)
    error_type: Annotated[StrictStr, Field(max_length=128)] | None = None
    message: Annotated[StrictStr, Field(max_length=2_048)] | None = None
    data: JsonValue | None = None
    project_id: Annotated[StrictStr, Field(max_length=255)] | None = None
    project: JsonValue | None = None
    nodes: "LabInventorySourceOutput" | None = None
    links: "LabInventorySourceOutput" | None = None
    data_omitted: Literal[True] | None = None

    @model_validator(mode="after")
    def validate_source_shape(self) -> "LabInventorySourceOutput":
        fields = self.model_fields_set
        if self.status == "error" and (self.error_type is None or self.message is None):
            raise ValueError("error source must include fixed error metadata")
        if self.status == "observed" and "data" in fields:
            if isinstance(self.data, list) and self.count != len(self.data):
                raise ValueError("observed source count must match its complete record list")
        if self.data_omitted and "data" in fields:
            raise ValueError("omitted source data cannot also be present")
        if self.status == "partial":
            if self.nodes is None or self.links is None:
                raise ValueError("partial topology source requires node and link source evidence")
        return self


class LabInventoryAvailableOutput(_LabInventoryOutputModel):
    status: Literal["ok", "partial"]
    read_only: Literal[True]
    collected_at: Annotated[StrictStr, Field(max_length=64)]
    target: LabInventoryTargetOutput
    evidence_legend: LabInventoryEvidenceLegendOutput
    sources: dict[Annotated[StrictStr, Field(max_length=64)], LabInventorySourceOutput]
    interpretation_limits: list[Annotated[StrictStr, Field(max_length=512)]] = Field(
        min_length=5, max_length=5
    )

    @model_validator(mode="after")
    def validate_source_coverage(self) -> "LabInventoryAvailableOutput":
        keys = set(self.sources)
        required = {"projects", "templates", "images", "appliances", "computes"}
        if not required.issubset(keys) or not keys.issubset(_SOURCE_KEYS):
            raise ValueError("lab inventory source keys are incomplete or unrecognized")
        source_errors = {"error", "not_found", "ambiguous", "partial"}
        partial = any(source.status in source_errors for source in self.sources.values())
        partial = partial or (
            self.target.compute_id is not None
            and any(source.status == "not_checked" for source in self.sources.values())
        )
        if self.status != ("partial" if partial else "ok"):
            raise ValueError("lab inventory status does not match its source evidence")
        if tuple(self.interpretation_limits) != _INTERPRETATION_LIMITS:
            raise ValueError("lab inventory interpretation limits are not recognized")
        if self.target.compute_scope != (
            "explicit_only" if self.target.compute_id is not None else "not_requested"
        ):
            raise ValueError("compute scope must match the explicit target")
        return self


class LabInventoryOutputLimitOutput(_LabInventoryOutputModel):
    status: Literal["partial"]
    read_only: Literal[True]
    collected_at: Annotated[StrictStr, Field(max_length=64)]
    target: LabInventoryTargetOutput
    output_truncated: Literal[True]
    output_byte_limit: Literal[_MAX_OUTPUT_BYTES]
    sources: dict[Annotated[StrictStr, Field(max_length=64)], LabInventorySourceOutput]
    interpretation_limits: list[Annotated[StrictStr, Field(max_length=512)]] = Field(
        min_length=5, max_length=5
    )

    @model_validator(mode="after")
    def validate_summary_coverage(self) -> "LabInventoryOutputLimitOutput":
        required = {"projects", "templates", "images", "appliances", "computes"}
        keys = set(self.sources)
        if not required.issubset(keys) or not keys.issubset(_SOURCE_KEYS):
            raise ValueError("lab inventory summary contains an unrecognized source")
        if tuple(self.interpretation_limits) != _INTERPRETATION_LIMITS:
            raise ValueError("lab inventory interpretation limits are not recognized")
        if self.target.compute_scope != (
            "explicit_only" if self.target.compute_id is not None else "not_requested"
        ):
            raise ValueError("compute scope must match the explicit target")
        return self


class LabInventoryInvalidResponseOutput(_LabInventoryOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["lab_inventory_output_invalid"]


LabInventoryOutput = Union[
    LabInventoryAvailableOutput,
    LabInventoryOutputLimitOutput,
    ErrorResponse,
    LabInventoryInvalidResponseOutput,
]
_LAB_INVENTORY_OUTPUT_ADAPTER = TypeAdapter(LabInventoryOutput)


def structure_lab_inventory_output(value: str) -> LabInventoryOutput:
    """Validate bounded lab inventory JSON without exposing unknown response details."""
    try:
        if not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_OUTPUT_BYTES:
            raise ValueError
        payload = json.loads(
            value,
            parse_constant=_reject_json_constant,
        )
        _validate_tree(payload)
        return _LAB_INVENTORY_OUTPUT_ADAPTER.validate_python(payload, strict=True)
    except (TypeError, ValueError, ValidationError, RecursionError, UnicodeError):
        return LabInventoryInvalidResponseOutput(
            status="invalid_response",
            failure_category="lab_inventory_output_invalid",
        )
