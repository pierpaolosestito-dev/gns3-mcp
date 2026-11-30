"""Strict structured output models for the compute_inventory MCP tool."""

import json
from typing import Literal, Union

from pydantic import BaseModel, ConfigDict, Field, StrictInt, TypeAdapter, ValidationError, model_validator

from models import ComputeInfo, ErrorResponse


class ComputeInventoryOutputModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class ComputeInventoryListOutput(ComputeInventoryOutputModel):
    action: Literal["list"]
    count: StrictInt = Field(ge=0, le=20_000)
    computes: list[ComputeInfo] = Field(max_length=20_000)
    capabilities_note: Literal[
        "Use action='get' for per-compute capabilities. Listing reports connected state and "
        "resource usage when available; configured credentials are never returned."
    ]

    @model_validator(mode="after")
    def count_matches_records(self) -> "ComputeInventoryListOutput":
        if self.count != len(self.computes):
            raise ValueError("compute count must match the complete returned inventory")
        return self


class ComputeInventoryGetOutput(ComputeInventoryOutputModel):
    action: Literal["get"]
    compute: ComputeInfo
    capabilities_available: bool
    capacity_units_note: Literal[
        "cpus is a core count. memory and disk_size are raw values returned by GNS3; "
        "this tool does not infer or convert their units."
    ]
    last_error_note: Literal["Only has_last_error is exposed; the raw error text is omitted."]

    @model_validator(mode="after")
    def capabilities_flag_matches_compute(self) -> "ComputeInventoryGetOutput":
        if self.capabilities_available != (self.compute.capabilities is not None):
            raise ValueError("capabilities_available must match the compute record")
        return self


class ComputeInventoryInvalidResponse(ComputeInventoryOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["compute_inventory_output_invalid"]


ComputeInventoryOutput = Union[
    ComputeInventoryListOutput,
    ComputeInventoryGetOutput,
    ErrorResponse,
    ComputeInventoryInvalidResponse,
]
_COMPUTE_INVENTORY_OUTPUT_ADAPTER = TypeAdapter(ComputeInventoryOutput)


def structure_compute_inventory_output(value: str) -> ComputeInventoryOutput:
    """Convert the existing JSON text to a strict MCP result without echoing bad payloads."""
    try:
        if not isinstance(value, str):
            raise ValueError
        payload = json.loads(value)
        return _COMPUTE_INVENTORY_OUTPUT_ADAPTER.validate_python(payload, strict=True)
    except (TypeError, ValueError, ValidationError):
        return ComputeInventoryInvalidResponse(
            status="invalid_response",
            failure_category="compute_inventory_output_invalid",
        )
