"""Strict structured output models for the bounded GNS3 VM inventory."""

from __future__ import annotations

import json
from typing import Literal, Union

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    RootModel,
    StrictBool,
    StrictInt,
    StrictStr,
    TypeAdapter,
    ValidationError,
    model_validator,
)

from models import ErrorResponse


class GNS3VMInventoryOutputModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


GNS3VMSettingKey = Literal[
    "enable",
    "vmname",
    "when_exit",
    "headless",
    "engine",
    "allocate_vcpus_ram",
    "vcpus",
    "ram",
    "port",
]
GNS3VMSettingValue = Union[StrictBool, StrictInt, StrictStr, None]


class GNS3VMSettingsOutput(RootModel[dict[GNS3VMSettingKey, GNS3VMSettingValue]]):
    model_config = ConfigDict(strict=True)

    @model_validator(mode="after")
    def validate_setting_values(self) -> "GNS3VMSettingsOutput":
        values = self.root
        if not values:
            raise ValueError("GNS3 VM settings must contain recognized fields")
        for key, value in values.items():
            if value is None:
                continue
            if key in {"enable", "headless", "allocate_vcpus_ram"}:
                if type(value) is not bool:
                    raise ValueError(f"{key} setting must be boolean or null")
            elif key in {"vcpus", "ram", "port"}:
                if type(value) is not int or not 0 <= value <= 2_147_483_647:
                    raise ValueError(f"{key} setting must be a bounded integer or null")
                if key == "port" and not 1 <= value <= 65535:
                    raise ValueError("port setting must be between 1 and 65535")
            else:
                maximum = 512 if key == "vmname" else 32
                if not isinstance(value, str) or len(value) > maximum:
                    raise ValueError(f"{key} setting exceeds its configured text bound")
                if any(ord(char) < 32 and char not in "\t\n\r" for char in value):
                    raise ValueError(f"{key} setting contains a control character")
        return self


class GNS3VMEngineSupports(GNS3VMInventoryOutputModel):
    support_when_exit: StrictBool
    support_headless: StrictBool
    support_ram: StrictBool


class GNS3VMEngineVMInventoryOK(GNS3VMInventoryOutputModel):
    status: Literal["ok"]
    count: StrictInt = Field(ge=0, le=2000)
    vms: list[StrictStr] = Field(max_length=2000)

    @model_validator(mode="after")
    def count_matches_names(self) -> "GNS3VMEngineVMInventoryOK":
        if self.count != len(self.vms):
            raise ValueError("VM count must match the complete engine inventory")
        if any(not name or len(name) > 512 or not name.strip() for name in self.vms):
            raise ValueError("VM names must be non-empty and within the configured limit")
        return self


class GNS3VMEngineVMInventoryAmbiguous(GNS3VMInventoryOutputModel):
    status: Literal["ambiguous"]
    count: Literal[0]
    vms: list[StrictStr] = Field(max_length=0)
    message: Literal[
        "The controller returned an empty list. When the GNS3 VM is disabled, upstream also suppresses "
        "engine-list errors, so an unavailable engine cannot be distinguished from an engine with no VMs."
    ]


class GNS3VMEngineVMInventoryError(GNS3VMInventoryOutputModel):
    status: Literal["error"]
    error_code: Literal["timeout", "response_limit", "invalid_response", "upstream_error"]
    error_type: StrictStr = Field(min_length=1, max_length=64)
    message: Literal[
        "This engine's VM list could not be verified; other engine results are preserved."
    ]


class GNS3VMEngineVMInventoryPartial(GNS3VMInventoryOutputModel):
    status: Literal["partial"]
    count: StrictInt = Field(ge=1, le=2000)
    returned_count: StrictInt = Field(ge=0, le=2000)
    omitted_count: StrictInt = Field(ge=1, le=2000)
    truncated: Literal[True]
    vms: list[StrictStr] = Field(max_length=2000)

    @model_validator(mode="after")
    def counts_match_names(self) -> "GNS3VMEngineVMInventoryPartial":
        if self.count != self.returned_count + self.omitted_count:
            raise ValueError("partial VM counts must match returned and omitted names")
        if len(self.vms) != self.returned_count:
            raise ValueError("returned_count must match VM names")
        if any(not name or len(name) > 512 or not name.strip() for name in self.vms):
            raise ValueError("VM names must be non-empty and within the configured limit")
        return self


GNS3VMEngineVMInventory = Union[
    GNS3VMEngineVMInventoryOK,
    GNS3VMEngineVMInventoryAmbiguous,
    GNS3VMEngineVMInventoryError,
    GNS3VMEngineVMInventoryPartial,
]


class GNS3VMEngineInventory(GNS3VMInventoryOutputModel):
    engine_id: StrictStr = Field(min_length=1, max_length=128)
    name: StrictStr = Field(min_length=1, max_length=256)
    description: StrictStr = Field(max_length=2048)
    description_truncated: StrictBool
    supports: GNS3VMEngineSupports
    vm_inventory: GNS3VMEngineVMInventory

    @model_validator(mode="after")
    def validate_engine_name(self) -> "GNS3VMEngineInventory":
        if not self.name.strip():
            raise ValueError("engine name must not be whitespace")
        return self


class GNS3VMInventoryLimits(GNS3VMInventoryOutputModel):
    response_bytes: dict[Literal["settings", "engines", "vms_per_engine"], StrictInt]
    max_engines: Literal[8]
    max_vms_per_engine: Literal[2000]
    response_bytes_per_engine: Literal[524288]
    concurrent_engine_reads: Literal[4]
    read_timeout_seconds: Literal[20]
    aggregate_deadline_seconds: Literal[90]
    output_byte_limit: Literal[4194304]

    @model_validator(mode="after")
    def validate_response_limits(self) -> "GNS3VMInventoryLimits":
        if self.response_bytes != {
            "settings": 65536,
            "engines": 131072,
            "vms_per_engine": 524288,
        }:
            raise ValueError("response byte limits must match the GNS3 VM inventory caps")
        return self


class GNS3VMInventoryOutput(GNS3VMInventoryOutputModel):
    status: Literal["ok", "partial"]
    settings: GNS3VMSettingsOutput
    engine_count: StrictInt = Field(ge=0, le=8)
    engines: list[GNS3VMEngineInventory] = Field(max_length=8)
    output_truncated: StrictBool
    output_byte_limit: Literal[4194304]
    limits: GNS3VMInventoryLimits

    @model_validator(mode="after")
    def validate_engine_results(self) -> "GNS3VMInventoryOutput":
        if self.engine_count != len(self.engines):
            raise ValueError("engine_count must match the returned engines")
        ids = [engine.engine_id for engine in self.engines]
        if len(ids) != len(set(ids)):
            raise ValueError("engine IDs must be unique")
        partial_engines = [
            engine for engine in self.engines if isinstance(engine.vm_inventory, GNS3VMEngineVMInventoryPartial)
        ]
        if self.output_truncated != bool(partial_engines):
            raise ValueError("output_truncated must reflect per-engine VM name truncation")
        expected_status = (
            "partial"
            if self.output_truncated
            or any(engine.vm_inventory.status != "ok" for engine in self.engines)
            else "ok"
        )
        if self.status != expected_status:
            raise ValueError("top-level status must reflect engine uncertainty or output truncation")
        return self


class GNS3VMInventoryOutputLimitError(GNS3VMInventoryOutputModel):
    status: Literal["error"]
    reason: Literal["gns3vm_inventory_output_exceeds_limit"]


class GNS3VMInventoryInvalidResponse(GNS3VMInventoryOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["gns3vm_inventory_output_invalid"]


GNS3VMInventoryResult = Union[
    GNS3VMInventoryOutput,
    ErrorResponse,
    GNS3VMInventoryOutputLimitError,
    GNS3VMInventoryInvalidResponse,
]
_GNS3VM_INVENTORY_OUTPUT_ADAPTER = TypeAdapter(GNS3VMInventoryResult)


def structure_gns3vm_inventory_output(value: str) -> GNS3VMInventoryResult:
    """Parse the existing bounded JSON inventory into strict structured content."""
    try:
        if not isinstance(value, str):
            raise ValueError
        return _GNS3VM_INVENTORY_OUTPUT_ADAPTER.validate_python(json.loads(value), strict=True)
    except (TypeError, ValueError, ValidationError):
        return GNS3VMInventoryInvalidResponse(
            status="invalid_response",
            failure_category="gns3vm_inventory_output_invalid",
        )
