"""Strict structured output models for resource_pool_inventory."""

import json
from typing import Literal, Union
from uuid import UUID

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

from models import ErrorResponse


class ResourcePoolInventoryOutputModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class ResourcePoolInventoryPool(ResourcePoolInventoryOutputModel):
    resource_pool_id: StrictStr
    name: StrictStr

    @model_validator(mode="after")
    def validate_pool_id(self) -> "ResourcePoolInventoryPool":
        if str(UUID(self.resource_pool_id)) != self.resource_pool_id:
            raise ValueError("resource_pool_id must be a canonical lowercase UUID")
        return self


class ResourcePoolInventoryMember(ResourcePoolInventoryOutputModel):
    resource_id: StrictStr
    resource_type: Literal["project"]
    name: StrictStr | None

    @model_validator(mode="after")
    def validate_resource_id(self) -> "ResourcePoolInventoryMember":
        if str(UUID(self.resource_id)) != self.resource_id:
            raise ValueError("resource_id must be a canonical lowercase UUID")
        return self


class ResourcePoolInventoryListOutput(ResourcePoolInventoryOutputModel):
    action: Literal["list"]
    status: Literal["ok", "partial"]
    count: StrictInt = Field(ge=0, le=500)
    total_count: StrictInt = Field(ge=0, le=10_000_000)
    returned_count: StrictInt = Field(ge=0, le=500)
    omitted_count: StrictInt = Field(ge=0, le=10_000_000)
    truncated: StrictBool
    output_byte_limit: Literal[4_194_304]
    resource_pools: list[ResourcePoolInventoryPool] = Field(max_length=500)
    scope_note: Literal[
        "GNS3 grants this route through Pool.Audit. Pool membership details are returned "
        "separately by action='get'; project duplication already preserves existing memberships."
    ]

    @model_validator(mode="after")
    def validate_counts(self) -> "ResourcePoolInventoryListOutput":
        if self.count != len(self.resource_pools) or self.returned_count != self.count:
            raise ValueError("returned pool counts must match the complete returned list")
        if self.total_count != self.count + self.omitted_count:
            raise ValueError("total_count must equal returned and omitted pool counts")
        if self.truncated != (self.omitted_count > 0):
            raise ValueError("truncated must reflect omitted pool records")
        if self.status != ("partial" if self.truncated else "ok"):
            raise ValueError("status must reflect pool inventory truncation")
        return self


class ResourcePoolInventoryGetOutput(ResourcePoolInventoryOutputModel):
    action: Literal["get"]
    status: Literal["ok", "partial"]
    resource_pool: ResourcePoolInventoryPool
    member_count: StrictInt = Field(ge=0, le=1000)
    total_member_count: StrictInt = Field(ge=0, le=10_000_000)
    returned_count: StrictInt = Field(ge=0, le=1000)
    omitted_count: StrictInt = Field(ge=0, le=10_000_000)
    truncated: StrictBool
    output_byte_limit: Literal[4_194_304]
    members: list[ResourcePoolInventoryMember] = Field(max_length=1000)
    scope_note: Literal[
        "GNS3 v3.1 resource pools contain project resources. This inventory does not expose or "
        "modify ACEs, compute placement, or project topology."
    ]

    @model_validator(mode="after")
    def validate_counts(self) -> "ResourcePoolInventoryGetOutput":
        if self.member_count != len(self.members) or self.returned_count != self.member_count:
            raise ValueError("returned member counts must match the complete returned list")
        if self.total_member_count != self.member_count + self.omitted_count:
            raise ValueError("total_member_count must equal returned and omitted member counts")
        if self.truncated != (self.omitted_count > 0):
            raise ValueError("truncated must reflect omitted member records")
        if self.status != ("partial" if self.truncated else "ok"):
            raise ValueError("status must reflect pool membership truncation")
        return self


class ResourcePoolInventoryInvalidResponse(ResourcePoolInventoryOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["resource_pool_inventory_output_invalid"]


class ResourcePoolInventoryOutputLimitError(ResourcePoolInventoryOutputModel):
    status: Literal["error"]
    reason: Literal["resource_pool_output_exceeds_limit"]


ResourcePoolInventoryOutput = Union[
    ResourcePoolInventoryListOutput,
    ResourcePoolInventoryGetOutput,
    ResourcePoolInventoryOutputLimitError,
    ErrorResponse,
    ResourcePoolInventoryInvalidResponse,
]
_RESOURCE_POOL_INVENTORY_OUTPUT_ADAPTER = TypeAdapter(ResourcePoolInventoryOutput)


def structure_resource_pool_inventory_output(value: str) -> ResourcePoolInventoryOutput:
    """Convert existing JSON text into a strict MCP shape without returning mismatches."""
    try:
        if not isinstance(value, str):
            raise ValueError
        return _RESOURCE_POOL_INVENTORY_OUTPUT_ADAPTER.validate_python(
            json.loads(value), strict=True
        )
    except (TypeError, ValueError, ValidationError):
        return ResourcePoolInventoryInvalidResponse(
            status="invalid_response",
            failure_category="resource_pool_inventory_output_invalid",
        )
