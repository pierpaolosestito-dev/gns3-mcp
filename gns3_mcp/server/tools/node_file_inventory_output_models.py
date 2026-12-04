"""Strict structured output models for node working-directory inventories."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Annotated, Literal, Union

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictInt,
    StrictStr,
    TypeAdapter,
    ValidationError,
    field_validator,
    model_serializer,
    model_validator,
)


_MAX_OUTPUT_BYTES = 256 * 1024
_MAX_FILE_RECORDS = 1_000
_UUID_PATTERN = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
_LIMITATION_SCAN = (
    "GNS3 builds the file list before returning it; local byte and record caps do not bound controller-side scanning."
)
_LIMITATION_PAGINATION = "The controller has no pagination or snapshot ETag for this inventory."
_LIMITATION_GUEST = (
    "This is not a guest filesystem mount and does not inspect or modify virtual disks."
)

NodeTypeOutput = Literal[
    "docker",
    "vpcs",
    "qemu",
    "dynamips",
    "iou",
    "virtualbox",
    "vmware",
]


class _NodeFileInventoryOutputModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        serialized = handler(self)
        if not isinstance(serialized, dict):
            return serialized
        return {key: value for key, value in serialized.items() if key in self.model_fields_set}


class NodeFileInfoOutput(_NodeFileInventoryOutputModel):
    path: Annotated[StrictStr, Field(min_length=1, max_length=1_024)]
    size: Annotated[StrictInt, Field(ge=0)]
    created_at: Annotated[StrictStr, Field(max_length=64)] | None
    modified_at: Annotated[StrictStr, Field(max_length=64)] | None
    extension: Annotated[StrictStr, Field(min_length=1, max_length=128)] | None = None
    file_type: Annotated[StrictStr, Field(min_length=1, max_length=128)] | None = None

    @model_validator(mode="after")
    def validate_source_type_field(self) -> "NodeFileInfoOutput":
        supplied = self.model_fields_set & {"extension", "file_type"}
        if len(supplied) != 1 or getattr(self, next(iter(supplied)), None) is None:
            raise ValueError("node file output must preserve exactly one source type field")
        return self

    @field_validator("path")
    @classmethod
    def validate_relative_path(cls, value: str) -> str:
        if (
            value.startswith("/")
            or "\\" in value
            or any(ord(char) < 32 or ord(char) == 127 for char in value)
            or any(part in {"", ".", ".."} for part in value.split("/"))
        ):
            raise ValueError("node file path must be a normalized relative path")
        return value

    @field_validator("created_at", "modified_at")
    @classmethod
    def validate_timestamp(cls, value: str | None) -> str | None:
        if value is not None:
            datetime.fromisoformat(value.replace("Z", "+00:00"))
        return value


class NodeFileInventoryLimitsOutput(_NodeFileInventoryOutputModel):
    node_list_response_bytes: Literal[2_097_152]
    file_inventory_response_bytes: Literal[524_288]
    file_records: Literal[_MAX_FILE_RECORDS]
    output_bytes: Literal[_MAX_OUTPUT_BYTES]
    deadline_seconds: Literal[30.0]


class NodeFileInventoryCompleteOutput(_NodeFileInventoryOutputModel):
    status: Literal["complete"]
    project_id: Annotated[StrictStr, Field(pattern=_UUID_PATTERN)]
    node_id: Annotated[StrictStr, Field(pattern=_UUID_PATTERN)]
    node_type: NodeTypeOutput
    scope: Literal["GNS3 node working directory; top-level entries only"]
    recursive: Literal[False]
    snapshot_atomic: Literal[False]
    files: list[NodeFileInfoOutput] = Field(max_length=_MAX_FILE_RECORDS)
    limits: NodeFileInventoryLimitsOutput
    limitations: list[
        Literal[_LIMITATION_SCAN, _LIMITATION_PAGINATION, _LIMITATION_GUEST]
    ] = Field(min_length=3, max_length=3)

    @model_validator(mode="after")
    def validate_file_paths_and_limits(self) -> "NodeFileInventoryCompleteOutput":
        paths = [item.path for item in self.files]
        expected_limitations = [
            _LIMITATION_SCAN,
            _LIMITATION_PAGINATION,
            _LIMITATION_GUEST,
        ]
        if (
            len(paths) != len(set(paths))
            or len(self.files) > self.limits.file_records
            or self.limitations != expected_limitations
        ):
            raise ValueError("node file paths, record count, or limitations are inconsistent")
        return self


class NodeFileInventoryErrorOutput(_NodeFileInventoryOutputModel):
    status: Literal["blocked", "error", "timeout", "limit_exceeded"]
    error: Annotated[StrictStr, Field(min_length=1, max_length=256)]
    project_id: Annotated[StrictStr, Field(max_length=64)]
    node_id: Annotated[StrictStr, Field(max_length=64)]

    @field_validator("project_id", "node_id")
    @classmethod
    def validate_error_target_text(cls, value: str) -> str:
        if any(ord(char) < 32 or ord(char) == 127 for char in value):
            raise ValueError("error target text contains control characters")
        return value


class NodeFileInventoryInvalidResponseOutput(_NodeFileInventoryOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["node_file_inventory_output_invalid"]


NodeFileInventoryOutput = Union[
    NodeFileInventoryCompleteOutput,
    NodeFileInventoryErrorOutput,
    NodeFileInventoryInvalidResponseOutput,
]
_NODE_FILE_INVENTORY_OUTPUT_ADAPTER = TypeAdapter(NodeFileInventoryOutput)


def structure_node_file_inventory_output(value: str) -> NodeFileInventoryOutput:
    """Validate the existing complete/error JSON text within its output budget."""
    try:
        if not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_OUTPUT_BYTES:
            raise ValueError
        payload = json.loads(value)
        return _NODE_FILE_INVENTORY_OUTPUT_ADAPTER.validate_python(payload, strict=True)
    except (TypeError, ValueError, ValidationError, RecursionError):
        return NodeFileInventoryInvalidResponseOutput(
            status="invalid_response",
            failure_category="node_file_inventory_output_invalid",
        )
