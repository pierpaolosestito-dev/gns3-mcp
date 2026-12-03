"""Strict structured outputs for the legacy node_file actions."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Annotated, Literal, Union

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
)


_MAX_OUTPUT_BYTES = 8 * 1024 * 1024
_MAX_FILE_CONTENT_BYTES = 1024 * 1024
_MAX_NODE_NAME_CHARS = 128
_MAX_FILE_PATH_CHARS = 4_096
_MAX_AVAILABLE_NODES = 10_000
_MAX_TEXT_CHARS = 8_192


class _NodeFileOutputModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )


NodeFileText = Annotated[StrictStr, Field(max_length=_MAX_TEXT_CHARS)]
NodeFileNodeName = Annotated[StrictStr, Field(max_length=_MAX_NODE_NAME_CHARS)]
NodeFilePath = Annotated[StrictStr, Field(max_length=_MAX_FILE_PATH_CHARS)]


class NodeFileReadOutput(_NodeFileOutputModel):
    node_name: NodeFileNodeName
    file_path: NodeFilePath
    content: StrictStr

    @field_validator("content")
    @classmethod
    def validate_content_bytes(cls, value: str) -> str:
        if len(value.encode("utf-8")) > _MAX_FILE_CONTENT_BYTES:
            raise ValueError("node file content exceeds the configured byte limit")
        return value


class NodeFileWriteOutput(_NodeFileOutputModel):
    message: NodeFileText
    node_name: NodeFileNodeName
    file_path: NodeFilePath
    note: NodeFileText


class NodeFileNetworkInterfaceStaticOutput(_NodeFileOutputModel):
    name: Annotated[StrictStr, Field(min_length=1, max_length=64)]
    mode: Literal["static"]
    address: Annotated[StrictStr, Field(min_length=1, max_length=64)]
    netmask: Annotated[StrictStr, Field(min_length=1, max_length=64)]
    gateway: Annotated[StrictStr, Field(max_length=64)] | None
    dns: Annotated[StrictStr, Field(max_length=64)] | None


class NodeFileNetworkInterfaceDHCPOutput(_NodeFileOutputModel):
    name: Annotated[StrictStr, Field(min_length=1, max_length=64)]
    mode: Literal["dhcp"]
    dns: Annotated[StrictStr, Field(max_length=64)] | None


NodeFileNetworkInterfaceOutput = Annotated[
    Union[NodeFileNetworkInterfaceStaticOutput, NodeFileNetworkInterfaceDHCPOutput],
    Field(discriminator="mode"),
]


class NodeFileStateWaitOutput(_NodeFileOutputModel):
    status: Literal["reached", "timed_out", "not_found", "unknown", "read_error"]
    target_state: Annotated[StrictStr, Field(min_length=1, max_length=64)]
    observed_state: Annotated[StrictStr, Field(max_length=64)] | None
    state_observed: StrictBool
    read_count: Annotated[StrictInt, Field(ge=0)]
    elapsed_seconds: Annotated[StrictFloat, Field(ge=0)]
    read_error_type: Annotated[StrictStr, Field(max_length=128)] | None


class NodeFileNetworkRestartNotAttemptedOutput(_NodeFileOutputModel):
    message: Literal[
        "Network configuration was written, but restart was not attempted because the node was not observed stopped."
    ]
    node_name: NodeFileNodeName
    interfaces: list[NodeFileNetworkInterfaceOutput] = Field(min_length=1, max_length=64)
    status: Literal["configuration_written_restart_not_attempted"]
    stop_wait: NodeFileStateWaitOutput
    stop_request_error_type: Annotated[StrictStr, Field(max_length=128)] | None
    next_action: Literal[
        "Inspect the node state and retry the lifecycle operation only after its state is known."
    ]


class NodeFileNetworkRestartOutput(_NodeFileOutputModel):
    message: NodeFileText
    node_name: NodeFileNodeName
    interfaces: list[NodeFileNetworkInterfaceOutput] = Field(min_length=1, max_length=64)
    configuration_file_written: Literal[True]
    status: Literal["restarted_and_observed", "restart_pending_or_unobserved"]
    stop_wait: NodeFileStateWaitOutput
    start_wait: NodeFileStateWaitOutput
    start_request_error_type: Annotated[StrictStr, Field(max_length=128)] | None
    note: Literal[
        "The GNS3 node state was read back; this does not verify guest network configuration."
    ]


class NodeFileAvailableNodeOutput(_NodeFileOutputModel):
    project_id: Annotated[StrictStr, Field(max_length=64)]
    node_name: NodeFileNodeName
    available_nodes: list[NodeFileNodeName] = Field(max_length=_MAX_AVAILABLE_NODES)


class NodeFileUnsupportedTypeContextOutput(_NodeFileOutputModel):
    node_name: NodeFileNodeName
    node_type: Annotated[StrictStr, Field(max_length=128)]
    supported_types: list[Literal["docker", "vpcs"]] = Field(min_length=2, max_length=2)


class NodeFileNameContextOutput(_NodeFileOutputModel):
    node_name: NodeFileNodeName


class NodeFileLimitContextOutput(_NodeFileOutputModel):
    node_name: NodeFileNodeName
    limit_bytes: Annotated[StrictInt, Field(ge=1, le=_MAX_FILE_CONTENT_BYTES)]
    limit_kind: Literal["read_response_bytes", "write_content_bytes"]


class NodeFileNetworkFailureContextOutput(_NodeFileOutputModel):
    node_name: NodeFileNodeName
    interface_count: Annotated[StrictInt, Field(ge=0, le=64)]


class NodeFileValidationContextOutput(_NodeFileOutputModel):
    parameter: NodeFileText
    valid_values: list[NodeFileText] | None


class NodeFileOpenedProjectOutput(_NodeFileOutputModel):
    name: NodeFileText | None
    project_id: Annotated[StrictStr, Field(max_length=64)] | None


class NodeFileOpenedProjectsContextOutput(_NodeFileOutputModel):
    opened_projects: list[NodeFileOpenedProjectOutput] = Field(max_length=10_000)


NodeFileErrorContextOutput = Union[
    NodeFileAvailableNodeOutput,
    NodeFileUnsupportedTypeContextOutput,
    NodeFileNameContextOutput,
    NodeFileLimitContextOutput,
    NodeFileNetworkFailureContextOutput,
    NodeFileValidationContextOutput,
    NodeFileOpenedProjectsContextOutput,
]


class NodeFileErrorOutput(_NodeFileOutputModel):
    error: Annotated[StrictStr, Field(min_length=1, max_length=_MAX_TEXT_CHARS)]
    error_code: Annotated[StrictStr, Field(max_length=256)] | None
    details: Annotated[StrictStr, Field(max_length=64 * 1024)] | None
    suggested_action: NodeFileText | None
    context: NodeFileErrorContextOutput | None
    field: NodeFileText | None
    operation_index: Annotated[StrictInt, Field(ge=0)] | None
    server_version: Annotated[StrictStr, Field(max_length=128)]
    timestamp: Annotated[StrictStr, Field(max_length=64)]

    @field_validator("timestamp")
    @classmethod
    def validate_timestamp(cls, value: str) -> str:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
        return value


class NodeFileInvalidResponseOutput(_NodeFileOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["node_file_output_invalid", "node_file_output_limit"]


NodeFileOutput = Union[
    NodeFileReadOutput,
    NodeFileWriteOutput,
    NodeFileNetworkRestartNotAttemptedOutput,
    NodeFileNetworkRestartOutput,
    NodeFileErrorOutput,
    NodeFileInvalidResponseOutput,
]


_NODE_FILE_OUTPUT_ADAPTER = TypeAdapter(NodeFileOutput)
_NODE_FILE_ERROR_FIELDS = {
    "error",
    "error_code",
    "details",
    "suggested_action",
    "context",
    "field",
    "operation_index",
    "server_version",
    "timestamp",
}
_NODE_FILE_OUTPUT_FIELDS = {
    "read": {"node_name", "file_path", "content"},
    "write": {"message", "node_name", "file_path", "note"},
    "configure_network": {
        "message",
        "node_name",
        "interfaces",
        "configuration_file_written",
        "status",
        "stop_wait",
        "start_wait",
        "start_request_error_type",
        "note",
    },
}


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("node file output contains duplicate JSON keys")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"non-standard JSON constant: {value}")


def structure_node_file_output(action: str, value: str) -> NodeFileOutput:
    """Validate one node_file action result and redact malformed output."""
    try:
        if not isinstance(value, str):
            raise ValueError("node file output is not text")
        if len(value.encode("utf-8")) > _MAX_OUTPUT_BYTES:
            return NodeFileInvalidResponseOutput(
                status="invalid_response", failure_category="node_file_output_limit"
            )
        payload = json.loads(
            value,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_json_constant,
        )
        if not isinstance(payload, dict):
            raise ValueError("node file output is not an object")
        fields = set(payload)
        if fields == _NODE_FILE_ERROR_FIELDS:
            return NodeFileErrorOutput.model_validate(payload, strict=True)
        if action == "read" and fields == _NODE_FILE_OUTPUT_FIELDS["read"]:
            return NodeFileReadOutput.model_validate(payload, strict=True)
        if action == "write" and fields == _NODE_FILE_OUTPUT_FIELDS["write"]:
            return NodeFileWriteOutput.model_validate(payload, strict=True)
        if action == "configure_network":
            if fields == {
                "message",
                "node_name",
                "interfaces",
                "status",
                "stop_wait",
                "stop_request_error_type",
                "next_action",
            }:
                return NodeFileNetworkRestartNotAttemptedOutput.model_validate(
                    payload, strict=True
                )
            if fields == _NODE_FILE_OUTPUT_FIELDS["configure_network"]:
                return NodeFileNetworkRestartOutput.model_validate(payload, strict=True)
        raise ValueError("node file output does not match the selected action")
    except (RecursionError, UnicodeError, TypeError, ValueError, ValidationError):
        return NodeFileInvalidResponseOutput(
            status="invalid_response", failure_category="node_file_output_invalid"
        )
