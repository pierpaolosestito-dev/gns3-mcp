"""Strict structured output for the node(reset_console) MCP action."""

from __future__ import annotations

import json
from typing import Annotated, Literal, Union

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StrictStr,
    ValidationError,
    model_serializer,
    model_validator,
)


_PROJECT_ID_PATTERN = (
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_PLAN_SHA256_PATTERN = r"^[0-9a-f]{64}$"
_MAX_NODE_CONSOLE_RESET_OUTPUT_BYTES = 1024 * 1024
_MAX_NODE_CONSOLE_RESET_ITEMS = 100
_NODE_CONSOLE_RESET_EFFECTS = (
    "GNS3 may close and recreate the compute console endpoint.",
    "The captured MCP console session is disconnected after a successful or uncertain dispatch.",
    "GNS3 does not expose a read-back flag proving that the console reset completed.",
)


class _NodeConsoleResetOutputModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, hide_input_in_errors=True)

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        serialized = handler(self)
        if not isinstance(serialized, dict):
            return serialized
        return {key: value for key, value in serialized.items() if key in self.model_fields_set}


NodeConsoleResetText = Annotated[
    StrictStr, Field(max_length=_MAX_NODE_CONSOLE_RESET_OUTPUT_BYTES)
]
NodeConsoleResetName = Annotated[
    StrictStr,
    Field(min_length=1, max_length=_MAX_NODE_CONSOLE_RESET_OUTPUT_BYTES),
]
NodeConsoleResetPlanSha256 = Annotated[
    StrictStr,
    Field(pattern=_PLAN_SHA256_PATTERN, min_length=64, max_length=64),
]
NodeConsoleResetProjectId = Annotated[
    StrictStr, Field(pattern=_PROJECT_ID_PATTERN, min_length=36, max_length=36)
]


class NodeConsoleResetProjectOutput(_NodeConsoleResetOutputModel):
    project_id: NodeConsoleResetProjectId
    name: NodeConsoleResetText
    status: NodeConsoleResetText


class NodeConsoleResetNodeOutput(_NodeConsoleResetOutputModel):
    node_id: NodeConsoleResetProjectId
    name: NodeConsoleResetName
    node_type: NodeConsoleResetText
    status: NodeConsoleResetText
    console: StrictInt | None = Field(ge=1, le=65535)
    console_type: Literal["telnet", "ssh", "unknown"]


class NodeConsoleResetPreviewOutput(_NodeConsoleResetOutputModel):
    operation: Literal["node.console_reset"]
    status: Literal["blocked", "preview", "confirmation_required", "plan_changed"]
    message: NodeConsoleResetText
    plan_sha256: NodeConsoleResetPlanSha256
    confirmation_required: StrictBool
    project: NodeConsoleResetProjectOutput
    node: NodeConsoleResetNodeOutput
    mcp_console_session_present: StrictBool
    effects: list[NodeConsoleResetText] = Field(min_length=3, max_length=3)
    blockers: list[NodeConsoleResetText] = Field(max_length=_MAX_NODE_CONSOLE_RESET_ITEMS)

    @model_validator(mode="after")
    def validate_preview_declarations(self) -> "NodeConsoleResetPreviewOutput":
        expected_confirmation = self.status in {"preview", "confirmation_required"}
        if self.confirmation_required is not expected_confirmation:
            raise ValueError("console reset confirmation flag does not match status")
        if tuple(self.effects) != _NODE_CONSOLE_RESET_EFFECTS:
            raise ValueError("console reset effects changed")
        if (self.status == "blocked") != bool(self.blockers):
            raise ValueError("console reset blockers do not match preview status")
        return self


class NodeConsoleResetResultOutput(_NodeConsoleResetOutputModel):
    operation: Literal["node.console_reset"]
    status: Literal["blocked", "failed", "uncertain", "partial", "completed"]
    message: NodeConsoleResetText
    controller_acknowledged: StrictBool
    project: NodeConsoleResetProjectOutput
    node: NodeConsoleResetNodeOutput
    session_disconnected: StrictBool | None
    session_cleanup_error_type: Annotated[StrictStr, Field(min_length=1, max_length=128)] | None
    post_readback: Literal[
        "target_present", "target_or_project_changed", "unavailable"
    ] | None
    error_type: Annotated[StrictStr, Field(min_length=1, max_length=128)] | None
    http_status: StrictInt | None = Field(default=None, ge=100, le=599)

    @model_validator(mode="after")
    def validate_result_evidence(self) -> "NodeConsoleResetResultOutput":
        if self.status == "blocked":
            if (
                self.controller_acknowledged
                or self.session_disconnected is not False
                or self.session_cleanup_error_type is not None
                or self.post_readback is not None
                or self.error_type is not None
                or self.http_status is not None
            ):
                raise ValueError("blocked reset cannot contain dispatch evidence")
            return self

        if self.status == "failed":
            if (
                self.controller_acknowledged
                or self.session_disconnected is not False
                or self.session_cleanup_error_type is not None
                or self.post_readback is not None
                or self.error_type is None
                or self.http_status is None
                or not 400 <= self.http_status < 500
            ):
                raise ValueError("failed reset must describe a rejected HTTP request")
            return self

        if self.status == "uncertain":
            if (
                self.controller_acknowledged
                or self.session_disconnected is None
                and self.session_cleanup_error_type is None
                or self.session_disconnected is not None
                and self.session_cleanup_error_type is not None
                or self.post_readback is not None
                or self.error_type is None
                or self.http_status is not None
                and self.http_status < 500
            ):
                raise ValueError("uncertain reset evidence is inconsistent")
            return self

        if (
            not self.controller_acknowledged
            or self.post_readback is None
            or self.error_type is not None
            or self.http_status is not None
            or (self.session_disconnected is None)
            != (self.session_cleanup_error_type is not None)
            or (self.status == "partial") != (self.session_cleanup_error_type is not None)
        ):
            raise ValueError("acknowledged reset result evidence is inconsistent")
        return self


class NodeConsoleResetErrorContextOutput(_NodeConsoleResetOutputModel):
    project_id: NodeConsoleResetText | None = None
    node_id: Annotated[StrictStr, Field(max_length=128)] | None = None
    node_name: NodeConsoleResetText | None = None
    available_nodes: list[NodeConsoleResetText] | None = Field(
        default=None, max_length=_MAX_NODE_CONSOLE_RESET_ITEMS
    )

    @model_validator(mode="after")
    def validate_error_context(self) -> "NodeConsoleResetErrorContextOutput":
        fields = frozenset(self.model_fields_set)
        allowed = {
            frozenset({"project_id"}),
            frozenset({"project_id", "node_id"}),
            frozenset({"project_id", "node_name", "available_nodes"}),
        }
        if fields not in allowed:
            raise ValueError("console reset error context has an unrecognized field-set")
        if "available_nodes" in fields and self.available_nodes is None:
            raise ValueError("available nodes must be present in error context")
        return self


class NodeConsoleResetErrorOutput(_NodeConsoleResetOutputModel):
    error: Annotated[StrictStr, Field(min_length=1, max_length=_MAX_NODE_CONSOLE_RESET_OUTPUT_BYTES)]
    error_code: Annotated[StrictStr, Field(max_length=128)] | None
    details: NodeConsoleResetText | None
    suggested_action: NodeConsoleResetText | None
    context: NodeConsoleResetErrorContextOutput | None
    field: NodeConsoleResetText | None
    operation_index: StrictInt | None
    server_version: Annotated[StrictStr, Field(max_length=128)]
    timestamp: Annotated[StrictStr, Field(max_length=128)]


class NodeConsoleResetInvalidRequestOutput(_NodeConsoleResetOutputModel):
    status: Literal["invalid_request"]
    message: Literal["Properties must be a bounded JSON object."]


class NodeConsoleResetInvalidResponseOutput(_NodeConsoleResetOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["node_console_reset_output_invalid"]


NodeConsoleResetOutput = Union[
    NodeConsoleResetPreviewOutput,
    NodeConsoleResetResultOutput,
    NodeConsoleResetErrorOutput,
    NodeConsoleResetInvalidRequestOutput,
    NodeConsoleResetInvalidResponseOutput,
]


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"unsupported JSON constant: {value}")


def _unique_object_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def structure_node_console_reset_output(value: str) -> NodeConsoleResetOutput:
    """Validate reset_console output and redact malformed or oversized responses."""
    try:
        if (
            not isinstance(value, str)
            or len(value.encode("utf-8")) > _MAX_NODE_CONSOLE_RESET_OUTPUT_BYTES
        ):
            raise ValueError
        payload = json.loads(
            value,
            object_pairs_hook=_unique_object_pairs,
            parse_constant=_reject_json_constant,
        )
        if not isinstance(payload, dict):
            raise ValueError
        fields = frozenset(payload)
        if fields == {
            "operation", "status", "message", "plan_sha256", "confirmation_required",
            "project", "node", "mcp_console_session_present", "effects", "blockers",
        }:
            return NodeConsoleResetPreviewOutput.model_validate(payload, strict=True)
        if fields == {
            "operation", "status", "message", "controller_acknowledged", "project", "node",
            "session_disconnected", "session_cleanup_error_type", "post_readback", "error_type",
            "http_status",
        }:
            return NodeConsoleResetResultOutput.model_validate(payload, strict=True)
        if fields == {
            "error", "error_code", "details", "suggested_action", "context", "field",
            "operation_index", "server_version", "timestamp",
        }:
            return NodeConsoleResetErrorOutput.model_validate(payload, strict=True)
        if fields == {"status", "message"} and payload.get("status") == "invalid_request":
            return NodeConsoleResetInvalidRequestOutput.model_validate(payload, strict=True)
        raise ValueError
    except (RecursionError, UnicodeError, TypeError, ValueError, ValidationError):
        return NodeConsoleResetInvalidResponseOutput(
            status="invalid_response",
            failure_category="node_console_reset_output_invalid",
        )
