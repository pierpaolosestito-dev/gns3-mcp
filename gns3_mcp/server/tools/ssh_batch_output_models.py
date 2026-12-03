"""Strict structured outputs for the ordered SSH batch tool."""

from __future__ import annotations

import math
from datetime import datetime
from typing import Annotated, Literal, Union
from uuid import UUID
from urllib.parse import urlsplit

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictFloat,
    StrictInt,
    StrictStr,
    ValidationError,
    field_validator,
    model_validator,
)


_MAX_OPERATIONS = 32
_MAX_NODE_NAME_CHARS = 128
_MAX_BATCH_OUTPUT_BYTES = 8 * 1024 * 1024
_MAX_JSON_DEPTH = 32
_MAX_JSON_ITEMS = 20_000
_MAX_SAFE_JSON_INTEGER = 9_007_199_254_740_991

SSHOperationType = Literal[
    "configure", "command", "read", "job_status", "job_wait", "disconnect"
]
_SSH_BATCH_WARNINGS = (
    "SSH operations are sequential and non-transactional; completed operations are not rolled back.",
    "A completed command response does not prove the desired device configuration; "
    "failed commands may still have partial effects.",
    "Pending commands include their job_id and stop later operations until the job is inspected.",
    "The SSH batch has a hard 300-second wall-clock deadline; a call interrupted after dispatch "
    "has an uncertain outcome.",
)
_SSH_BATCH_INVALID_WARNING = "No operation was attempted because the batch was invalid."
_SSH_BATCH_TOO_MANY_WARNING = "No operation was attempted because the batch exceeded its size limit."
_SSH_BATCH_BLOCKED_MESSAGE = (
    "No SSH operation was attempted because the batch contains an arbitrary command."
)
_SSH_BATCH_BLOCKED_COMMAND_REASON = (
    "Blocked by read-only policy because arbitrary commands cannot be classified safely."
)
_SSH_BATCH_BLOCKED_OTHER_REASON = (
    "The entire batch was stopped before execution because another operation was blocked."
)
_SSH_BATCH_INVALID_REASON = "The batch failed validation before any SSH request was sent."
_SSH_BATCH_DEADLINE_BEFORE_START_REASON = (
    "The hard 300-second batch deadline expired before this operation was started."
)
_SSH_BATCH_DEADLINE_DURING_OPERATION_REASON = (
    "The operation exceeded the batch deadline; its outcome is uncertain and later operations were not sent."
)
_SSH_BATCH_PENDING_STOP_REASON = (
    "A command is still running; later commands were not sent to avoid overlapping work."
)
_SSH_BATCH_FAILURE_STOP_REASON = "A preceding operation failed or has an uncertain outcome."
_SSH_BATCH_UNCLASSIFIED_ERROR = "SSH helper returned a response that could not be classified."
_SSH_BATCH_DEADLINE_ERROR = (
    "The hard 300-second batch deadline expired while the operation was in progress; "
    "its outcome may be unknown."
)
_SSH_BATCH_EXCEPTION_ERROR = (
    "SSH helper failed unexpectedly; inspect the proxy through an approved diagnostic path."
)
_SSH_BATCH_WRAPPER_VALIDATION_MESSAGES = {
    "operations must be a list",
    "SSH batch exceeds the 32 operation limit",
    "an SSH operation does not match its supported schema",
}
_SSH_BATCH_STATUS_VALUES = {
    "success",
    "partial_or_uncertain",
    "pending",
    "uncertain",
    "failure",
}
_SSH_JOB_STATES = {
    "running", "completed", "failed", "not_found", "unknown", "read_error"
}
_SSH_WAIT_STATES = {"reached", "timed_out", "not_found", "unknown", "read_error"}

_StrictNodeName = Annotated[StrictStr, Field(min_length=1, max_length=_MAX_NODE_NAME_CHARS)]
_StrictBatchIndex = Annotated[StrictInt, Field(ge=0, lt=_MAX_OPERATIONS)]
_StrictBatchMessage = Annotated[StrictStr, Field(min_length=1, max_length=1024)]


class _SSHBatchOutputModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )


def _validate_ssh_json_value(
    value: object,
    *,
    depth: int = 0,
    budget: list[int] | None = None,
) -> None:
    """Reject non-JSON values and cap recursive helper payload structures."""
    if budget is None:
        budget = [0]
    budget[0] += 1
    if budget[0] > _MAX_JSON_ITEMS or depth > _MAX_JSON_DEPTH:
        raise ValueError("SSH JSON value exceeds its structural budget")
    if value is None or type(value) is bool:
        return
    if type(value) is int:
        if abs(value) > _MAX_SAFE_JSON_INTEGER:
            raise ValueError("SSH JSON integer exceeds its safe range")
        return
    if type(value) is float:
        if not math.isfinite(value):
            raise ValueError("SSH JSON contains a non-finite number")
        return
    if isinstance(value, str):
        if len(value.encode("utf-8")) > _MAX_BATCH_OUTPUT_BYTES:
            raise ValueError("SSH JSON string exceeds its byte limit")
        return
    if isinstance(value, list):
        if len(value) > _MAX_JSON_ITEMS:
            raise ValueError("SSH JSON list exceeds its item limit")
        for item in value:
            _validate_ssh_json_value(item, depth=depth + 1, budget=budget)
        return
    if isinstance(value, dict):
        if len(value) > _MAX_JSON_ITEMS:
            raise ValueError("SSH JSON object exceeds its key limit")
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError("SSH JSON object contains a non-string key")
            _validate_ssh_json_value(key, depth=depth + 1, budget=budget)
            _validate_ssh_json_value(item, depth=depth + 1, budget=budget)
        return
    raise ValueError("SSH JSON contains an unsupported value")


def _validate_canonical_uuid(value: str, field: str) -> str:
    if str(UUID(value)) != value:
        raise ValueError(f"{field} must be a canonical UUID")
    return value


def _validate_timestamp(value: str, field: str) -> str:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"{field} must be an ISO timestamp") from exc
    if parsed.tzinfo is None:
        raise ValueError(f"{field} must include a timezone")
    return value


def _validate_proxy_origin(value: str, field: str) -> str:
    if not value or len(value) > 2048:
        raise ValueError(f"{field} exceeds the proxy URL limit")
    try:
        parsed = urlsplit(value)
        parsed.port
    except ValueError as exc:
        raise ValueError(f"{field} must be a valid HTTP(S) origin") from exc
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError(f"{field} must be a credential-free HTTP(S) origin")
    return value


class SSHHelperErrorOutput(_SSHBatchOutputModel):
    """One fixed, sanitized helper error field-set shared by operation types."""

    error: Annotated[StrictStr, Field(min_length=1, max_length=1024)]
    details: Annotated[StrictStr, Field(min_length=1, max_length=4096)] | None = None
    error_code: Annotated[StrictStr, Field(min_length=1, max_length=128)] | None = None
    suggestion: Annotated[StrictStr, Field(min_length=1, max_length=1024)] | None = None
    error_type: Literal[
        "authentication_failed", "connection_refused", "timeout", "host_unreachable", "unknown"
    ] | None = None
    status: Literal["unknown"] | None = None

    @model_validator(mode="after")
    def validate_error_fieldset(self) -> "SSHHelperErrorOutput":
        if type(self) is not SSHHelperErrorOutput:
            return self
        fields = set(self.model_fields_set)
        allowed = {
            frozenset({"error"}),
            frozenset({"error", "details"}),
            frozenset({"error", "error_code"}),
            frozenset({"error", "error_code", "details"}),
            frozenset({"error", "details", "suggestion"}),
            frozenset({"error", "error_type", "details", "suggestion"}),
            frozenset({"error", "status"}),
        }
        if frozenset(fields) not in allowed:
            raise ValueError("SSH helper error does not match a known field-set")
        if any(
            name in fields and getattr(self, name) is None
            for name in ("details", "error_code", "suggestion", "error_type", "status")
        ):
            raise ValueError("SSH helper error metadata must be omitted rather than null")
        return self


class SSHConfigureSuccessOutput(_SSHBatchOutputModel):
    """SSH proxy session successfully configured and bound to a node."""

    session_id: StrictStr
    node_name: _StrictNodeName
    connected: Literal[True]
    device_type: Annotated[StrictStr, Field(min_length=1, max_length=64)]
    host: Annotated[StrictStr, Field(min_length=1, max_length=253)]
    version: Annotated[StrictStr, Field(max_length=128)] | None
    proxy_url: Annotated[StrictStr, Field(min_length=1, max_length=2048)]
    proxy: Annotated[StrictStr, Field(min_length=1, max_length=128)]

    @model_validator(mode="after")
    def validate_configured_session(self) -> "SSHConfigureSuccessOutput":
        _validate_canonical_uuid(self.session_id, "session_id")
        _validate_proxy_origin(self.proxy_url, "proxy_url")
        if any(ord(char) < 32 or ord(char) == 127 for char in self.node_name + self.host):
            raise ValueError("SSH configure output contains a control character")
        return self


class SSHConfigureErrorOutput(SSHHelperErrorOutput):
    """Configure failure, optionally carrying a safe rebind state snapshot."""

    status: Literal["rebind_incomplete"] | None = None
    stage: Literal["previous_proxy_teardown"] | None = None
    previous_proxy_url: Annotated[StrictStr, Field(min_length=1, max_length=2048)] | None = None
    requested_proxy_url: Annotated[StrictStr, Field(min_length=1, max_length=2048)] | None = None
    previous_proxy_session_removed: bool | None = None
    mapping_preserved: Literal[True] | None = None
    target_session_state: Literal["unknown", "not_contacted", "not_connected"] | None = None

    @model_validator(mode="after")
    def validate_configure_error(self) -> "SSHConfigureErrorOutput":
        fields = set(self.model_fields_set)
        base_fields = fields - {
            "status",
            "stage",
            "previous_proxy_url",
            "requested_proxy_url",
            "previous_proxy_session_removed",
            "mapping_preserved",
            "target_session_state",
        }
        allowed_base = {
            frozenset({"error", "details"}),
            frozenset({"error", "error_code", "details"}),
            frozenset({"error", "details", "suggestion"}),
            frozenset({"error", "error_type", "details", "suggestion"}),
        }
        context_fields = {
            "status",
            "previous_proxy_url",
            "requested_proxy_url",
            "previous_proxy_session_removed",
            "mapping_preserved",
            "target_session_state",
        }
        teardown_fields = {
            "error",
            "status",
            "stage",
            "error_code",
            "details",
            "previous_proxy_url",
            "requested_proxy_url",
            "previous_proxy_session_removed",
            "mapping_preserved",
        }
        if any(
            name in fields and getattr(self, name) is None
            for name in fields - {"error"}
        ):
            raise ValueError("SSH configure error metadata must not be null")
        if fields == teardown_fields:
            if (
                self.status != "rebind_incomplete"
                or self.stage != "previous_proxy_teardown"
                or self.previous_proxy_session_removed is not False
                or self.mapping_preserved is not True
                or self.target_session_state is not None
            ):
                raise ValueError("SSH rebind teardown evidence is invalid")
        elif frozenset(base_fields) in allowed_base:
            has_context = context_fields.issubset(fields)
            if frozenset(fields - base_fields) not in {
                frozenset(),
                frozenset(context_fields),
            }:
                raise ValueError("SSH configure error has an unsupported rebind field-set")
            if has_context:
                if (
                    self.status != "rebind_incomplete"
                    or self.stage is not None
                    or self.previous_proxy_session_removed is None
                    or self.mapping_preserved is not True
                    or self.target_session_state is None
                ):
                    raise ValueError("SSH configure rebind context is incomplete")
            elif any(
                name in fields
                for name in (
                    "stage",
                    "previous_proxy_url",
                    "requested_proxy_url",
                    "previous_proxy_session_removed",
                    "mapping_preserved",
                    "target_session_state",
                )
            ):
                raise ValueError("SSH configure error has partial rebind context")
        else:
            raise ValueError("SSH configure error does not match a known field-set")
        for field in ("previous_proxy_url", "requested_proxy_url"):
            value = getattr(self, field)
            if value is not None:
                _validate_proxy_origin(value, field)
        return self


class SSHCommandProxyResultOutput(_SSHBatchOutputModel):
    """Command/config-set response normalized by the SSH proxy API model."""

    node_name: _StrictNodeName
    project_id: StrictStr
    completed: bool
    job_id: StrictStr
    output: StrictStr
    output_truncated: bool
    execution_time: StrictFloat | None
    started_at: Annotated[StrictStr, Field(min_length=1, max_length=64)]
    completed_at: Annotated[StrictStr, Field(max_length=64)] | None
    message: Annotated[StrictStr, Field(max_length=512)] | None
    error: Annotated[StrictStr, Field(min_length=1, max_length=1024)] | None
    error_code: Annotated[StrictStr, Field(min_length=1, max_length=64)] | None
    suggested_action: Annotated[StrictStr, Field(max_length=512)] | None
    output_omitted_due_to_batch_limit: Literal[True] | None = None

    @field_validator("started_at")
    @classmethod
    def validate_started_at(cls, value: str) -> str:
        return _validate_timestamp(value, "started_at")

    @field_validator("completed_at")
    @classmethod
    def validate_completed_at(cls, value: str | None) -> str | None:
        return _validate_timestamp(value, "completed_at") if value is not None else None

    @model_validator(mode="after")
    def validate_command_result(self) -> "SSHCommandProxyResultOutput":
        _validate_canonical_uuid(self.project_id, "project_id")
        _validate_canonical_uuid(self.job_id, "job_id")
        if len(self.output.encode("utf-8")) > 512 * 1024:
            raise ValueError("SSH command output exceeds the batch output limit")
        if self.execution_time is not None and (
            not math.isfinite(self.execution_time) or self.execution_time < 0
        ):
            raise ValueError("SSH command execution time must be finite and non-negative")
        if self.completed:
            if (
                self.completed_at is None
                or self.execution_time is None
                or self.error is not None
                or self.message is not None
                or self.error_code is not None
                or self.suggested_action is not None
            ):
                raise ValueError("completed SSH command response has inconsistent terminal metadata")
        elif self.error is None:
            if (
                self.completed_at is not None
                or self.execution_time is not None
                or not self.message
                or self.output
                or self.output_truncated
                or self.error_code is not None
                or self.suggested_action is not None
            ):
                raise ValueError("pending SSH command response has inconsistent job metadata")
        elif (
            self.completed_at is None
            or self.message is not None
            or self.error_code is None
            or self.suggested_action is None
        ):
            raise ValueError("failed SSH command response has inconsistent error metadata")
        if "output_omitted_due_to_batch_limit" in self.model_fields_set:
            if self.output_omitted_due_to_batch_limit is not True or not self.output_truncated or self.output:
                raise ValueError("SSH command output omission marker is inconsistent")
        return self


class SSHSessionNotConfiguredOutput(_SSHBatchOutputModel):
    """Legacy command helper result when no SSH session owner is found."""

    connected: Literal[False]
    node_name: _StrictNodeName
    project_id: StrictStr
    session_id: None
    device_type: None
    host: None
    buffer_size: Literal[0]
    total_commands: Literal[0]
    created_at: None
    persist: Literal[False]

    @model_validator(mode="after")
    def validate_missing_session(self) -> "SSHSessionNotConfiguredOutput":
        _validate_canonical_uuid(self.project_id, "project_id")
        return self


class SSHBufferReadSuccessOutput(_SSHBatchOutputModel):
    """Bounded SSH session buffer read returned by the proxy."""

    node_name: _StrictNodeName
    project_id: StrictStr
    output: StrictStr
    output_truncated: bool
    buffer_retention_truncated: bool
    diff_cursor_advanced: bool | None
    buffer_size: Annotated[StrictInt, Field(ge=0, le=64 * 1024 * 1024)]
    output_omitted_due_to_batch_limit: Literal[True] | None = None

    @model_validator(mode="after")
    def validate_buffer_result(self) -> "SSHBufferReadSuccessOutput":
        _validate_canonical_uuid(self.project_id, "project_id")
        if len(self.output.encode("utf-8")) > 512 * 1024:
            raise ValueError("SSH buffer output exceeds the batch output limit")
        if "output_omitted_due_to_batch_limit" in self.model_fields_set:
            if self.output_omitted_due_to_batch_limit is not True or not self.output_truncated or self.output:
                raise ValueError("SSH buffer output omission marker is inconsistent")
        return self


class SSHJobStatusSuccessOutput(_SSHBatchOutputModel):
    """Project/node-scoped job metadata with optional retained output."""

    job_id: StrictStr
    node_name: _StrictNodeName
    project_id: StrictStr
    status: Literal["running", "completed", "failed"]
    started_at: Annotated[StrictStr, Field(min_length=1, max_length=64)]
    completed_at: Annotated[StrictStr, Field(max_length=64)] | None
    execution_time: StrictFloat | None
    output_truncated: bool
    output_evicted: bool
    output_size_bytes: Annotated[StrictInt, Field(ge=0, le=256 * 1024)]
    output: Annotated[StrictStr, Field(max_length=512 * 1024)] | None = None
    error: Annotated[StrictStr, Field(min_length=1, max_length=1024)] | None = None
    output_omitted_due_to_batch_limit: Literal[True] | None = None

    @field_validator("started_at")
    @classmethod
    def validate_started_at(cls, value: str) -> str:
        return _validate_timestamp(value, "started_at")

    @field_validator("completed_at")
    @classmethod
    def validate_completed_at(cls, value: str | None) -> str | None:
        return _validate_timestamp(value, "completed_at") if value is not None else None

    @model_validator(mode="after")
    def validate_job_status(self) -> "SSHJobStatusSuccessOutput":
        _validate_canonical_uuid(self.job_id, "job_id")
        _validate_canonical_uuid(self.project_id, "project_id")
        if self.execution_time is not None and (
            not math.isfinite(self.execution_time) or self.execution_time < 0
        ):
            raise ValueError("SSH job execution time must be finite and non-negative")
        if self.status == "running":
            if self.completed_at is not None or self.execution_time is not None:
                raise ValueError("running SSH job cannot include terminal timing")
        elif self.completed_at is None:
            raise ValueError("terminal SSH job is missing its completion timestamp")
        elif self.execution_time is None:
            raise ValueError("terminal SSH job is missing its execution time")
        if self.output_evicted and self.output_size_bytes != 0:
            raise ValueError("evicted SSH job output must report zero retained bytes")
        if self.output_evicted and not self.output_truncated:
            raise ValueError("evicted SSH job output must be marked truncated")
        if self.error is not None and self.status != "failed":
            raise ValueError("only failed SSH jobs may include an error")
        if "output" in self.model_fields_set:
            if self.output is None:
                raise ValueError("SSH job output must be omitted rather than null")
            output_bytes = len(self.output.encode("utf-8"))
            if output_bytes > self.output_size_bytes:
                raise ValueError("SSH job output exceeds its retained byte count")
            if not self.output_truncated and output_bytes != self.output_size_bytes:
                raise ValueError("untruncated SSH job output must match its retained byte count")
        if "error" in self.model_fields_set and "output" not in self.model_fields_set:
            raise ValueError("SSH job error text requires explicitly requested output")
        if "error" in self.model_fields_set and (self.error is None or not self.error):
            raise ValueError("SSH job error must be omitted rather than empty")
        if "output_omitted_due_to_batch_limit" in self.model_fields_set:
            if (
                self.output_omitted_due_to_batch_limit is not True
                or not self.output_truncated
                or self.output not in {None, ""}
            ):
                raise ValueError("SSH job output omission marker is inconsistent")
        return self


class SSHJobStatusLookupErrorOutput(_SSHBatchOutputModel):
    """A bounded proxy error while looking up a node-scoped job."""

    error: Annotated[StrictStr, Field(min_length=1, max_length=256)]
    error_code: Literal["job_not_found", "proxy_error"]
    status: Literal["not_found", "unknown"]
    project_id: StrictStr
    job_id: StrictStr
    node_name: _StrictNodeName
    details: Annotated[StrictStr, Field(min_length=1, max_length=256)]

    @model_validator(mode="after")
    def validate_lookup_error(self) -> "SSHJobStatusLookupErrorOutput":
        _validate_canonical_uuid(self.project_id, "project_id")
        _validate_canonical_uuid(self.job_id, "job_id")
        if (self.error_code, self.status) not in {
            ("job_not_found", "not_found"),
            ("proxy_error", "unknown"),
        }:
            raise ValueError("SSH job lookup error code and status disagree")
        return self


class SSHJobWaitStateOutput(_SSHBatchOutputModel):
    """The sanitized bounded polling metadata nested in a job_wait result."""

    status: Literal["reached", "timed_out", "not_found", "unknown", "read_error"]
    target_state: Literal["terminal"]
    observed_state: Literal["running", "terminal"] | None
    state_observed: bool
    read_count: Annotated[StrictInt, Field(ge=1, le=512)]
    elapsed_seconds: Annotated[StrictFloat, Field(ge=0, le=140)]
    read_error_type: Annotated[StrictStr, Field(min_length=1, max_length=128)] | None

    @model_validator(mode="after")
    def validate_wait_state(self) -> "SSHJobWaitStateOutput":
        if not math.isfinite(self.elapsed_seconds):
            raise ValueError("SSH wait elapsed time must be finite")
        if self.state_observed != (self.observed_state is not None):
            raise ValueError("SSH wait observation flag does not match its observed state")
        if (self.status == "read_error") != (self.read_error_type is not None):
            raise ValueError("SSH wait read-error metadata is inconsistent")
        if self.status == "reached" and self.observed_state != "terminal":
            raise ValueError("reached SSH job wait must observe the terminal target state")
        if self.status == "not_found" and self.state_observed:
            raise ValueError("missing SSH job cannot have an observed state")
        return self


class SSHJobWaitResultOutput(_SSHBatchOutputModel):
    """Bounded job wait result and its exact-scope final status snapshot."""

    status: Literal[
        "running", "completed", "failed", "timed_out", "not_found", "unknown", "read_error"
    ]
    wait_status: Literal["reached", "timed_out", "not_found", "unknown", "read_error"]
    job_status: Literal["running", "completed", "failed", "not_found", "unknown"] | None
    project_id: StrictStr
    node_name: _StrictNodeName
    job_id: StrictStr
    wait: SSHJobWaitStateOutput
    started_at: Annotated[StrictStr, Field(min_length=1, max_length=64)] | None = None
    completed_at: Annotated[StrictStr, Field(max_length=64)] | None = None
    execution_time: StrictFloat | None = None
    output_size_bytes: Annotated[StrictInt, Field(ge=0, le=256 * 1024)] | None = None
    output_truncated: bool | None = None
    output_evicted: bool | None = None
    error_code: Annotated[StrictStr, Field(min_length=1, max_length=128)] | None = None
    read_error_type: Annotated[StrictStr, Field(min_length=1, max_length=128)] | None = None

    @field_validator("started_at")
    @classmethod
    def validate_started_at(cls, value: str | None) -> str | None:
        return _validate_timestamp(value, "started_at") if value is not None else None

    @field_validator("completed_at")
    @classmethod
    def validate_completed_at(cls, value: str | None) -> str | None:
        return _validate_timestamp(value, "completed_at") if value is not None else None

    @model_validator(mode="after")
    def validate_wait_result(self) -> "SSHJobWaitResultOutput":
        _validate_canonical_uuid(self.project_id, "project_id")
        _validate_canonical_uuid(self.job_id, "job_id")
        if self.wait.status != self.wait_status:
            raise ValueError("SSH job wait status disagrees with nested polling metadata")
        expected_status = self.job_status if self.wait_status == "reached" else self.wait_status
        if self.status != expected_status:
            raise ValueError("SSH job wait status disagrees with its final job state")
        if self.wait_status == "reached" and self.job_status not in {"completed", "failed"}:
            raise ValueError("reached SSH wait must include a terminal job status")
        if self.wait_status == "reached" and (
            self.completed_at is None or self.execution_time is None
        ):
            raise ValueError("reached SSH wait requires terminal timing metadata")
        if self.wait_status == "timed_out" and (
            self.job_status != "running"
            or self.completed_at is not None
            or self.execution_time is not None
        ):
            raise ValueError("timed-out SSH wait must preserve a running job state")
        if self.wait_status == "read_error":
            if self.read_error_type is None or self.wait.read_error_type != self.read_error_type:
                raise ValueError("SSH wait read-error type is inconsistent")
        elif "read_error_type" in self.model_fields_set:
            raise ValueError("SSH wait read-error type must be omitted outside read_error")
        if self.execution_time is not None and (
            not math.isfinite(self.execution_time) or self.execution_time < 0
        ):
            raise ValueError("SSH job wait execution time must be finite and non-negative")
        if self.output_evicted is True and self.output_size_bytes != 0:
            raise ValueError("evicted SSH job output must report zero retained bytes")
        if any(
            name in self.model_fields_set and getattr(self, name) is None
            for name in ("output_size_bytes", "output_truncated", "output_evicted")
        ):
            raise ValueError("SSH job wait output metadata must not be null")
        if present_metadata and self.started_at is None:
            raise ValueError("SSH job wait status snapshot is missing its start time")
        if "error_code" in self.model_fields_set and self.error_code is None:
            raise ValueError("SSH job wait error code must be omitted rather than null")
        metadata_fields = {
            "started_at",
            "completed_at",
            "execution_time",
            "output_size_bytes",
            "output_truncated",
            "output_evicted",
        }
        present_metadata = metadata_fields.intersection(self.model_fields_set)
        if present_metadata and present_metadata != metadata_fields:
            raise ValueError("SSH job wait metadata must be copied as one complete snapshot")
        if self.wait_status in {"reached", "timed_out"} and present_metadata != metadata_fields:
            raise ValueError("observed SSH job state requires its complete status metadata")
        if self.wait_status == "not_found":
            if self.error_code != "job_not_found" or present_metadata:
                raise ValueError("missing SSH job metadata is inconsistent")
        elif self.wait_status == "read_error":
            if self.error_code is None:
                raise ValueError("SSH job read error requires an error code")
        elif self.wait_status == "unknown" and self.error_code is None:
            raise ValueError("unknown SSH job wait state requires an error code")
        return self


class SSHJobWaitEarlyErrorOutput(_SSHBatchOutputModel):
    """Input/scope error emitted before the polling state machine starts."""

    status: Literal["read_error"]
    error: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    wait_status: Literal["read_error"] | None = None
    error_code: Literal["project_scope_required"] | None = None
    job_id: StrictStr | None = None
    node_name: _StrictNodeName | None = None

    @model_validator(mode="after")
    def validate_early_error(self) -> "SSHJobWaitEarlyErrorOutput":
        fields = set(self.model_fields_set)
        if fields == {"status", "error"}:
            if self.error not in {"Invalid node name", "Invalid job ID", "Invalid wait timeout"}:
                raise ValueError("SSH job wait input error is not recognized")
            return self
        if fields == {"status", "wait_status", "error_code", "error", "job_id", "node_name"}:
            if (
                self.wait_status != "read_error"
                or self.error_code != "project_scope_required"
                or self.job_id is None
                or self.node_name is None
            ):
                raise ValueError("SSH job wait scope error is incomplete")
            _validate_canonical_uuid(self.job_id, "job_id")
            return self
        raise ValueError("SSH job wait early error does not match a known field-set")


class SSHDisconnectSuccessOutput(_SSHBatchOutputModel):
    """Idempotent SSH session disconnect result."""

    status: Literal["success"]
    message: Annotated[StrictStr, Field(min_length=1, max_length=256)]


SSHHelperPayload = Union[
    SSHHelperErrorOutput,
    SSHConfigureSuccessOutput,
    SSHConfigureErrorOutput,
    SSHCommandProxyResultOutput,
    SSHSessionNotConfiguredOutput,
    SSHBufferReadSuccessOutput,
    SSHJobStatusSuccessOutput,
    SSHJobStatusLookupErrorOutput,
    SSHJobWaitResultOutput,
    SSHJobWaitEarlyErrorOutput,
    SSHDisconnectSuccessOutput,
]


class SSHBatchSkippedResult(_SSHBatchOutputModel):
    """One validation/policy/deadline result that was not dispatched."""

    operation_index: _StrictBatchIndex
    operation_type: SSHOperationType | None
    node_name: _StrictNodeName | None
    target: dict[StrictStr, StrictStr]
    success: Literal[False]
    status: Literal["not_attempted"]
    skipped: Literal[True]
    reason: _StrictBatchMessage

    @model_validator(mode="after")
    def validate_target(self) -> "SSHBatchSkippedResult":
        if self.node_name is None:
            if self.target:
                raise ValueError("an absent SSH node name cannot have a target")
        elif self.target != {"node_name": self.node_name}:
            raise ValueError("SSH skipped target must match its node name")
        if any(ord(char) < 32 or ord(char) == 127 for char in self.node_name or ""):
            raise ValueError("SSH node name contains a control character")
        return self


class SSHBatchResultBase(_SSHBatchOutputModel):
    """Fields copied onto a classified operation result."""

    operation_index: _StrictBatchIndex
    operation_type: SSHOperationType
    node_name: _StrictNodeName
    target: dict[StrictStr, StrictStr]
    success: bool
    job_id: Annotated[StrictStr, Field(pattern=r"^[0-9a-f-]{36}$")] | None = None
    job_status: Annotated[StrictStr, Field(max_length=32)] | None = None
    wait_status: Literal[
        "reached", "timed_out", "not_found", "unknown", "read_error"
    ] | None = None
    error_code: Annotated[StrictStr, Field(min_length=1, max_length=128)] | None = None

    @model_validator(mode="after")
    def validate_copied_metadata(self) -> "SSHBatchResultBase":
        if self.target != {"node_name": self.node_name}:
            raise ValueError("SSH operation target must match its node name")
        if any(ord(char) < 32 or ord(char) == 127 for char in self.node_name):
            raise ValueError("SSH node name contains a control character")
        if "job_id" in self.model_fields_set:
            if self.job_id is None or str(UUID(self.job_id)) != self.job_id:
                raise ValueError("SSH batch job ID must be a canonical UUID")
        if self.operation_type not in {"job_status", "job_wait"} and any(
            name in self.model_fields_set for name in ("job_status", "wait_status", "error_code")
        ):
            raise ValueError("job metadata is only valid for a job operation")
        if self.operation_type != "job_wait" and "wait_status" in self.model_fields_set:
            raise ValueError("wait_status is only valid for a job_wait operation")
        if self.job_status is not None and self.job_status not in _SSH_JOB_STATES:
            raise ValueError("SSH batch contains an unsupported job status")
        if self.operation_type == "job_status" and self.job_status == "read_error":
            raise ValueError("read_error is only valid as a job_wait read status")
        return self


class SSHBatchCompletedResult(SSHBatchResultBase):
    status: Literal["completed"]
    success: Literal[True]
    result: SSHHelperPayload

    @model_validator(mode="after")
    def validate_result_json(self) -> "SSHBatchCompletedResult":
        _validate_ssh_json_value(self.result.model_dump(exclude_unset=True))
        return self


class SSHBatchPendingResult(SSHBatchResultBase):
    status: Literal["pending"]
    success: Literal[False]
    result: SSHHelperPayload

    @model_validator(mode="after")
    def validate_result_json(self) -> "SSHBatchPendingResult":
        _validate_ssh_json_value(self.result.model_dump(exclude_unset=True))
        return self


class SSHBatchFailedResult(SSHBatchResultBase):
    status: Literal["failed"]
    success: Literal[False]
    error: StrictStr | None = None
    details: StrictStr | None = None
    result: SSHHelperPayload

    @model_validator(mode="after")
    def validate_result_json(self) -> "SSHBatchFailedResult":
        _validate_ssh_json_value(self.result.model_dump(exclude_unset=True))
        for field in ("error", "details"):
            if field in self.model_fields_set and getattr(self, field) is None:
                raise ValueError("optional failure text must be omitted rather than null")
        return self


class SSHBatchUncertainResult(SSHBatchResultBase):
    status: Literal["uncertain"]
    success: Literal[False]
    error: Literal[_SSH_BATCH_UNCLASSIFIED_ERROR]
    result: SSHHelperPayload | StrictStr

    @model_validator(mode="after")
    def validate_result_json(self) -> "SSHBatchUncertainResult":
        payload = (
            self.result.model_dump(exclude_unset=True)
            if isinstance(self.result, _SSHBatchOutputModel)
            else self.result
        )
        _validate_ssh_json_value(payload)
        return self


class SSHBatchExceptionUncertainResult(_SSHBatchOutputModel):
    """Fixed outer result for a deadline or unexpected helper exception."""

    operation_index: _StrictBatchIndex
    operation_type: SSHOperationType
    node_name: _StrictNodeName
    target: dict[StrictStr, StrictStr]
    success: Literal[False]
    status: Literal["uncertain"]
    error_type: Literal["BatchDeadlineExceeded", "UnexpectedError"]
    error: _StrictBatchMessage

    @model_validator(mode="after")
    def validate_target(self) -> "SSHBatchExceptionUncertainResult":
        if self.target != {"node_name": self.node_name}:
            raise ValueError("SSH operation target must match its node name")
        expected_error = (
            _SSH_BATCH_DEADLINE_ERROR
            if self.error_type == "BatchDeadlineExceeded"
            else _SSH_BATCH_EXCEPTION_ERROR
        )
        if self.error != expected_error:
            raise ValueError("SSH batch exception message does not match its error type")
        return self


SSHBatchOperationResult = Union[
    SSHBatchSkippedResult,
    SSHBatchCompletedResult,
    SSHBatchPendingResult,
    SSHBatchFailedResult,
    SSHBatchUncertainResult,
    SSHBatchExceptionUncertainResult,
]


class SSHBatchValidationError(_SSHBatchOutputModel):
    operation_index: _StrictBatchIndex | None
    message: _StrictBatchMessage


class SSHBatchInvalidWrapperOutput(_SSHBatchOutputModel):
    """ValueError envelope returned by the public MCP wrapper."""

    status: Literal["invalid_request"]
    error: Literal["invalid_ssh_batch"]
    message: _StrictBatchMessage

    @model_validator(mode="after")
    def validate_wrapper_message(self) -> "SSHBatchInvalidWrapperOutput":
        if self.message not in _SSH_BATCH_WRAPPER_VALIDATION_MESSAGES:
            raise ValueError("SSH wrapper validation message is not recognized")
        return self


class SSHBatchInvalidOutput(_SSHBatchOutputModel):
    """Preflight/helper validation envelope with one skipped result per input."""

    status: Literal["invalid_request"]
    validation_error: SSHBatchValidationError
    completed: list[StrictInt] = Field(max_length=_MAX_OPERATIONS)
    failed: list[StrictInt] = Field(max_length=_MAX_OPERATIONS)
    pending: list[StrictInt] = Field(max_length=_MAX_OPERATIONS)
    uncertain: list[StrictInt] = Field(max_length=_MAX_OPERATIONS)
    not_attempted: list[StrictInt] = Field(max_length=_MAX_OPERATIONS)
    skipped: list[StrictInt] = Field(max_length=_MAX_OPERATIONS)
    results: list[SSHBatchSkippedResult] = Field(max_length=_MAX_OPERATIONS)
    total_operations: Annotated[StrictInt, Field(ge=0, le=_MAX_OPERATIONS)]
    execution_time: Annotated[StrictFloat, Field(ge=0)]
    warnings: list[StrictStr] = Field(min_length=1, max_length=1)

    @model_validator(mode="after")
    def validate_invalid_batch(self) -> "SSHBatchInvalidOutput":
        if any((self.completed, self.failed, self.pending, self.uncertain)):
            raise ValueError("an invalid SSH batch cannot have attempted operation outcomes")
        expected = list(range(self.total_operations))
        if self.not_attempted != expected or self.skipped != expected:
            raise ValueError("invalid SSH batch indices must all be not_attempted")
        if [item.operation_index for item in self.results] != expected:
            raise ValueError("invalid SSH batch results must cover each operation in order")
        if any(item.reason != _SSH_BATCH_INVALID_REASON for item in self.results):
            raise ValueError("invalid SSH batch result has an unexpected skip reason")
        if self.warnings != [_SSH_BATCH_INVALID_WARNING]:
            raise ValueError("invalid SSH batch warning does not match the helper contract")
        if self.validation_error.operation_index is None:
            if self.total_operations != 0:
                raise ValueError("only a non-list SSH request may omit its validation index")
        elif self.validation_error.operation_index >= self.total_operations:
            raise ValueError("SSH validation index is outside the input batch")
        if not math.isfinite(self.execution_time):
            raise ValueError("SSH batch execution time must be finite")
        return self


class SSHBatchTooManyOutput(_SSHBatchOutputModel):
    """Defensive internal envelope for calls bypassing the public input adapter."""

    status: Literal["invalid_request"]
    validation_error: SSHBatchValidationError
    completed: list[StrictInt] = Field(max_length=0)
    failed: list[StrictInt] = Field(max_length=0)
    pending: list[StrictInt] = Field(max_length=0)
    uncertain: list[StrictInt] = Field(max_length=0)
    not_attempted: list[StrictInt] = Field(max_length=0)
    skipped: list[StrictInt] = Field(max_length=0)
    not_attempted_count: Annotated[
        StrictInt,
        Field(gt=_MAX_OPERATIONS, le=_MAX_SAFE_JSON_INTEGER),
    ]
    results: list[StrictStr] = Field(max_length=0)
    total_operations: Annotated[
        StrictInt,
        Field(gt=_MAX_OPERATIONS, le=_MAX_SAFE_JSON_INTEGER),
    ]
    execution_time: Annotated[StrictFloat, Field(ge=0)]
    warnings: list[StrictStr] = Field(min_length=1, max_length=1)

    @model_validator(mode="after")
    def validate_too_many(self) -> "SSHBatchTooManyOutput":
        if self.validation_error.operation_index is not None:
            raise ValueError("oversized SSH batch must not identify an operation index")
        if self.validation_error.message != "Batch exceeds the 32 operation limit.":
            raise ValueError("oversized SSH batch validation message is invalid")
        if self.not_attempted_count != self.total_operations:
            raise ValueError("oversized SSH batch count does not match its operation count")
        if self.warnings != [_SSH_BATCH_TOO_MANY_WARNING]:
            raise ValueError("oversized SSH batch warning does not match the helper contract")
        if not math.isfinite(self.execution_time):
            raise ValueError("SSH batch execution time must be finite")
        return self


class SSHBatchBlockedOutput(_SSHBatchOutputModel):
    """Whole-batch read-only policy block."""

    status: Literal["blocked_by_policy"]
    mutation_policy: Literal["read_only"]
    message: Literal[_SSH_BATCH_BLOCKED_MESSAGE]
    blocked_operations: list[_StrictBatchIndex] = Field(min_length=1, max_length=_MAX_OPERATIONS)
    completed: list[StrictInt] = Field(max_length=0)
    failed: list[StrictInt] = Field(max_length=0)
    pending: list[StrictInt] = Field(max_length=0)
    uncertain: list[StrictInt] = Field(max_length=0)
    not_attempted: list[StrictInt] = Field(max_length=_MAX_OPERATIONS)
    skipped: list[StrictInt] = Field(max_length=_MAX_OPERATIONS)
    results: list[SSHBatchSkippedResult] = Field(max_length=_MAX_OPERATIONS)
    total_operations: Annotated[StrictInt, Field(ge=1, le=_MAX_OPERATIONS)]
    execution_time: Annotated[StrictFloat, Field(ge=0)]

    @model_validator(mode="after")
    def validate_policy_block(self) -> "SSHBatchBlockedOutput":
        expected = list(range(self.total_operations))
        if self.blocked_operations != sorted(set(self.blocked_operations)):
            raise ValueError("blocked SSH operation indices must be unique and ordered")
        if self.not_attempted != expected or self.skipped != expected:
            raise ValueError("read-only policy must skip the entire SSH batch")
        if [item.operation_index for item in self.results] != expected:
            raise ValueError("read-only SSH results must cover each operation in order")
        command_indices = [
            item.operation_index
            for item in self.results
            if item.operation_type == "command"
        ]
        if self.blocked_operations != command_indices:
            raise ValueError("blocked SSH operation list must match every command result")
        for item in self.results:
            if item.operation_type is None or item.node_name is None:
                raise ValueError("read-only SSH result is missing its validated operation identity")
            expected_reason = (
                _SSH_BATCH_BLOCKED_COMMAND_REASON
                if item.operation_index in self.blocked_operations
                else _SSH_BATCH_BLOCKED_OTHER_REASON
            )
            if item.operation_type == "command":
                if item.operation_index not in self.blocked_operations:
                    raise ValueError("every arbitrary command must be listed as blocked")
            elif item.operation_index in self.blocked_operations:
                raise ValueError("only arbitrary commands can be listed as blocked")
            if item.reason != expected_reason:
                raise ValueError("read-only SSH result has an unexpected skip reason")
        if not math.isfinite(self.execution_time):
            raise ValueError("SSH batch execution time must be finite")
        return self


class SSHBatchNormalOutput(_SSHBatchOutputModel):
    """Sequential, non-transactional batch execution result."""

    status: Literal[
        "success", "partial_or_uncertain", "pending", "uncertain", "failure"
    ]
    completed: list[_StrictBatchIndex] = Field(max_length=_MAX_OPERATIONS)
    failed: list[_StrictBatchIndex] = Field(max_length=_MAX_OPERATIONS)
    pending: list[_StrictBatchIndex] = Field(max_length=_MAX_OPERATIONS)
    uncertain: list[_StrictBatchIndex] = Field(max_length=_MAX_OPERATIONS)
    not_attempted: list[_StrictBatchIndex] = Field(max_length=_MAX_OPERATIONS)
    skipped: list[_StrictBatchIndex] = Field(max_length=_MAX_OPERATIONS)
    results: list[SSHBatchOperationResult] = Field(max_length=_MAX_OPERATIONS)
    total_operations: Annotated[StrictInt, Field(ge=0, le=_MAX_OPERATIONS)]
    execution_time: Annotated[StrictFloat, Field(ge=0)]
    warnings: list[StrictStr] = Field(min_length=4, max_length=4)

    @model_validator(mode="after")
    def validate_normal_batch(self) -> "SSHBatchNormalOutput":
        groups = {
            "completed": self.completed,
            "failed": self.failed,
            "pending": self.pending,
            "uncertain": self.uncertain,
            "not_attempted": self.not_attempted,
        }
        if any(values != sorted(set(values)) for values in groups.values()):
            raise ValueError("SSH batch operation index lists must be unique and ordered")
        if self.skipped != self.not_attempted:
            raise ValueError("SSH batch skipped indices must match not_attempted")
        all_indices = [index for values in groups.values() for index in values]
        if sorted(all_indices) != list(range(self.total_operations)):
            raise ValueError("SSH batch index groups must partition all operations")
        if [item.operation_index for item in self.results] != list(range(self.total_operations)):
            raise ValueError("SSH batch results must cover each operation in order")

        expected_by_status = {
            "completed": self.completed,
            "failed": self.failed,
            "pending": self.pending,
            "uncertain": self.uncertain,
            "not_attempted": self.not_attempted,
        }
        observed: dict[str, list[int]] = {name: [] for name in expected_by_status}
        for item in self.results:
            if item.operation_type is None or item.node_name is None:
                raise ValueError("normal SSH result is missing its validated operation identity")
            observed[item.status].append(item.operation_index)
            if item.status == "not_attempted" and item.reason == _SSH_BATCH_INVALID_REASON:
                raise ValueError("normal SSH result cannot use the preflight invalidation reason")
        if observed != expected_by_status:
            raise ValueError("SSH batch index groups disagree with result statuses")

        first_not_attempted = min(self.not_attempted, default=self.total_operations)
        if self.not_attempted and self.not_attempted != list(
            range(first_not_attempted, self.total_operations)
        ):
            raise ValueError("not_attempted SSH operations must form a suffix")
        if self.warnings != list(_SSH_BATCH_WARNINGS):
            raise ValueError("SSH batch warnings do not match the fixed contract")
        if not math.isfinite(self.execution_time):
            raise ValueError("SSH batch execution time must be finite")

        if len(self.completed) == self.total_operations:
            expected_status = "success"
        elif self.completed:
            expected_status = "partial_or_uncertain"
        elif self.pending:
            expected_status = "pending"
        elif self.uncertain:
            expected_status = "uncertain"
        else:
            expected_status = "failure"
        if self.status != expected_status:
            raise ValueError("SSH batch overall status disagrees with its operation outcomes")
        return self


SSHBatchOutput = Union[
    SSHBatchInvalidWrapperOutput,
    SSHBatchInvalidOutput,
    SSHBatchTooManyOutput,
    SSHBatchBlockedOutput,
    SSHBatchNormalOutput,
]


class SSHBatchInvalidResponseOutput(_SSHBatchOutputModel):
    """Redacted parser fallback; never reflects an invalid helper/body payload."""

    status: Literal["invalid_response"]
    failure_category: Literal["ssh_batch_output_limit", "ssh_batch_output_invalid"]


def parse_ssh_helper_output(
    operation_type: str,
    payload: object,
    *,
    node_name: str | None = None,
    job_id: str | None = None,
) -> SSHHelperPayload:
    """Select and validate the helper payload family for one SSH operation."""
    if operation_type not in {
        "configure", "command", "read", "job_status", "job_wait", "disconnect"
    } or not isinstance(payload, dict):
        raise ValueError("SSH helper output must be an object for a known operation")

    if operation_type == "configure":
        if payload.get("status") == "rebind_incomplete":
            result: SSHHelperPayload = SSHConfigureErrorOutput.model_validate(
                payload, strict=True
            )
        elif "connected" in payload:
            result = SSHConfigureSuccessOutput.model_validate(payload, strict=True)
        else:
            result = SSHHelperErrorOutput.model_validate(payload, strict=True)
    elif operation_type == "command":
        if "completed" in payload:
            result = SSHCommandProxyResultOutput.model_validate(payload, strict=True)
        elif "connected" in payload:
            result = SSHSessionNotConfiguredOutput.model_validate(payload, strict=True)
        else:
            result = SSHHelperErrorOutput.model_validate(payload, strict=True)
    elif operation_type == "read":
        if "buffer_size" in payload:
            result = SSHBufferReadSuccessOutput.model_validate(payload, strict=True)
        else:
            result = SSHHelperErrorOutput.model_validate(payload, strict=True)
    elif operation_type == "job_status":
        status_value = payload.get("status")
        if isinstance(status_value, str) and status_value in {"running", "completed", "failed"}:
            result = SSHJobStatusSuccessOutput.model_validate(payload, strict=True)
        elif (
            isinstance(status_value, str)
            and status_value in {"not_found", "unknown"}
            and "project_id" in payload
        ):
            result = SSHJobStatusLookupErrorOutput.model_validate(payload, strict=True)
        else:
            result = SSHHelperErrorOutput.model_validate(payload, strict=True)
    elif operation_type == "job_wait":
        if "wait" in payload:
            result = SSHJobWaitResultOutput.model_validate(payload, strict=True)
        elif payload.get("status") == "read_error":
            result = SSHJobWaitEarlyErrorOutput.model_validate(payload, strict=True)
        else:
            result = SSHHelperErrorOutput.model_validate(payload, strict=True)
    elif payload.get("status") == "success":
        result = SSHDisconnectSuccessOutput.model_validate(payload, strict=True)
    else:
        result = SSHHelperErrorOutput.model_validate(payload, strict=True)

    if node_name is not None and getattr(result, "node_name", node_name) != node_name:
        raise ValueError("SSH helper output node identity does not match the operation")
    if job_id is not None and getattr(result, "job_id", job_id) != job_id:
        raise ValueError("SSH helper output job identity does not match the operation")
    if operation_type == "disconnect" and isinstance(result, SSHDisconnectSuccessOutput):
        expected_messages = {
            f"No active SSH session for {node_name}",
            f"Disconnected SSH session for {node_name}",
        }
        if node_name is not None and result.message not in expected_messages:
            raise ValueError("SSH disconnect message does not match the node operation")
    return result


def validate_ssh_batch_outer_output(payload: object) -> SSHBatchOutput:
    """Validate the outer SSH batch envelopes and their declared field-sets."""
    if not isinstance(payload, dict):
        raise ValueError("SSH batch output must be a JSON object")
    status = payload.get("status")
    if status == "invalid_request":
        if payload.get("error") == "invalid_ssh_batch":
            return SSHBatchInvalidWrapperOutput.model_validate(payload, strict=True)
        if "not_attempted_count" in payload:
            return SSHBatchTooManyOutput.model_validate(payload, strict=True)
        return SSHBatchInvalidOutput.model_validate(payload, strict=True)
    if status == "blocked_by_policy":
        return SSHBatchBlockedOutput.model_validate(payload, strict=True)
    if isinstance(status, str) and status in _SSH_BATCH_STATUS_VALUES:
        return SSHBatchNormalOutput.model_validate(payload, strict=True)
    raise ValueError("SSH batch output has an unsupported status")


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key in SSH batch output")
        result[key] = value
    return result


def _reject_nonstandard_json_constant(value: str) -> None:
    raise ValueError(f"non-standard JSON constant: {value}")


def _classify_ssh_helper_output(operation_type: str, payload: dict[str, object]) -> str:
    """Mirror the existing batch classifier to cross-check its reported status."""
    if operation_type == "job_status":
        if payload.get("status") == "not_found" or payload.get("error_code") == "job_not_found":
            return "failed"
        if payload.get("error"):
            return "uncertain"
        if payload.get("status") in {"completed", "failed", "running"}:
            return {
                "completed": "completed",
                "failed": "failed",
                "running": "pending",
            }[payload["status"]]
        return "uncertain"
    if operation_type == "job_wait":
        if payload.get("wait_status") == "not_found":
            return "failed"
        if payload.get("wait_status") in {"read_error", "unknown"}:
            return "uncertain"
        if payload.get("wait_status") == "timed_out":
            return "pending"
        if payload.get("wait_status") == "reached":
            if payload.get("job_status") in {"completed", "failed"}:
                return str(payload["job_status"])
        return "uncertain"
    if payload.get("error"):
        return "failed"
    if operation_type == "configure":
        return "completed" if payload.get("connected") is True else "uncertain"
    if operation_type == "command":
        if payload.get("completed") is True:
            return "completed"
        if payload.get("completed") is False and payload.get("job_id"):
            return "pending"
        return "uncertain"
    if operation_type == "read":
        return (
            "completed"
            if isinstance(payload.get("output"), str)
            and isinstance(payload.get("buffer_size"), int)
            and not isinstance(payload.get("buffer_size"), bool)
            else "uncertain"
        )
    if operation_type == "disconnect":
        return "completed" if payload.get("status") == "success" else "uncertain"
    return "uncertain"


def _validate_nested_batch_results(batch: SSHBatchNormalOutput) -> None:
    """Enforce helper family, status, identity, and copied metadata parity."""
    for item in batch.results:
        if isinstance(item, (SSHBatchSkippedResult, SSHBatchExceptionUncertainResult)):
            continue
        if isinstance(item, SSHBatchUncertainResult) and isinstance(item.result, str):
            raise ValueError("raw malformed SSH helper output cannot be returned")
        if not isinstance(item.result, _SSHBatchOutputModel):
            raise ValueError("SSH batch result is missing a strict helper model")
        raw_result = item.result.model_dump(exclude_unset=True)
        helper = parse_ssh_helper_output(
            item.operation_type,
            raw_result,
            node_name=item.node_name,
            job_id=item.job_id,
        )
        helper_payload = helper.model_dump(exclude_unset=True)
        expected_status = _classify_ssh_helper_output(item.operation_type, helper_payload)
        if item.status != expected_status:
            raise ValueError("SSH operation outcome status disagrees with its helper result")

        result_fields = item.model_fields_set
        nested_job_id = helper_payload.get("job_id")
        if nested_job_id:
            if "job_id" not in result_fields or item.job_id != nested_job_id:
                raise ValueError("SSH operation job ID does not match its helper result")
        elif "job_id" in result_fields:
            raise ValueError("SSH operation job ID has no matching helper job")

        if item.operation_type in {"job_status", "job_wait"}:
            expected_job_status = helper_payload.get(
                "job_status", helper_payload.get("status")
            )
            if "job_status" not in result_fields or item.job_status != expected_job_status:
                raise ValueError("SSH operation job status does not match its helper result")
            if item.operation_type == "job_wait":
                if (
                    "wait_status" not in result_fields
                    or item.wait_status != helper_payload.get("wait_status")
                ):
                    raise ValueError("SSH operation wait status does not match its helper result")
            elif "wait_status" in result_fields:
                raise ValueError("job_status operation cannot include wait_status")
            nested_error_code = helper_payload.get("error_code")
            if nested_error_code:
                if "error_code" not in result_fields or item.error_code != nested_error_code:
                    raise ValueError("SSH operation error code does not match its helper result")
            elif "error_code" in result_fields:
                raise ValueError("SSH operation has an unsubstantiated error code")

        if isinstance(item, SSHBatchFailedResult):
            failure_message = helper_payload.get("error")
            if not failure_message and item.operation_type == "job_status":
                if helper_payload.get("status") == "failed":
                    failure_message = "SSH job reached terminal failed status."
            elif not failure_message and item.operation_type == "job_wait":
                if helper_payload.get("job_status") == "failed":
                    failure_message = "SSH job reached terminal failed status."
                elif helper_payload.get("wait_status") == "not_found":
                    failure_message = (
                        "SSH job was not found in the requested project/node scope."
                    )
            if failure_message:
                if "error" not in result_fields or item.error != failure_message:
                    raise ValueError("SSH batch failure message does not match its helper result")
            elif "error" in result_fields:
                raise ValueError("SSH batch failure has an unsupported error message")
            nested_details = helper_payload.get("details")
            if nested_details is not None:
                if "details" not in result_fields or item.details != nested_details:
                    raise ValueError("SSH batch failure details do not match its helper result")
            elif "details" in result_fields:
                raise ValueError("SSH batch failure has unsupported details")

    first_not_attempted = min(batch.not_attempted, default=batch.total_operations)
    if first_not_attempted < batch.total_operations:
        reason = batch.results[first_not_attempted].reason
        if first_not_attempted == 0:
            allowed = {_SSH_BATCH_DEADLINE_BEFORE_START_REASON}
        else:
            previous = batch.results[first_not_attempted - 1]
            if previous.status == "pending":
                allowed = {_SSH_BATCH_PENDING_STOP_REASON}
            elif previous.status == "uncertain":
                allowed = (
                    {_SSH_BATCH_DEADLINE_DURING_OPERATION_REASON}
                    if isinstance(previous, SSHBatchExceptionUncertainResult)
                    and previous.error_type == "BatchDeadlineExceeded"
                    else {_SSH_BATCH_FAILURE_STOP_REASON}
                )
            elif previous.status == "failed":
                allowed = {_SSH_BATCH_FAILURE_STOP_REASON}
            elif previous.status == "completed":
                allowed = {_SSH_BATCH_DEADLINE_BEFORE_START_REASON}
            else:
                raise ValueError("SSH batch skipped operations after an unsupported result")
        if reason not in allowed or any(
            result.reason != reason
            for result in batch.results[first_not_attempted:]
            if isinstance(result, SSHBatchSkippedResult)
        ):
            raise ValueError("SSH batch not_attempted reason does not match its stop condition")


def structure_ssh_batch_output(raw: str) -> Union[SSHBatchOutput, SSHBatchInvalidResponseOutput]:
    """Parse one bounded SSH batch JSON response into its strict output model."""
    def invalid(category: str) -> SSHBatchInvalidResponseOutput:
        return SSHBatchInvalidResponseOutput(
            status="invalid_response",
            failure_category=category,
        )

    if not isinstance(raw, str):
        return invalid("ssh_batch_output_invalid")
    try:
        raw_bytes = raw.encode("utf-8")
    except UnicodeEncodeError:
        return invalid("ssh_batch_output_invalid")
    if len(raw_bytes) > _MAX_BATCH_OUTPUT_BYTES:
        return invalid("ssh_batch_output_limit")

    try:
        payload = json.loads(
            raw,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_nonstandard_json_constant,
        )
        result = validate_ssh_batch_outer_output(payload)
        if isinstance(result, SSHBatchNormalOutput):
            _validate_nested_batch_results(result)
        return result
    except (
        json.JSONDecodeError,
        ValidationError,
        ValueError,
        TypeError,
        RecursionError,
        OverflowError,
    ):
        return invalid("ssh_batch_output_invalid")
