"""Strict output models for the ordered console batch tool."""

from __future__ import annotations

import json
import math
from typing import Annotated, Literal, Union

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictFloat,
    StrictInt,
    StrictStr,
    ValidationError,
    model_validator,
)


_MAX_OPERATIONS = 32
_MAX_HELPER_TEXT_BYTES = 512 * 1024
_MAX_BATCH_OUTPUT_BYTES = 8 * 1024 * 1024
_MAX_REASON_CHARS = 256 * 1024 + 512

ConsoleOperationType = Literal["send", "send_and_wait", "read", "keystroke"]


class _ConsoleOutputModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )


def _validate_console_json_value(
    value: object,
    *,
    depth: int = 0,
    budget: list[int] | None = None,
    max_string_bytes: int = _MAX_HELPER_TEXT_BYTES,
) -> None:
    """Reject non-JSON values and bound recursive guest/helper payloads."""
    if budget is None:
        budget = [0]
    budget[0] += 1
    if budget[0] > 20_000 or depth > 32:
        raise ValueError("console JSON value exceeds its structural budget")
    if value is None or type(value) in {bool, int}:
        if type(value) is int and abs(value) > 9_007_199_254_740_991:
            raise ValueError("console JSON integer exceeds its safe range")
        return
    if type(value) is float:
        if not math.isfinite(value):
            raise ValueError("console JSON contains a non-finite number")
        return
    if isinstance(value, str):
        if len(value.encode("utf-8")) > max_string_bytes:
            raise ValueError("console JSON string exceeds its byte limit")
        return
    if isinstance(value, list):
        if len(value) > 10_000:
            raise ValueError("console JSON list exceeds its item limit")
        for item in value:
            _validate_console_json_value(
                item,
                depth=depth + 1,
                budget=budget,
                max_string_bytes=max_string_bytes,
            )
        return
    if isinstance(value, dict):
        if len(value) > 10_000:
            raise ValueError("console JSON object exceeds its key limit")
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError("console JSON object contains a non-string key")
            _validate_console_json_value(
                key,
                depth=depth + 1,
                budget=budget,
                max_string_bytes=max_string_bytes,
            )
            _validate_console_json_value(
                item,
                depth=depth + 1,
                budget=budget,
                max_string_bytes=max_string_bytes,
            )
        return
    raise ValueError("console JSON contains an unsupported value")


_ERROR_RESPONSE_FIELDS = frozenset(
    {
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
)
_SEND_SUCCESS_FIELDS = frozenset(
    {"status", "send_status", "success", "delivery", "guest_acknowledged"}
)
_KEYSTROKE_SUCCESS_FIELDS = frozenset(
    {"status", "send_status", "success", "guest_acknowledged"}
)
_SEND_WAIT_AUTO_ERROR_FIELDS = frozenset(
    {"error", "output", "pattern_found", "timeout_occurred"}
)
_SEND_WAIT_BASE_FIELDS = frozenset(
    {
        "status",
        "send_status",
        "output",
        "pattern_found",
        "timeout_occurred",
        "wait_time",
        "wait_only",
    }
)
_PATTERN_TIMEOUT_FIELDS = frozenset(
    {
        "status",
        "send_status",
        "error",
        "output",
        "pattern_found",
        "timeout_occurred",
        "wait_time",
        "wait_only",
    }
)
_READ_PATTERN_ERROR_FIELDS = frozenset({"status", "error", "output"})
_SEND_NOT_SENT_FIELDS = _ERROR_RESPONSE_FIELDS | {
    "status",
    "send_status",
    "send_reason",
}
_SEND_UNCERTAIN_FIELDS = frozenset(
    {"status", "send_status", "error", "details", "suggested_action", "context"}
)


class ConsoleHelperOutputObject(_ConsoleOutputModel):
    """A known helper result; arbitrary JSON-looking guest text remains a map."""

    status: Literal[
        "sent", "completed", "wait_completed", "uncertain", "not_sent", "error"
    ] | None = None
    send_status: Literal["sent", "not_sent", "uncertain"] | None = None
    success: bool | None = None
    delivery: Literal["local_writer_drain_completed"] | None = None
    guest_acknowledged: Literal[False] | None = None
    output: StrictStr | None = None
    output_truncated: Literal[True] | None = None
    pattern_found: bool | None = None
    timeout_occurred: bool | None = None
    wait_time: Annotated[StrictFloat, Field(ge=0)] | None = None
    wait_only: bool | None = None
    pagination_handled: Annotated[StrictInt, Field(ge=0, le=1_000)] | None = None
    error: StrictStr | None = None
    error_code: StrictStr | None = None
    details: StrictStr | None = None
    suggested_action: StrictStr | None = None
    context: dict[StrictStr, object] | None = None
    field: StrictStr | None = None
    operation_index: Annotated[StrictInt, Field(ge=0, lt=_MAX_OPERATIONS)] | None = None
    server_version: StrictStr | None = None
    timestamp: StrictStr | None = None
    send_reason: Literal[
        "session_not_found",
        "connection_unavailable",
        "writer_unavailable",
        "write_failed",
        "drain_failed",
        "drain_completed",
    ] | None = None

    @model_validator(mode="after")
    def validate_helper_shape(self) -> "ConsoleHelperOutputObject":
        payload = self.model_dump(exclude_unset=True)
        _validate_console_json_value(
            payload, max_string_bytes=_MAX_BATCH_OUTPUT_BYTES
        )
        if self.output is not None and len(self.output.encode("utf-8")) > _MAX_HELPER_TEXT_BYTES:
            raise ValueError("console helper output exceeds its byte limit")
        fields = set(self.model_fields_set)
        if self.output_truncated is True:
            fields.remove("output_truncated")
            if "output" not in fields:
                raise ValueError("truncated console output must include its output field")

        if fields == _ERROR_RESPONSE_FIELDS:
            if not self.error or self.server_version is None or self.timestamp is None:
                raise ValueError("console error response is incomplete")
            return self
        if fields == _SEND_SUCCESS_FIELDS:
            if (
                self.status != "sent"
                or self.send_status != "sent"
                or self.success is not True
                or self.delivery != "local_writer_drain_completed"
                or self.guest_acknowledged is not False
            ):
                raise ValueError("console send success evidence is invalid")
            return self
        if fields == _KEYSTROKE_SUCCESS_FIELDS:
            if (
                self.status != "sent"
                or self.send_status != "sent"
                or self.success is not True
                or self.guest_acknowledged is not False
            ):
                raise ValueError("console keystroke success evidence is invalid")
            return self
        if fields == _SEND_WAIT_AUTO_ERROR_FIELDS:
            if (
                not self.error
                or self.output != ""
                or self.pattern_found is not False
                or self.timeout_occurred is not False
            ):
                raise ValueError("console auto-connect result is invalid")
            _validate_embedded_console_error_response(self.error)
            return self

        send_wait_fields = {
            _SEND_WAIT_BASE_FIELDS,
            _SEND_WAIT_BASE_FIELDS | {"pagination_handled"},
            _SEND_WAIT_BASE_FIELDS | {"error"},
            _SEND_WAIT_BASE_FIELDS | {"pagination_handled", "error"},
        }
        if fields in send_wait_fields:
            if self.error not in {None, "console_prompt_not_observed"}:
                raise ValueError("console wait result error is invalid")
            if self.status == "sent":
                if self.send_status != "sent" or self.wait_only:
                    raise ValueError("console sent result has inconsistent send evidence")
            elif self.status == "wait_completed":
                if self.send_status is not None or not self.wait_only:
                    raise ValueError("console wait-only result has inconsistent send evidence")
            elif self.status == "uncertain":
                if (
                    self.send_status != "sent"
                    or self.error != "console_prompt_not_observed"
                    or self.pattern_found
                    or not self.timeout_occurred
                ):
                    raise ValueError("console wait uncertainty evidence is invalid")
            else:
                raise ValueError("console wait result status is invalid")
            if self.pattern_found and self.timeout_occurred:
                raise ValueError("console wait cannot find a pattern and time out")
            return self

        if fields in {
            _PATTERN_TIMEOUT_FIELDS,
            _PATTERN_TIMEOUT_FIELDS | {"pagination_handled"},
        }:
            expected_status = "uncertain" if self.send_status == "uncertain" else "error"
            expected_send_status = "uncertain" if expected_status == "uncertain" else None
            if (
                self.error != "console_pattern_timeout"
                or self.status != expected_status
                or self.send_status != expected_send_status
                or self.pattern_found is not False
                or self.timeout_occurred is not False
            ):
                raise ValueError("console pattern timeout result is invalid")
            return self
        if fields == _READ_PATTERN_ERROR_FIELDS:
            if (
                self.status != "error"
                or self.error not in {"invalid_console_pattern", "console_pattern_timeout"}
                or self.output != ""
            ):
                raise ValueError("console read pattern error is invalid")
            return self

        not_sent_fields = {
            _SEND_NOT_SENT_FIELDS,
            _SEND_NOT_SENT_FIELDS
            | {"output", "pattern_found", "timeout_occurred", "wait_time"},
            _SEND_NOT_SENT_FIELDS
            | {
                "output",
                "pattern_found",
                "timeout_occurred",
                "wait_time",
                "pagination_handled",
            },
        }
        if fields in not_sent_fields:
            if self.status != "not_sent" or self.send_status != "not_sent" or not self.send_reason:
                raise ValueError("console not-sent outcome is invalid")
            return self

        uncertain_fields = {
            _SEND_UNCERTAIN_FIELDS,
            _SEND_UNCERTAIN_FIELDS | {"output", "pattern_found", "timeout_occurred", "wait_time"},
            _SEND_UNCERTAIN_FIELDS
            | {
                "output",
                "pattern_found",
                "timeout_occurred",
                "wait_time",
                "pagination_handled",
            },
        }
        if fields in uncertain_fields:
            if (
                self.status != "uncertain"
                or self.send_status != "uncertain"
                or self.error != "console_send_uncertain"
                or self.context is None
            ):
                raise ValueError("console uncertain send outcome is invalid")
            return self
        raise ValueError("console helper object does not match a known output field-set")


def _console_helper_variant(value: ConsoleHelperOutputObject) -> str:
    """Classify a validated helper payload by its exact observed field-set."""
    fields = set(value.model_fields_set)
    fields.discard("output_truncated")
    if fields == _ERROR_RESPONSE_FIELDS:
        return "error_response"
    if fields == _SEND_SUCCESS_FIELDS:
        return "send_success"
    if fields == _KEYSTROKE_SUCCESS_FIELDS:
        return "keystroke_success"
    if fields == _SEND_WAIT_AUTO_ERROR_FIELDS:
        return "send_wait_auto_connect_error"
    if fields in {
        _SEND_WAIT_BASE_FIELDS,
        _SEND_WAIT_BASE_FIELDS | {"pagination_handled"},
        _SEND_WAIT_BASE_FIELDS | {"error"},
        _SEND_WAIT_BASE_FIELDS | {"pagination_handled", "error"},
    }:
        return "send_wait_result"
    if fields in {
        _PATTERN_TIMEOUT_FIELDS,
        _PATTERN_TIMEOUT_FIELDS | {"pagination_handled"},
    }:
        return "pattern_timeout"
    if fields == _READ_PATTERN_ERROR_FIELDS:
        return "read_pattern_error"
    if fields in {
        _SEND_NOT_SENT_FIELDS,
        _SEND_NOT_SENT_FIELDS
        | {"output", "pattern_found", "timeout_occurred", "wait_time"},
        _SEND_NOT_SENT_FIELDS
        | {
            "output",
            "pattern_found",
            "timeout_occurred",
            "wait_time",
            "pagination_handled",
        },
    }:
        return "send_not_sent"
    return "send_uncertain"


def _helper_payload_matches_operation(
    operation_type: str, payload: object
) -> bool:
    if operation_type == "read":
        if isinstance(payload, dict):
            _validate_console_json_value(payload)
        return isinstance(payload, (str, dict, ConsoleHelperOutputObject))
    if not isinstance(payload, ConsoleHelperOutputObject):
        return False
    variant = _console_helper_variant(payload)
    allowed = {
        "send": {"error_response", "send_success", "send_not_sent", "send_uncertain"},
        "send_and_wait": {
            "error_response",
            "send_wait_auto_connect_error",
            "send_wait_result",
            "pattern_timeout",
            "send_not_sent",
            "send_uncertain",
        },
        "keystroke": {
            "error_response",
            "keystroke_success",
            "send_not_sent",
            "send_uncertain",
        },
    }
    return variant in allowed.get(operation_type, set())


class ConsoleBatchExceptionFailure(_ConsoleOutputModel):
    """Redacted error envelope created by the batch exception handler."""

    error: StrictStr
    error_code: Literal["INTERNAL_ERROR"]
    details: StrictStr
    suggested_action: StrictStr


class ConsoleBatchExceptionUncertainError(_ConsoleOutputModel):
    """Redacted exception details when a console write may have been dispatched."""

    error: Literal["console_operation_outcome_unknown"]
    error_type: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    details: Literal[
        "The operation failed and its dispatch state could not be established. "
        "No later batch operation was attempted."
    ]


ConsoleHelperPayload = Union[
    StrictStr,
    ConsoleHelperOutputObject,
    ConsoleBatchExceptionFailure,
    dict[StrictStr, object],
]


class ConsoleBatchInvalidRequestOutput(_ConsoleOutputModel):
    status: Literal["invalid_request"]
    error: Literal["invalid_console_batch"]
    message: Annotated[StrictStr, Field(min_length=1, max_length=256)]


class ConsoleBatchInvalidResponseOutput(_ConsoleOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["console_batch_output_limit", "console_batch_output_invalid"]


class ConsoleBatchSafetyPolicyOutput(_ConsoleOutputModel):
    read_first_enforced: Literal[True]
    affected_nodes: list[StrictStr] = Field(min_length=1, max_length=_MAX_OPERATIONS)
    message: Literal[
        "Non-read operations skipped for terminals not accessed before. "
        "Read console first, then execute write operations in a separate batch."
    ]

    @model_validator(mode="after")
    def validate_affected_nodes(self) -> "ConsoleBatchSafetyPolicyOutput":
        if self.affected_nodes != sorted(set(self.affected_nodes)):
            raise ValueError("console safety-policy nodes must be unique and sorted")
        return self


class ConsoleBatchResultBase(_ConsoleOutputModel):
    operation_index: Annotated[StrictInt, Field(ge=0, lt=_MAX_OPERATIONS)]
    operation_type: ConsoleOperationType
    node_name: StrictStr
    warnings: list[StrictStr] | None = Field(default=None, min_length=1, max_length=1)

    @model_validator(mode="after")
    def validate_optional_warnings(self) -> "ConsoleBatchResultBase":
        if "warnings" in self.model_fields_set and self.warnings is None:
            raise ValueError("console warnings must be omitted or contain one notice")
        return self


class ConsoleBatchNotAttemptedResult(ConsoleBatchResultBase):
    success: Literal[False]
    status: Literal["not_attempted"]
    reason: Annotated[StrictStr, Field(min_length=1, max_length=_MAX_REASON_CHARS)]


class ConsoleBatchFirstReadSkippedResult(ConsoleBatchResultBase):
    success: Literal[False]
    skipped: Literal[True]
    reason: Annotated[StrictStr, Field(min_length=1, max_length=_MAX_REASON_CHARS)]


class ConsoleBatchCompletedResult(ConsoleBatchResultBase):
    success: Literal[True]
    result: ConsoleHelperPayload
    output_truncated: Literal[True] | None = None

    @model_validator(mode="after")
    def validate_result_for_operation(self) -> "ConsoleBatchCompletedResult":
        if "output_truncated" in self.model_fields_set and self.output_truncated is not True:
            raise ValueError("console truncation metadata must be omitted or true")
        if self.output_truncated is True and self.operation_type != "read":
            raise ValueError("raw read truncation metadata is only valid for read operations")
        if not _helper_payload_matches_operation(self.operation_type, self.result):
            raise ValueError("console result does not match its operation type")
        return self


class ConsoleBatchFailedResult(ConsoleBatchResultBase):
    success: Literal[False]
    error: ConsoleHelperPayload
    output_truncated: Literal[True] | None = None

    @model_validator(mode="after")
    def validate_error_for_operation(self) -> "ConsoleBatchFailedResult":
        if "output_truncated" in self.model_fields_set and self.output_truncated is not True:
            raise ValueError("console truncation metadata must be omitted or true")
        if self.output_truncated is True and self.operation_type != "read":
            raise ValueError("raw read truncation metadata is only valid for read operations")
        if self.operation_type == "read":
            if isinstance(self.error, dict):
                _validate_console_json_value(self.error)
            return self
        if isinstance(self.error, ConsoleHelperOutputObject):
            variant = _console_helper_variant(self.error)
            if variant not in {
                "error_response",
                "send_wait_auto_connect_error",
                "send_not_sent",
                "send_uncertain",
            }:
                raise ValueError("console helper error does not match its operation type")
            if not _helper_payload_matches_operation(self.operation_type, self.error):
                raise ValueError("console helper error does not match its operation type")
            return self
        if isinstance(self.error, ConsoleBatchExceptionFailure):
            if self.operation_type == "send_and_wait":
                return self
            raise ValueError("unexpected console failure cannot follow a possible guest write")
        raise ValueError("console helper error does not match its operation type")


class ConsoleBatchUncertainResult(ConsoleBatchResultBase):
    success: Literal[False]
    status: Literal["uncertain"]
    result: Union[ConsoleHelperOutputObject, dict[StrictStr, object]]
    output_truncated: Literal[True] | None = None

    @model_validator(mode="after")
    def validate_uncertain_for_operation(self) -> "ConsoleBatchUncertainResult":
        if "output_truncated" in self.model_fields_set and self.output_truncated is not True:
            raise ValueError("console truncation metadata must be omitted or true")
        if self.output_truncated is True and self.operation_type != "read":
            raise ValueError("raw read truncation metadata is only valid for read operations")
        if not _helper_payload_matches_operation(self.operation_type, self.result):
            raise ValueError("uncertain console result does not match its operation type")
        return self


class ConsoleBatchUncertainExceptionResult(ConsoleBatchResultBase):
    success: Literal[False]
    status: Literal["uncertain"]
    send_status: Literal["uncertain"]
    error: ConsoleBatchExceptionUncertainError

    @model_validator(mode="after")
    def validate_uncertain_operation(self) -> "ConsoleBatchUncertainExceptionResult":
        if self.operation_type == "read":
            raise ValueError("a read operation cannot have uncertain guest dispatch")
        return self


ConsoleBatchResult = Union[
    ConsoleBatchNotAttemptedResult,
    ConsoleBatchFirstReadSkippedResult,
    ConsoleBatchCompletedResult,
    ConsoleBatchFailedResult,
    ConsoleBatchUncertainResult,
    ConsoleBatchUncertainExceptionResult,
]


class ConsoleBatchBlockedOutput(_ConsoleOutputModel):
    status: Literal["blocked_by_policy"]
    mutation_policy: Literal["read_only"]
    message: Literal[
        "No console operation was attempted because this batch contains guest input."
    ]
    blocked_operations: list[Annotated[StrictInt, Field(ge=0, lt=_MAX_OPERATIONS)]] = Field(
        min_length=1, max_length=_MAX_OPERATIONS
    )
    completed: list[StrictInt] = Field(max_length=_MAX_OPERATIONS)
    failed: list[StrictInt] = Field(max_length=_MAX_OPERATIONS)
    skipped: list[Annotated[StrictInt, Field(ge=0, lt=_MAX_OPERATIONS)]] = Field(
        max_length=_MAX_OPERATIONS
    )
    results: list[ConsoleBatchNotAttemptedResult] = Field(max_length=_MAX_OPERATIONS)
    total_operations: Annotated[StrictInt, Field(ge=0, le=_MAX_OPERATIONS)]
    execution_time: Annotated[StrictFloat, Field(ge=0)]

    @model_validator(mode="after")
    def validate_policy_partition(self) -> "ConsoleBatchBlockedOutput":
        expected = set(range(self.total_operations))
        if (
            self.completed
            or self.failed
            or self.skipped != list(range(self.total_operations))
            or len(set(self.blocked_operations)) != len(self.blocked_operations)
            or self.blocked_operations != sorted(self.blocked_operations)
            or any(index not in expected for index in self.blocked_operations)
            or [item.operation_index for item in self.results] != list(range(self.total_operations))
        ):
            raise ValueError("blocked console batch indexes do not match its operation count")
        if any(item.status != "not_attempted" for item in self.results):
            raise ValueError("a blocked console operation cannot have been attempted")
        blocked_set = set(self.blocked_operations)
        if any(self.results[index].operation_type == "read" for index in blocked_set):
            raise ValueError("a read operation cannot be mutation-policy blocked")
        if any(
            item.operation_type in {"send", "keystroke"}
            and item.operation_index not in blocked_set
            for item in self.results
        ):
            raise ValueError("all send and keystroke operations must be policy-blocked")
        return self


class ConsoleBatchCompletedOutput(_ConsoleOutputModel):
    status: Literal["completed", "partial", "uncertain"]
    completed: list[Annotated[StrictInt, Field(ge=0, lt=_MAX_OPERATIONS)]] = Field(
        max_length=_MAX_OPERATIONS
    )
    failed: list[Annotated[StrictInt, Field(ge=0, lt=_MAX_OPERATIONS)]] = Field(
        max_length=_MAX_OPERATIONS
    )
    uncertain: list[Annotated[StrictInt, Field(ge=0, lt=_MAX_OPERATIONS)]] = Field(
        max_length=_MAX_OPERATIONS
    )
    skipped: list[Annotated[StrictInt, Field(ge=0, lt=_MAX_OPERATIONS)]] = Field(
        max_length=_MAX_OPERATIONS
    )
    results: list[ConsoleBatchResult] = Field(max_length=_MAX_OPERATIONS)
    total_operations: Annotated[StrictInt, Field(ge=0, le=_MAX_OPERATIONS)]
    execution_time: Annotated[StrictFloat, Field(ge=0)]
    safety_policy: ConsoleBatchSafetyPolicyOutput | None = None

    @model_validator(mode="after")
    def validate_status_and_indexes(self) -> "ConsoleBatchCompletedOutput":
        groups = [self.completed, self.failed, self.uncertain, self.skipped]
        flattened = [index for group in groups for index in group]
        expected = list(range(self.total_operations))
        if (
            any(len(group) != len(set(group)) for group in groups)
            or any(group != sorted(group) for group in groups)
            or len(flattened) != len(set(flattened))
            or sorted(flattened) != expected
            or [item.operation_index for item in self.results] != expected
        ):
            raise ValueError("console batch indexes do not partition its operation results")
        expected_status = (
            "uncertain"
            if self.uncertain
            else "partial"
            if self.failed or self.skipped
            else "completed"
        )
        if self.status != expected_status:
            raise ValueError("console batch status does not match operation outcomes")
        uncertain_results = {
            item.operation_index
            for item in self.results
            if getattr(item, "status", None) == "uncertain"
        }
        if uncertain_results != set(self.uncertain):
            raise ValueError("uncertain indexes do not match the operation result statuses")
        for item in self.results:
            if item.operation_index in self.completed and not isinstance(
                item, ConsoleBatchCompletedResult
            ):
                raise ValueError("completed index does not match a successful result envelope")
            if item.operation_index in self.failed and not isinstance(
                item, ConsoleBatchFailedResult
            ):
                raise ValueError("failed index does not match a failure result envelope")
            if item.operation_index in self.uncertain and not isinstance(
                item, (ConsoleBatchUncertainResult, ConsoleBatchUncertainExceptionResult)
            ):
                raise ValueError("uncertain index does not match an uncertain result envelope")
            if item.operation_index in self.skipped and not isinstance(
                item, (ConsoleBatchNotAttemptedResult, ConsoleBatchFirstReadSkippedResult)
            ):
                raise ValueError("skipped index does not match a skipped result envelope")
        if self.safety_policy is not None and not self.skipped:
            raise ValueError("console safety policy requires at least one skipped operation")
        if "safety_policy" in self.model_fields_set and self.safety_policy is None:
            raise ValueError("console safety policy must be omitted or contain its policy record")
        return self


ConsoleBatchOutput = Union[
    ConsoleBatchInvalidRequestOutput,
    ConsoleBatchInvalidResponseOutput,
    ConsoleBatchBlockedOutput,
    ConsoleBatchCompletedOutput,
]


_INVALID_REQUEST_FIELDS = frozenset({"status", "error", "message"})
_BLOCKED_OUTPUT_FIELDS = frozenset(
    {
        "status",
        "mutation_policy",
        "message",
        "blocked_operations",
        "completed",
        "failed",
        "skipped",
        "results",
        "total_operations",
        "execution_time",
    }
)
_COMPLETED_OUTPUT_FIELDS = frozenset(
    {
        "status",
        "completed",
        "failed",
        "uncertain",
        "skipped",
        "results",
        "total_operations",
        "execution_time",
    }
)


def _reject_duplicate_console_json_keys(
    pairs: list[tuple[str, object]],
) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("console batch output contains duplicate JSON keys")
        result[key] = value
    return result


def _reject_console_json_constant(value: str) -> None:
    raise ValueError(f"non-standard JSON constant: {value}")


def _parse_finite_console_float(value: str) -> float:
    parsed = float(value)
    if not math.isfinite(parsed):
        raise ValueError("console batch output contains a non-finite number")
    return parsed


def _validate_embedded_console_error_response(value: str) -> None:
    """Validate the JSON ErrorResponse nested as a string by send_and_wait."""
    if len(value.encode("utf-8")) > _MAX_BATCH_OUTPUT_BYTES:
        raise ValueError("nested console error exceeds the output byte limit")
    payload = json.loads(
        value,
        object_pairs_hook=_reject_duplicate_console_json_keys,
        parse_constant=_reject_console_json_constant,
        parse_float=_parse_finite_console_float,
    )
    if not isinstance(payload, dict) or frozenset(payload) != _ERROR_RESPONSE_FIELDS:
        raise ValueError("nested console error does not match ErrorResponse")
    error_output = ConsoleHelperOutputObject.model_validate(payload, strict=True)
    if _console_helper_variant(error_output) != "error_response":
        raise ValueError("nested console error does not match ErrorResponse")


def structure_console_batch_output(value: str) -> ConsoleBatchOutput:
    """Parse and validate one bounded console batch response; redact invalid data."""
    try:
        if not isinstance(value, str):
            raise TypeError("console batch output is not text")
        if len(value.encode("utf-8")) > _MAX_BATCH_OUTPUT_BYTES:
            return ConsoleBatchInvalidResponseOutput(
                status="invalid_response", failure_category="console_batch_output_limit"
            )
        payload = json.loads(
            value,
            object_pairs_hook=_reject_duplicate_console_json_keys,
            parse_constant=_reject_console_json_constant,
            parse_float=_parse_finite_console_float,
        )
        if not isinstance(payload, dict):
            raise ValueError("console batch output is not an object")
        fields = frozenset(payload)
        status = payload.get("status")
        if status == "invalid_request" and fields == _INVALID_REQUEST_FIELDS:
            return ConsoleBatchInvalidRequestOutput.model_validate(payload, strict=True)
        if status == "blocked_by_policy" and fields == _BLOCKED_OUTPUT_FIELDS:
            return ConsoleBatchBlockedOutput.model_validate(payload, strict=True)
        if status in {"completed", "partial", "uncertain"} and fields in {
            _COMPLETED_OUTPUT_FIELDS,
            _COMPLETED_OUTPUT_FIELDS | {"safety_policy"},
        }:
            return ConsoleBatchCompletedOutput.model_validate(payload, strict=True)
        raise ValueError("console batch output does not match a known field-set")
    except (RecursionError, UnicodeError, TypeError, ValueError, ValidationError):
        return ConsoleBatchInvalidResponseOutput(
            status="invalid_response", failure_category="console_batch_output_invalid"
        )
