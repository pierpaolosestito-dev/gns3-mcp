"""Strict action-specific output models for TFTP file mutations."""

from __future__ import annotations

import json
import re
from typing import Annotated, Literal, Union

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StrictStr,
    ValidationError,
    field_validator,
    model_serializer,
    model_validator,
)


_MAX_OUTPUT_BYTES = 16 * 1024
_MAX_TFTP_FILE_BYTES = 16 * 1024 * 1024
_TFTP_FILENAME_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$"
_TFTP_FILENAME_RE = re.compile(_TFTP_FILENAME_PATTERN, re.ASCII)

TFTPMutationAction = Literal["upload", "delete"]
TFTPMutationFilename = Annotated[
    StrictStr,
    Field(min_length=1, max_length=128, pattern=_TFTP_FILENAME_PATTERN),
]
class _TFTPMutationOutputModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )

    operation: Literal["tftp_mutation"]
    action: TFTPMutationAction
    phase: Literal["preflight", "dispatch", "response"]
    filename: TFTPMutationFilename | None = None
    requested_bytes: Annotated[StrictInt, Field(ge=0, le=_MAX_TFTP_FILE_BYTES)] | None = None
    overwrite: StrictBool | None = None
    response_status_code: Annotated[StrictInt, Field(ge=100, le=599)] | None = None
    remote_state_verified: Literal[False]
    causality_established: Literal[False]

    @field_validator("filename")
    @classmethod
    def reject_traversal_filename(cls, value: str | None) -> str | None:
        if value is not None and (not _TFTP_FILENAME_RE.fullmatch(value) or ".." in value):
            raise ValueError("TFTP receipt filename is not a safe basename")
        return value

    @model_validator(mode="after")
    def validate_request_fields(self):
        if self.action == "upload":
            if self.overwrite is None:
                raise ValueError("upload output must preserve the overwrite choice")
        elif self.requested_bytes is not None or self.overwrite is not None:
            raise ValueError("delete output cannot include upload-only fields")
        if self.phase == "dispatch" and self.response_status_code is not None:
            raise ValueError("dispatch phase cannot include an HTTP response status")
        return self

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        serialized = handler(self)
        if not isinstance(serialized, dict):
            return serialized
        return {key: value for key, value in serialized.items() if key in self.model_fields_set}


class TFTPMutationAcknowledgedOutput(_TFTPMutationOutputModel):
    status: Literal["acknowledged"]
    phase: Literal["response"]
    filename: TFTPMutationFilename
    response_status_code: Literal[200]

    @model_validator(mode="after")
    def validate_acknowledged_request(self):
        if self.action == "upload" and self.requested_bytes is None:
            raise ValueError("upload acknowledgement must include the requested byte count")
        if self.action == "delete" and self.requested_bytes is not None:
            raise ValueError("delete acknowledgement cannot include upload bytes")
        return self


class TFTPMutationBlockedOutput(_TFTPMutationOutputModel):
    status: Literal["blocked"]
    phase: Literal["preflight"]
    failure_category: Literal["mutation_policy_blocked"]


class TFTPMutationInvalidInputOutput(_TFTPMutationOutputModel):
    status: Literal["invalid_input"]
    phase: Literal["preflight"]
    failure_category: Literal["invalid_filename", "content_missing", "content_too_large"]


class TFTPMutationDestinationExistsOutput(_TFTPMutationOutputModel):
    status: Literal["destination_exists"]
    action: Literal["upload"]
    phase: Literal["response"]
    filename: TFTPMutationFilename
    requested_bytes: Annotated[StrictInt, Field(ge=0, le=_MAX_TFTP_FILE_BYTES)]
    overwrite: StrictBool
    response_status_code: Literal[409]

    @model_validator(mode="after")
    def validate_conflict_request(self):
        if self.overwrite:
            raise ValueError("a replacement upload cannot be classified as a destination conflict")
        return self


class TFTPMutationNotFoundOutput(_TFTPMutationOutputModel):
    status: Literal["not_found"]
    action: Literal["delete"]
    phase: Literal["response"]
    filename: TFTPMutationFilename
    response_status_code: Literal[404]


class TFTPMutationFailedOutput(_TFTPMutationOutputModel):
    status: Literal["failed"]
    phase: Literal["preflight", "response"]
    failure_category: Literal[
        "proxy_unavailable_before_dispatch",
        "proxy_rejected",
    ]

    @model_validator(mode="after")
    def validate_known_failure(self):
        if self.phase == "preflight":
            if (
                self.failure_category != "proxy_unavailable_before_dispatch"
                or self.response_status_code is not None
            ):
                raise ValueError("preflight failure must prove no request was dispatched")
        elif (
            self.failure_category != "proxy_rejected"
            or self.response_status_code is None
            or not 400 <= self.response_status_code < 500
            or (
                self.action == "delete"
                and self.response_status_code == 404
            )
            or (
                self.action == "upload"
                and self.response_status_code == 409
                and self.overwrite is False
            )
        ):
            raise ValueError("response failure must be a known non-mutating rejection")
        return self


class TFTPMutationUncertainOutput(_TFTPMutationOutputModel):
    status: Literal["uncertain"]
    phase: Literal["dispatch", "response"]
    failure_category: Literal[
        "proxy_server_error",
        "transport_outcome_unknown",
        "proxy_response_invalid",
        "proxy_response_over_limit",
        "unrecognized_outcome",
    ]

    @model_validator(mode="after")
    def validate_uncertain_phase(self):
        if self.phase == "dispatch" and self.failure_category not in {
            "transport_outcome_unknown",
            "proxy_response_invalid",
            "proxy_response_over_limit",
            "unrecognized_outcome",
        }:
            raise ValueError("dispatch uncertainty must not imply a received response")
        if self.phase == "response" and self.response_status_code is None:
            raise ValueError("response uncertainty requires the observed HTTP status")
        if (
            self.phase == "response"
            and self.failure_category == "proxy_server_error"
            and self.response_status_code < 500
        ):
            raise ValueError("proxy server error requires a 5xx response")
        return self


TFTPMutationOutput = Union[
    TFTPMutationAcknowledgedOutput,
    TFTPMutationBlockedOutput,
    TFTPMutationInvalidInputOutput,
    TFTPMutationDestinationExistsOutput,
    TFTPMutationNotFoundOutput,
    TFTPMutationFailedOutput,
    TFTPMutationUncertainOutput,
]


def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _reject_json_constant(_value: str):
    raise ValueError("non-finite JSON number")


def _check_json_tree(value, *, depth: int = 0, budget: list[int] | None = None) -> None:
    if budget is None:
        budget = [0]
    budget[0] += 1
    if budget[0] > 256 or depth > 8:
        raise ValueError("TFTP mutation output tree exceeds limits")
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str) or len(key) > 128:
                raise ValueError("invalid TFTP output object key")
            _check_json_tree(item, depth=depth + 1, budget=budget)
    elif isinstance(value, list):
        if len(value) > 64:
            raise ValueError("TFTP mutation output array exceeds limits")
        for item in value:
            _check_json_tree(item, depth=depth + 1, budget=budget)
    elif isinstance(value, str) and len(value) > 2_048:
        raise ValueError("TFTP mutation output string exceeds limits")
    elif value is None or type(value) in {bool, int, float}:
        return
    else:
        raise ValueError("unsupported TFTP mutation output value")


def _safe_request_filename(value: str | None) -> str | None:
    if (
        isinstance(value, str)
        and _TFTP_FILENAME_RE.fullmatch(value)
        and value not in {".", ".."}
        and ".." not in value
    ):
        return value
    return None


def _uncertain_fallback(
    *,
    action: TFTPMutationAction,
    filename: str | None,
    content: bytes | None,
    overwrite: bool,
) -> TFTPMutationUncertainOutput:
    safe_name = _safe_request_filename(filename)
    requested_bytes = (
        len(content)
        if action == "upload" and isinstance(content, bytes) and len(content) <= _MAX_TFTP_FILE_BYTES
        else None
    )
    return TFTPMutationUncertainOutput(
        operation="tftp_mutation",
        action=action,
        status="uncertain",
        phase="dispatch",
        filename=safe_name,
        requested_bytes=requested_bytes,
        overwrite=overwrite if action == "upload" and type(overwrite) is bool else None,
        remote_state_verified=False,
        causality_established=False,
        failure_category="unrecognized_outcome",
    )


def structure_tftp_mutation_output(
    value: str,
    *,
    action: TFTPMutationAction,
    filename: str | None,
    content: bytes | None,
    overwrite: bool,
) -> TFTPMutationOutput:
    """Validate normalized mutation JSON and correlate it with the requested write."""
    try:
        if not isinstance(value, str) or len(value) > _MAX_OUTPUT_BYTES:
            return _uncertain_fallback(
                action=action,
                filename=filename,
                content=content,
                overwrite=overwrite,
            )
        if len(value.encode("utf-8")) > _MAX_OUTPUT_BYTES:
            return _uncertain_fallback(
                action=action,
                filename=filename,
                content=content,
                overwrite=overwrite,
            )
        payload = json.loads(
            value,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_json_constant,
        )
        _check_json_tree(payload)
        if not isinstance(payload, dict):
            raise ValueError("TFTP mutation output must be an object")
        status = payload.get("status")
        model: type[_TFTPMutationOutputModel]
        if status == "acknowledged":
            model = TFTPMutationAcknowledgedOutput
        elif status == "blocked":
            model = TFTPMutationBlockedOutput
        elif status == "invalid_input":
            model = TFTPMutationInvalidInputOutput
        elif status == "destination_exists":
            model = TFTPMutationDestinationExistsOutput
        elif status == "not_found":
            model = TFTPMutationNotFoundOutput
        elif status == "failed":
            model = TFTPMutationFailedOutput
        elif status == "uncertain":
            model = TFTPMutationUncertainOutput
        else:
            raise ValueError("unrecognized TFTP mutation response")
        result = model.model_validate(payload, strict=True)
        _correlate_tftp_mutation_output(
            result,
            action=action,
            filename=filename,
            content=content,
            overwrite=overwrite,
        )
        return result
    except (RecursionError, UnicodeError, TypeError, ValueError, ValidationError):
        return _uncertain_fallback(
            action=action,
            filename=filename,
            content=content,
            overwrite=overwrite,
        )


def _correlate_tftp_mutation_output(
    result: TFTPMutationOutput,
    *,
    action: TFTPMutationAction,
    filename: str | None,
    content: bytes | None,
    overwrite: bool,
) -> None:
    if result.action != action:
        raise ValueError("TFTP mutation action does not match the request")
    safe_name = _safe_request_filename(filename)
    if result.filename is not None and result.filename != safe_name:
        raise ValueError("TFTP mutation filename does not match the request")
    if isinstance(result, TFTPMutationAcknowledgedOutput):
        if safe_name is None or result.filename != safe_name:
            raise ValueError("acknowledged TFTP mutation does not identify the requested file")
        if action == "upload":
            if (
                not isinstance(content, bytes)
                or len(content) > _MAX_TFTP_FILE_BYTES
                or result.requested_bytes != len(content)
                or result.overwrite is not overwrite
            ):
                raise ValueError("TFTP upload acknowledgement does not match the request")
    if action == "upload" and result.overwrite is not overwrite:
        raise ValueError("TFTP upload output does not match the overwrite choice")
    if (
        action == "upload"
        and isinstance(content, bytes)
        and len(content) <= _MAX_TFTP_FILE_BYTES
        and result.requested_bytes is not None
        and result.requested_bytes != len(content)
    ):
        raise ValueError("TFTP upload output does not match the requested byte count")
