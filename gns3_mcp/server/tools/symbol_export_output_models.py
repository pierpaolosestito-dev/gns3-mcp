"""Strict structured outputs for bounded local GNS3 symbol publication."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Annotated, Literal, Union

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictFloat,
    StrictInt,
    StrictStr,
    ValidationError,
    field_validator,
    model_serializer,
)


_MAX_OUTPUT_BYTES = 32 * 1024
_MAX_SYMBOL_BYTES = 8 * 1024 * 1024
_SHA256_PATTERN = r"^[0-9a-f]{64}$"
_SYMBOL_ID_MAX_LENGTH = 2_048
_SOURCE_FILENAME_MAX_LENGTH = 255
_OUTPUT_FILENAME_PATTERN = (
    r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,119}\."
    r"(?:[sS][vV][gG]|[pP][nN][gG]|[gG][iI][fF]|[jJ][pP][eE]?[gG])$"
)
_WINDOWS_RESERVED_NAME_PATTERN = (
    r"^(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9]|LPT[1-9])(?:\..*)?$"
)
_CONFIRMATION_NEXT_ACTION = "Repeat with confirm=true and this exact expected_plan_hmac_sha256."
_EFFECT = "Create one new local file; never overwrite an existing destination."


class _SymbolExportOutputModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        serialized = handler(self)
        if not isinstance(serialized, dict):
            return serialized
        return {key: value for key, value in serialized.items() if key in self.model_fields_set}


SymbolExportSha256 = Annotated[StrictStr, Field(pattern=_SHA256_PATTERN, min_length=64, max_length=64)]
SymbolExportId = Annotated[
    StrictStr,
    Field(min_length=1, max_length=_SYMBOL_ID_MAX_LENGTH),
]
SymbolExportSourceFilename = Annotated[
    StrictStr,
    Field(min_length=1, max_length=_SOURCE_FILENAME_MAX_LENGTH),
]
SymbolExportMessage = Annotated[StrictStr, Field(min_length=1, max_length=512)]
SymbolExportFailureCategory = Literal[
    "symbol_export_allowlist_blocked",
    "symbol_export_preflight_failed",
    "symbol_export_recheck_failed",
]


class _SymbolExportPreviewFields(_SymbolExportOutputModel):
    symbol_id: SymbolExportId
    source_filename: SymbolExportSourceFilename
    builtin: StrictBool
    filetype: Literal["svg", "png", "gif", "jpeg"]
    byte_count: Annotated[StrictInt, Field(ge=1, le=_MAX_SYMBOL_BYTES)]
    symbol_sha256: SymbolExportSha256
    output_file_name: Annotated[
        StrictStr,
        Field(pattern=_OUTPUT_FILENAME_PATTERN, min_length=5, max_length=125),
    ]
    destination_path_returned: Literal[False]
    max_bytes: Literal[_MAX_SYMBOL_BYTES]
    timeout_seconds: Annotated[StrictFloat, Field(ge=120.0, le=120.0)]
    effects: Annotated[list[Literal[_EFFECT]], Field(min_length=1, max_length=1)]
    plan_hmac_sha256: SymbolExportSha256

    @field_validator("output_file_name")
    @classmethod
    def reject_reserved_filename(cls, value: str) -> str:
        if re.fullmatch(_WINDOWS_RESERVED_NAME_PATTERN, value, flags=re.IGNORECASE):
            raise ValueError("symbol filename must not be a reserved Windows device name")
        return value


class SymbolExportReadyOutput(_SymbolExportPreviewFields):
    status: Literal["ready_for_confirmation"]
    message: SymbolExportMessage
    confirmation_required: Literal[True]
    next_action: Literal[_CONFIRMATION_NEXT_ACTION]


class SymbolExportConfirmationRequiredOutput(_SymbolExportPreviewFields):
    status: Literal["confirmation_required"]
    message: SymbolExportMessage
    confirmation_required: Literal[True]
    next_action: Literal[_CONFIRMATION_NEXT_ACTION]


class SymbolExportPlanChangedOutput(_SymbolExportPreviewFields):
    status: Literal["plan_changed"]
    message: SymbolExportMessage
    confirmation_required: Literal[False]
    next_action: None


class SymbolExportBlockedPlannedOutput(_SymbolExportPreviewFields):
    status: Literal["blocked"]
    message: SymbolExportMessage
    confirmation_required: Literal[False]
    next_action: None


class SymbolExportBlockedPreflightOutput(_SymbolExportOutputModel):
    status: Literal["blocked"]
    failure_category: SymbolExportFailureCategory
    error_type: Annotated[StrictStr, Field(min_length=1, max_length=80)] | None = None
    message: SymbolExportMessage
    next_action: Annotated[StrictStr, Field(min_length=1, max_length=512)] | None = None


class SymbolExportDestinationExistsOutput(_SymbolExportOutputModel):
    status: Literal["destination_exists"]
    message: SymbolExportMessage


class SymbolExportFailedOutput(_SymbolExportOutputModel):
    status: Literal["failed"]
    failure_category: Literal["symbol_export_publish_failed"]
    error_type: Annotated[StrictStr, Field(min_length=1, max_length=80)]
    message: SymbolExportMessage


class SymbolExportCreatedOutput(_SymbolExportOutputModel):
    status: Literal["created"]
    message: Literal["The verified symbol bytes were written to one new local file."]
    symbol_id: SymbolExportId
    output_file_name: Annotated[
        StrictStr,
        Field(pattern=_OUTPUT_FILENAME_PATTERN, min_length=5, max_length=125),
    ]
    destination_path_returned: Literal[False]
    filetype: Literal["svg", "png", "gif", "jpeg"]
    byte_count: Annotated[StrictInt, Field(ge=1, le=_MAX_SYMBOL_BYTES)]
    symbol_sha256: SymbolExportSha256
    plan_hmac_sha256: SymbolExportSha256
    existing_files_overwritten: Literal[False]

    @field_validator("output_file_name")
    @classmethod
    def reject_reserved_filename(cls, value: str) -> str:
        if re.fullmatch(_WINDOWS_RESERVED_NAME_PATTERN, value, flags=re.IGNORECASE):
            raise ValueError("symbol filename must not be a reserved Windows device name")
        return value


class SymbolExportOverLimitOutput(_SymbolExportOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["symbol_export_output_over_limit"]


class SymbolExportInvalidResponseOutput(_SymbolExportOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["symbol_export_output_invalid"]


SymbolExportOutput = Union[
    SymbolExportReadyOutput,
    SymbolExportConfirmationRequiredOutput,
    SymbolExportPlanChangedOutput,
    SymbolExportBlockedPlannedOutput,
    SymbolExportBlockedPreflightOutput,
    SymbolExportDestinationExistsOutput,
    SymbolExportFailedOutput,
    SymbolExportCreatedOutput,
    SymbolExportOverLimitOutput,
    SymbolExportInvalidResponseOutput,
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
    if budget[0] > 4_096 or depth > 12:
        raise ValueError("symbol export output tree exceeds limits")
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str) or len(key) > 128:
                raise ValueError("invalid output object key")
            _check_json_tree(item, depth=depth + 1, budget=budget)
    elif isinstance(value, list):
        if len(value) > 128:
            raise ValueError("symbol export output array exceeds limits")
        for item in value:
            _check_json_tree(item, depth=depth + 1, budget=budget)
    elif isinstance(value, str) and len(value) > 4_096:
        raise ValueError("symbol export output string exceeds limits")
    elif value is None or type(value) in {bool, int, float}:
        return
    else:
        raise ValueError("unsupported output value")


def _valid_hmac(value: str | None) -> str | None:
    if not isinstance(value, str) or re.fullmatch(r"[a-fA-F0-9]{64}", value) is None:
        return None
    return value.casefold()


def structure_symbol_export_output(
    value: str,
    *,
    symbol_id: str,
    output_path: str,
    confirm: bool,
    expected_plan_hmac_sha256: str | None,
) -> SymbolExportOutput:
    """Validate one bounded export response and correlate its target and confirmation phase."""
    try:
        if not isinstance(value, str) or len(value) > _MAX_OUTPUT_BYTES:
            raise ValueError("output exceeds character limit")
        if len(value.encode("utf-8")) > _MAX_OUTPUT_BYTES:
            raise ValueError("output exceeds byte limit")
        payload = json.loads(
            value,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_json_constant,
        )
        _check_json_tree(payload)
        if not isinstance(payload, dict):
            raise ValueError("symbol export output must be an object")
        status = payload.get("status")
        if status == "ready_for_confirmation":
            result = SymbolExportReadyOutput.model_validate(payload)
        elif status == "confirmation_required":
            result = SymbolExportConfirmationRequiredOutput.model_validate(payload)
        elif status == "plan_changed":
            result = SymbolExportPlanChangedOutput.model_validate(payload)
        elif status == "blocked":
            if "failure_category" in payload:
                result = SymbolExportBlockedPreflightOutput.model_validate(payload)
            else:
                result = SymbolExportBlockedPlannedOutput.model_validate(payload)
        elif status == "destination_exists":
            result = SymbolExportDestinationExistsOutput.model_validate(payload)
        elif status == "failed":
            result = SymbolExportFailedOutput.model_validate(payload)
        elif status == "created":
            result = SymbolExportCreatedOutput.model_validate(payload)
        elif status == "invalid_response":
            result = SymbolExportOverLimitOutput.model_validate(payload)
        else:
            raise ValueError("unrecognized symbol export response")
        _correlate_symbol_export_output(
            result,
            symbol_id=symbol_id,
            output_path=output_path,
            confirm=confirm,
            expected_plan_hmac_sha256=expected_plan_hmac_sha256,
        )
        return result
    except (RecursionError, UnicodeError, TypeError, ValueError, ValidationError):
        return SymbolExportInvalidResponseOutput(
            status="invalid_response",
            failure_category="symbol_export_output_invalid",
        )


def _correlate_symbol_export_output(
    result: SymbolExportOutput,
    *,
    symbol_id: str,
    output_path: str,
    confirm: bool,
    expected_plan_hmac_sha256: str | None,
) -> None:
    if isinstance(result, (SymbolExportOverLimitOutput, SymbolExportInvalidResponseOutput)):
        return
    requested_hmac = _valid_hmac(expected_plan_hmac_sha256)
    if isinstance(
        result,
        (
            SymbolExportBlockedPreflightOutput,
            SymbolExportDestinationExistsOutput,
        ),
    ):
        return
    if isinstance(result, SymbolExportFailedOutput):
        if not confirm or requested_hmac is None:
            raise ValueError("symbol publication failure lacks its confirmation inputs")
        return
    if isinstance(result, SymbolExportConfirmationRequiredOutput):
        if not confirm or requested_hmac is not None:
            raise ValueError("symbol confirmation-required phase does not match the request")
    elif isinstance(result, SymbolExportReadyOutput):
        if confirm:
            raise ValueError("confirmed symbol export returned a fresh preview")
    elif isinstance(result, SymbolExportPlanChangedOutput):
        if not confirm or requested_hmac is None:
            raise ValueError("changed symbol plan lacks a confirmed fingerprint")
        if result.plan_hmac_sha256 == requested_hmac:
            raise ValueError("changed symbol plan matches the approved fingerprint")
    elif isinstance(result, SymbolExportBlockedPlannedOutput):
        if not confirm or requested_hmac is None or requested_hmac != result.plan_hmac_sha256:
            raise ValueError("blocked symbol plan does not match its confirmed fingerprint")
    elif isinstance(result, SymbolExportCreatedOutput):
        if not confirm or requested_hmac is None or requested_hmac != result.plan_hmac_sha256:
            raise ValueError("created symbol file lacks its confirmed fingerprint")
    else:
        raise ValueError("unsupported symbol export output model")
    if result.symbol_id != symbol_id:
        raise ValueError("symbol export response does not match the requested symbol")
    if result.output_file_name != Path(output_path).expanduser().name:
        raise ValueError("symbol export destination does not match the request")
    expected_extensions = {
        "svg": {".svg"},
        "png": {".png"},
        "gif": {".gif"},
        "jpeg": {".jpg", ".jpeg"},
    }
    if Path(result.output_file_name).suffix.casefold() not in expected_extensions[result.filetype]:
        raise ValueError("symbol export extension does not match its verified file type")
