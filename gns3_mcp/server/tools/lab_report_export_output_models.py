"""Strict structured outputs for bounded local lab report publication."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Annotated, Literal, Union
from uuid import UUID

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


_MAX_OUTPUT_BYTES = 16 * 1024
_MAX_REPORT_BYTES = 1024 * 1024
_SHA256_PATTERN = r"^[0-9a-f]{64}$"
_PROJECT_UUID_PATTERN = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
_OUTPUT_FILENAME_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,119}\.json$"
_WINDOWS_RESERVED_NAME_PATTERN = (
    r"^(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9]|LPT[1-9])(?:\..*)?$"
)
_READY_NEXT_ACTION = "Repeat with confirm=true and this exact expected_plan_hmac_sha256."


class _ReportExportOutputModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        serialized = handler(self)
        if not isinstance(serialized, dict):
            return serialized
        return {key: value for key, value in serialized.items() if key in self.model_fields_set}


ReportExportSha256 = Annotated[StrictStr, Field(pattern=_SHA256_PATTERN, min_length=64, max_length=64)]
ReportExportProjectId = Annotated[
    StrictStr,
    Field(pattern=_PROJECT_UUID_PATTERN, min_length=36, max_length=36),
]
ReportExportMessage = Annotated[StrictStr, Field(min_length=1, max_length=512)]
ReportExportFailureCategory = Literal[
    "lab_report_export_allowlist_blocked",
    "lab_report_export_preflight_failed",
    "lab_report_export_collection_failed",
]


class LabReportExportCoverageOutput(_ReportExportOutputModel):
    status: Literal["partial"]
    partial_sources_count: Annotated[StrictInt, Field(ge=0, le=64)]
    nodes_reported: Annotated[StrictInt, Field(ge=0, le=500)] | None = None
    nodes_in_manifest: Annotated[StrictInt, Field(ge=0, le=10_000_000)] | None = None
    nodes_truncated: StrictBool | None = None
    links_reported: Annotated[StrictInt, Field(ge=0, le=2_000)] | None = None
    links_in_manifest: Annotated[StrictInt, Field(ge=0, le=10_000_000)] | None = None
    links_truncated: StrictBool | None = None
    snapshots_reported: Annotated[StrictInt, Field(ge=0, le=100)] | None = None
    snapshots_in_manifest: Annotated[StrictInt, Field(ge=0, le=10_000_000)] | None = None
    snapshots_truncated: StrictBool | None = None


class _LabReportExportPlanFields(_ReportExportOutputModel):
    report_sha256: ReportExportSha256
    semantic_sha256: ReportExportSha256
    byte_count: Annotated[StrictInt, Field(ge=1, le=_MAX_REPORT_BYTES)]
    output_file_name: Annotated[
        StrictStr,
        Field(pattern=_OUTPUT_FILENAME_PATTERN, min_length=6, max_length=125),
    ]
    allowlist_root_index: Annotated[StrictInt, Field(ge=0, le=2_147_483_647)]
    max_bytes: Literal[_MAX_REPORT_BYTES]
    collection_timeout_seconds: Annotated[StrictFloat, Field(ge=210.0, le=210.0)]
    deadline_seconds: Annotated[StrictFloat, Field(ge=240.0, le=240.0)]
    coverage: LabReportExportCoverageOutput


class LabReportExportReadyOutput(_LabReportExportPlanFields):
    status: Literal["ready_for_confirmation"]
    message: ReportExportMessage
    project_id: ReportExportProjectId
    destination_path_returned: Literal[False]
    existing_files_overwritten: Literal[False]
    plan_hmac_sha256: ReportExportSha256
    confirmation_required: Literal[True]
    preview_ttl_seconds: Annotated[StrictFloat, Field(ge=600.0, le=600.0)]
    next_action: Literal[_READY_NEXT_ACTION]

    @field_validator("output_file_name")
    @classmethod
    def reject_reserved_filename(cls, value: str) -> str:
        _validate_report_filename(value)
        return value


class LabReportExportConfirmationRequiredOutput(_ReportExportOutputModel):
    status: Literal["confirmation_required"]
    message: ReportExportMessage
    project_id: ReportExportProjectId
    destination_path_returned: Literal[False]
    existing_files_overwritten: Literal[False]
    confirmation_required: Literal[True]
    preview_ttl_seconds: Annotated[StrictFloat, Field(ge=600.0, le=600.0)]
    next_action: Literal[_READY_NEXT_ACTION]


class LabReportExportPlanChangedOutput(_ReportExportOutputModel):
    status: Literal["plan_changed"]
    message: ReportExportMessage
    project_id: ReportExportProjectId
    destination_path_returned: Literal[False]
    existing_files_overwritten: Literal[False]


class LabReportExportBlockedPreflightOutput(_ReportExportOutputModel):
    status: Literal["blocked"]
    failure_category: ReportExportFailureCategory
    message: ReportExportMessage
    destination_path_returned: Literal[False]
    next_action: Annotated[StrictStr, Field(min_length=1, max_length=512)] | None = None


class LabReportExportBlockedConfirmedOutput(_ReportExportOutputModel):
    status: Literal["blocked"]
    message: ReportExportMessage
    project_id: ReportExportProjectId
    destination_path_returned: Literal[False]
    existing_files_overwritten: Literal[False]


class LabReportExportDestinationExistsOutput(_ReportExportOutputModel):
    status: Literal["destination_exists"]
    message: ReportExportMessage
    destination_path_returned: Literal[False]


class LabReportExportPreviewExpiredOutput(_ReportExportOutputModel):
    status: Literal["preview_expired_or_unavailable"]
    failure_category: Literal["lab_report_export_preview_not_in_process_cache"]
    message: Literal["No file was created; create a fresh preview in this MCP process."]
    destination_path_returned: Literal[False]


class LabReportExportPreviewInvalidOutput(_ReportExportOutputModel):
    status: Literal["preview_invalid"]
    failure_category: Literal["lab_report_export_preview_integrity_failed"]
    message: Literal["No file was created; create a new preview."]
    destination_path_returned: Literal[False]


class LabReportExportUncertainOutput(_ReportExportOutputModel):
    status: Literal["outcome_uncertain"]
    failure_category: Literal["lab_report_export_publish_failed"]
    error_type: Annotated[StrictStr, Field(min_length=1, max_length=80)]
    message: Literal[
        "Inspect the selected local directory before creating another preview; "
        "no automatic retry was attempted."
    ]
    destination_path_returned: Literal[False]


class LabReportExportCreatedOutput(_ReportExportOutputModel):
    status: Literal["created"]
    message: Literal["The exact approved report bytes were published as one new local JSON file."]
    project_id: ReportExportProjectId
    output_file_name: Annotated[
        StrictStr,
        Field(pattern=_OUTPUT_FILENAME_PATTERN, min_length=6, max_length=125),
    ]
    allowlist_root_index: Annotated[StrictInt, Field(ge=0, le=2_147_483_647)]
    destination_path_returned: Literal[False]
    byte_count: Annotated[StrictInt, Field(ge=1, le=_MAX_REPORT_BYTES)]
    report_sha256: ReportExportSha256
    semantic_sha256: ReportExportSha256
    coverage: LabReportExportCoverageOutput
    plan_hmac_sha256: ReportExportSha256
    existing_files_overwritten: Literal[False]

    @field_validator("output_file_name")
    @classmethod
    def reject_reserved_filename(cls, value: str) -> str:
        _validate_report_filename(value)
        return value


class LabReportExportOverLimitOutput(_ReportExportOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["lab_report_export_output_over_limit"]


class LabReportExportInvalidResponseOutput(_ReportExportOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["lab_report_export_output_invalid"]


LabReportExportOutput = Union[
    LabReportExportReadyOutput,
    LabReportExportConfirmationRequiredOutput,
    LabReportExportPlanChangedOutput,
    LabReportExportBlockedPreflightOutput,
    LabReportExportBlockedConfirmedOutput,
    LabReportExportDestinationExistsOutput,
    LabReportExportPreviewExpiredOutput,
    LabReportExportPreviewInvalidOutput,
    LabReportExportUncertainOutput,
    LabReportExportCreatedOutput,
    LabReportExportOverLimitOutput,
    LabReportExportInvalidResponseOutput,
]


def _validate_report_filename(value: str) -> None:
    stem = value.rsplit(".", 1)[0]
    if re.fullmatch(_WINDOWS_RESERVED_NAME_PATTERN, stem, flags=re.IGNORECASE):
        raise ValueError("report filename must not be a reserved Windows device name")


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
        raise ValueError("report export output tree exceeds limits")
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str) or len(key) > 128:
                raise ValueError("invalid output object key")
            _check_json_tree(item, depth=depth + 1, budget=budget)
    elif isinstance(value, list):
        if len(value) > 128:
            raise ValueError("report export output array exceeds limits")
        for item in value:
            _check_json_tree(item, depth=depth + 1, budget=budget)
    elif isinstance(value, str) and len(value) > 4_096:
        raise ValueError("report export output string exceeds limits")
    elif value is None or type(value) in {bool, int, float}:
        return
    else:
        raise ValueError("unsupported output value")


def _canonical_project_id(value: str) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        canonical = str(UUID(value))
    except (ValueError, TypeError, AttributeError):
        return None
    return canonical if canonical == value else None


def _valid_hmac(value: str | None) -> str | None:
    if not isinstance(value, str) or re.fullmatch(r"[a-fA-F0-9]{64}", value) is None:
        return None
    return value.casefold()


def structure_lab_report_export_output(
    value: str,
    *,
    project_id: str,
    output_path: str,
    confirm: bool,
    expected_plan_hmac_sha256: str | None,
) -> LabReportExportOutput:
    """Validate one bounded export response and correlate project, destination and phase."""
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
            raise ValueError("report export output must be an object")
        status = payload.get("status")
        if status == "ready_for_confirmation":
            result = LabReportExportReadyOutput.model_validate(payload)
        elif status == "confirmation_required":
            result = LabReportExportConfirmationRequiredOutput.model_validate(payload)
        elif status == "plan_changed":
            result = LabReportExportPlanChangedOutput.model_validate(payload)
        elif status == "blocked":
            if "failure_category" in payload:
                result = LabReportExportBlockedPreflightOutput.model_validate(payload)
            else:
                result = LabReportExportBlockedConfirmedOutput.model_validate(payload)
        elif status == "destination_exists":
            result = LabReportExportDestinationExistsOutput.model_validate(payload)
        elif status == "preview_expired_or_unavailable":
            result = LabReportExportPreviewExpiredOutput.model_validate(payload)
        elif status == "preview_invalid":
            result = LabReportExportPreviewInvalidOutput.model_validate(payload)
        elif status == "outcome_uncertain":
            result = LabReportExportUncertainOutput.model_validate(payload)
        elif status == "created":
            result = LabReportExportCreatedOutput.model_validate(payload)
        elif status == "invalid_response":
            result = LabReportExportOverLimitOutput.model_validate(payload)
        else:
            raise ValueError("unrecognized report export response")
        _correlate_report_export_output(
            result,
            project_id=project_id,
            output_path=output_path,
            confirm=confirm,
            expected_plan_hmac_sha256=expected_plan_hmac_sha256,
        )
        return result
    except (RecursionError, UnicodeError, TypeError, ValueError, ValidationError):
        return LabReportExportInvalidResponseOutput(
            status="invalid_response",
            failure_category="lab_report_export_output_invalid",
        )


def _correlate_report_export_output(
    result: LabReportExportOutput,
    *,
    project_id: str,
    output_path: str,
    confirm: bool,
    expected_plan_hmac_sha256: str | None,
) -> None:
    if isinstance(result, (LabReportExportOverLimitOutput, LabReportExportInvalidResponseOutput)):
        return
    requested_id = _canonical_project_id(project_id)
    requested_hmac = _valid_hmac(expected_plan_hmac_sha256)
    if isinstance(result, LabReportExportBlockedPreflightOutput):
        return
    if requested_id is None:
        raise ValueError("requested project UUID is not canonical")
    if isinstance(result, (LabReportExportReadyOutput, LabReportExportCreatedOutput)):
        output_id = result.project_id
        output_name = result.output_file_name
        output_hmac = result.plan_hmac_sha256
        if result.output_file_name != Path(output_path).expanduser().name:
            raise ValueError("report export destination does not match the request")
        if result.status == "ready_for_confirmation" and confirm:
            raise ValueError("confirmed report export returned a fresh preview")
        if result.status == "created":
            if not confirm or requested_hmac is None or requested_hmac != output_hmac:
                raise ValueError("created report export lacks its confirmed fingerprint")
    elif isinstance(result, LabReportExportConfirmationRequiredOutput):
        output_id = result.project_id
        if not confirm or requested_hmac is not None:
            raise ValueError("report confirmation-required phase does not match the request")
        output_name = None
        output_hmac = None
    elif isinstance(result, LabReportExportPlanChangedOutput):
        output_id = result.project_id
        if not confirm or requested_hmac is None:
            raise ValueError("changed report plan lacks a confirmed fingerprint")
        output_name = None
        output_hmac = None
    elif isinstance(result, LabReportExportBlockedConfirmedOutput):
        output_id = result.project_id
        if not confirm or requested_hmac is None:
            raise ValueError("unconfirmed report export returned a post-confirmation blocker")
        output_name = None
        output_hmac = None
    elif isinstance(
        result,
        (
            LabReportExportPreviewExpiredOutput,
            LabReportExportPreviewInvalidOutput,
            LabReportExportUncertainOutput,
        ),
    ):
        if not confirm or requested_hmac is None:
            raise ValueError("report export outcome lacks its confirmation inputs")
        return
    elif isinstance(result, LabReportExportDestinationExistsOutput):
        if requested_id is None:
            raise ValueError("report export destination result lacks a canonical project UUID")
        return
    else:
        raise ValueError("unsupported report export output model")
    if output_id != requested_id:
        raise ValueError("report export project does not match the request")
    if output_name is not None and output_name != Path(output_path).expanduser().name:
        raise ValueError("report export destination does not match the request")
    if isinstance(result, LabReportExportReadyOutput) and output_hmac is None:
        raise ValueError("report preview is missing its confirmation fingerprint")
