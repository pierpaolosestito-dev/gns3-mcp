"""Strict structured outputs for bounded link-capture lifecycle actions."""

from __future__ import annotations

import json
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
    model_serializer,
    model_validator,
)


_CAPTURE_OUTPUT_MAX_BYTES = 64 * 1024
_UUID_PATTERN = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
_CAPTURE_FILENAME_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_-]{0,79}\.pcap$"
_LINK_CAPTURE_FILENAME_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,249}\.pcap$"

CaptureAction = Literal["start", "stop"]
CaptureUuid = Annotated[StrictStr, Field(pattern=_UUID_PATTERN, min_length=36, max_length=36)]
CaptureText = Annotated[StrictStr, Field(max_length=2048)]
CaptureErrorType = Annotated[StrictStr, Field(min_length=1, max_length=128)]
CapturePlanHash = Annotated[
    StrictStr,
    Field(pattern=r"^[0-9a-f]{64}$", min_length=64, max_length=64),
]
CaptureFileName = Annotated[
    StrictStr,
    Field(pattern=_CAPTURE_FILENAME_PATTERN, min_length=6, max_length=85),
]
CaptureObservedFileName = Annotated[
    StrictStr,
    Field(pattern=_LINK_CAPTURE_FILENAME_PATTERN, min_length=6, max_length=255),
]


class _CaptureOutputModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        serialized = handler(self)
        if not isinstance(serialized, dict):
            return serialized
        return {key: value for key, value in serialized.items() if key in self.model_fields_set}


class CaptureProjectOutput(_CaptureOutputModel):
    project_id: CaptureUuid
    name: Annotated[StrictStr, Field(min_length=1, max_length=128)] | None
    status: Annotated[StrictStr, Field(min_length=1, max_length=64)]
    locked: StrictBool


class CaptureTargetOutput(_CaptureOutputModel):
    project_id: CaptureUuid
    link_id: CaptureUuid


class CaptureEndpointOutput(_CaptureOutputModel):
    node_id: CaptureUuid
    adapter_number: Annotated[StrictInt, Field(ge=0)]
    port_number: Annotated[StrictInt, Field(ge=0)]


class CaptureLinkSummaryOutput(_CaptureOutputModel):
    link_id: CaptureUuid
    link_type: Literal["ethernet", "serial"] | None
    endpoints: Annotated[list[CaptureEndpointOutput], Field(max_length=2)]
    capturing: StrictBool | None
    capture_file_name: CaptureObservedFileName | None
    capture_compute_id: Annotated[StrictStr, Field(max_length=36)] | None

    @model_validator(mode="after")
    def require_both_endpoints(self):
        if len(self.endpoints) != 2:
            raise ValueError("capture link summary requires both endpoints")
        return self


class CaptureStartOptionsOutput(_CaptureOutputModel):
    data_link_type: Literal["DLT_EN10MB"]
    wireshark: Literal[False]


class CaptureLifecyclePreflightErrorOutput(_CaptureOutputModel):
    status: Literal["blocked"]
    failure_category: Literal["link_capture_preflight_failed"]
    http_status: Annotated[StrictInt, Field(ge=100, le=599)] | None
    error_type: CaptureErrorType


class CaptureLifecycleInvalidResponseOutput(_CaptureOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["link_capture_output_over_limit", "link_capture_output_invalid"]


class CaptureLifecyclePlanOutput(_CaptureOutputModel):
    status: Literal["blocked", "ready_for_confirmation", "confirmation_required", "plan_changed"]
    message: CaptureText
    action: CaptureAction
    target: CaptureTargetOutput
    project: CaptureProjectOutput
    link_before: CaptureLinkSummaryOutput
    capture_file_name_requested: CaptureFileName | None
    capture_options: CaptureStartOptionsOutput | None
    remote_filename_uniqueness_verified: Literal[False]
    side_effects: Annotated[list[CaptureText], Field(max_length=4)]
    blockers: Annotated[
        list[Annotated[StrictStr, Field(min_length=1, max_length=256)]],
        Field(max_length=16),
    ]
    plan_sha256: CapturePlanHash
    confirmation_required: StrictBool
    next_action: CaptureText | None

    @model_validator(mode="after")
    def validate_plan(self):
        if self.target.project_id != self.project.project_id:
            raise ValueError("capture target project does not match its project summary")
        if self.target.link_id != self.link_before.link_id:
            raise ValueError("capture target link does not match its link summary")
        if self.action == "start":
            if self.capture_options != CaptureStartOptionsOutput(
                data_link_type="DLT_EN10MB", wireshark=False
            ):
                raise ValueError("capture start options do not match the implementation")
            if self.status == "ready_for_confirmation" and self.capture_file_name_requested is None:
                raise ValueError("ready capture start requires its safe filename")
        elif self.capture_options is not None or self.capture_file_name_requested is not None:
            raise ValueError("capture stop cannot include start filename or options")
        if self.status == "ready_for_confirmation":
            if self.project.status.casefold() not in {"open", "opened"} or self.project.locked:
                raise ValueError("ready capture action requires an open unlocked project")
            expected_capture_state = self.action == "stop"
            if self.link_before.capturing is not expected_capture_state:
                raise ValueError("ready capture action has an unexpected prior capture state")
        should_confirm = self.status == "ready_for_confirmation"
        if self.confirmation_required is not should_confirm:
            raise ValueError("capture confirmation flag does not match preview status")
        if (self.next_action is not None) is not should_confirm:
            raise ValueError("capture next action does not match preview status")
        if (self.status == "blocked") != bool(self.blockers):
            raise ValueError("capture preview blockers do not match its status")
        return self


class CaptureLifecycleOutcomeOutput(_CaptureOutputModel):
    status: Literal["acknowledged", "failed", "uncertain"]
    message: CaptureText
    action: CaptureAction
    target: CaptureTargetOutput
    link_before: CaptureLinkSummaryOutput
    link_observed: CaptureLinkSummaryOutput | None
    capture_file_name_requested: CaptureFileName | None
    remote_filename_uniqueness_verified: Literal[False]
    controller_acknowledged: StrictBool
    http_status: Annotated[StrictInt, Field(ge=100, le=599)] | None
    error_type: CaptureErrorType | None
    readback_error_type: CaptureErrorType | None
    next_action: CaptureText | None

    @model_validator(mode="after")
    def validate_outcome(self):
        if self.target.link_id != self.link_before.link_id:
            raise ValueError("capture outcome target does not match its prior link")
        if self.link_observed is not None and self.target.link_id != self.link_observed.link_id:
            raise ValueError("capture outcome target does not match its observed link")
        if self.action == "start" and self.capture_file_name_requested is None:
            raise ValueError("capture start outcome requires its requested filename")
        if self.action == "stop" and self.capture_file_name_requested is not None:
            raise ValueError("capture stop outcome cannot include a requested filename")
        if self.action == "start" and self.link_before.capturing is not False:
            raise ValueError("capture start outcome requires a stopped prior state")
        if self.action == "stop" and self.link_before.capturing is not True:
            raise ValueError("capture stop outcome requires an active prior state")
        if self.status == "acknowledged":
            expected_status = 201 if self.action == "start" else 204
            if not self.controller_acknowledged or self.http_status != expected_status:
                raise ValueError("capture acknowledgement does not match its HTTP response")
            if self.link_observed is None or self.readback_error_type is not None:
                raise ValueError("capture acknowledgement requires bounded read-back")
            if self.action == "start":
                if (
                    self.link_observed.capturing is not True
                    or self.link_observed.capture_file_name != self.capture_file_name_requested
                    or not self.link_observed.capture_compute_id
                ):
                    raise ValueError("capture start acknowledgement requires observed target state")
            elif self.link_observed.capturing is not False:
                raise ValueError("capture stop acknowledgement requires observed stopped state")
        elif self.status == "failed":
            if self.controller_acknowledged or self.http_status is None:
                raise ValueError("failed capture outcome cannot acknowledge the controller")
            if not 400 <= self.http_status < 500 or self.link_observed is None:
                raise ValueError("failed capture outcome requires 4xx and observed unchanged state")
            if self.error_type is None or self.readback_error_type is not None:
                raise ValueError("failed capture outcome requires its request error only")
            if (
                self.link_before.endpoints != self.link_observed.endpoints
                or self.link_before.capturing != self.link_observed.capturing
                or self.link_before.capture_file_name != self.link_observed.capture_file_name
                or self.link_before.capture_compute_id != self.link_observed.capture_compute_id
            ):
                raise ValueError("failed capture outcome requires unchanged capture state")
        elif (
            not self.controller_acknowledged
            and self.http_status is not None
            and 400 <= self.http_status < 500
            and self.link_observed is not None
            and self.link_before.endpoints == self.link_observed.endpoints
            and self.link_before.capturing == self.link_observed.capturing
            and self.link_before.capture_file_name == self.link_observed.capture_file_name
            and self.link_before.capture_compute_id == self.link_observed.capture_compute_id
        ):
            raise ValueError("unchanged rejected capture outcome must be classified as failed")
        if (self.next_action is None) != (self.status == "acknowledged"):
            raise ValueError("capture outcome next action does not match its status")
        return self


CaptureLifecycleOutput = Union[
    CaptureLifecyclePlanOutput,
    CaptureLifecycleOutcomeOutput,
    CaptureLifecyclePreflightErrorOutput,
    CaptureLifecycleInvalidResponseOutput,
]


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"unsupported JSON constant: {value}")


def _reject_duplicate_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _invalid_capture_output(
    category: str = "link_capture_output_invalid",
) -> CaptureLifecycleInvalidResponseOutput:
    return CaptureLifecycleInvalidResponseOutput(
        status="invalid_response", failure_category=category
    )


def structure_capture_lifecycle_output(
    value: str,
    requested_action: CaptureAction,
) -> CaptureLifecycleOutput:
    """Validate one start/stop capture result without echoing malformed JSON."""
    try:
        if not isinstance(value, str):
            raise ValueError("capture output must be JSON text")
        if len(value.encode("utf-8")) > _CAPTURE_OUTPUT_MAX_BYTES:
            return _invalid_capture_output("link_capture_output_over_limit")
        payload = json.loads(
            value,
            object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=_reject_json_constant,
        )
        if not isinstance(payload, dict):
            raise ValueError("capture output must be a JSON object")
        fields = set(payload)
        if fields == {"status", "failure_category", "http_status", "error_type"}:
            return CaptureLifecyclePreflightErrorOutput.model_validate(payload, strict=True)
        if fields == {"status", "failure_category"}:
            return CaptureLifecycleInvalidResponseOutput.model_validate(payload, strict=True)
        if payload.get("action") != requested_action:
            raise ValueError("capture result action does not match the request")
        output_type = (
            CaptureLifecycleOutcomeOutput
            if "controller_acknowledged" in fields
            else CaptureLifecyclePlanOutput
        )
        return output_type.model_validate(payload, strict=True)
    except (UnicodeEncodeError, ValueError, TypeError, RecursionError, ValidationError):
        return _invalid_capture_output()


class CaptureViewerRestartPreflightErrorOutput(_CaptureOutputModel):
    status: Literal["blocked"]
    failure_category: Literal["web_wireshark_restart_preflight_failed"]
    http_status: Annotated[StrictInt, Field(ge=100, le=599)] | None
    error_type: CaptureErrorType
    ws_url_redacted: Literal[True]


class CaptureViewerRestartInvalidResponseOutput(_CaptureOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["link_capture_output_over_limit", "link_capture_output_invalid"]


class CaptureViewerRestartPlanOutput(_CaptureOutputModel):
    status: Literal["blocked", "ready_for_confirmation", "confirmation_required", "plan_changed"]
    message: CaptureText
    action: Literal["restart_viewer"]
    target: CaptureTargetOutput
    project: CaptureProjectOutput
    link_before: CaptureLinkSummaryOutput
    controller_acknowledged: Literal[False]
    viewer_state_verified: Literal[False]
    browser_controlled: Literal[False]
    ws_url_redacted: Literal[True]
    side_effects: Annotated[list[CaptureText], Field(max_length=8)]
    blockers: Annotated[
        list[Annotated[StrictStr, Field(min_length=1, max_length=256)]],
        Field(max_length=16),
    ]
    plan_sha256: CapturePlanHash
    confirmation_required: StrictBool
    next_action: CaptureText | None

    @model_validator(mode="after")
    def validate_plan(self):
        if self.target.project_id != self.project.project_id:
            raise ValueError("viewer restart target does not match its project summary")
        if self.target.link_id != self.link_before.link_id:
            raise ValueError("viewer restart target does not match its link summary")
        should_confirm = self.status == "ready_for_confirmation"
        if self.confirmation_required is not should_confirm:
            raise ValueError("viewer restart confirmation flag does not match preview status")
        if (self.next_action is not None) is not should_confirm:
            raise ValueError("viewer restart next action does not match preview status")
        if (self.status == "blocked") != bool(self.blockers):
            raise ValueError("viewer restart blockers do not match preview status")
        if should_confirm and self.link_before.capturing is not True:
            raise ValueError("ready viewer restart requires an observed active capture")
        if should_confirm and (
            self.project.status.casefold() not in {"open", "opened"}
            or self.project.locked
        ):
            raise ValueError("ready viewer restart requires an open unlocked project")
        return self


class CaptureViewerRestartOutcomeOutput(_CaptureOutputModel):
    status: Literal["acknowledged", "uncertain"]
    message: CaptureText
    action: Literal["restart_viewer"]
    target: CaptureTargetOutput
    link_before: CaptureLinkSummaryOutput
    controller_acknowledged: StrictBool
    http_status: Annotated[StrictInt, Field(ge=100, le=599)] | None
    error_type: CaptureErrorType | None
    viewer_state_verified: Literal[False]
    browser_controlled: Literal[False]
    ws_url_redacted: Literal[True]
    next_action: CaptureText | None

    @model_validator(mode="after")
    def validate_outcome(self):
        if self.target.link_id != self.link_before.link_id:
            raise ValueError("viewer restart target does not match its prior link")
        if self.link_before.capturing is not True:
            raise ValueError("viewer restart outcome requires an active prior capture")
        if self.status == "acknowledged":
            if not self.controller_acknowledged or self.http_status != 200 or self.error_type is not None:
                raise ValueError("viewer restart acknowledgement requires exact HTTP 200 response")
            if self.next_action is not None:
                raise ValueError("acknowledged viewer restart cannot require a retry action")
        else:
            if self.controller_acknowledged or self.error_type is None or self.next_action is None:
                raise ValueError("uncertain viewer restart requires error guidance without ACK")
            if self.http_status == 200:
                raise ValueError("viewer restart HTTP 200 requires exact ACK output")
        return self


CaptureViewerRestartOutput = Union[
    CaptureViewerRestartPlanOutput,
    CaptureViewerRestartOutcomeOutput,
    CaptureViewerRestartPreflightErrorOutput,
    CaptureViewerRestartInvalidResponseOutput,
]


def _invalid_viewer_restart_output(
    category: str = "link_capture_output_invalid",
) -> CaptureViewerRestartInvalidResponseOutput:
    return CaptureViewerRestartInvalidResponseOutput(
        status="invalid_response", failure_category=category
    )


def structure_capture_viewer_restart_output(value: str) -> CaptureViewerRestartOutput:
    """Validate one viewer restart result without exposing its WebSocket URL."""
    try:
        if not isinstance(value, str):
            raise ValueError("viewer restart output must be JSON text")
        if len(value.encode("utf-8")) > _CAPTURE_OUTPUT_MAX_BYTES:
            return _invalid_viewer_restart_output("link_capture_output_over_limit")
        payload = json.loads(
            value,
            object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=_reject_json_constant,
        )
        if not isinstance(payload, dict):
            raise ValueError("viewer restart output must be a JSON object")
        fields = set(payload)
        if fields == {"status", "failure_category", "http_status", "error_type", "ws_url_redacted"}:
            return CaptureViewerRestartPreflightErrorOutput.model_validate(
                payload, strict=True
            )
        if fields == {"status", "failure_category"}:
            return CaptureViewerRestartInvalidResponseOutput.model_validate(
                payload, strict=True
            )
        if payload.get("action") != "restart_viewer":
            raise ValueError("viewer restart result action is invalid")
        output_type = (
            CaptureViewerRestartOutcomeOutput
            if "http_status" in fields
            else CaptureViewerRestartPlanOutput
        )
        return output_type.model_validate(payload, strict=True)
    except (UnicodeEncodeError, ValueError, TypeError, RecursionError, ValidationError):
        return _invalid_viewer_restart_output()


_CAPTURE_EXPORT_OUTPUT_MAX_BYTES = 32 * 1024
_CAPTURE_EXPORT_FILENAME_PATTERN = (
    r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,119}\.[Pp][Cc][Aa][Pp]$"
)
_CAPTURE_EXPORT_STAGING_NAME_PATTERN = (
    r"^\.[A-Za-z0-9][A-Za-z0-9_.-]{0,119}\.[A-Za-z0-9_-]{1,64}\.pcap\.part$"
)

CaptureExportFilename = Annotated[
    StrictStr,
    Field(pattern=_CAPTURE_EXPORT_FILENAME_PATTERN, min_length=6, max_length=125),
]
CaptureExportStagingName = Annotated[
    StrictStr,
    Field(pattern=_CAPTURE_EXPORT_STAGING_NAME_PATTERN, min_length=16, max_length=256),
]
CaptureExportSha256 = Annotated[
    StrictStr,
    Field(pattern=r"^[0-9a-f]{64}$", min_length=64, max_length=64),
]
CaptureExportFailureCategory = Literal[
    "pcap_export_preflight_failed",
    "pcap_export_state_unavailable",
    "pcap_export_recheck_failed",
]


class CaptureExportProjectOutput(_CaptureOutputModel):
    project_id: CaptureUuid
    status: Annotated[StrictStr, Field(min_length=1, max_length=64)]
    locked: StrictBool


class CaptureExportLinkOutput(_CaptureOutputModel):
    link_id: CaptureUuid
    capturing: StrictBool | None
    capture_file_name: CaptureObservedFileName | None
    capture_compute_id: Annotated[StrictStr, Field(max_length=36)] | None


class CaptureExportPreflightErrorOutput(_CaptureOutputModel):
    status: Literal["blocked"]
    failure_category: CaptureExportFailureCategory
    error_type: CaptureErrorType
    message: CaptureText


class CaptureExportAllowlistBlockedOutput(_CaptureOutputModel):
    status: Literal["blocked"]
    failure_category: Literal["pcap_export_allowlist_blocked"]
    message: CaptureText
    next_action: CaptureText


class CaptureExportAllowlistRecheckBlockedOutput(_CaptureOutputModel):
    status: Literal["blocked"]
    failure_category: Literal["pcap_export_allowlist_blocked"]
    message: CaptureText


class CaptureExportInvalidResponseOutput(_CaptureOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal[
        "pcap_export_output_over_limit", "link_capture_output_invalid"
    ]


class CaptureExportPlanOutput(_CaptureOutputModel):
    status: Literal[
        "blocked", "ready_for_confirmation", "confirmation_required", "plan_changed"
    ]
    action: Literal["download"]
    message: CaptureText
    target: CaptureTargetOutput
    project: CaptureExportProjectOutput
    capture: CaptureExportLinkOutput
    output_file_name: CaptureExportFilename
    local_path_returned: Literal[False]
    max_bytes: Annotated[StrictInt, Field(ge=1, le=100 * 1024**3)]
    timeout_seconds: Annotated[StrictFloat, Field(ge=5, le=7_200)]
    effects: Annotated[list[CaptureText], Field(max_length=4)]
    caveats: Annotated[list[CaptureText], Field(max_length=4)]
    blockers: Annotated[
        list[Annotated[StrictStr, Field(min_length=1, max_length=256)]],
        Field(max_length=16),
    ]
    plan_sha256: CapturePlanHash
    confirmation_required: StrictBool
    next_action: CaptureText | None

    @model_validator(mode="after")
    def validate_plan(self):
        if self.target.project_id != self.project.project_id:
            raise ValueError("capture export target does not match its project")
        if self.target.link_id != self.capture.link_id:
            raise ValueError("capture export target does not match its link")
        ready_state = (
            self.project.status.casefold() in {"open", "opened"}
            and self.capture.capturing is False
            and self.capture.capture_file_name is not None
        )
        if self.status in {"ready_for_confirmation", "confirmation_required", "plan_changed"}:
            if not ready_state or self.blockers:
                raise ValueError("confirmable capture export requires an eligible stopped link")
        if (self.status == "blocked") != bool(self.blockers):
            raise ValueError("capture export blockers do not match preview status")
        should_confirm = self.status in {"ready_for_confirmation", "confirmation_required"}
        if self.confirmation_required is not should_confirm:
            raise ValueError("capture export confirmation flag does not match preview status")
        should_have_next = should_confirm or self.status == "plan_changed"
        if (self.next_action is not None) is not should_have_next:
            raise ValueError("capture export next action does not match preview status")
        return self


def _validate_capture_export_cleanup(
    staged_file_removed: bool,
    staging_file_name: str | None,
    manual_cleanup_required: bool,
) -> None:
    if manual_cleanup_required is staged_file_removed:
        raise ValueError("capture export cleanup flags are inconsistent")
    if (staging_file_name is None) is not staged_file_removed:
        raise ValueError("capture export staging name does not match cleanup state")


class CaptureExportDestinationPreflightOutput(_CaptureOutputModel):
    status: Literal["destination_exists"]
    message: CaptureText


class CaptureExportDestinationOutcomeOutput(_CaptureOutputModel):
    status: Literal["destination_exists"]
    message: CaptureText
    local_file_published: Literal[False]
    staged_file_removed: StrictBool
    staging_file_name: CaptureExportStagingName | None
    manual_cleanup_required: StrictBool

    @model_validator(mode="after")
    def validate_cleanup(self):
        _validate_capture_export_cleanup(
            self.staged_file_removed, self.staging_file_name, self.manual_cleanup_required
        )
        return self


class CaptureExportStateChangedOutput(_CaptureOutputModel):
    status: Literal["state_changed"]
    message: CaptureText
    target: CaptureTargetOutput
    local_file_published: Literal[False]
    staged_file_removed: StrictBool
    staging_file_name: CaptureExportStagingName | None
    manual_cleanup_required: StrictBool

    @model_validator(mode="after")
    def validate_cleanup(self):
        _validate_capture_export_cleanup(
            self.staged_file_removed, self.staging_file_name, self.manual_cleanup_required
        )
        return self


class CaptureExportPublishedOutput(_CaptureOutputModel):
    status: Literal["success", "success_with_warning"]
    message: CaptureText
    target: CaptureTargetOutput
    local_file_published: Literal[True]
    output_file_name: CaptureExportFilename
    local_path_returned: Literal[False]
    bytes: Annotated[StrictInt, Field(ge=1, le=100 * 1024**3)]
    sha256: CaptureExportSha256
    capture_file_name: CaptureObservedFileName
    capture_compute_id: Annotated[StrictStr, Field(max_length=36)] | None
    staging_file_removed: StrictBool
    staging_file_name: CaptureExportStagingName | None
    manual_cleanup_required: StrictBool

    @model_validator(mode="after")
    def validate_published(self):
        if self.status == "success" and not self.staging_file_removed:
            raise ValueError("capture export success requires staging cleanup")
        if self.status == "success_with_warning" and self.staging_file_removed:
            raise ValueError("capture export warning requires a remaining staging file")
        _validate_capture_export_cleanup(
            self.staging_file_removed, self.staging_file_name, self.manual_cleanup_required
        )
        return self


class CaptureExportTimedOutOutput(_CaptureOutputModel):
    status: Literal["timed_out"]
    message: CaptureText
    local_file_published: Literal[False]
    staged_file_removed: StrictBool
    staging_file_name: CaptureExportStagingName | None
    manual_cleanup_required: StrictBool

    @model_validator(mode="after")
    def validate_cleanup(self):
        _validate_capture_export_cleanup(
            self.staged_file_removed, self.staging_file_name, self.manual_cleanup_required
        )
        return self


class CaptureExportTransferFailureOutput(_CaptureOutputModel):
    status: Literal["failed_or_uncertain", "success_with_warning"]
    message: CaptureText
    error_type: CaptureErrorType
    local_file_published: StrictBool
    staged_file_removed: StrictBool
    staging_file_name: CaptureExportStagingName | None
    manual_cleanup_required: StrictBool

    @model_validator(mode="after")
    def validate_failure(self):
        if (self.status == "success_with_warning") is not self.local_file_published:
            raise ValueError("capture export failure status does not match publication state")
        _validate_capture_export_cleanup(
            self.staged_file_removed, self.staging_file_name, self.manual_cleanup_required
        )
        return self


CaptureExportOutput = Union[
    CaptureExportPreflightErrorOutput,
    CaptureExportAllowlistBlockedOutput,
    CaptureExportAllowlistRecheckBlockedOutput,
    CaptureExportInvalidResponseOutput,
    CaptureExportPlanOutput,
    CaptureExportDestinationPreflightOutput,
    CaptureExportDestinationOutcomeOutput,
    CaptureExportStateChangedOutput,
    CaptureExportPublishedOutput,
    CaptureExportTimedOutOutput,
    CaptureExportTransferFailureOutput,
]


def _invalid_capture_export_output(
    category: str = "link_capture_output_invalid",
) -> CaptureExportInvalidResponseOutput:
    return CaptureExportInvalidResponseOutput(status="invalid_response", failure_category=category)


def structure_capture_export_output(value: str) -> CaptureExportOutput:
    """Validate one bounded download result without returning local paths or PCAP bytes."""
    try:
        if not isinstance(value, str):
            raise ValueError("capture export output must be JSON text")
        if len(value.encode("utf-8")) > _CAPTURE_EXPORT_OUTPUT_MAX_BYTES:
            return _invalid_capture_export_output("pcap_export_output_over_limit")
        payload = json.loads(
            value,
            object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=_reject_json_constant,
        )
        if not isinstance(payload, dict):
            raise ValueError("capture export output must be a JSON object")
        status = payload.get("status")
        fields = set(payload)
        if fields == {"status", "failure_category"}:
            return CaptureExportInvalidResponseOutput.model_validate(payload, strict=True)
        if status == "blocked":
            if "action" in fields:
                output_type = CaptureExportPlanOutput
            elif payload.get("failure_category") == "pcap_export_allowlist_blocked":
                output_type = (
                    CaptureExportAllowlistBlockedOutput
                    if "next_action" in fields
                    else CaptureExportAllowlistRecheckBlockedOutput
                )
            else:
                output_type = CaptureExportPreflightErrorOutput
        elif status == "destination_exists":
            output_type = (
                CaptureExportDestinationOutcomeOutput
                if "staged_file_removed" in fields
                else CaptureExportDestinationPreflightOutput
            )
        elif status in {"ready_for_confirmation", "confirmation_required", "plan_changed"}:
            output_type = CaptureExportPlanOutput
        elif status == "state_changed":
            output_type = CaptureExportStateChangedOutput
        elif status in {"success", "success_with_warning"}:
            if "bytes" in fields:
                output_type = CaptureExportPublishedOutput
            else:
                output_type = CaptureExportTransferFailureOutput
        elif status == "timed_out":
            output_type = CaptureExportTimedOutOutput
        elif status == "failed_or_uncertain":
            output_type = CaptureExportTransferFailureOutput
        else:
            raise ValueError("capture export output status is unsupported")
        return output_type.model_validate(payload, strict=True)
    except (UnicodeEncodeError, ValueError, TypeError, RecursionError, ValidationError):
        return _invalid_capture_export_output()


_CAPTURE_STREAM_STAGING_NAME_PATTERN = (
    r"^\.[A-Za-z0-9][A-Za-z0-9_.-]{0,119}\.[A-Za-z0-9_-]{1,64}\.pcap\.stream\.part$"
)
CaptureStreamStagingName = Annotated[
    StrictStr,
    Field(pattern=_CAPTURE_STREAM_STAGING_NAME_PATTERN, min_length=23, max_length=264),
]
CaptureStreamTermination = Literal[
    "byte_limit", "deadline", "upstream_eof", "upstream_error"
]
CaptureStreamStateRead = Literal["observed", "unavailable"]


class CaptureStreamPreflightErrorOutput(_CaptureOutputModel):
    status: Literal["blocked"]
    failure_category: Literal[
        "pcap_stream_preflight_failed", "pcap_stream_state_unavailable"
    ]
    error_type: CaptureErrorType
    message: CaptureText


class CaptureStreamAllowlistBlockedOutput(_CaptureOutputModel):
    status: Literal["blocked"]
    failure_category: Literal["pcap_stream_allowlist_blocked"]
    message: CaptureText
    next_action: CaptureText


class CaptureStreamInvalidResponseOutput(_CaptureOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal[
        "pcap_export_output_over_limit", "link_capture_output_invalid"
    ]


class _CaptureStreamBaseOutput(_CaptureOutputModel):
    message: CaptureText
    action: Literal["stream"]
    target: CaptureTargetOutput
    project: CaptureProjectOutput
    link_before: CaptureLinkSummaryOutput
    output_file_name: CaptureExportFilename
    local_path_returned: Literal[False]
    max_bytes: Annotated[StrictInt, Field(ge=1, le=100 * 1024**3)]
    timeout_seconds: Annotated[StrictFloat, Field(ge=5, le=7_200)]
    partial: StrictBool
    completeness_verified: Literal[False]
    capture_stop_requested_by_mcp: Literal[False]
    side_effects: Annotated[list[CaptureText], Field(max_length=8)]
    caveats: Annotated[list[CaptureText], Field(max_length=8)]
    blockers: Annotated[
        list[Annotated[StrictStr, Field(min_length=1, max_length=256)]],
        Field(max_length=16),
    ]
    plan_sha256: CapturePlanHash
    confirmation_required: StrictBool
    next_action: CaptureText | None

    @model_validator(mode="after")
    def validate_target(self):
        if self.target.project_id != self.project.project_id:
            raise ValueError("capture stream target does not match its project")
        if self.target.link_id != self.link_before.link_id:
            raise ValueError("capture stream target does not match its link")
        return self


class CaptureStreamPlanOutput(_CaptureStreamBaseOutput):
    status: Literal[
        "blocked", "ready_for_confirmation", "confirmation_required", "plan_changed"
    ]
    partial: Literal[True]

    @model_validator(mode="after")
    def validate_plan(self):
        if (self.status == "blocked") != bool(self.blockers):
            raise ValueError("capture stream blockers do not match preview status")
        should_confirm = self.status in {"ready_for_confirmation", "confirmation_required"}
        if self.confirmation_required is not should_confirm:
            raise ValueError("capture stream confirmation flag does not match preview status")
        should_have_next = should_confirm or self.status == "plan_changed"
        if (self.next_action is not None) is not should_have_next:
            raise ValueError("capture stream next action does not match preview status")
        if self.status != "blocked":
            if self.blockers:
                raise ValueError("confirmable capture stream cannot contain blockers")
            if (
                self.project.status.casefold() not in {"open", "opened"}
                or self.project.locked
                or self.link_before.capturing is not True
                or not self.link_before.capture_compute_id
            ):
                raise ValueError("confirmable capture stream requires an active known capture")
        return self


class CaptureStreamDestinationPreflightOutput(_CaptureOutputModel):
    status: Literal["destination_exists"]
    message: CaptureText


class CaptureStreamDestinationOutcomeOutput(_CaptureStreamBaseOutput):
    status: Literal["destination_exists"]
    local_file_published: Literal[False]
    partial: Literal[False]
    staging_file_removed: StrictBool
    staging_file_name: CaptureStreamStagingName | None
    manual_cleanup_required: StrictBool

    @model_validator(mode="after")
    def validate_cleanup(self):
        if self.confirmation_required or self.next_action is not None or self.blockers:
            raise ValueError("capture stream destination outcome has invalid plan fields")
        _validate_capture_export_cleanup(
            self.staging_file_removed, self.staging_file_name, self.manual_cleanup_required
        )
        return self


class CaptureStreamPublishedOutput(_CaptureStreamBaseOutput):
    status: Literal["partial", "partial_with_warning"]
    local_file_published: Literal[True]
    partial: Literal[True]
    bytes: Annotated[StrictInt, Field(ge=1, le=100 * 1024**3)]
    sha256: CaptureExportSha256
    truncated: StrictBool
    termination_reason: CaptureStreamTermination
    source_error_type: CaptureErrorType | None
    capture_active_after: StrictBool | None
    capture_compute_id_after: Annotated[StrictStr, Field(max_length=36)] | None
    capture_state_changed_during_stream: StrictBool | None
    capture_state_after_read: CaptureStreamStateRead
    after_state_error_type: CaptureErrorType | None
    staging_file_removed: StrictBool
    staging_file_name: CaptureStreamStagingName | None
    manual_cleanup_required: StrictBool

    @model_validator(mode="after")
    def validate_partial_artifact(self):
        if self.confirmation_required or self.next_action is not None or self.blockers:
            raise ValueError("published capture stream cannot require confirmation")
        if self.bytes > self.max_bytes:
            raise ValueError("capture stream byte count exceeds its configured cap")
        if (self.termination_reason == "upstream_error") is not (
            self.source_error_type is not None
        ):
            raise ValueError("capture stream source error does not match termination")
        if self.capture_state_after_read == "observed":
            if self.capture_state_changed_during_stream is None or self.after_state_error_type is not None:
                raise ValueError("observed capture state requires a comparison without read error")
        elif (
            self.capture_state_changed_during_stream is not None
            or self.after_state_error_type is None
        ):
            raise ValueError("unavailable capture state requires an explicit read error")
        expected_truncated = self.termination_reason in {
            "byte_limit", "deadline", "upstream_error"
        } or (
            self.termination_reason == "upstream_eof" and self.capture_active_after is not False
        )
        if self.truncated is not expected_truncated:
            raise ValueError("capture stream truncation flag does not match termination/state")
        warning = (
            self.truncated
            or self.capture_state_changed_during_stream is True
            or self.capture_state_after_read != "observed"
            or not self.staging_file_removed
        )
        if (self.status == "partial_with_warning") is not warning:
            raise ValueError("capture stream warning status does not match its evidence")
        _validate_capture_export_cleanup(
            self.staging_file_removed, self.staging_file_name, self.manual_cleanup_required
        )
        return self


class CaptureStreamTimedOutOutput(_CaptureStreamBaseOutput):
    status: Literal["timed_out"]
    local_file_published: Literal[False]
    partial: Literal[False]
    termination_reason: Literal["deadline_before_data"]
    staging_file_removed: StrictBool
    staging_file_name: CaptureStreamStagingName | None
    manual_cleanup_required: StrictBool

    @model_validator(mode="after")
    def validate_timeout(self):
        if self.confirmation_required or self.next_action is not None or self.blockers:
            raise ValueError("capture stream timeout cannot require confirmation")
        _validate_capture_export_cleanup(
            self.staging_file_removed, self.staging_file_name, self.manual_cleanup_required
        )
        return self


class CaptureStreamTransferFailureOutput(_CaptureStreamBaseOutput):
    status: Literal["failed_or_uncertain", "partial_with_warning"]
    error_type: CaptureErrorType
    local_file_published: StrictBool
    partial: StrictBool
    staging_file_removed: StrictBool
    staging_file_name: CaptureStreamStagingName | None
    manual_cleanup_required: StrictBool

    @model_validator(mode="after")
    def validate_failure(self):
        published = self.status == "partial_with_warning"
        if self.local_file_published is not published or self.partial is not published:
            raise ValueError("capture stream failure status does not match publication state")
        if self.confirmation_required or self.next_action is not None or self.blockers:
            raise ValueError("capture stream transfer failure cannot require confirmation")
        _validate_capture_export_cleanup(
            self.staging_file_removed, self.staging_file_name, self.manual_cleanup_required
        )
        return self


CaptureStreamOutput = Union[
    CaptureStreamPreflightErrorOutput,
    CaptureStreamAllowlistBlockedOutput,
    CaptureStreamInvalidResponseOutput,
    CaptureStreamPlanOutput,
    CaptureStreamDestinationPreflightOutput,
    CaptureStreamDestinationOutcomeOutput,
    CaptureStreamPublishedOutput,
    CaptureStreamTimedOutOutput,
    CaptureStreamTransferFailureOutput,
]


def _invalid_capture_stream_output(
    category: str = "link_capture_output_invalid",
) -> CaptureStreamInvalidResponseOutput:
    return CaptureStreamInvalidResponseOutput(status="invalid_response", failure_category=category)


def structure_capture_stream_output(value: str) -> CaptureStreamOutput:
    """Validate one bounded live-stream result while keeping it explicitly partial."""
    try:
        if not isinstance(value, str):
            raise ValueError("capture stream output must be JSON text")
        if len(value.encode("utf-8")) > _CAPTURE_EXPORT_OUTPUT_MAX_BYTES:
            return _invalid_capture_stream_output("pcap_export_output_over_limit")
        payload = json.loads(
            value,
            object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=_reject_json_constant,
        )
        if not isinstance(payload, dict):
            raise ValueError("capture stream output must be a JSON object")
        status = payload.get("status")
        fields = set(payload)
        if fields == {"status", "failure_category"}:
            return CaptureStreamInvalidResponseOutput.model_validate(payload, strict=True)
        if status == "blocked":
            if "action" in fields:
                output_type = CaptureStreamPlanOutput
            elif payload.get("failure_category") == "pcap_stream_allowlist_blocked":
                output_type = CaptureStreamAllowlistBlockedOutput
            else:
                output_type = CaptureStreamPreflightErrorOutput
        elif status == "destination_exists":
            output_type = (
                CaptureStreamDestinationOutcomeOutput
                if "action" in fields
                else CaptureStreamDestinationPreflightOutput
            )
        elif status in {"ready_for_confirmation", "confirmation_required", "plan_changed"}:
            output_type = CaptureStreamPlanOutput
        elif status in {"partial", "partial_with_warning"}:
            output_type = (
                CaptureStreamPublishedOutput
                if "bytes" in fields
                else CaptureStreamTransferFailureOutput
            )
        elif status == "timed_out":
            output_type = CaptureStreamTimedOutOutput
        elif status == "failed_or_uncertain":
            output_type = CaptureStreamTransferFailureOutput
        else:
            raise ValueError("capture stream output status is unsupported")
        return output_type.model_validate(payload, strict=True)
    except (UnicodeEncodeError, ValueError, TypeError, RecursionError, ValidationError):
        return _invalid_capture_stream_output()


LinkCaptureToolOutput = Union[
    CaptureLifecycleOutput,
    CaptureViewerRestartOutput,
    CaptureExportOutput,
    CaptureStreamOutput,
]
