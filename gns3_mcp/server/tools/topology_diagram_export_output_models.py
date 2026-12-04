"""Strict structured outputs for bounded topology diagram file publication."""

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
    StrictInt,
    StrictStr,
    ValidationError,
    field_validator,
    model_serializer,
    model_validator,
)


_MAX_OUTPUT_BYTES = 32 * 1024
_MAX_SVG_BYTES = 4 * 1024 * 1024
_MAX_PNG_BYTES = 16 * 1024 * 1024
_MAX_DIMENSION = 16_384
_MAX_PIXEL_AREA = 16_777_216
_MAX_COORDINATE = 1_000_000
_SHA256_PATTERN = r"^[0-9a-f]{64}$"
_PROJECT_UUID_PATTERN = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
_FILE_NAME_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,119}\.(?:svg|png)$"
_ERROR_CODE_PATTERN = r"^[a-z0-9_]{1,80}$"
_WINDOWS_RESERVED_NAME_PATTERN = (
    r"^(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9]|LPT[1-9])(?:\..*)?$"
)
_CONFIRMATION_NEXT_ACTION = "Repeat with confirm=true and this exact expected_plan_hmac_sha256."
_PNG_WARNING = "PNG renderer unavailable; only SVG can be written."


class _TopologyDiagramOutputModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        serialized = handler(self)
        if not isinstance(serialized, dict):
            return serialized
        return {key: value for key, value in serialized.items() if key in self.model_fields_set}


class TopologyDiagramBoundsOutput(_TopologyDiagramOutputModel):
    x: Annotated[StrictInt, Field(ge=-_MAX_COORDINATE, le=_MAX_COORDINATE)]
    y: Annotated[StrictInt, Field(ge=-_MAX_COORDINATE, le=_MAX_COORDINATE)]
    width: Annotated[StrictInt, Field(ge=1, le=_MAX_DIMENSION)]
    height: Annotated[StrictInt, Field(ge=1, le=_MAX_DIMENSION)]

    @model_validator(mode="after")
    def validate_pixel_area(self):
        if self.width * self.height > _MAX_PIXEL_AREA:
            raise ValueError("topology diagram bounds exceed the pixel area limit")
        if self.x + self.width > _MAX_COORDINATE or self.y + self.height > _MAX_COORDINATE:
            raise ValueError("topology diagram bounds exceed the coordinate limit")
        return self


class TopologyDiagramFileOutput(_TopologyDiagramOutputModel):
    format: Literal["svg", "png"]
    file_name: Annotated[StrictStr, Field(pattern=_FILE_NAME_PATTERN, min_length=5, max_length=124)]
    byte_count: Annotated[StrictInt, Field(ge=1, le=_MAX_PNG_BYTES)]
    sha256: Annotated[StrictStr, Field(pattern=_SHA256_PATTERN, min_length=64, max_length=64)]

    @field_validator("file_name")
    @classmethod
    def reject_reserved_filename(cls, value: str) -> str:
        if re.fullmatch(_WINDOWS_RESERVED_NAME_PATTERN, value, flags=re.IGNORECASE):
            raise ValueError("diagram filename must not be a reserved Windows device name")
        return value

    @model_validator(mode="after")
    def validate_format_details(self):
        suffix = Path(self.file_name).suffix.casefold()
        if suffix != f".{self.format}":
            raise ValueError("diagram filename extension does not match its format")
        max_bytes = _MAX_SVG_BYTES if self.format == "svg" else _MAX_PNG_BYTES
        if self.byte_count > max_bytes:
            raise ValueError("diagram file exceeds its format-specific byte limit")
        return self


TopologyDiagramProjectId = Annotated[
    StrictStr,
    Field(pattern=_PROJECT_UUID_PATTERN, min_length=36, max_length=36),
]
TopologyDiagramSha256 = Annotated[
    StrictStr,
    Field(pattern=_SHA256_PATTERN, min_length=64, max_length=64),
]
TopologyDiagramMessage = Annotated[StrictStr, Field(min_length=1, max_length=512)]
TopologyDiagramFormat = Literal["svg", "png", "both"]
TopologyDiagramFailureCategory = Literal[
    "topology_export_allowlist_blocked",
    "topology_export_project_context_unavailable",
    "topology_export_destination_recheck_failed",
    "topology_export_project_context_changed",
    "topology_export_mutation_blocked",
    "topology_export_mutation_policy_invalid",
    "topology_export_render_failed",
    "topology_export_staging_failed",
    "topology_export_destination_exists",
    "topology_export_publish_failed",
]


class _TopologyDiagramSummaryOutput(_TopologyDiagramOutputModel):
    project_id: TopologyDiagramProjectId
    format: TopologyDiagramFormat
    unavailable_formats: Annotated[list[Literal["png"]], Field(max_length=1)]
    unavailable_file_names: Annotated[
        list[Annotated[StrictStr, Field(pattern=_FILE_NAME_PATTERN, max_length=124)]],
        Field(max_length=1),
    ]
    png_renderer_unavailable: StrictBool
    warning: Literal[_PNG_WARNING] | None
    bounds: TopologyDiagramBoundsOutput
    nodes_count: Annotated[StrictInt, Field(ge=0, le=5_000)]
    links_count: Annotated[StrictInt, Field(ge=0, le=20_000)]
    drawings_count: Annotated[StrictInt, Field(ge=0, le=5_000)]
    omitted_symbol_count: Annotated[StrictInt, Field(ge=0, le=5_000)]
    destination_path_returned: Literal[False]
    existing_files_overwritten: Literal[False]
    allowlist_root_index: Annotated[StrictInt, Field(ge=0, le=2_147_483_647)]
    max_svg_bytes: Literal[_MAX_SVG_BYTES]
    max_png_bytes: Literal[_MAX_PNG_BYTES]
    deadline_seconds: Literal[120]

    @model_validator(mode="after")
    def validate_unavailable_png(self):
        if self.png_renderer_unavailable:
            if self.format != "both" or self.unavailable_formats != ["png"]:
                raise ValueError("PNG availability does not match the requested format")
            if self.warning != _PNG_WARNING:
                raise ValueError("unavailable PNG must carry the fixed warning")
        elif self.unavailable_formats or self.unavailable_file_names or self.warning is not None:
            raise ValueError("available renderer output has unexpected unavailable-format metadata")
        return self


class _TopologyDiagramPreviewFields(_TopologyDiagramSummaryOutput):
    files: Annotated[list[TopologyDiagramFileOutput], Field(min_length=1, max_length=2)]
    plan_hmac_sha256: TopologyDiagramSha256
    confirmation_required: StrictBool
    next_action: Literal[_CONFIRMATION_NEXT_ACTION] | None

    @model_validator(mode="after")
    def validate_preview_file_set(self):
        actual_formats = [item.format for item in self.files]
        if len(set(actual_formats)) != len(actual_formats):
            raise ValueError("topology preview repeats a file format")
        expected = ["svg"] if self.format == "svg" else ["png"] if self.format == "png" else ["svg", "png"]
        if self.png_renderer_unavailable:
            expected = ["svg"]
        if actual_formats != expected:
            raise ValueError("topology preview files do not match the requested format")
        if self.png_renderer_unavailable != bool(self.unavailable_file_names):
            raise ValueError("unavailable PNG filename does not match renderer state")
        if self.png_renderer_unavailable:
            expected_png_name = Path(self.files[0].file_name).with_suffix(".png").name
            if self.unavailable_file_names != [expected_png_name]:
                raise ValueError("unavailable PNG filename does not match the SVG basename")
        return self


class TopologyDiagramReadyOutput(_TopologyDiagramPreviewFields):
    status: Literal["ready_for_confirmation"]
    message: TopologyDiagramMessage
    confirmation_required: Literal[True]
    next_action: Literal[_CONFIRMATION_NEXT_ACTION]


class TopologyDiagramConfirmationRequiredOutput(_TopologyDiagramPreviewFields):
    status: Literal["confirmation_required"]
    message: TopologyDiagramMessage
    confirmation_required: Literal[True]
    next_action: Literal[_CONFIRMATION_NEXT_ACTION]


class TopologyDiagramPlanChangedOutput(_TopologyDiagramPreviewFields):
    status: Literal["plan_changed"]
    message: TopologyDiagramMessage
    confirmation_required: Literal[True]
    next_action: Literal[_CONFIRMATION_NEXT_ACTION]


class TopologyDiagramBlockedPlanOutput(_TopologyDiagramPreviewFields):
    status: Literal["blocked"]
    failure_category: Literal[
        "topology_export_mutation_blocked", "topology_export_mutation_policy_invalid"
    ]
    message: TopologyDiagramMessage
    confirmation_required: Literal[False]
    next_action: None


class TopologyDiagramBlockedPreflightOutput(_TopologyDiagramOutputModel):
    status: Literal["blocked"]
    failure_category: Literal[
        "topology_export_allowlist_blocked",
        "topology_export_project_context_unavailable",
        "topology_export_destination_recheck_failed",
        "topology_export_project_context_changed",
    ]
    message: TopologyDiagramMessage
    next_action: Annotated[StrictStr, Field(min_length=1, max_length=512)] | None = None
    destination_path_returned: Literal[False]

    @model_validator(mode="after")
    def validate_next_action(self):
        if self.failure_category != "topology_export_allowlist_blocked" and self.next_action is not None:
            raise ValueError("only an allowlist blocker may include a next action")
        return self


class TopologyDiagramInvalidRequestOutput(_TopologyDiagramOutputModel):
    status: Literal["invalid_request"]
    failure_category: Literal[
        "topology_export_unsupported_format",
        "topology_export_invalid_output_path",
        "topology_export_invalid_confirmation",
    ]
    message: TopologyDiagramMessage


class TopologyDiagramDestinationExistsOutput(_TopologyDiagramOutputModel):
    status: Literal["destination_exists"]
    message: TopologyDiagramMessage
    file_name: Annotated[StrictStr, Field(pattern=_FILE_NAME_PATTERN, min_length=5, max_length=124)]
    destination_path_returned: Literal[False]

    @field_validator("file_name")
    @classmethod
    def reject_reserved_filename(cls, value: str) -> str:
        if re.fullmatch(_WINDOWS_RESERVED_NAME_PATTERN, value, flags=re.IGNORECASE):
            raise ValueError("diagram filename must not be a reserved Windows device name")
        return value


class TopologyDiagramFailedRenderOutput(_TopologyDiagramOutputModel):
    status: Literal["failed"]
    failure_category: Literal["topology_export_render_failed"]
    error_code: Annotated[StrictStr, Field(pattern=_ERROR_CODE_PATTERN, min_length=1, max_length=80)]
    message: TopologyDiagramMessage
    project_id: TopologyDiagramProjectId
    format: TopologyDiagramFormat
    files_created: Annotated[list[TopologyDiagramFileOutput], Field(max_length=0)]
    files_not_created: Annotated[list[StrictStr], Field(min_length=1, max_length=2)]
    destination_path_returned: Literal[False]


class _TopologyDiagramPublishedFields(_TopologyDiagramSummaryOutput):
    files_created: Annotated[list[TopologyDiagramFileOutput], Field(min_length=1, max_length=2)]
    files_not_created: Annotated[list[StrictStr], Field(max_length=2)]
    plan_hmac_sha256: TopologyDiagramSha256

    @model_validator(mode="after")
    def validate_file_accounting(self):
        created_names = [item.file_name for item in self.files_created]
        if len(set(created_names)) != len(created_names):
            raise ValueError("topology result repeats a created filename")
        if set(created_names) & set(self.files_not_created):
            raise ValueError("topology file cannot be both created and not created")
        if len(set(self.files_not_created)) != len(self.files_not_created):
            raise ValueError("topology result repeats a not-created filename")
        if set(self.unavailable_file_names) - set(self.files_not_created):
            raise ValueError("unavailable diagram formats must be listed as not created")
        return self


class TopologyDiagramCreatedOutput(_TopologyDiagramPublishedFields):
    status: Literal["created"]
    message: TopologyDiagramMessage
    files_not_created: Annotated[list[StrictStr], Field(max_length=0)]

    @model_validator(mode="after")
    def validate_complete_creation(self):
        if self.unavailable_formats or self.png_renderer_unavailable:
            raise ValueError("partial diagram output cannot be reported as fully created")
        return self


class TopologyDiagramPartialOutput(_TopologyDiagramPublishedFields):
    status: Literal["partial"]
    message: TopologyDiagramMessage
    files_not_created: Annotated[list[StrictStr], Field(min_length=1, max_length=2)]
    failure_category: Literal[
        "topology_export_destination_exists", "topology_export_publish_failed"
    ] | None = None
    error_type: Annotated[StrictStr, Field(min_length=1, max_length=80)] | None = None

    @model_validator(mode="after")
    def validate_failure_details(self):
        if (self.failure_category is None) != (self.error_type is None):
            raise ValueError("partial publication error details must be reported together")
        return self


class TopologyDiagramFailedPublishOutput(_TopologyDiagramSummaryOutput):
    status: Literal["failed"]
    failure_category: Literal[
        "topology_export_staging_failed", "topology_export_publish_failed"
    ]
    error_type: Annotated[StrictStr, Field(min_length=1, max_length=80)]
    message: TopologyDiagramMessage
    project_id: TopologyDiagramProjectId
    format: TopologyDiagramFormat
    files_created: Annotated[list[TopologyDiagramFileOutput], Field(max_length=0)]
    files_not_created: Annotated[list[StrictStr], Field(min_length=1, max_length=2)]
    plan_hmac_sha256: TopologyDiagramSha256


class TopologyDiagramOverLimitOutput(_TopologyDiagramOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["topology_export_output_over_limit"]


class TopologyDiagramInvalidResponseOutput(_TopologyDiagramOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["topology_export_output_invalid"]


TopologyDiagramExportOutput = Union[
    TopologyDiagramReadyOutput,
    TopologyDiagramConfirmationRequiredOutput,
    TopologyDiagramPlanChangedOutput,
    TopologyDiagramBlockedPlanOutput,
    TopologyDiagramBlockedPreflightOutput,
    TopologyDiagramInvalidRequestOutput,
    TopologyDiagramDestinationExistsOutput,
    TopologyDiagramFailedRenderOutput,
    TopologyDiagramCreatedOutput,
    TopologyDiagramPartialOutput,
    TopologyDiagramFailedPublishOutput,
    TopologyDiagramOverLimitOutput,
    TopologyDiagramInvalidResponseOutput,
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
        raise ValueError("topology export output tree exceeds limits")
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str) or len(key) > 128:
                raise ValueError("invalid output object key")
            _check_json_tree(item, depth=depth + 1, budget=budget)
    elif isinstance(value, list):
        if len(value) > 128:
            raise ValueError("topology export output array exceeds limits")
        for item in value:
            _check_json_tree(item, depth=depth + 1, budget=budget)
    elif isinstance(value, str) and len(value) > 4_096:
        raise ValueError("topology export output string exceeds limits")
    elif value is None or type(value) in {bool, int, float}:
        return
    else:
        raise ValueError("unsupported output value")


def _canonical_project_id(value: str | None) -> str | None:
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


def structure_topology_diagram_export_output(
    value: str,
    *,
    selected_project_id: str | None,
    output_path: str,
    format: str,
    confirm: bool,
    expected_plan_hmac_sha256: str | None,
) -> TopologyDiagramExportOutput:
    """Validate one bounded diagram export response and correlate its project and plan."""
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
            raise ValueError("topology export output must be an object")
        status = payload.get("status")
        if status == "ready_for_confirmation":
            result = TopologyDiagramReadyOutput.model_validate(payload)
        elif status == "confirmation_required":
            result = TopologyDiagramConfirmationRequiredOutput.model_validate(payload)
        elif status == "plan_changed":
            result = TopologyDiagramPlanChangedOutput.model_validate(payload)
        elif status == "blocked":
            if "plan_hmac_sha256" in payload:
                result = TopologyDiagramBlockedPlanOutput.model_validate(payload)
            else:
                result = TopologyDiagramBlockedPreflightOutput.model_validate(payload)
        elif status == "invalid_request":
            result = TopologyDiagramInvalidRequestOutput.model_validate(payload)
        elif status == "destination_exists":
            result = TopologyDiagramDestinationExistsOutput.model_validate(payload)
        elif status == "failed":
            if "plan_hmac_sha256" in payload:
                result = TopologyDiagramFailedPublishOutput.model_validate(payload)
            else:
                result = TopologyDiagramFailedRenderOutput.model_validate(payload)
        elif status == "created":
            result = TopologyDiagramCreatedOutput.model_validate(payload)
        elif status == "partial":
            result = TopologyDiagramPartialOutput.model_validate(payload)
        elif status == "invalid_response":
            result = TopologyDiagramOverLimitOutput.model_validate(payload)
        else:
            raise ValueError("unrecognized topology export response")
        _correlate_topology_export_output(
            result,
            selected_project_id=selected_project_id,
            output_path=output_path,
            format=format,
            confirm=confirm,
            expected_plan_hmac_sha256=expected_plan_hmac_sha256,
        )
        return result
    except (RecursionError, UnicodeError, TypeError, ValueError, OverflowError, ValidationError):
        return TopologyDiagramInvalidResponseOutput(
            status="invalid_response",
            failure_category="topology_export_output_invalid",
        )


def _correlate_topology_export_output(
    result: TopologyDiagramExportOutput,
    *,
    selected_project_id: str | None,
    output_path: str,
    format: str,
    confirm: bool,
    expected_plan_hmac_sha256: str | None,
) -> None:
    if isinstance(result, (TopologyDiagramOverLimitOutput, TopologyDiagramInvalidResponseOutput)):
        return
    if isinstance(result, (TopologyDiagramInvalidRequestOutput, TopologyDiagramBlockedPreflightOutput)):
        return
    basename = Path(output_path).expanduser().name if isinstance(output_path, str) else ""
    expected_names = {
        "svg": [f"{basename}.svg"],
        "png": [f"{basename}.png"],
        "both": [f"{basename}.svg", f"{basename}.png"],
    }.get(format)
    if expected_names is None:
        raise ValueError("topology export format does not match the request")
    if isinstance(result, TopologyDiagramDestinationExistsOutput):
        if result.file_name not in expected_names:
            raise ValueError("existing topology destination does not match the request")
        return
    requested_id = _canonical_project_id(selected_project_id)
    if isinstance(result, TopologyDiagramFailedRenderOutput):
        if requested_id is None or result.project_id != requested_id or result.format != format:
            raise ValueError("topology render failure does not match the selected project")
        if result.files_not_created != expected_names:
            raise ValueError("topology render failure filenames do not match the request")
        return
    if requested_id is None or result.project_id != requested_id or result.format != format:
        raise ValueError("topology export project does not match the selected project")

    requested_hmac = _valid_hmac(expected_plan_hmac_sha256)
    if isinstance(result, TopologyDiagramReadyOutput):
        if confirm:
            raise ValueError("confirmed topology export returned a fresh preview")
    elif isinstance(result, TopologyDiagramConfirmationRequiredOutput):
        if not confirm or requested_hmac is not None:
            raise ValueError("topology confirmation-required phase does not match the request")
    elif isinstance(result, TopologyDiagramPlanChangedOutput):
        if not confirm or requested_hmac is None or result.plan_hmac_sha256 == requested_hmac:
            raise ValueError("changed topology plan does not match the confirmation phase")
    elif isinstance(result, TopologyDiagramBlockedPlanOutput):
        if not confirm or requested_hmac is None or requested_hmac != result.plan_hmac_sha256:
            raise ValueError("blocked topology plan does not match the approved fingerprint")

    if isinstance(result, _TopologyDiagramPreviewFields):
        expected_file_names = expected_names
        if result.png_renderer_unavailable:
            expected_file_names = [f"{basename}.svg"]
            if result.unavailable_file_names != [f"{basename}.png"]:
                raise ValueError("unavailable PNG filename does not match the request")
        if [item.file_name for item in result.files] != expected_file_names:
            raise ValueError("topology preview file names do not match the request")
        return

    if isinstance(result, TopologyDiagramFailedPublishOutput):
        if not confirm or requested_hmac is None or requested_hmac != result.plan_hmac_sha256:
            raise ValueError("topology publication failure lacks its confirmation fingerprint")
        created_names: list[str] = []
        actual_files: list[TopologyDiagramFileOutput] = []
    elif isinstance(result, (TopologyDiagramCreatedOutput, TopologyDiagramPartialOutput)):
        if not confirm or requested_hmac is None or requested_hmac != result.plan_hmac_sha256:
            raise ValueError("topology publication outcome lacks its confirmation fingerprint")
        created_names = [item.file_name for item in result.files_created]
        actual_files = result.files_created
    else:
        raise ValueError("unsupported topology export output model")

    expected_created = expected_names
    if result.png_renderer_unavailable:
        expected_created = [f"{basename}.svg"]
        if result.unavailable_file_names != [f"{basename}.png"]:
            raise ValueError("unavailable PNG filename does not match the request")
    all_names = expected_names
    if created_names != expected_created[: len(created_names)]:
        raise ValueError("created topology files are out of request order")
    if created_names and any(name not in expected_created for name in created_names):
        raise ValueError("created topology file does not match the request")
    if isinstance(result, TopologyDiagramCreatedOutput) and created_names != expected_created:
        raise ValueError("created topology files do not satisfy the requested format")
    if isinstance(result, TopologyDiagramPartialOutput):
        missing = [name for name in expected_names if name not in created_names]
        if result.files_not_created != missing:
            raise ValueError("partial topology file accounting does not match the request")
    if isinstance(result, TopologyDiagramFailedPublishOutput):
        if result.files_not_created != expected_names:
            raise ValueError("failed topology file accounting does not match the request")
    for item in actual_files:
        if item.file_name not in expected_names:
            raise ValueError("published topology filename does not match the request")
