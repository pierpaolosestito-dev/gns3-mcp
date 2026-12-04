"""Strict structured output for project README write actions."""

from __future__ import annotations

import json
import re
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
    model_serializer,
    model_validator,
)


_PROJECT_ID_PATTERN = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
_SHA256_PATTERN = r"^[0-9a-f]{64}$"
_ERROR_TYPE_PATTERN = r"^[A-Za-z][A-Za-z0-9_]{0,127}$"
_MAX_PROJECT_DOCS_OUTPUT_BYTES = 1024 * 1024
_MAX_README_BYTES = 1024 * 1024


class _ProjectDocsOutputModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, hide_input_in_errors=True)

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        serialized = handler(self)
        if not isinstance(serialized, dict):
            return serialized
        return {key: value for key, value in serialized.items() if key in self.model_fields_set}


ProjectDocsText = Annotated[StrictStr, Field(max_length=4_096)]
ProjectDocsId = Annotated[StrictStr, Field(pattern=_PROJECT_ID_PATTERN, max_length=36)]
ProjectDocsSha256 = Annotated[StrictStr, Field(pattern=_SHA256_PATTERN, min_length=64, max_length=64)]
ProjectDocsCount = Annotated[StrictInt, Field(ge=0, le=_MAX_README_BYTES)]
ProjectDocsInputByteCount = Annotated[StrictInt, Field(ge=0, le=2**63 - 1)]
ProjectDocsErrorType = Annotated[
    StrictStr,
    Field(pattern=_ERROR_TYPE_PATTERN, min_length=1, max_length=128),
]


class ProjectDocsTargetOutput(_ProjectDocsOutputModel):
    project_id: ProjectDocsId
    name: Annotated[StrictStr, Field(max_length=512)]
    status: Annotated[StrictStr, Field(max_length=64)]


class ProjectDocsIdTargetOutput(_ProjectDocsOutputModel):
    project_id: ProjectDocsId


class ProjectDocsContentInfoOutput(_ProjectDocsOutputModel):
    hmac_sha256: ProjectDocsSha256
    bytes: ProjectDocsCount
    characters: ProjectDocsCount

    @model_validator(mode="after")
    def validate_counts(self) -> "ProjectDocsContentInfoOutput":
        if self.characters > self.bytes:
            raise ValueError("character count cannot exceed UTF-8 byte count")
        return self


class ProjectDocsReadmeStateOutput(_ProjectDocsOutputModel):
    exists: StrictBool
    hmac_sha256: ProjectDocsSha256
    bytes: ProjectDocsCount
    characters: ProjectDocsCount

    @model_validator(mode="after")
    def validate_counts(self) -> "ProjectDocsReadmeStateOutput":
        if self.characters > self.bytes:
            raise ValueError("character count cannot exceed UTF-8 byte count")
        if not self.exists and self.bytes != 0:
            raise ValueError("missing README state must have zero bytes")
        return self


class ProjectDocsExpectedReadmeOutput(_ProjectDocsOutputModel):
    hmac_sha256: ProjectDocsSha256
    bytes: ProjectDocsCount


class ProjectDocsConcurrencyOutput(_ProjectDocsOutputModel):
    conditional_write: Literal[False]
    note: Literal["GNS3 exposes no If-Match precondition for project-file POST; a GET/POST race remains."]


class ProjectDocsLimitsOutput(_ProjectDocsOutputModel):
    max_readme_bytes: Literal[_MAX_README_BYTES]


class ProjectDocsInvalidRequestOutput(_ProjectDocsOutputModel):
    status: Literal["invalid_request"]
    message: ProjectDocsText
    content_bytes: ProjectDocsInputByteCount | None = None


class ProjectDocsInvalidPlanOutput(_ProjectDocsOutputModel):
    status: Literal["invalid_request"]
    dry_run: Literal[True]
    message: ProjectDocsText
    target: ProjectDocsTargetOutput


class ProjectDocsReadFailedOutput(_ProjectDocsOutputModel):
    status: Literal["read_failed"]
    dry_run: Literal[True]
    message: ProjectDocsText
    error_type: ProjectDocsErrorType
    target: ProjectDocsIdTargetOutput


class ProjectDocsPlanReadFailedOutput(_ProjectDocsOutputModel):
    status: Literal["read_failed"]
    dry_run: Literal[True]
    message: ProjectDocsText
    error_type: ProjectDocsErrorType
    target: ProjectDocsTargetOutput


class ProjectDocsReadFailedBeforeWriteOutput(_ProjectDocsOutputModel):
    status: Literal["read_failed_before_write"]
    dry_run: Literal[True]
    message: ProjectDocsText
    error_type: ProjectDocsErrorType
    target: ProjectDocsIdTargetOutput


class ProjectDocsPreviewOutput(_ProjectDocsOutputModel):
    status: Literal["preview", "confirmation_required", "plan_changed"]
    dry_run: Literal[True]
    operation: Literal["project_docs.update", "project_docs.append"]
    target: ProjectDocsTargetOutput
    readme_before: ProjectDocsReadmeStateOutput
    readme_after: ProjectDocsReadmeStateOutput
    plan_sha256: ProjectDocsSha256
    limits: ProjectDocsLimitsOutput
    concurrency: ProjectDocsConcurrencyOutput
    next_action: ProjectDocsText


class ProjectDocsPlanChangedLimitOutput(_ProjectDocsOutputModel):
    status: Literal["plan_changed"]
    dry_run: Literal[True]
    message: ProjectDocsText
    target: ProjectDocsTargetOutput
    limits: ProjectDocsLimitsOutput


class ProjectDocsAlreadySatisfiedOutput(_ProjectDocsOutputModel):
    status: Literal["already_satisfied"]
    dry_run: Literal[True]
    operation: Literal["project_docs.append"]
    message: ProjectDocsText
    target: ProjectDocsTargetOutput
    readme: ProjectDocsReadmeStateOutput
    fragment: ProjectDocsContentInfoOutput
    verified: Literal[True]


class ProjectDocsReadbackUncertainOutput(_ProjectDocsOutputModel):
    status: Literal["uncertain"]
    dry_run: Literal[False]
    message: ProjectDocsText
    target: ProjectDocsIdTargetOutput
    write_reported_success: StrictBool
    write_error_type: ProjectDocsErrorType | None
    readback_error_type: ProjectDocsErrorType
    readme_expected: ProjectDocsExpectedReadmeOutput


class ProjectDocsFinalOutput(_ProjectDocsOutputModel):
    status: Literal[
        "success",
        "effect_observed_after_write_error",
        "failed_no_change",
        "uncertain",
    ]
    dry_run: Literal[False]
    message: ProjectDocsText
    target: ProjectDocsTargetOutput
    write_reported_success: StrictBool
    write_error_type: ProjectDocsErrorType | None
    readme_before: ProjectDocsReadmeStateOutput
    readme_expected: ProjectDocsContentInfoOutput
    readme_observed: ProjectDocsReadmeStateOutput
    verified: StrictBool
    concurrency: ProjectDocsConcurrencyOutput

    @model_validator(mode="after")
    def validate_outcome_evidence(self) -> "ProjectDocsFinalOutput":
        if self.status == "success" and not (
            self.verified and self.write_reported_success and self.write_error_type is None
        ):
            raise ValueError("success requires a verified successful write")
        if self.status == "effect_observed_after_write_error" and not (
            self.verified and (not self.write_reported_success or self.write_error_type is not None)
        ):
            raise ValueError("observed effect after error requires verified read-back")
        if self.status in {"failed_no_change", "uncertain"} and self.verified:
            raise ValueError("non-success outcome cannot be marked verified")
        return self


class ProjectDocsOpenedProjectOutput(_ProjectDocsOutputModel):
    name: Annotated[StrictStr, Field(max_length=512)] | None
    project_id: ProjectDocsId | None


class ProjectDocsSelectionContextOutput(_ProjectDocsOutputModel):
    opened_projects: Annotated[list[ProjectDocsOpenedProjectOutput], Field(max_length=128)]


class ProjectDocsSelectionErrorOutput(_ProjectDocsOutputModel):
    error: Annotated[StrictStr, Field(min_length=1, max_length=4_096)]
    error_code: Annotated[StrictStr, Field(max_length=128)] | None
    details: Annotated[StrictStr, Field(max_length=65_536)] | None
    suggested_action: Annotated[StrictStr, Field(max_length=4_096)] | None
    context: ProjectDocsSelectionContextOutput | None
    field: Annotated[StrictStr, Field(max_length=512)] | None
    operation_index: Annotated[StrictInt, Field(ge=0)] | None
    server_version: Annotated[StrictStr, Field(max_length=128)]
    timestamp: Annotated[StrictStr, Field(max_length=64)]


class ProjectDocsInvalidResponseOutput(_ProjectDocsOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["project_docs_output_invalid"]


ProjectDocsWriteOutput = Union[
    ProjectDocsInvalidRequestOutput,
    ProjectDocsInvalidPlanOutput,
    ProjectDocsReadFailedOutput,
    ProjectDocsPlanReadFailedOutput,
    ProjectDocsReadFailedBeforeWriteOutput,
    ProjectDocsPreviewOutput,
    ProjectDocsPlanChangedLimitOutput,
    ProjectDocsAlreadySatisfiedOutput,
    ProjectDocsReadbackUncertainOutput,
    ProjectDocsFinalOutput,
    ProjectDocsSelectionErrorOutput,
    ProjectDocsInvalidResponseOutput,
]


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON number: {value}")


def _check_json_tree(value: object, *, max_depth: int = 12, max_values: int = 2_048) -> None:
    pending: list[tuple[object, int]] = [(value, 0)]
    seen = 0
    while pending:
        current, depth = pending.pop()
        seen += 1
        if seen > max_values or depth > max_depth:
            raise ValueError("JSON tree exceeds structural limits")
        if isinstance(current, dict):
            pending.extend((item, depth + 1) for item in current.values())
        elif isinstance(current, list):
            pending.extend((item, depth + 1) for item in current)
        elif isinstance(current, str):
            current.encode("utf-8")
        elif current is not None and type(current) not in {bool, int, float}:
            raise ValueError("JSON tree contains an unsupported value")


def _parse_model(payload: dict[str, object], model):
    return model.model_validate(payload, strict=True)


def _parse_payload(payload: object) -> ProjectDocsWriteOutput:
    if not isinstance(payload, dict):
        raise ValueError("output must be an object")
    fields = set(payload)
    status = payload.get("status")
    target = payload.get("target")
    target_fields = set(target) if isinstance(target, dict) else set()

    if "error" in payload and "status" not in payload:
        return _parse_model(payload, ProjectDocsSelectionErrorOutput)
    if status == "invalid_request":
        if fields in ({"status", "message"}, {"status", "message", "content_bytes"}):
            return _parse_model(payload, ProjectDocsInvalidRequestOutput)
        if fields == {"status", "dry_run", "message", "target"}:
            return _parse_model(payload, ProjectDocsInvalidPlanOutput)
    if status == "read_failed" and fields == {
        "status", "dry_run", "message", "error_type", "target"
    }:
        model = ProjectDocsPlanReadFailedOutput if "name" in target_fields else ProjectDocsReadFailedOutput
        return _parse_model(payload, model)
    if status == "read_failed_before_write":
        return _parse_model(payload, ProjectDocsReadFailedBeforeWriteOutput)
    if status in {"preview", "confirmation_required"}:
        return _parse_model(payload, ProjectDocsPreviewOutput)
    if status == "plan_changed":
        if "operation" in fields:
            return _parse_model(payload, ProjectDocsPreviewOutput)
        return _parse_model(payload, ProjectDocsPlanChangedLimitOutput)
    if status == "already_satisfied":
        return _parse_model(payload, ProjectDocsAlreadySatisfiedOutput)
    if status == "uncertain":
        if "readback_error_type" in fields:
            return _parse_model(payload, ProjectDocsReadbackUncertainOutput)
        return _parse_model(payload, ProjectDocsFinalOutput)
    if status in {"success", "effect_observed_after_write_error", "failed_no_change"}:
        return _parse_model(payload, ProjectDocsFinalOutput)
    if status == "invalid_response":
        return _parse_model(payload, ProjectDocsInvalidResponseOutput)
    raise ValueError("unrecognized project_docs response")


def _input_counts(content: str | None) -> tuple[int, int] | None:
    if not isinstance(content, str):
        return None
    encoded = content.encode("utf-8")
    return len(encoded), len(content)


def _correlate_scope(
    output: ProjectDocsWriteOutput,
    *,
    action: str,
    project_id: str | None,
    content: str | None,
    confirm: bool,
    expected_plan_sha256: str | None,
) -> None:
    if isinstance(output, ProjectDocsInvalidResponseOutput):
        return
    if isinstance(output, ProjectDocsSelectionErrorOutput):
        return
    if action not in {"update", "append"}:
        raise ValueError("unsupported action scope")
    expected_id: str | None = None
    if project_id:
        try:
            expected_id = str(UUID(project_id))
        except (ValueError, TypeError, AttributeError):
            expected_id = None
    target = getattr(output, "target", None)
    if target is not None and (
        expected_id is None or target.project_id != expected_id
    ):
        raise ValueError("response target does not match request")
    operation = getattr(output, "operation", None)
    expected_operation = f"project_docs.{action}"
    if operation is not None and operation != expected_operation:
        raise ValueError("response operation does not match request")
    if isinstance(output, ProjectDocsAlreadySatisfiedOutput):
        if action != "append":
            raise ValueError("already_satisfied is only valid for append")
        counts = _input_counts(content)
        if counts is not None and (output.fragment.bytes, output.fragment.characters) != counts:
            raise ValueError("append fragment counters do not match request")
    if isinstance(output, ProjectDocsPlanChangedLimitOutput) and not confirm:
        raise ValueError("unconfirmed request returned a plan-change outcome")
    write_phase_outputs = (
        ProjectDocsReadFailedBeforeWriteOutput,
        ProjectDocsReadbackUncertainOutput,
        ProjectDocsFinalOutput,
    )
    if isinstance(output, write_phase_outputs) and not confirm:
        raise ValueError("unconfirmed request returned a write-phase outcome")
    if isinstance(output, ProjectDocsPreviewOutput):
        if output.status == "preview" and confirm:
            raise ValueError("confirmed request unexpectedly returned a preview")
        if output.status in {"confirmation_required", "plan_changed"} and not confirm:
            raise ValueError("unconfirmed request returned a confirmation outcome")
        if output.status == "confirmation_required" and re.fullmatch(
            _SHA256_PATTERN, (expected_plan_sha256 or "").casefold()
        ):
            raise ValueError("valid confirmation hash unexpectedly required confirmation")
        if action == "update":
            counts = _input_counts(content)
            if counts is not None and (
                output.readme_after.bytes,
                output.readme_after.characters,
            ) != counts:
                raise ValueError("update preview counters do not match request")


def structure_project_docs_write_output(
    value: str,
    *,
    action: str,
    project_id: str | None,
    content: str | None,
    confirm: bool,
    expected_plan_sha256: str | None,
) -> ProjectDocsWriteOutput:
    """Validate bounded write output and return a fixed fallback on any mismatch."""
    try:
        if not isinstance(value, str) or len(value) > _MAX_PROJECT_DOCS_OUTPUT_BYTES:
            raise ValueError("output exceeds character limit")
        if len(value.encode("utf-8")) > _MAX_PROJECT_DOCS_OUTPUT_BYTES:
            raise ValueError("output exceeds byte limit")
        payload = json.loads(
            value,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_json_constant,
        )
        _check_json_tree(payload)
        result = _parse_payload(payload)
        _correlate_scope(
            result,
            action=action,
            project_id=project_id,
            content=content,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
        )
        return result
    except (RecursionError, UnicodeError, TypeError, ValueError, ValidationError):
        return ProjectDocsInvalidResponseOutput(
            status="invalid_response",
            failure_category="project_docs_output_invalid",
        )
