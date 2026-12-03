"""Strict bounded outputs for per-template base configuration files."""

from __future__ import annotations

import hashlib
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
    TypeAdapter,
    ValidationError,
    field_validator,
    model_validator,
)

from tools.template_output_models import (
    TemplateErrorResponseOutput,
    TemplateInvalidResponseOutput,
    _INVALID_TEMPLATE_OUTPUT,
    _SHA256_PATTERN,
    _TEMPLATE_ERROR_ADAPTER,
    _parse_template_json,
)


_MAX_BASE_CONFIG_BYTES = 256 * 1024
_MAX_BASE_CONFIG_OUTPUT_BYTES = 4 * 1024 * 1024
_MAX_BASE_CONFIG_FILES = 200_000
_MAX_BASE_CONFIG_TEXT_CHARS = 4096
_SAFE_FILENAME_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$"
_SAFE_FILENAME = re.compile(_SAFE_FILENAME_PATTERN)
_BASE_CONFIG_WARNING = "Base configuration may contain passwords or other secrets."
_BASE_CONFIG_CONCURRENCY_NOTE = (
    "The file is re-read before update, but GNS3 exposes no conditional write precondition; "
    "a narrow race remains between that read and the PUT."
)
_BASE_CONFIG_PREVIEW_NEXT_ACTION = (
    "Review the filename and content hashes; repeat with confirm=True and the same plan_sha256."
)
_BASE_CONFIG_STALE_NEXT_ACTION = (
    "Review current file state and confirm again with this plan_sha256."
)
_BASE_CONFIG_NO_CHANGE_MESSAGE = "The stored base config already has this content."
_UNKNOWN_BASE_CONFIG_UPDATE_MESSAGE = (
    "The base-config PUT may have reached GNS3. Read-back is an observation only and does not "
    "establish which actor wrote the content. Do not retry until reviewing the current file state."
)


class _TemplateBaseConfigOutputModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class TemplateBaseConfigListOutput(_TemplateBaseConfigOutputModel):
    template_id: Annotated[StrictStr, Field(min_length=36, max_length=36)]
    template_name: Annotated[StrictStr, Field(min_length=1, max_length=_MAX_BASE_CONFIG_TEXT_CHARS)]
    filenames: list[
        Annotated[StrictStr, Field(min_length=1, max_length=_MAX_BASE_CONFIG_TEXT_CHARS)]
    ] = Field(max_length=_MAX_BASE_CONFIG_FILES)
    count: Annotated[StrictInt, Field(ge=0, le=_MAX_BASE_CONFIG_FILES)]

    @field_validator("template_id")
    @classmethod
    def require_canonical_uuid(cls, value: str) -> str:
        try:
            canonical = str(UUID(value))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("base-config template ID must be a UUID") from exc
        if canonical != value:
            raise ValueError("base-config template ID must be canonical")
        return value

    @model_validator(mode="after")
    def validate_filenames(self) -> "TemplateBaseConfigListOutput":
        if self.count != len(self.filenames):
            raise ValueError("base-config count does not match the filename inventory")
        if self.filenames != sorted(set(self.filenames)):
            raise ValueError("base-config filenames must be sorted and unique")
        return self


class TemplateBaseConfigGetOutput(_TemplateBaseConfigOutputModel):
    template_id: Annotated[StrictStr, Field(min_length=36, max_length=36)]
    template_name: Annotated[StrictStr, Field(min_length=1, max_length=_MAX_BASE_CONFIG_TEXT_CHARS)]
    filename: Annotated[StrictStr, Field(pattern=_SAFE_FILENAME_PATTERN)]
    content: Annotated[StrictStr, Field(max_length=_MAX_BASE_CONFIG_BYTES)]
    size_bytes: Annotated[StrictInt, Field(ge=0, le=_MAX_BASE_CONFIG_BYTES)]
    sensitive_content_possible: Literal[True]
    warning: Literal[_BASE_CONFIG_WARNING]

    @field_validator("template_id")
    @classmethod
    def require_canonical_uuid(cls, value: str) -> str:
        try:
            canonical = str(UUID(value))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("base-config template ID must be a UUID") from exc
        if canonical != value:
            raise ValueError("base-config template ID must be canonical")
        return value

    @model_validator(mode="after")
    def validate_content_size(self) -> "TemplateBaseConfigGetOutput":
        try:
            actual_size = len(self.content.encode("utf-8"))
        except UnicodeEncodeError as exc:
            raise ValueError("base-config content must be valid UTF-8 text") from exc
        if actual_size > _MAX_BASE_CONFIG_BYTES or self.size_bytes != actual_size:
            raise ValueError("base-config content size does not match its UTF-8 bytes")
        return self


class TemplateBaseConfigPlanOutput(_TemplateBaseConfigOutputModel):
    status: Literal["preview", "no_change", "changed_since_preview"]
    operation: Literal["update_template_base_config"]
    template_id: Annotated[StrictStr, Field(min_length=36, max_length=36)]
    template_name: Annotated[StrictStr, Field(min_length=1, max_length=_MAX_BASE_CONFIG_TEXT_CHARS)]
    filename: Annotated[StrictStr, Field(pattern=_SAFE_FILENAME_PATTERN)]
    file_exists: StrictBool
    file_will_be_created: StrictBool
    current_content_sha256: Annotated[StrictStr, Field(pattern=_SHA256_PATTERN.pattern)] | None
    new_content_sha256: Annotated[StrictStr, Field(pattern=_SHA256_PATTERN.pattern)]
    new_size_bytes: Annotated[StrictInt, Field(ge=0, le=_MAX_BASE_CONFIG_BYTES)]
    plan_sha256: Annotated[StrictStr, Field(pattern=_SHA256_PATTERN.pattern)]
    confirmation_required: StrictBool
    sensitive_content_possible: Literal[True]
    concurrency_note: Literal[_BASE_CONFIG_CONCURRENCY_NOTE]
    next_action: StrictStr | None = None
    message: StrictStr | None = None

    @field_validator("template_id")
    @classmethod
    def require_canonical_uuid(cls, value: str) -> str:
        try:
            canonical = str(UUID(value))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("base-config template ID must be a UUID") from exc
        if canonical != value:
            raise ValueError("base-config template ID must be canonical")
        return value

    @model_validator(mode="after")
    def validate_status_and_identity(self) -> "TemplateBaseConfigPlanOutput":
        fields = set(self.model_fields_set)
        required = {
            "status",
            "operation",
            "template_id",
            "template_name",
            "filename",
            "file_exists",
            "file_will_be_created",
            "current_content_sha256",
            "new_content_sha256",
            "new_size_bytes",
            "plan_sha256",
            "confirmation_required",
            "sensitive_content_possible",
            "concurrency_note",
        }
        extra = {
            "preview": {"next_action"},
            "no_change": {"message"},
            "changed_since_preview": {"next_action"},
        }[self.status]
        if fields != required | extra:
            raise ValueError("base-config plan fields do not match status")
        if self.file_will_be_created is not (not self.file_exists):
            raise ValueError("base-config file-existence flags disagree")
        if self.file_exists is not (self.current_content_sha256 is not None):
            raise ValueError("base-config content hash does not match file existence")
        if self.status == "preview":
            if (
                self.confirmation_required is not True
                or self.next_action != _BASE_CONFIG_PREVIEW_NEXT_ACTION
                or self.message is not None
                or self.current_content_sha256 == self.new_content_sha256
            ):
                raise ValueError("base-config preview state is inconsistent")
        elif self.status == "no_change":
            if (
                self.confirmation_required is not False
                or self.message != _BASE_CONFIG_NO_CHANGE_MESSAGE
                or self.next_action is not None
                or self.current_content_sha256 != self.new_content_sha256
                or self.file_exists is not True
            ):
                raise ValueError("base-config no-change state is inconsistent")
        elif (
            self.confirmation_required is not True
            or self.next_action != _BASE_CONFIG_STALE_NEXT_ACTION
            or self.message is not None
        ):
            raise ValueError("stale base-config state is inconsistent")
        expected_digest = _plan_sha256(
            self.template_id,
            self.filename,
            self.current_content_sha256,
            self.new_content_sha256,
            self.new_size_bytes,
        )
        if expected_digest.casefold() != self.plan_sha256.casefold():
            raise ValueError("base-config plan digest does not match its summary")
        return self


class TemplateBaseConfigUpdatedOutput(_TemplateBaseConfigOutputModel):
    status: Literal["updated"]
    template_id: Annotated[StrictStr, Field(min_length=36, max_length=36)]
    filename: Annotated[StrictStr, Field(pattern=_SAFE_FILENAME_PATTERN)]
    file_created: StrictBool
    size_bytes: Annotated[StrictInt, Field(ge=0, le=_MAX_BASE_CONFIG_BYTES)]
    content_sha256: Annotated[StrictStr, Field(pattern=_SHA256_PATTERN.pattern)]
    plan_sha256: Annotated[StrictStr, Field(pattern=_SHA256_PATTERN.pattern)]
    content_returned: Literal[False]
    verification_state: Literal["desired_content_observed"]
    observed_content_sha256: Annotated[StrictStr, Field(pattern=_SHA256_PATTERN.pattern)]
    observed_size_bytes: Annotated[StrictInt, Field(ge=0, le=_MAX_BASE_CONFIG_BYTES)]
    causality_established: Literal[False]

    @field_validator("template_id")
    @classmethod
    def require_canonical_uuid(cls, value: str) -> str:
        try:
            canonical = str(UUID(value))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("base-config template ID must be a UUID") from exc
        if canonical != value:
            raise ValueError("base-config template ID must be canonical")
        return value

    @model_validator(mode="after")
    def validate_read_back(self) -> "TemplateBaseConfigUpdatedOutput":
        if (
            self.observed_content_sha256.casefold() != self.content_sha256.casefold()
            or self.observed_size_bytes != self.size_bytes
        ):
            raise ValueError("updated base-config read-back does not match the requested content")
        return self


class TemplateBaseConfigUpdateOutcomeUnknownOutput(_TemplateBaseConfigOutputModel):
    status: Literal["update_outcome_unknown"]
    operation: Literal["update_template_base_config"]
    template_id: Annotated[StrictStr, Field(min_length=36, max_length=36)]
    filename: Annotated[StrictStr, Field(pattern=_SAFE_FILENAME_PATTERN)]
    reconciliation_state: Literal[
        "desired_content_observed",
        "desired_content_not_observed",
        "target_absent",
        "read_back_unavailable",
    ]
    content_sha256: Annotated[StrictStr, Field(pattern=_SHA256_PATTERN.pattern)]
    size_bytes: Annotated[StrictInt, Field(ge=0, le=_MAX_BASE_CONFIG_BYTES)]
    observed_content_sha256: Annotated[StrictStr, Field(pattern=_SHA256_PATTERN.pattern)] | None
    observed_size_bytes: Annotated[StrictInt, Field(ge=0, le=_MAX_BASE_CONFIG_BYTES)] | None
    plan_sha256: Annotated[StrictStr, Field(pattern=_SHA256_PATTERN.pattern)]
    content_returned: Literal[False]
    causality_established: Literal[False]
    error: Annotated[StrictStr, Field(min_length=1, max_length=512)]
    message: Literal[_UNKNOWN_BASE_CONFIG_UPDATE_MESSAGE]

    @field_validator("template_id")
    @classmethod
    def require_canonical_uuid(cls, value: str) -> str:
        try:
            canonical = str(UUID(value))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("base-config template ID must be a UUID") from exc
        if canonical != value:
            raise ValueError("base-config template ID must be canonical")
        return value

    @model_validator(mode="after")
    def validate_reconciliation_state(self) -> "TemplateBaseConfigUpdateOutcomeUnknownOutput":
        fields = {
            "status",
            "operation",
            "template_id",
            "filename",
            "reconciliation_state",
            "content_sha256",
            "size_bytes",
            "observed_content_sha256",
            "observed_size_bytes",
            "plan_sha256",
            "content_returned",
            "causality_established",
            "error",
            "message",
        }
        if set(self.model_fields_set) != fields:
            raise ValueError("unknown base-config update field-set is invalid")
        observed_state = self.reconciliation_state in {
            "desired_content_observed",
            "desired_content_not_observed",
        }
        has_observation = (
            self.observed_content_sha256 is not None
            and self.observed_size_bytes is not None
        )
        if observed_state != has_observation:
            raise ValueError("base-config read-back hashes do not match its reconciliation state")
        if (self.observed_content_sha256 is None) != (self.observed_size_bytes is None):
            raise ValueError("base-config read-back hash and size must be present together")
        if observed_state:
            matches_request = (
                self.observed_content_sha256.casefold() == self.content_sha256.casefold()
                and self.observed_size_bytes == self.size_bytes
            )
            if self.reconciliation_state == "desired_content_observed" and not matches_request:
                raise ValueError("base-config observed state does not match the requested content")
        return self


TemplateBaseConfigOutput = Union[
    TemplateBaseConfigListOutput,
    TemplateBaseConfigGetOutput,
    TemplateBaseConfigPlanOutput,
    TemplateBaseConfigUpdatedOutput,
    TemplateBaseConfigUpdateOutcomeUnknownOutput,
    TemplateErrorResponseOutput,
    TemplateInvalidResponseOutput,
]

_BASE_CONFIG_OUTPUT_ADAPTERS = {
    "preview": TypeAdapter(TemplateBaseConfigPlanOutput),
    "no_change": TypeAdapter(TemplateBaseConfigPlanOutput),
    "changed_since_preview": TypeAdapter(TemplateBaseConfigPlanOutput),
    "updated": TypeAdapter(TemplateBaseConfigUpdatedOutput),
    "update_outcome_unknown": TypeAdapter(TemplateBaseConfigUpdateOutcomeUnknownOutput),
}
_BASE_CONFIG_OUTPUT_MODEL_ADAPTERS = {
    "list": TypeAdapter(TemplateBaseConfigListOutput),
    "get": TypeAdapter(TemplateBaseConfigGetOutput),
}


def _normalized_template_id(value: str) -> str:
    try:
        return str(UUID(value))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("template_id must be a UUID") from exc


def _plan_sha256(
    template_id: str,
    filename: str,
    current_content_sha256: str | None,
    new_content_sha256: str,
    new_size_bytes: int,
) -> str:
    identity = {
        "template_id": template_id,
        "filename": filename,
        "current_content_sha256": current_content_sha256,
        "new_content_sha256": new_content_sha256,
        "new_size_bytes": new_size_bytes,
    }
    canonical = json.dumps(identity, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _validate_request(
    *,
    action: str,
    filename: str | None,
    content: str | None,
    confirm: bool,
    expected_plan_sha256: str | None,
) -> tuple[str | None, str | None, int | None]:
    if action not in {"list", "get", "update"} or type(confirm) is not bool:
        raise ValueError("base-config action or confirmation is invalid")
    normalized_filename: str | None = None
    expected_content_sha256: str | None = None
    expected_content_size: int | None = None
    if action == "list":
        if filename is not None or content is not None or confirm or expected_plan_sha256 is not None:
            raise ValueError("list request contains action-incompatible parameters")
    elif action == "get":
        if (
            not isinstance(filename, str)
            or _SAFE_FILENAME.fullmatch(filename) is None
            or content is not None
            or confirm
            or expected_plan_sha256 is not None
        ):
            raise ValueError("get request has invalid or action-incompatible parameters")
        normalized_filename = filename
    else:
        if (
            not isinstance(filename, str)
            or _SAFE_FILENAME.fullmatch(filename) is None
            or not isinstance(content, str)
            or "\x00" in content
        ):
            raise ValueError("update request has invalid filename or content")
        if len(content) > _MAX_BASE_CONFIG_BYTES:
            raise ValueError("update content exceeds the configured byte limit")
        try:
            content_bytes = content.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError("update content is not valid UTF-8 text") from exc
        if len(content_bytes) > _MAX_BASE_CONFIG_BYTES:
            raise ValueError("update content exceeds the configured byte limit")
        expected_content_sha256 = hashlib.sha256(content_bytes).hexdigest()
        expected_content_size = len(content_bytes)
        normalized_filename = filename
        if confirm:
            if (
                not isinstance(expected_plan_sha256, str)
                or _SHA256_PATTERN.fullmatch(expected_plan_sha256) is None
            ):
                raise ValueError("confirmed update requires a valid plan digest")
        elif expected_plan_sha256 is not None:
            raise ValueError("preview update must not include a confirmation digest")
    return (
        normalized_filename,
        expected_content_sha256,
        expected_content_size,
    )


def structure_template_base_config_output(
    value: str,
    *,
    action: str,
    template_id: str,
    filename: str | None,
    content: str | None,
    confirm: bool,
    expected_plan_sha256: str | None,
) -> TemplateBaseConfigOutput:
    """Validate base-config output against its action, target, requested text and digest."""
    try:
        if not isinstance(value, str) or len(value) > _MAX_BASE_CONFIG_OUTPUT_BYTES:
            raise ValueError("base-config output exceeds its byte limit")
        if len(value.encode("utf-8")) > _MAX_BASE_CONFIG_OUTPUT_BYTES:
            raise ValueError("base-config output exceeds its byte limit")
        parsed = _parse_template_json(value)
        if "status" not in parsed:
            return _TEMPLATE_ERROR_ADAPTER.validate_python(parsed, strict=True)
        if action not in {"list", "get", "update"} or type(confirm) is not bool:
            raise ValueError("base-config action or confirmation is invalid")
        normalized_id = _normalized_template_id(template_id)
        if action in {"list", "get"}:
            request_filename, _, _ = _validate_request(
                action=action,
                filename=filename,
                content=content,
                confirm=confirm,
                expected_plan_sha256=expected_plan_sha256,
            )
            result = _BASE_CONFIG_OUTPUT_MODEL_ADAPTERS[action].validate_python(
                parsed, strict=True
            )
            if result.template_id != normalized_id:
                raise ValueError("base-config result does not match the requested template")
            if action == "get" and result.filename != request_filename:
                raise ValueError("base-config result does not match the requested filename")
            return result

        request_filename, expected_content_sha256, expected_content_size = _validate_request(
            action=action,
            filename=filename,
            content=content,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
        )
        status = parsed.get("status")
        if status not in _BASE_CONFIG_OUTPUT_ADAPTERS:
            raise ValueError("base-config output status is unsupported")
        result = _BASE_CONFIG_OUTPUT_ADAPTERS[status].validate_python(parsed, strict=True)
        if result.template_id != normalized_id or result.filename != request_filename:
            raise ValueError("base-config result does not match the requested target")
        if isinstance(result, TemplateBaseConfigPlanOutput):
            if (
                result.new_content_sha256 != expected_content_sha256
                or result.new_size_bytes != expected_content_size
            ):
                raise ValueError("base-config plan does not match the requested content")
            if result.status == "preview" and confirm:
                raise ValueError("base-config preview requires confirm=false")
            if result.status == "changed_since_preview":
                if (
                    not confirm
                    or not isinstance(expected_plan_sha256, str)
                    or expected_plan_sha256.casefold() == result.plan_sha256.casefold()
                ):
                    raise ValueError("stale base-config plan does not match confirmation state")
            return result
        if not confirm or not isinstance(expected_plan_sha256, str):
            raise ValueError("base-config update result requires confirmed input")
        if (
            result.size_bytes != expected_content_size
            or result.content_sha256 != expected_content_sha256
            or result.plan_sha256.casefold() != expected_plan_sha256.casefold()
        ):
            raise ValueError("base-config update result does not match confirmed input")
        return result
    except (
        AttributeError,
        KeyError,
        TypeError,
        ValueError,
        OverflowError,
        UnicodeEncodeError,
        ValidationError,
        RecursionError,
    ):
        return _INVALID_TEMPLATE_OUTPUT
