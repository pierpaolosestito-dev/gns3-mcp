"""Strict structured output models for controller image reconciliation jobs."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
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
    model_serializer,
    model_validator,
)


_MAX_OUTPUT_BYTES = 4 * 1024 * 1024
_MAX_PAGE_SIZE = 100
_MAX_RETAINED_ERRORS = 1_000
_SHA256_PATTERN = r"^[a-f0-9]{64}$"
_SAFE_BASENAME_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,254}$"
class _ImageSyncOutputModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        serialized = handler(self)
        if not isinstance(serialized, dict):
            return serialized
        return {key: value for key, value in serialized.items() if key in self.model_fields_set}


class ImageSyncCountsOutput(_ImageSyncOutputModel):
    scanned: Annotated[StrictInt, Field(ge=0)]
    added: Annotated[StrictInt, Field(ge=0)]
    updated: Annotated[StrictInt, Field(ge=0)]
    unchanged: Annotated[StrictInt, Field(ge=0)]
    missing: Annotated[StrictInt, Field(ge=0)]
    unavailable: Annotated[StrictInt, Field(ge=0)]
    invalid: Annotated[StrictInt, Field(ge=0)]
    deferred: Annotated[StrictInt, Field(ge=0)]
    out_of_scope: Annotated[StrictInt, Field(ge=0)]
    errors: Annotated[StrictInt, Field(ge=0)]
    bytes_hashed: Annotated[StrictInt, Field(ge=0)]


class ImageSyncErrorRowOutput(_ImageSyncOutputModel):
    path_basename: Annotated[StrictStr, Field(pattern=_SAFE_BASENAME_PATTERN, max_length=255)] | None
    path_redacted: Literal[True]
    error_category: Literal[
        "permission_denied",
        "not_found",
        "checksum_error",
        "invalid_image",
        "file_changed_during_scan",
        "timeout",
        "other",
    ]


class ImageSyncJobOutput(_ImageSyncOutputModel):
    job_id: Annotated[StrictStr, Field(min_length=36, max_length=36)]
    status: Literal[
        "queued", "running", "completed", "partial", "failed", "cancelled", "interrupted"
    ]
    dry_run: StrictBool
    force_checksum: StrictBool
    created_at: Annotated[StrictStr, Field(max_length=64)] | None
    updated_at: Annotated[StrictStr, Field(max_length=64)] | None
    finished_at: Annotated[StrictStr, Field(max_length=64)] | None
    counts: ImageSyncCountsOutput
    errors_total: Annotated[StrictInt, Field(ge=0)]
    errors_page: list[ImageSyncErrorRowOutput] = Field(max_length=_MAX_PAGE_SIZE)
    errors_offset: Annotated[StrictInt, Field(ge=0, le=100_000)] | None
    errors_returned: Annotated[StrictInt, Field(ge=0, le=_MAX_PAGE_SIZE)]
    next_offset: Annotated[StrictInt, Field(ge=0, le=100_000)] | None
    controller_error_details_truncated: StrictBool

    @model_validator(mode="after")
    def validate_job_shape(self) -> "ImageSyncJobOutput":
        try:
            if str(UUID(self.job_id)) != self.job_id:
                raise ValueError("image sync job ID is not canonical")
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("image sync job ID is not canonical") from exc
        for timestamp in (self.created_at, self.updated_at, self.finished_at):
            if timestamp is not None:
                datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        if (
            self.errors_total != self.counts.errors
            or self.errors_returned != len(self.errors_page)
            or self.controller_error_details_truncated
            != (self.errors_total > _MAX_RETAINED_ERRORS)
        ):
            raise ValueError("image sync job counters do not match the bounded output")
        if self.errors_offset is None:
            if self.errors_page or self.errors_returned != 0 or self.next_offset is not None:
                raise ValueError("omitted error pages cannot contain page data")
        else:
            if self.errors_returned > min(self.errors_total, _MAX_RETAINED_ERRORS):
                raise ValueError("image sync error page exceeds retained error details")
            expected_next = self.errors_offset + self.errors_returned
            if self.next_offset is not None and (
                self.errors_returned == 0 or self.next_offset != expected_next
            ):
                raise ValueError("image sync next offset does not follow the returned page")
        return self


class ImageSyncPlanOutput(_ImageSyncOutputModel):
    controller_origin_sha256: Annotated[
        StrictStr, Field(pattern=_SHA256_PATTERN, min_length=64, max_length=64)
    ]
    job_id: Annotated[StrictStr, Field(min_length=36, max_length=36)]
    dry_run: Literal[True]
    force_checksum: StrictBool
    status: Literal["completed"]
    counts: ImageSyncCountsOutput
    controller: Annotated[StrictStr, Field(min_length=1, max_length=1_024)]
    scope: Literal["all_controller_configured_image_roots"]
    filesystem_snapshot_guaranteed: Literal[False]
    live_effects: list[Literal[
        "Update image catalog metadata and availability from the scanned controller roots",
        "Remove legacy .md5sum sidecars for successfully inspected files",
        "Do not delete image files or catalog records outside the configured roots",
    ]] = Field(min_length=3, max_length=3)
    force_checksum_warning: Annotated[StrictStr, Field(max_length=128)] | None
    plan_sha256: Annotated[StrictStr, Field(pattern=_SHA256_PATTERN, min_length=64, max_length=64)]

    @model_validator(mode="after")
    def validate_confirmation_plan(self) -> "ImageSyncPlanOutput":
        try:
            if str(UUID(self.job_id)) != self.job_id:
                raise ValueError("confirmation plan job ID is not canonical")
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("confirmation plan job ID is not canonical") from exc
        expected_warning = "May re-read and checksum every image file" if self.force_checksum else None
        if (
            self.counts.errors != 0
            or self.counts.deferred != 0
            or self.force_checksum_warning != expected_warning
            or self.live_effects
            != [
                "Update image catalog metadata and availability from the scanned controller roots",
                "Remove legacy .md5sum sidecars for successfully inspected files",
                "Do not delete image files or catalog records outside the configured roots",
            ]
        ):
            raise ValueError("confirmation plan is not eligible or has inconsistent warnings")
        material = {
            "controller_origin_sha256": self.controller_origin_sha256,
            "job_id": self.job_id,
            "dry_run": self.dry_run,
            "force_checksum": self.force_checksum,
            "status": self.status,
            "counts": self.counts.model_dump(mode="json"),
        }
        canonical = json.dumps(
            material, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        )
        expected_digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        if self.plan_sha256 != expected_digest:
            raise ValueError("confirmation plan digest does not match its contents")
        return self


class ImageSyncCustomErrorOutput(_ImageSyncOutputModel):
    status: Literal[
        "invalid_action",
        "invalid_parameters",
        "controller_unavailable",
        "blocked_by_policy",
        "policy_unavailable",
        "preview_uncertain",
        "missing_job_id",
        "invalid_job_id",
        "status_read_failed",
        "missing_preview_job_id",
        "invalid_preview_job_id",
        "invalid_confirmation",
        "preview_not_eligible",
        "final_preflight_failed",
        "live_dispatch_uncertain",
    ]
    message: Annotated[StrictStr, Field(min_length=1, max_length=2_048)]
    error_code: Literal["GNS3_API_ERROR", "INVALID_PARAMETER", "MISSING_PARAMETER"]
    dispatch_state: Literal["not_sent", "uncertain", "accepted"]
    automatic_retry: Literal[False]

    @model_validator(mode="after")
    def validate_error_metadata(self) -> "ImageSyncCustomErrorOutput":
        expected_code = (
            "INVALID_PARAMETER"
            if self.status
            in {
                "invalid_action",
                "invalid_parameters",
                "invalid_job_id",
                "invalid_preview_job_id",
                "invalid_confirmation",
            }
            else "MISSING_PARAMETER"
            if self.status in {"missing_job_id", "missing_preview_job_id"}
            else "GNS3_API_ERROR"
        )
        uncertain = self.status in {"preview_uncertain", "live_dispatch_uncertain"}
        if self.error_code != expected_code:
            raise ValueError("image sync error code does not match its status")
        if uncertain != (self.dispatch_state != "not_sent"):
            raise ValueError("image sync error dispatch state does not match its status")
        return self


class ImageSyncPreviewStartedOutput(_ImageSyncOutputModel):
    status: Literal["preview_job_started"]
    message: Annotated[StrictStr, Field(min_length=1, max_length=512)]
    controller: Annotated[StrictStr, Field(min_length=1, max_length=1_024)]
    scope: Literal["all_controller_configured_image_roots"]
    job: ImageSyncJobOutput
    plan_sha256: Literal[None]
    next_action: Annotated[StrictStr, Field(min_length=1, max_length=512)]
    filesystem_snapshot_guaranteed: Literal[False]
    force_checksum_warning: Annotated[StrictStr, Field(max_length=128)] | None
    automatic_retry: Literal[False]

    @model_validator(mode="after")
    def validate_preview_job(self) -> "ImageSyncPreviewStartedOutput":
        expected_warning = (
            "May re-read and checksum every image file" if self.job.force_checksum else None
        )
        if not self.job.dry_run or self.force_checksum_warning != expected_warning:
            raise ValueError("preview response does not match its dry-run job")
        return self


class ImageSyncStatusOutput(_ImageSyncOutputModel):
    status: Literal["job_status"]
    controller: Annotated[StrictStr, Field(min_length=1, max_length=1_024)]
    job: ImageSyncJobOutput
    plan_sha256: Annotated[StrictStr, Field(pattern=_SHA256_PATTERN, min_length=64, max_length=64)] | None
    confirmation_eligible: StrictBool
    automatic_retry: Literal[False]
    polling_effect_note: Literal[
        "The GNS3 status GET may mark an orphaned queued/running job interrupted when no job lock is active."
    ]
    confirmation_plan: ImageSyncPlanOutput | None = None
    next_action: Annotated[StrictStr, Field(min_length=1, max_length=512)] | None = None
    confirmation_blocked_reason: Literal[
        "dry_run_reported_errors_or_deferred_files", "dry_run_not_completed"
    ] | None = None

    @model_validator(mode="after")
    def validate_confirmation_eligibility(self) -> "ImageSyncStatusOutput":
        clean = (
            self.job.dry_run
            and self.job.status == "completed"
            and self.job.counts.errors == 0
            and self.job.counts.deferred == 0
        )
        if self.confirmation_eligible != clean:
            raise ValueError("confirmation eligibility does not match the dry-run status")
        optional_names = {"confirmation_plan", "next_action", "confirmation_blocked_reason"}
        if self.confirmation_eligible:
            if (
                self.confirmation_plan is None
                or self.next_action is None
                or self.confirmation_blocked_reason is not None
                or self.plan_sha256 != self.confirmation_plan.plan_sha256
                or self.confirmation_plan.job_id != self.job.job_id
                or self.confirmation_plan.counts != self.job.counts
                or self.confirmation_plan.force_checksum is not self.job.force_checksum
                or self.confirmation_plan.controller != self.controller
            ):
                raise ValueError("eligible status does not contain its matching confirmation plan")
        else:
            expected_reason = (
                "dry_run_reported_errors_or_deferred_files"
                if self.job.dry_run and self.job.status == "completed"
                else "dry_run_not_completed"
                if self.job.dry_run
                else None
            )
            if (
                self.plan_sha256 is not None
                or self.confirmation_plan is not None
                or self.next_action is not None
                or self.confirmation_blocked_reason != expected_reason
            ):
                raise ValueError("ineligible status contains inconsistent confirmation metadata")
        if any(name in self.model_fields_set and getattr(self, name) is None for name in optional_names):
            raise ValueError("optional confirmation metadata must be omitted when unavailable")
        return self


class ImageSyncPlanChangedOutput(_ImageSyncOutputModel):
    status: Literal["plan_changed"]
    message: Annotated[StrictStr, Field(min_length=1, max_length=512)]
    confirmation_plan: ImageSyncPlanOutput
    mutation_dispatched: Literal[False]
    automatic_retry: Literal[False]


class ImageSyncLiveStartedOutput(_ImageSyncOutputModel):
    status: Literal["live_job_started"]
    message: Annotated[StrictStr, Field(min_length=1, max_length=512)]
    controller: Annotated[StrictStr, Field(min_length=1, max_length=1_024)]
    scope: Literal["all_controller_configured_image_roots"]
    confirmed_preview_job_id: Annotated[StrictStr, Field(min_length=36, max_length=36)]
    confirmed_plan_sha256: Annotated[
        StrictStr, Field(pattern=_SHA256_PATTERN, min_length=64, max_length=64)
    ]
    job: ImageSyncJobOutput
    sidecar_effect: Literal[
        "The live worker may remove legacy .md5sum sidecars for successfully inspected files."
    ]
    automatic_retry: Literal[False]

    @model_validator(mode="after")
    def validate_live_job(self) -> "ImageSyncLiveStartedOutput":
        try:
            if str(UUID(self.confirmed_preview_job_id)) != self.confirmed_preview_job_id:
                raise ValueError("confirmed preview job ID is not canonical")
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("confirmed preview job ID is not canonical") from exc
        if self.job.dry_run:
            raise ValueError("live response contains a dry-run job")
        return self


ImageSyncCatalogOutput = Union[
    ImageSyncCustomErrorOutput,
    ImageSyncPreviewStartedOutput,
    ImageSyncStatusOutput,
    ImageSyncPlanChangedOutput,
    ImageSyncLiveStartedOutput,
]


class ImageSyncInvalidResponseOutput(_ImageSyncOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["image_catalog_sync_output_invalid"]


_IMAGE_SYNC_ADAPTERS = {
    "error": TypeAdapter(ImageSyncCustomErrorOutput),
    "preview_job_started": TypeAdapter(ImageSyncPreviewStartedOutput),
    "job_status": TypeAdapter(ImageSyncStatusOutput),
    "plan_changed": TypeAdapter(ImageSyncPlanChangedOutput),
    "live_job_started": TypeAdapter(ImageSyncLiveStartedOutput),
}
_INVALID_IMAGE_SYNC_OUTPUT = ImageSyncInvalidResponseOutput(
    status="invalid_response", failure_category="image_catalog_sync_output_invalid"
)


def _reject_duplicate_image_sync_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, item in pairs:
        if key in result:
            raise ValueError("image sync output contains a duplicate JSON key")
        result[key] = item
    return result


def _reject_image_sync_json_constant(value: str) -> None:
    raise ValueError(f"invalid JSON constant: {value}")


def _validate_image_sync_json_tree(root: dict[str, object]) -> None:
    stack: list[tuple[object, int]] = [(root, 0)]
    value_count = 0
    while stack:
        value, depth = stack.pop()
        value_count += 1
        if depth > 12 or value_count > 20_000:
            raise ValueError("image sync output exceeds its JSON tree bounds")
        if type(value) is dict:
            for key, child in value.items():
                if not isinstance(key, str) or len(key) > 256:
                    raise ValueError("image sync output contains an oversized JSON key")
                key.encode("utf-8", errors="strict")
                stack.append((child, depth + 1))
        elif type(value) is list:
            if len(value) > 1_000:
                raise ValueError("image sync output contains too many array items")
            stack.extend((child, depth + 1) for child in value)
        elif isinstance(value, str):
            if len(value.encode("utf-8", errors="strict")) > 16 * 1024:
                raise ValueError("image sync output contains an oversized string")
        elif value is None or type(value) in {bool, int}:
            continue
        else:
            raise ValueError("image sync output contains a non-JSON value")


def _canonical_request_job_id(value: str | None) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("request job ID must be a canonical UUID")
    try:
        canonical = str(UUID(value))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("request job ID must be a canonical UUID") from exc
    if canonical != value:
        raise ValueError("request job ID must be a canonical UUID")
    return canonical


def _validate_page_request(
    job: ImageSyncJobOutput,
    *,
    offset: int | None,
    limit: int | None,
) -> None:
    if offset is None and limit is None:
        return
    if offset is None or limit is None or type(offset) is not int or type(limit) is not int:
        raise ValueError("image sync page request metadata is incomplete")
    if not 0 <= offset <= 100_000 or not 1 <= limit <= _MAX_PAGE_SIZE:
        raise ValueError("image sync page request metadata is out of bounds")
    expected_returned = max(0, min(limit, min(job.errors_total, _MAX_RETAINED_ERRORS) - offset))
    expected_next = (
        offset + expected_returned
        if expected_returned == limit
        and offset + expected_returned < min(job.errors_total, _MAX_RETAINED_ERRORS)
        else None
    )
    if (
        job.errors_offset != offset
        or job.errors_returned != expected_returned
        or job.next_offset != expected_next
    ):
        raise ValueError("image sync error page does not match the requested bounded page")


def _validate_request_correlation(
    result: ImageSyncCatalogOutput,
    *,
    action: str | None,
    force_checksum: bool | None,
    job_id: str | None,
    offset: int | None,
    limit: int | None,
    preview_job_id: str | None,
    expected_plan_sha256: str | None,
) -> None:
    if action is None:
        return
    if isinstance(result, ImageSyncPreviewStartedOutput):
        if action != "preview" or (force_checksum is not None and result.job.force_checksum is not force_checksum):
            raise ValueError("preview output does not match the request")
    elif isinstance(result, ImageSyncStatusOutput):
        canonical_id = _canonical_request_job_id(job_id)
        if action != "status" or canonical_id is None or result.job.job_id != canonical_id:
            raise ValueError("status output does not match the requested job")
        _validate_page_request(result.job, offset=offset, limit=limit)
    elif isinstance(result, ImageSyncPlanChangedOutput):
        canonical_preview_id = _canonical_request_job_id(preview_job_id)
        if (
            action != "start"
            or canonical_preview_id is None
            or result.confirmation_plan.job_id != canonical_preview_id
            or expected_plan_sha256 is None
            or result.confirmation_plan.plan_sha256.casefold() == expected_plan_sha256.casefold()
        ):
            raise ValueError("changed plan does not match the attempted confirmation")
    elif isinstance(result, ImageSyncLiveStartedOutput):
        canonical_preview_id = _canonical_request_job_id(preview_job_id)
        if (
            action != "start"
            or canonical_preview_id is None
            or result.confirmed_preview_job_id != canonical_preview_id
            or expected_plan_sha256 is None
            or result.confirmed_plan_sha256.casefold() != expected_plan_sha256.casefold()
        ):
            raise ValueError("live job does not match the confirmed preview request")
    elif isinstance(result, ImageSyncCustomErrorOutput):
        expected_actions = {
            "preview_uncertain": {"preview"},
            "missing_job_id": {"status"},
            "invalid_job_id": {"status"},
            "status_read_failed": {"status"},
            "missing_preview_job_id": {"start"},
            "invalid_preview_job_id": {"start"},
            "invalid_confirmation": {"start"},
            "preview_not_eligible": {"start"},
            "final_preflight_failed": {"start"},
            "live_dispatch_uncertain": {"start"},
        }
        allowed = expected_actions.get(result.status)
        if allowed is not None and action not in allowed:
            raise ValueError("image sync error status does not match the request action")


def structure_image_catalog_sync_output(
    value: str,
    *,
    action: str | None = None,
    force_checksum: bool | None = None,
    job_id: str | None = None,
    offset: int | None = None,
    limit: int | None = None,
    preview_job_id: str | None = None,
    expected_plan_sha256: str | None = None,
) -> ImageSyncCatalogOutput | ImageSyncInvalidResponseOutput:
    """Strictly validate the legacy JSON response and its request correlation."""
    try:
        if not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_OUTPUT_BYTES:
            raise ValueError("image sync output exceeds its byte limit")
        payload = json.loads(
            value,
            object_pairs_hook=_reject_duplicate_image_sync_keys,
            parse_constant=_reject_image_sync_json_constant,
        )
        if not isinstance(payload, dict):
            raise ValueError("image sync output must be a JSON object")
        _validate_image_sync_json_tree(payload)
        status = payload.get("status")
        adapter_name = "error" if "error_code" in payload else status
        if not isinstance(adapter_name, str) or adapter_name not in _IMAGE_SYNC_ADAPTERS:
            raise ValueError("image sync output status is not supported")
        result = _IMAGE_SYNC_ADAPTERS[adapter_name].validate_python(payload, strict=True)
        _validate_request_correlation(
            result,
            action=action,
            force_checksum=force_checksum,
            job_id=job_id,
            offset=offset,
            limit=limit,
            preview_job_id=preview_job_id,
            expected_plan_sha256=expected_plan_sha256,
        )
        return result
    except (TypeError, ValueError, ValidationError, RecursionError):
        return _INVALID_IMAGE_SYNC_OUTPUT
