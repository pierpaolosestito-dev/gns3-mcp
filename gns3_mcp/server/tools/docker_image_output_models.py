"""Strict structured output models for Docker image management tools."""

from __future__ import annotations

import hashlib
import json
import math
import re
from datetime import datetime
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
    TypeAdapter,
    ValidationError,
    field_validator,
    model_serializer,
    model_validator,
)

from models import ComputeDockerImageInfo
from tools.appliance_read_output_models import ApplianceReadErrorOutput


_MAX_OUTPUT_BYTES = 4 * 1024 * 1024
_MAX_DOCKER_IMAGES = 20_000
# The upstream 8 MiB inventory cap permits fewer than 600,000 minimal Docker image records.
_MAX_DOCKER_IMAGE_COUNT = 600_000
_MAX_DOCKER_OUTPUT_ARRAY_ITEMS = 200_000
_MAX_DOCKER_OUTPUT_JSON_VALUES = 500_000
_MAX_DOCKER_ARCHIVE_TAGS = 200_000
_MAX_DOCKER_ARCHIVE_IMAGES = 10_000
_MAX_DOCKER_TEXT_BYTES = 16 * 1024
_MAX_DOCKER_ARCHIVE_SIZE = 9_223_372_036_854_775_807
_SHA256_PATTERN = r"^[a-f0-9]{64}$"
_OPERATION_ID_PATTERN = r"^[0-9a-f]{32}$"
_DOCKER_IMAGE_NAME_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._/:@-]*$"
_PULL_PREVIEW_OPERATION = "docker_image_pull_or_update"
_PULL_MUTABLE_TAG_NOTE = (
    "Tags can point to changed content; use a digest reference when reproducibility matters."
)
_PULL_CONFLICT_MESSAGE = (
    "This exact image reference is already installed; set update_existing=true to explicitly pull/update it."
)
_PULL_SUBMITTED_MESSAGE = (
    "GNS3 accepted the request. The local operation ID tracks inventory observations only and does not "
    "correlate a controller event or prove pull completion."
)
_PULL_TRACKED_NEXT = (
    "Call docker_image_pull_status with this compute_id, image, and operation_id to inspect bounded "
    "inventory observations."
)
_PULL_UNTRACKED_NEXT = (
    "The local tracker record expired or was evicted; inspect docker_image_inventory before deciding "
    "whether another pull is needed."
)
_PULL_UNCERTAIN_MESSAGE = (
    "The request may have reached GNS3 before the client error. Inspect docker_image_pull_status and "
    "the compute inventory before retrying."
)
_PULL_UNCERTAIN_NEXT = (
    "Call docker_image_pull_status with this compute_id, image, and operation_id; do not retry blindly."
)
_PULL_STATUS_NOT_FOUND_MESSAGE = (
    "No unexpired local pull operation matches this exact operation ID, compute, and image. "
    "The tracker is process-local and bounded."
)
_PULL_STATUS_PRESENT_MESSAGE = (
    "The exact reference appeared after the initial inventory, but this observation cannot prove that "
    "this request caused it or that the pull completed."
)
_PULL_STATUS_CHANGED_MESSAGE = (
    "The exact reference changed after the initial inventory, but this observation cannot prove that "
    "this request caused the change or that the pull completed."
)
_PULL_STATUS_UNKNOWN_MESSAGE = "Inventory state is ambiguous; no completion claim can be made."
_PULL_STATUS_PENDING_MESSAGE = (
    "No distinguishable inventory transition is visible yet; the pull may still be running or its "
    "outcome may be unobservable."
)
_PULL_STATUS_READ_ERROR_MESSAGE = "The compute inventory could not be read; no completion claim can be made."
_PULL_STATUS_NEXT_ACTION = (
    "Inspect docker_image_inventory and, if useful, notification(action='read', "
    "filter_action='docker.image.pull') before deciding whether another pull is needed."
)
_DOCKER_PULL_OBSERVATION_STATUSES = (
    "observed_present",
    "observed_changed",
    "unknown",
    "pending_or_unobserved",
    "read_error",
)
_DOCKER_LOAD_PREVIEW_OPERATION = "docker_image_load"
_DOCKER_LOAD_EFFECT_NOTE = (
    "The archive may add or replace Docker image tags; inspect the post-load inventory before "
    "creating templates or nodes."
)
_DOCKER_LOAD_PREVIEW_NEXT_ACTION = (
    "Review archive tags and conflicts, then repeat with confirm=true and this plan_sha256. "
    "If a tag collision is shown, set allow_replace=true and request a new preview to authorize it."
)
_DOCKER_LOAD_CONFLICT_MESSAGE = (
    "No archive was sent. Set allow_replace=true and request a fresh preview to explicitly authorize "
    "these tag replacements."
)
_DOCKER_LOAD_SOURCE_CHANGED_MESSAGE = (
    "GNS3 accepted the archive, but the streamed bytes no longer match the preview hash."
)
_DOCKER_LOAD_SOURCE_CHANGED_NEXT = (
    "Inspect docker_image_inventory and the Docker daemon before retrying."
)
_DOCKER_LOAD_VERIFIED_NOTE = "Every manifest RepoTag is present on the selected compute."
_DOCKER_LOAD_PARTIAL_NOTE = (
    "The archive loaded, but not every manifest RepoTag could be verified in the compute inventory."
)
_DOCKER_LOAD_NO_TAGS_NOTE = (
    "The archive contains no RepoTags; only the post-load inventory snapshot is available."
)
_DOCKER_LOAD_UNVERIFIED_NEXT = "Check docker_image_inventory before repeating the archive load."
_DOCKER_DELETE_PREVIEW_OPERATION = "docker_image_delete"
_DOCKER_DELETE_NOT_FOUND_MESSAGE = (
    "The exact image reference was not found in the selected compute inventory."
)
_DOCKER_DELETE_BLOCK_WARNING = (
    "force=true bypasses only this template guard and can leave those templates unable to start nodes."
)
_DOCKER_DELETE_BLOCK_CONTAINER_NOTE = (
    "GNS3 still rejects deletion if any Docker container, including stopped nodes, uses the image."
)
_DOCKER_DELETE_PREVIEW_CONTAINER_NOTE = (
    "GNS3 may reject deletion if a Docker container, including a stopped node, uses the image; "
    "force does not bypass this compute-side guard."
)
_DOCKER_DELETE_PREVIEW_FORCE_WARNING = (
    "This deletion can leave the listed Docker templates unable to start nodes."
)
_DOCKER_DELETE_PREVIEW_NEXT_ACTION = (
    "Repeat with confirm=true and this plan_sha256 to delete the image."
)
_DOCKER_DELETE_RECONCILED_MESSAGE = (
    "DELETE returned an error or timed out, but the exact image reference is absent from the compute inventory."
)
_DOCKER_DELETE_FAILURE_CONTAINER_NOTE = (
    "GNS3 may reject images used by a container, including a stopped Docker node."
)
_DOCKER_DELETE_FAILURE_NEXT_ACTION = (
    "Resolve the reported template/container dependency, then request a new preview; do not retry blindly."
)
_DOCKER_DELETE_UNKNOWN_NEXT_ACTION = (
    "Check docker_image_inventory before retrying; the DELETE may have completed."
)
_DOCKER_DELETE_ABSENT_MESSAGE = (
    "The exact image reference is absent from the selected compute inventory."
)
_DOCKER_DELETE_REMAINS_MESSAGE = (
    "GNS3 returned success but the image reference remains in the compute inventory."
)
_DOCKER_DELETE_ACCEPTED_NEXT_ACTION = (
    "Check docker_image_inventory before attempting another delete."
)


def _canonical_docker_delete_reference(image: str) -> str:
    """Keep template-reference comparison aligned with the Docker delete runner."""
    reference = image.strip()
    if "/" in reference:
        registry, _, remainder = reference.partition("/")
        if registry == "localhost" or "." in registry or ":" in registry:
            reference = remainder
    if "@" in reference:
        repository, _, digest = reference.rpartition("@")
        if not repository:
            return reference
        repository = repository.partition(":")[0]
        canonical_repository = f"library/{repository}" if "/" not in repository else repository
        return f"{canonical_repository}@{digest}"
    repository, separator, tag = reference.rpartition(":")
    if not separator or not repository:
        repository, tag = reference, "latest"
    canonical_repository = f"library/{repository}" if "/" not in repository else repository
    return f"{canonical_repository}:{tag or 'latest'}"


def _docker_delete_plan_sha256(
    compute_id: str,
    image: str,
    image_info: list[ComputeDockerImageInfo],
    referenced_templates: list[dict[str, object]],
    force: bool,
) -> str:
    payload = {
        "compute_id": compute_id,
        "image": image,
        "image_info": [item.model_dump(mode="json", exclude_none=False) for item in image_info],
        "referenced_templates": referenced_templates,
        "force": force,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class _DockerImageOutputModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        serialized = handler(self)
        if not isinstance(serialized, dict):
            return serialized
        return {key: value for key, value in serialized.items() if key in self.model_fields_set}


class _DockerComputeOutput(_DockerImageOutputModel):
    compute_id: Annotated[StrictStr, Field(min_length=1, max_length=255)]


class _DockerImageTargetOutput(_DockerComputeOutput):
    image: Annotated[StrictStr, Field(min_length=1, max_length=512)]

    @field_validator("image")
    @classmethod
    def validate_image_reference(cls, value: str) -> str:
        if value != value.strip() or any(char.isspace() or ord(char) < 32 for char in value):
            raise ValueError("Docker image reference must be normalized and contain no whitespace")
        return value


DockerPlanSha256 = Annotated[
    StrictStr, Field(pattern=_SHA256_PATTERN, min_length=64, max_length=64)
]


def _docker_pull_plan_sha256(
    compute_id: str,
    image: str,
    existing_images: list[ComputeDockerImageInfo],
    update_existing: bool,
) -> str:
    payload = {
        "compute_id": compute_id,
        "image": image,
        "existing_images": [
            item.model_dump(mode="json", exclude_none=False)
            for item in sorted(existing_images, key=lambda item: (item.image, item.id or ""))
        ],
        "update_existing": update_existing,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _validate_exact_reference_inventory(
    images: list[ComputeDockerImageInfo], image: str
) -> None:
    if any(item.image != image for item in images):
        raise ValueError("Docker pull inventory must contain only the exact requested reference")
    sort_keys = [(item.image, item.id or "") for item in images]
    if sort_keys != sorted(sort_keys):
        raise ValueError("Docker pull inventory records are not in canonical order")


class DockerPullConflictOutput(_DockerImageTargetOutput):
    status: Literal["conflict"]
    existing_images: list[ComputeDockerImageInfo] = Field(min_length=1, max_length=_MAX_DOCKER_IMAGES)
    message: Literal[_PULL_CONFLICT_MESSAGE]
    pull_started: Literal[False]

    @model_validator(mode="after")
    def validate_exact_reference_inventory(self) -> "DockerPullConflictOutput":
        _validate_exact_reference_inventory(self.existing_images, self.image)
        return self


class DockerPullPreviewOutput(_DockerImageTargetOutput):
    status: Literal["preview"]
    operation: Literal[_PULL_PREVIEW_OPERATION]
    update_existing: StrictBool
    existing_images: list[ComputeDockerImageInfo] = Field(max_length=_MAX_DOCKER_IMAGES)
    plan_sha256: DockerPlanSha256
    confirmation_required: Literal[True]
    mutable_tag_note: Literal[_PULL_MUTABLE_TAG_NOTE]
    next_action: Literal["Repeat with confirm=true and this plan_sha256 to submit the pull."]

    @model_validator(mode="after")
    def validate_pull_plan(self) -> "DockerPullPreviewOutput":
        _validate_exact_reference_inventory(self.existing_images, self.image)
        if self.update_existing is not bool(self.existing_images):
            raise ValueError("pull update flag does not match the exact-reference inventory")
        if self.plan_sha256 != _docker_pull_plan_sha256(
            self.compute_id, self.image, self.existing_images, self.update_existing
        ):
            raise ValueError("Docker pull plan digest does not match its inventory")
        return self


class DockerPullSubmissionOutput(_DockerImageTargetOutput):
    status: Literal["submitted", "submitted_tracking_unavailable"]
    operation_id: Annotated[StrictStr, Field(pattern=_OPERATION_ID_PATTERN, min_length=32, max_length=32)]
    pull_completed: Literal[False]
    message: Literal[_PULL_SUBMITTED_MESSAGE]
    next_action: Literal[_PULL_TRACKED_NEXT, _PULL_UNTRACKED_NEXT]

    @model_validator(mode="after")
    def validate_tracker_result(self) -> "DockerPullSubmissionOutput":
        expected = _PULL_TRACKED_NEXT if self.status == "submitted" else _PULL_UNTRACKED_NEXT
        if self.next_action != expected:
            raise ValueError("Docker pull next action does not match tracker availability")
        return self


class DockerPullUncertainOutput(_DockerImageTargetOutput):
    status: Literal["submission_uncertain"]
    operation_id: Annotated[StrictStr, Field(pattern=_OPERATION_ID_PATTERN, min_length=32, max_length=32)]
    pull_completed: Literal[False]
    message: Literal[_PULL_UNCERTAIN_MESSAGE]
    next_action: Literal[_PULL_UNCERTAIN_NEXT]


class DockerPullStatusNotFoundOutput(_DockerImageTargetOutput):
    status: Literal["operation_not_found"]
    operation_id: Annotated[StrictStr, Field(pattern=_OPERATION_ID_PATTERN, min_length=32, max_length=32)]
    message: Literal[_PULL_STATUS_NOT_FOUND_MESSAGE]


class DockerPullPreviousObservationOutput(_DockerImageOutputModel):
    status: Literal[
        "observed_present",
        "observed_changed",
        "unknown",
        "pending_or_unobserved",
        "read_error",
    ]
    inventory_match_count: StrictInt | None = Field(ge=0, le=_MAX_DOCKER_IMAGE_COUNT)
    observed_at: Annotated[StrictStr, Field(min_length=1, max_length=64)]

    @field_validator("observed_at")
    @classmethod
    def validate_observed_at(cls, value: str) -> str:
        try:
            observed_at = datetime.fromisoformat(value)
        except ValueError as exc:
            raise ValueError("previous Docker pull observation timestamp must be ISO 8601") from exc
        if observed_at.tzinfo is None or observed_at.utcoffset() is None:
            raise ValueError("previous Docker pull observation timestamp must include a timezone")
        return value

    @model_validator(mode="after")
    def validate_previous_count(self) -> "DockerPullPreviousObservationOutput":
        if (
            self.status == "read_error" and self.inventory_match_count is not None
        ) or (self.status != "read_error" and self.inventory_match_count is None):
            raise ValueError("previous Docker pull count does not match its read status")
        if self.status in {"observed_present", "observed_changed"} and self.inventory_match_count != 1:
            raise ValueError("previous observed Docker pull state requires one exact image match")
        return self


class DockerPullNotificationUnavailableOutput(_DockerImageOutputModel):
    available: Literal[False]
    advisory_only: Literal[True]
    matching_event_count: Literal[0]
    state: Literal["not_connected", "unavailable"]


class DockerPullNotificationAvailableOutput(_DockerImageOutputModel):
    available: Literal[True]
    advisory_only: Literal[True]
    matching_event_count: Annotated[StrictInt, Field(ge=0, le=100)]
    latest_state: Literal[
        "started",
        "pulling",
        "downloading",
        "extracting",
        "in_progress",
        "completed",
        "failed",
        "error",
        "success",
        "unknown",
    ] | None
    latest_received_at: Annotated[StrictStr, Field(max_length=64)] | None
    causal_to_operation_verified: Literal[False]

    @model_validator(mode="after")
    def validate_notification_summary(self) -> "DockerPullNotificationAvailableOutput":
        if self.matching_event_count == 0 and (
            self.latest_state is not None or self.latest_received_at is not None
        ):
            raise ValueError("empty Docker pull notification summary cannot include a latest event")
        if self.matching_event_count > 0 and self.latest_state is None:
            raise ValueError("matched Docker pull notifications require an allowlisted latest state")
        return self


DockerPullNotificationAdvisoryOutput = Union[
    DockerPullNotificationUnavailableOutput,
    DockerPullNotificationAvailableOutput,
]


class DockerPullObservationOutput(_DockerImageTargetOutput):
    status: Literal[
        "observed_present",
        "observed_changed",
        "unknown",
        "pending_or_unobserved",
        "read_error",
    ]
    operation_id: Annotated[StrictStr, Field(pattern=_OPERATION_ID_PATTERN, min_length=32, max_length=32)]
    submission_status: Literal["submitting", "submitted", "submission_uncertain"]
    inventory_state: Literal[
        "present",
        "present_changed",
        "ambiguous",
        "absent_after_initial_presence",
        "absent",
        "unchanged",
        "unknown",
    ]
    inventory_match_count: StrictInt | None = Field(ge=0, le=_MAX_DOCKER_IMAGE_COUNT)
    wait_seconds: Annotated[StrictFloat, Field(ge=0, le=30)]
    inventory_read_error: StrictBool
    previous_observation: DockerPullPreviousObservationOutput | None
    completion_verified: Literal[False]
    causal_completion_verified: Literal[False]
    message: Literal[
        _PULL_STATUS_PRESENT_MESSAGE,
        _PULL_STATUS_CHANGED_MESSAGE,
        _PULL_STATUS_UNKNOWN_MESSAGE,
        _PULL_STATUS_PENDING_MESSAGE,
        _PULL_STATUS_READ_ERROR_MESSAGE,
    ]
    notification_advisory: DockerPullNotificationAdvisoryOutput
    next_action: Literal[_PULL_STATUS_NEXT_ACTION]

    @model_validator(mode="after")
    def validate_observation_state(self) -> "DockerPullObservationOutput":
        expected = {
            "observed_present": ("present", 1, False, _PULL_STATUS_PRESENT_MESSAGE),
            "observed_changed": ("present_changed", 1, False, _PULL_STATUS_CHANGED_MESSAGE),
            "unknown": (None, None, False, _PULL_STATUS_UNKNOWN_MESSAGE),
            "pending_or_unobserved": (None, None, False, _PULL_STATUS_PENDING_MESSAGE),
            "read_error": ("unknown", None, True, _PULL_STATUS_READ_ERROR_MESSAGE),
        }[self.status]
        expected_state, expected_count, expected_read_error, expected_message = expected
        if self.inventory_read_error is not expected_read_error or self.message != expected_message:
            raise ValueError("Docker pull observation error flag or message does not match status")
        if self.status == "unknown":
            if self.inventory_read_error or self.inventory_match_count is None:
                raise ValueError("unknown Docker pull observation requires a successful bounded inventory read")
            if self.inventory_state == "ambiguous":
                pass
            elif self.inventory_state == "absent_after_initial_presence" and self.inventory_match_count == 0:
                pass
            else:
                raise ValueError("unknown Docker pull observation state does not match inventory evidence")
        elif self.status == "pending_or_unobserved":
            if self.inventory_read_error or self.inventory_state not in {"absent", "unchanged"}:
                raise ValueError("pending Docker pull observation requires absent or unchanged inventory")
            count = 0 if self.inventory_state == "absent" else 1
            if self.inventory_match_count != count:
                raise ValueError("pending Docker pull observation count does not match inventory state")
        elif (
            self.inventory_state != expected_state
            or self.inventory_match_count != expected_count
            or self.inventory_read_error is not expected_read_error
        ):
            raise ValueError("Docker pull observation fields do not match status")
        return self


DockerArchiveTag = Annotated[
    StrictStr,
    Field(min_length=1, max_length=_MAX_DOCKER_TEXT_BYTES, pattern=_DOCKER_IMAGE_NAME_PATTERN),
]


def _validate_docker_archive_tags(tags: list[str]) -> None:
    if tags != sorted(set(tags)) or any(".." in tag for tag in tags):
        raise ValueError("Docker archive tags must be normalized, unique, and sorted")


class DockerImageTagConflictOutput(_DockerImageOutputModel):
    archive_tag: DockerArchiveTag
    installed_image: ComputeDockerImageInfo

    @field_validator("archive_tag")
    @classmethod
    def validate_archive_tag(cls, value: str) -> str:
        if value != value.strip() or ".." in value:
            raise ValueError("Docker archive tag is not normalized")
        return value


class DockerLoadPreviewOutput(_DockerComputeOutput):
    status: Literal["preview"]
    operation: Literal[_DOCKER_LOAD_PREVIEW_OPERATION]
    filename: Annotated[StrictStr, Field(min_length=1, max_length=255)]
    size_bytes: Annotated[StrictInt, Field(ge=1, le=_MAX_DOCKER_ARCHIVE_SIZE)]
    archive_sha256: DockerPlanSha256
    archive_image_count: Annotated[StrictInt, Field(ge=1, le=_MAX_DOCKER_ARCHIVE_IMAGES)]
    archive_tags: list[DockerArchiveTag] = Field(max_length=_MAX_DOCKER_ARCHIVE_TAGS)
    tag_conflicts: list[DockerImageTagConflictOutput] = Field(max_length=_MAX_DOCKER_OUTPUT_ARRAY_ITEMS)
    allow_replace: StrictBool
    existing_image_count: Annotated[StrictInt, Field(ge=0, le=_MAX_DOCKER_IMAGE_COUNT)]
    max_allowed_bytes: StrictInt = Field(ge=1)
    timeout_seconds: StrictFloat = Field(gt=0)
    plan_sha256: DockerPlanSha256
    confirmation_required: Literal[True]
    archive_effect_note: Literal[_DOCKER_LOAD_EFFECT_NOTE]
    next_action: Literal[_DOCKER_LOAD_PREVIEW_NEXT_ACTION]

    @field_validator("filename")
    @classmethod
    def validate_filename(cls, value: str) -> str:
        if value in {".", ".."} or Path(value).name != value:
            raise ValueError("Docker archive output must contain only a basename")
        return value

    @model_validator(mode="after")
    def validate_load_preview(self) -> "DockerLoadPreviewOutput":
        _validate_docker_archive_tags(self.archive_tags)
        _validate_docker_load_tag_conflicts(self.archive_tags, self.tag_conflicts)
        if self.size_bytes > self.max_allowed_bytes:
            raise ValueError("Docker archive size exceeds its reported maximum")
        if self.tag_conflicts and self.existing_image_count == 0:
            raise ValueError("Docker tag conflicts require a non-empty pre-load inventory")
        if self.allow_replace and not self.tag_conflicts:
            raise ValueError("Docker allow_replace preview requires a tag collision")
        return self


class DockerLoadConflictOutput(_DockerComputeOutput):
    status: Literal["conflict"]
    filename: Annotated[StrictStr, Field(min_length=1, max_length=255)]
    tag_conflicts: list[DockerImageTagConflictOutput] = Field(
        min_length=1, max_length=_MAX_DOCKER_OUTPUT_ARRAY_ITEMS
    )
    message: Literal[_DOCKER_LOAD_CONFLICT_MESSAGE]

    @field_validator("filename")
    @classmethod
    def validate_filename(cls, value: str) -> str:
        if value in {".", ".."} or Path(value).name != value:
            raise ValueError("Docker archive output must contain only a basename")
        return value

    @model_validator(mode="after")
    def validate_conflict_output(self) -> "DockerLoadConflictOutput":
        _validate_docker_load_tag_conflicts(
            [item.archive_tag for item in self.tag_conflicts], self.tag_conflicts
        )
        return self


class DockerLoadSourceChangedOutput(_DockerComputeOutput):
    status: Literal["loaded_source_changed_during_stream"]
    filename: Annotated[StrictStr, Field(min_length=1, max_length=255)]
    archive_sha256_preview: DockerPlanSha256
    archive_sha256_streamed: DockerPlanSha256
    load_completed: Literal[True]
    message: Literal[_DOCKER_LOAD_SOURCE_CHANGED_MESSAGE]
    next_action: Literal[_DOCKER_LOAD_SOURCE_CHANGED_NEXT]

    @field_validator("filename")
    @classmethod
    def validate_filename(cls, value: str) -> str:
        if value in {".", ".."} or Path(value).name != value:
            raise ValueError("Docker archive output must contain only a basename")
        return value

    @model_validator(mode="after")
    def validate_streamed_hash(self) -> "DockerLoadSourceChangedOutput":
        if self.archive_sha256_preview == self.archive_sha256_streamed:
            raise ValueError("Docker streamed archive hash must differ from its preview hash")
        return self


class DockerLoadLoadedOutput(_DockerComputeOutput):
    status: Literal["loaded"]
    filename: Annotated[StrictStr, Field(min_length=1, max_length=255)]
    size_bytes: Annotated[StrictInt, Field(ge=1, le=_MAX_DOCKER_ARCHIVE_SIZE)]
    archive_sha256: DockerPlanSha256
    archive_tags: list[DockerArchiveTag] = Field(max_length=_MAX_DOCKER_ARCHIVE_TAGS)
    tag_conflicts: list[DockerImageTagConflictOutput] = Field(max_length=_MAX_DOCKER_OUTPUT_ARRAY_ITEMS)
    archive_image_count: Annotated[StrictInt, Field(ge=1, le=_MAX_DOCKER_ARCHIVE_IMAGES)]
    load_completed: Literal[True]
    inventory_verified: StrictBool
    verified_archive_tags: list[DockerArchiveTag] = Field(max_length=_MAX_DOCKER_ARCHIVE_TAGS)
    missing_archive_tags: list[DockerArchiveTag] = Field(max_length=_MAX_DOCKER_ARCHIVE_TAGS)
    verification_note: Literal[
        _DOCKER_LOAD_VERIFIED_NOTE,
        _DOCKER_LOAD_PARTIAL_NOTE,
        _DOCKER_LOAD_NO_TAGS_NOTE,
    ]
    new_references: list[ComputeDockerImageInfo] = Field(max_length=_MAX_DOCKER_OUTPUT_ARRAY_ITEMS)
    changed_image_ids: list[ComputeDockerImageInfo] = Field(max_length=_MAX_DOCKER_OUTPUT_ARRAY_ITEMS)
    inventory_count: Annotated[StrictInt, Field(ge=0, le=_MAX_DOCKER_IMAGE_COUNT)]

    @field_validator("filename")
    @classmethod
    def validate_filename(cls, value: str) -> str:
        if value in {".", ".."} or Path(value).name != value:
            raise ValueError("Docker archive output must contain only a basename")
        return value

    @model_validator(mode="after")
    def validate_loaded_inventory(self) -> "DockerLoadLoadedOutput":
        _validate_docker_archive_tags(self.archive_tags)
        _validate_docker_archive_tags(self.verified_archive_tags)
        _validate_docker_archive_tags(self.missing_archive_tags)
        _validate_docker_load_tag_conflicts(self.archive_tags, self.tag_conflicts)
        verified = set(self.verified_archive_tags)
        missing = set(self.missing_archive_tags)
        if verified & missing or verified | missing != set(self.archive_tags):
            raise ValueError("Docker load read-back tags must partition the archive manifest tags")
        if self.verified_archive_tags != [tag for tag in self.archive_tags if tag in verified]:
            raise ValueError("verified Docker archive tags must preserve manifest order")
        if self.missing_archive_tags != [tag for tag in self.archive_tags if tag in missing]:
            raise ValueError("missing Docker archive tags must preserve manifest order")
        expected_verified = bool(self.archive_tags) and not missing
        if self.inventory_verified is not expected_verified:
            raise ValueError("Docker load inventory verification flag does not match manifest tags")
        expected_note = (
            _DOCKER_LOAD_VERIFIED_NOTE
            if expected_verified
            else _DOCKER_LOAD_PARTIAL_NOTE
            if self.archive_tags
            else _DOCKER_LOAD_NO_TAGS_NOTE
        )
        if self.verification_note != expected_note:
            raise ValueError("Docker load verification note does not match observed tags")
        return self


class DockerLoadAcceptedUnverifiedOutput(_DockerComputeOutput):
    status: Literal["load_accepted_unverified"]
    filename: Annotated[StrictStr, Field(min_length=1, max_length=255)]
    size_bytes: Annotated[StrictInt, Field(ge=1, le=_MAX_DOCKER_ARCHIVE_SIZE)]
    archive_sha256: DockerPlanSha256
    load_completed: Literal[True]
    inventory_verified: Literal[False]
    verification_error: Annotated[StrictStr, Field(min_length=1, max_length=2_048)]
    next_action: Literal[_DOCKER_LOAD_UNVERIFIED_NEXT]

    @field_validator("filename")
    @classmethod
    def validate_filename(cls, value: str) -> str:
        if value in {".", ".."} or Path(value).name != value:
            raise ValueError("Docker archive output must contain only a basename")
        return value


class DockerDeleteTemplateReferenceOutput(_DockerImageOutputModel):
    template_id: StrictStr | None
    name: StrictStr | None
    image: Annotated[StrictStr, Field(min_length=1, max_length=_MAX_DOCKER_TEXT_BYTES)]

    @field_validator("template_id", "name", "image")
    @classmethod
    def validate_template_text(cls, value: str | None) -> str | None:
        if value is not None and any(ord(char) < 32 for char in value):
            raise ValueError("Docker template reference contains a control character")
        return value


class _DockerDeleteTargetOutput(_DockerImageTargetOutput):
    @field_validator("image")
    @classmethod
    def validate_delete_image_reference(cls, value: str) -> str:
        if ".." in value or re.fullmatch(_DOCKER_IMAGE_NAME_PATTERN, value) is None:
            raise ValueError("Docker delete image reference is not safe")
        return value


class DockerDeleteNotFoundOutput(_DockerDeleteTargetOutput):
    status: Literal["not_found"]
    message: Literal[_DOCKER_DELETE_NOT_FOUND_MESSAGE]


class DockerDeleteTemplateBlockedOutput(_DockerDeleteTargetOutput):
    status: Literal["blocked_by_template_references"]
    image_info: list[ComputeDockerImageInfo] = Field(min_length=1, max_length=_MAX_DOCKER_OUTPUT_ARRAY_ITEMS)
    referenced_by_templates: list[DockerDeleteTemplateReferenceOutput] = Field(
        min_length=1, max_length=_MAX_DOCKER_OUTPUT_ARRAY_ITEMS
    )
    force_required: Literal[True]
    force_warning: Literal[_DOCKER_DELETE_BLOCK_WARNING]
    container_guard_note: Literal[_DOCKER_DELETE_BLOCK_CONTAINER_NOTE]
    delete_started: Literal[False]

    @model_validator(mode="after")
    def validate_template_block(self) -> "DockerDeleteTemplateBlockedOutput":
        _validate_docker_delete_images(self.image, self.image_info)
        _validate_docker_delete_templates(self.image, self.referenced_by_templates)
        return self


class DockerDeletePreviewOutput(_DockerDeleteTargetOutput):
    status: Literal["preview"]
    operation: Literal[_DOCKER_DELETE_PREVIEW_OPERATION]
    image_info: list[ComputeDockerImageInfo] = Field(min_length=1, max_length=_MAX_DOCKER_OUTPUT_ARRAY_ITEMS)
    referenced_by_templates: list[DockerDeleteTemplateReferenceOutput] = Field(
        max_length=_MAX_DOCKER_OUTPUT_ARRAY_ITEMS
    )
    force: StrictBool
    plan_sha256: DockerPlanSha256
    confirmation_required: Literal[True]
    container_guard_note: Literal[_DOCKER_DELETE_PREVIEW_CONTAINER_NOTE]
    force_warning: Literal[_DOCKER_DELETE_PREVIEW_FORCE_WARNING] | None
    next_action: Literal[_DOCKER_DELETE_PREVIEW_NEXT_ACTION]

    @model_validator(mode="after")
    def validate_delete_preview(self) -> "DockerDeletePreviewOutput":
        _validate_docker_delete_images(self.image, self.image_info)
        _validate_docker_delete_templates(self.image, self.referenced_by_templates)
        if self.force is not bool(self.referenced_by_templates):
            raise ValueError("Docker delete preview force must match the template-reference guard")
        expected_warning = _DOCKER_DELETE_PREVIEW_FORCE_WARNING if self.force else None
        if self.force_warning != expected_warning:
            raise ValueError("Docker delete preview warning does not match force")
        expected_plan = _docker_delete_plan_sha256(
            self.compute_id,
            self.image,
            self.image_info,
            [
                item.model_dump(mode="json", exclude_none=False)
                for item in self.referenced_by_templates
            ],
            self.force,
        )
        if self.plan_sha256 != expected_plan:
            raise ValueError("Docker delete preview digest does not match the output plan")
        return self


class DockerDeleteReconciledOutput(_DockerDeleteTargetOutput):
    status: Literal["deleted_reconciled"]
    delete_error: Annotated[StrictStr, Field(min_length=1, max_length=2_048)]
    inventory_verified_absent: Literal[True]
    message: Literal[_DOCKER_DELETE_RECONCILED_MESSAGE]


class DockerDeleteFailedOutput(_DockerDeleteTargetOutput):
    status: Literal["delete_failed_or_conflicted"]
    delete_error: Annotated[StrictStr, Field(min_length=1, max_length=2_048)]
    inventory_verified_present: Literal[True]
    referenced_by_templates: list[DockerDeleteTemplateReferenceOutput] = Field(
        max_length=_MAX_DOCKER_OUTPUT_ARRAY_ITEMS
    )
    container_guard_note: Literal[_DOCKER_DELETE_FAILURE_CONTAINER_NOTE]
    next_action: Literal[_DOCKER_DELETE_FAILURE_NEXT_ACTION]

    @model_validator(mode="after")
    def validate_delete_failure(self) -> "DockerDeleteFailedOutput":
        _validate_docker_delete_templates(self.image, self.referenced_by_templates)
        return self


class DockerDeleteOutcomeUnknownOutput(_DockerDeleteTargetOutput):
    status: Literal["delete_outcome_unknown"]
    delete_error: Annotated[StrictStr, Field(min_length=1, max_length=2_048)]
    reconcile_error: Annotated[StrictStr, Field(min_length=1, max_length=2_048)]
    next_action: Literal[_DOCKER_DELETE_UNKNOWN_NEXT_ACTION]


class DockerDeleteDeletedOutput(_DockerDeleteTargetOutput):
    status: Literal["deleted"]
    inventory_verified_absent: Literal[True]
    remaining_images: list[ComputeDockerImageInfo] = Field(max_length=_MAX_DOCKER_OUTPUT_ARRAY_ITEMS)
    referenced_templates: list[DockerDeleteTemplateReferenceOutput] = Field(
        max_length=_MAX_DOCKER_OUTPUT_ARRAY_ITEMS
    )
    force: StrictBool
    message: Literal[_DOCKER_DELETE_ABSENT_MESSAGE]

    @model_validator(mode="after")
    def validate_deleted_output(self) -> "DockerDeleteDeletedOutput":
        _validate_docker_delete_images(self.image, self.remaining_images, require_present=False)
        _validate_docker_delete_templates(self.image, self.referenced_templates)
        if self.remaining_images or self.force is not bool(self.referenced_templates):
            raise ValueError("Docker deleted output conflicts with its inventory or template references")
        return self


class DockerDeleteAcceptedPresentOutput(_DockerDeleteTargetOutput):
    status: Literal["delete_accepted_unverified"]
    inventory_verified_absent: Literal[False]
    remaining_images: list[ComputeDockerImageInfo] = Field(
        min_length=1, max_length=_MAX_DOCKER_OUTPUT_ARRAY_ITEMS
    )
    referenced_templates: list[DockerDeleteTemplateReferenceOutput] = Field(
        max_length=_MAX_DOCKER_OUTPUT_ARRAY_ITEMS
    )
    force: StrictBool
    message: Literal[_DOCKER_DELETE_REMAINS_MESSAGE]

    @model_validator(mode="after")
    def validate_remaining_images(self) -> "DockerDeleteAcceptedPresentOutput":
        _validate_docker_delete_images(self.image, self.remaining_images)
        _validate_docker_delete_templates(self.image, self.referenced_templates)
        if self.force is not bool(self.referenced_templates):
            raise ValueError("Docker delete force does not match the observed template references")
        return self


class DockerDeleteAcceptedReadErrorOutput(_DockerDeleteTargetOutput):
    status: Literal["delete_accepted_unverified"]
    inventory_verified_absent: Literal[False]
    verification_error: Annotated[StrictStr, Field(min_length=1, max_length=2_048)]
    referenced_templates: list[DockerDeleteTemplateReferenceOutput] = Field(
        max_length=_MAX_DOCKER_OUTPUT_ARRAY_ITEMS
    )
    force: StrictBool
    next_action: Literal[_DOCKER_DELETE_ACCEPTED_NEXT_ACTION]

    @model_validator(mode="after")
    def validate_unverified_delete(self) -> "DockerDeleteAcceptedReadErrorOutput":
        _validate_docker_delete_templates(self.image, self.referenced_templates)
        if self.force is not bool(self.referenced_templates):
            raise ValueError("Docker delete force does not match the observed template references")
        return self


def _validate_docker_delete_images(
    image: str, images: list[ComputeDockerImageInfo], *, require_present: bool = True
) -> None:
    if (require_present and not images) or any(item.image != image for item in images):
        raise ValueError("Docker delete image records do not match the exact target reference")


def _validate_docker_delete_templates(
    image: str, templates: list[DockerDeleteTemplateReferenceOutput]
) -> None:
    expected_order = sorted(
        templates,
        key=lambda item: (str(item.name or ""), str(item.template_id or "")),
    )
    if templates != expected_order or any(
        _canonical_docker_delete_reference(item.image) != _canonical_docker_delete_reference(image)
        for item in templates
    ):
        raise ValueError("Docker template references do not match the target or source order")


def _validate_docker_load_tag_conflicts(
    archive_tags: list[str], conflicts: list[DockerImageTagConflictOutput]
) -> None:
    tag_order = {tag: index for index, tag in enumerate(archive_tags)}
    last_index = -1
    for conflict in conflicts:
        index = tag_order.get(conflict.archive_tag)
        if index is None or index < last_index:
            raise ValueError("Docker tag conflicts must refer to manifest tags in their source order")
        last_index = index


DockerPullOutput = Union[
    ApplianceReadErrorOutput,
    DockerPullConflictOutput,
    DockerPullPreviewOutput,
    DockerPullSubmissionOutput,
    DockerPullUncertainOutput,
]
DockerPullStatusOutput = Union[
    ApplianceReadErrorOutput,
    DockerPullStatusNotFoundOutput,
    DockerPullObservationOutput,
]
DockerImageLoadOutput = Union[
    ApplianceReadErrorOutput,
    DockerLoadPreviewOutput,
    DockerLoadConflictOutput,
    DockerLoadSourceChangedOutput,
    DockerLoadLoadedOutput,
    DockerLoadAcceptedUnverifiedOutput,
]
DockerImageDeleteOutput = Union[
    ApplianceReadErrorOutput,
    DockerDeleteNotFoundOutput,
    DockerDeleteTemplateBlockedOutput,
    DockerDeletePreviewOutput,
    DockerDeleteReconciledOutput,
    DockerDeleteFailedOutput,
    DockerDeleteOutcomeUnknownOutput,
    DockerDeleteDeletedOutput,
    DockerDeleteAcceptedPresentOutput,
    DockerDeleteAcceptedReadErrorOutput,
]


class DockerImageInvalidResponseOutput(_DockerImageOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["docker_image_output_invalid"]


_DOCKER_PULL_ADAPTERS = {
    "error": TypeAdapter(ApplianceReadErrorOutput),
    "conflict": TypeAdapter(DockerPullConflictOutput),
    "preview": TypeAdapter(DockerPullPreviewOutput),
    "submitted": TypeAdapter(DockerPullSubmissionOutput),
    "submitted_tracking_unavailable": TypeAdapter(DockerPullSubmissionOutput),
    "submission_uncertain": TypeAdapter(DockerPullUncertainOutput),
}
_DOCKER_PULL_STATUS_ADAPTERS = {
    "error": TypeAdapter(ApplianceReadErrorOutput),
    "operation_not_found": TypeAdapter(DockerPullStatusNotFoundOutput),
    **{
        status: TypeAdapter(DockerPullObservationOutput)
        for status in _DOCKER_PULL_OBSERVATION_STATUSES
    },
}
_DOCKER_LOAD_ADAPTERS = {
    "error": TypeAdapter(ApplianceReadErrorOutput),
    "preview": TypeAdapter(DockerLoadPreviewOutput),
    "conflict": TypeAdapter(DockerLoadConflictOutput),
    "loaded_source_changed_during_stream": TypeAdapter(DockerLoadSourceChangedOutput),
    "loaded": TypeAdapter(DockerLoadLoadedOutput),
    "load_accepted_unverified": TypeAdapter(DockerLoadAcceptedUnverifiedOutput),
}
_DOCKER_DELETE_ADAPTERS = {
    "error": TypeAdapter(ApplianceReadErrorOutput),
    "not_found": TypeAdapter(DockerDeleteNotFoundOutput),
    "blocked_by_template_references": TypeAdapter(DockerDeleteTemplateBlockedOutput),
    "preview": TypeAdapter(DockerDeletePreviewOutput),
    "deleted_reconciled": TypeAdapter(DockerDeleteReconciledOutput),
    "delete_failed_or_conflicted": TypeAdapter(DockerDeleteFailedOutput),
    "delete_outcome_unknown": TypeAdapter(DockerDeleteOutcomeUnknownOutput),
    "deleted": TypeAdapter(DockerDeleteDeletedOutput),
    "delete_accepted_unverified:present": TypeAdapter(DockerDeleteAcceptedPresentOutput),
    "delete_accepted_unverified:read_error": TypeAdapter(DockerDeleteAcceptedReadErrorOutput),
}
_INVALID_DOCKER_IMAGE_OUTPUT = DockerImageInvalidResponseOutput(
    status="invalid_response", failure_category="docker_image_output_invalid"
)


def _reject_duplicate_docker_image_keys(
    pairs: list[tuple[str, object]],
) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, item in pairs:
        if key in result:
            raise ValueError("Docker image output contains a duplicate JSON key")
        result[key] = item
    return result


def _reject_docker_image_json_constant(value: str) -> None:
    raise ValueError(f"invalid JSON constant: {value}")


def _validate_docker_image_json_tree(root: dict[str, object]) -> None:
    stack: list[tuple[object, int]] = [(root, 0)]
    values = 0
    while stack:
        value, depth = stack.pop()
        values += 1
        if depth > 16 or values > _MAX_DOCKER_OUTPUT_JSON_VALUES:
            raise ValueError("Docker image output exceeds its JSON tree bounds")
        if type(value) is dict:
            for key, child in value.items():
                if not isinstance(key, str) or len(key) > 256:
                    raise ValueError("Docker image output contains an oversized JSON key")
                key.encode("utf-8", errors="strict")
                stack.append((child, depth + 1))
        elif type(value) is list:
            if len(value) > _MAX_DOCKER_OUTPUT_ARRAY_ITEMS:
                raise ValueError("Docker image output contains too many array items")
            stack.extend((child, depth + 1) for child in value)
        elif isinstance(value, str):
            if len(value.encode("utf-8", errors="strict")) > _MAX_DOCKER_TEXT_BYTES:
                raise ValueError("Docker image output contains an oversized string")
        elif value is None or type(value) in {bool, int}:
            continue
        elif type(value) is float and math.isfinite(value):
            continue
        else:
            raise ValueError("Docker image output contains a non-JSON value")


def _validate_docker_image_record(record: object) -> None:
    if type(record) is not dict or set(record) != {"image", "id", "size", "created"}:
        raise ValueError("Docker image output contains an invalid record shape")
    image = record.get("image")
    if not isinstance(image, str) or not 1 <= len(image) <= 1024:
        raise ValueError("Docker image output contains an invalid image reference")
    image_id = record.get("id")
    if image_id is not None and (not isinstance(image_id, str) or len(image_id) > 256):
        raise ValueError("Docker image output contains an invalid image ID")
    size = record.get("size")
    if size is not None and (type(size) is not int or size < 0):
        raise ValueError("Docker image output contains an invalid image size")
    created = record.get("created")
    if created is not None and not (
        type(created) is int or (isinstance(created, str) and len(created) <= 128)
    ):
        raise ValueError("Docker image output contains an invalid creation timestamp")


def _validate_docker_image_records(
    records: object, *, maximum: int = _MAX_DOCKER_IMAGES
) -> None:
    if not isinstance(records, list):
        raise ValueError("Docker pull inventory must be an array")
    if len(records) > maximum:
        raise ValueError("Docker image output contains too many image records")
    for record in records:
        _validate_docker_image_record(record)


def _validate_docker_image_tag_conflicts(value: object) -> None:
    if not isinstance(value, list) or len(value) > _MAX_DOCKER_OUTPUT_ARRAY_ITEMS:
        raise ValueError("Docker tag conflicts must be a bounded array")
    for item in value:
        if type(item) is not dict or set(item) != {"archive_tag", "installed_image"}:
            raise ValueError("Docker tag conflict contains an invalid record shape")
        tag = item.get("archive_tag")
        if (
            not isinstance(tag, str)
            or len(tag) > _MAX_DOCKER_TEXT_BYTES
            or tag != tag.strip()
            or ".." in tag
            or re.fullmatch(_DOCKER_IMAGE_NAME_PATTERN, tag) is None
        ):
            raise ValueError("Docker tag conflict contains an invalid archive tag")
        _validate_docker_image_record(item.get("installed_image"))


def _validate_docker_delete_template_records(value: object) -> None:
    if not isinstance(value, list) or len(value) > _MAX_DOCKER_OUTPUT_ARRAY_ITEMS:
        raise ValueError("Docker template references must be a bounded array")
    for item in value:
        if type(item) is not dict or set(item) != {"template_id", "name", "image"}:
            raise ValueError("Docker template reference contains an invalid record shape")


def structure_docker_image_pull_output(
    value: str,
    *,
    compute_id: str | None = None,
    image: str | None = None,
    confirm: bool | None = None,
    update_existing: bool | None = None,
    expected_plan_sha256: str | None = None,
) -> DockerPullOutput | DockerImageInvalidResponseOutput:
    """Validate Docker pull response metadata and exact preview digest."""
    try:
        if not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_OUTPUT_BYTES:
            raise ValueError("Docker image output exceeds its byte limit")
        payload = json.loads(
            value,
            object_pairs_hook=_reject_duplicate_docker_image_keys,
            parse_constant=_reject_docker_image_json_constant,
        )
        if not isinstance(payload, dict):
            raise ValueError("Docker image output must be a JSON object")
        _validate_docker_image_json_tree(payload)
        status = payload.get("status")
        if status in {"conflict", "preview"}:
            _validate_docker_image_records(payload.get("existing_images"))
        adapter_name = "error" if "error" in payload else status
        if not isinstance(adapter_name, str) or adapter_name not in _DOCKER_PULL_ADAPTERS:
            raise ValueError("Docker pull output status is not supported")
        result = _DOCKER_PULL_ADAPTERS[adapter_name].validate_python(payload, strict=True)
        if isinstance(result, ApplianceReadErrorOutput):
            return result
        if compute_id is not None and result.compute_id != compute_id.strip():
            raise ValueError("Docker pull output compute does not match the request")
        if image is not None and result.image != image.strip():
            raise ValueError("Docker pull output image does not match the request")
        if isinstance(result, DockerPullConflictOutput):
            if update_existing is True:
                raise ValueError("pull conflict does not match update_existing=true")
        elif isinstance(result, DockerPullPreviewOutput):
            if confirm is True or (
                update_existing is not None and result.update_existing is not update_existing
            ):
                raise ValueError("Docker pull preview does not match the request")
        else:
            if confirm is False:
                raise ValueError("Docker pull dispatch output requires confirm=true")
            if expected_plan_sha256 is not None and (
                re.fullmatch(_SHA256_PATTERN, expected_plan_sha256) is None
            ):
                raise ValueError("Docker pull dispatch used an invalid confirmation digest")
            if confirm is True and expected_plan_sha256 is None:
                raise ValueError("Docker pull dispatch is missing its confirmation digest")
        return result
    except (TypeError, ValueError, ValidationError, RecursionError):
        return _INVALID_DOCKER_IMAGE_OUTPUT


def structure_docker_image_pull_status_output(
    value: str,
    *,
    compute_id: str | None = None,
    image: str | None = None,
    operation_id: str | None = None,
    wait_seconds: int | float | None = None,
) -> DockerPullStatusOutput | DockerImageInvalidResponseOutput:
    """Validate Docker pull status observations without claiming completion or causality."""
    try:
        if not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_OUTPUT_BYTES:
            raise ValueError("Docker image output exceeds its byte limit")
        payload = json.loads(
            value,
            object_pairs_hook=_reject_duplicate_docker_image_keys,
            parse_constant=_reject_docker_image_json_constant,
        )
        if not isinstance(payload, dict):
            raise ValueError("Docker image output must be a JSON object")
        _validate_docker_image_json_tree(payload)
        status = payload.get("status")
        adapter_name = "error" if "error" in payload else status
        if not isinstance(adapter_name, str) or adapter_name not in _DOCKER_PULL_STATUS_ADAPTERS:
            raise ValueError("Docker pull status output is not supported")
        result = _DOCKER_PULL_STATUS_ADAPTERS[adapter_name].validate_python(payload, strict=True)
        if isinstance(result, ApplianceReadErrorOutput):
            return result
        if compute_id is not None and result.compute_id != compute_id.strip():
            raise ValueError("Docker pull status compute does not match the request")
        if image is not None and result.image != image.strip():
            raise ValueError("Docker pull status image does not match the request")
        if operation_id is not None and result.operation_id != operation_id:
            raise ValueError("Docker pull status operation ID does not match the request")
        if isinstance(result, DockerPullObservationOutput):
            if type(payload.get("wait_seconds")) is not float:
                raise ValueError("Docker pull status wait duration must be emitted as a JSON float")
            if wait_seconds is not None and (
                isinstance(wait_seconds, bool)
                or not isinstance(wait_seconds, int | float)
                or not 0 <= wait_seconds <= 30
                or not math.isfinite(float(wait_seconds))
                or result.wait_seconds != float(wait_seconds)
            ):
                raise ValueError("Docker pull status wait duration does not match the request")
        return result
    except (TypeError, ValueError, OverflowError, ValidationError, RecursionError):
        return _INVALID_DOCKER_IMAGE_OUTPUT


def structure_docker_image_load_output(
    value: str,
    *,
    compute_id: str | None = None,
    confirm: bool | None = None,
    allow_replace: bool | None = None,
    expected_plan_sha256: str | None = None,
) -> DockerImageLoadOutput | DockerImageInvalidResponseOutput:
    """Validate Docker archive load metadata without returning its path or contents."""
    try:
        if not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_OUTPUT_BYTES:
            raise ValueError("Docker image output exceeds its byte limit")
        payload = json.loads(
            value,
            object_pairs_hook=_reject_duplicate_docker_image_keys,
            parse_constant=_reject_docker_image_json_constant,
        )
        if not isinstance(payload, dict):
            raise ValueError("Docker image output must be a JSON object")
        _validate_docker_image_json_tree(payload)
        status = payload.get("status")
        if status in {"preview", "conflict"}:
            _validate_docker_image_tag_conflicts(payload.get("tag_conflicts"))
        if status == "loaded":
            _validate_docker_image_tag_conflicts(payload.get("tag_conflicts"))
            _validate_docker_image_records(
                payload.get("new_references"), maximum=_MAX_DOCKER_OUTPUT_ARRAY_ITEMS
            )
            _validate_docker_image_records(
                payload.get("changed_image_ids"), maximum=_MAX_DOCKER_OUTPUT_ARRAY_ITEMS
            )
        adapter_name = "error" if "error" in payload else status
        if not isinstance(adapter_name, str) or adapter_name not in _DOCKER_LOAD_ADAPTERS:
            raise ValueError("Docker image load output status is not supported")
        result = _DOCKER_LOAD_ADAPTERS[adapter_name].validate_python(payload, strict=True)
        if isinstance(result, ApplianceReadErrorOutput):
            return result
        if compute_id is not None and result.compute_id != compute_id.strip():
            raise ValueError("Docker image load compute does not match the request")
        if isinstance(result, DockerLoadPreviewOutput):
            if confirm is True or (
                allow_replace is not None and result.allow_replace is not allow_replace
            ):
                raise ValueError("Docker image load preview does not match the request")
        elif isinstance(result, DockerLoadConflictOutput):
            if confirm is False or allow_replace is True:
                raise ValueError("Docker image load conflict does not match the request")
        else:
            if confirm is False:
                raise ValueError("Docker image load outcome requires confirm=true")
            if expected_plan_sha256 is not None and (
                re.fullmatch(_SHA256_PATTERN, expected_plan_sha256) is None
            ):
                raise ValueError("Docker image load used an invalid confirmation digest")
            if confirm is True and expected_plan_sha256 is None:
                raise ValueError("Docker image load outcome is missing its confirmation digest")
        return result
    except (TypeError, ValueError, OverflowError, ValidationError, RecursionError):
        return _INVALID_DOCKER_IMAGE_OUTPUT


def structure_docker_image_delete_output(
    value: str,
    *,
    compute_id: str | None = None,
    image: str | None = None,
    confirm: bool | None = None,
    force: bool | None = None,
    expected_plan_sha256: str | None = None,
) -> DockerImageDeleteOutput | DockerImageInvalidResponseOutput:
    """Validate Docker image deletion metadata, force semantics, and reconciliation outcomes."""
    try:
        if not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_OUTPUT_BYTES:
            raise ValueError("Docker image output exceeds its byte limit")
        payload = json.loads(
            value,
            object_pairs_hook=_reject_duplicate_docker_image_keys,
            parse_constant=_reject_docker_image_json_constant,
        )
        if not isinstance(payload, dict):
            raise ValueError("Docker image output must be a JSON object")
        _validate_docker_image_json_tree(payload)
        status = payload.get("status")
        if status in {"blocked_by_template_references", "preview"}:
            _validate_docker_image_records(
                payload.get("image_info"), maximum=_MAX_DOCKER_OUTPUT_ARRAY_ITEMS
            )
        if status == "deleted" or (
            status == "delete_accepted_unverified" and "remaining_images" in payload
        ):
            _validate_docker_image_records(
                payload.get("remaining_images"), maximum=_MAX_DOCKER_OUTPUT_ARRAY_ITEMS
            )
        if status in {
            "blocked_by_template_references",
            "preview",
            "delete_failed_or_conflicted",
            "deleted",
            "delete_accepted_unverified",
        }:
            reference_key = (
                "referenced_by_templates"
                if status in {"blocked_by_template_references", "preview", "delete_failed_or_conflicted"}
                else "referenced_templates"
            )
            _validate_docker_delete_template_records(payload.get(reference_key))

        adapter_name = "error" if "error" in payload else status
        if status == "delete_accepted_unverified" and "error" not in payload:
            if "remaining_images" in payload:
                adapter_name = "delete_accepted_unverified:present"
            elif "verification_error" in payload:
                adapter_name = "delete_accepted_unverified:read_error"
        if not isinstance(adapter_name, str) or adapter_name not in _DOCKER_DELETE_ADAPTERS:
            raise ValueError("Docker image delete output status is not supported")
        result = _DOCKER_DELETE_ADAPTERS[adapter_name].validate_python(payload, strict=True)
        if isinstance(result, ApplianceReadErrorOutput):
            return result
        if compute_id is not None and result.compute_id != compute_id.strip():
            raise ValueError("Docker image delete compute does not match the request")
        if image is not None and result.image != image.strip():
            raise ValueError("Docker image delete target does not match the request")
        if type(confirm) is not bool and confirm is not None:
            raise ValueError("Docker image delete confirm input must be boolean")
        if type(force) is not bool and force is not None:
            raise ValueError("Docker image delete force input must be boolean")

        if isinstance(result, DockerDeletePreviewOutput):
            if confirm is True or (force is not None and result.force is not force):
                raise ValueError("Docker delete preview does not match the request")
        elif isinstance(result, DockerDeleteTemplateBlockedOutput):
            if force is True:
                raise ValueError("Docker template block does not match force=true")
        else:
            if isinstance(result, DockerDeleteFailedOutput) and force is not None and (
                force is not bool(result.referenced_by_templates)
            ):
                raise ValueError("Docker delete failure force does not match the request")
        if isinstance(
            result,
            (
                DockerDeleteReconciledOutput,
                DockerDeleteFailedOutput,
                DockerDeleteOutcomeUnknownOutput,
                DockerDeleteDeletedOutput,
                DockerDeleteAcceptedPresentOutput,
                DockerDeleteAcceptedReadErrorOutput,
            ),
        ):
            if confirm is False:
                raise ValueError("Docker delete mutation output requires confirm=true")
            if expected_plan_sha256 is not None and (
                re.fullmatch(_SHA256_PATTERN, expected_plan_sha256) is None
            ):
                raise ValueError("Docker delete used an invalid confirmation digest")
            if confirm is True and expected_plan_sha256 is None:
                raise ValueError("Docker delete outcome is missing its confirmation digest")
            if hasattr(result, "force") and force is not None and result.force is not force:
                raise ValueError("Docker delete force does not match the request")
        return result
    except (TypeError, ValueError, OverflowError, ValidationError, RecursionError):
        return _INVALID_DOCKER_IMAGE_OUTPUT
