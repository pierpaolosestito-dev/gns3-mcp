"""Strict structured outputs for QEMU catalog and node-local disk tools."""

from __future__ import annotations

import hashlib
import json
import math
import ntpath
import posixpath
import re
from typing import Annotated, Literal, Union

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
    model_serializer,
    model_validator,
)


_MAX_OUTPUT_BYTES = 4 * 1024 * 1024
_MAX_OUTPUT_ARRAY_ITEMS = 200_000
_MAX_OUTPUT_JSON_VALUES = 500_000
_MAX_OUTPUT_TEXT_BYTES = 16 * 1024
_MAX_IMAGE_NAME_LENGTH = 127
_MAX_NODE_DISK_FILE_COUNT = 20_000
_MAX_SIZE_MB = 1_048_576
_IMAGE_NAME_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,126}$"
_SHA256_PATTERN = r"^[a-fA-F0-9]{64}$"
_EXCEPTION_TYPE_PATTERN = r"^[A-Za-z][A-Za-z0-9_]{0,127}$"
_IMAGE_OPERATION = "create_blank_qemu_catalog_image"
_IMAGE_SCOPE = "controller_qemu_image_catalog"
_IMAGE_CONFLICT_MESSAGE = (
    "An image with this filename already exists in the QEMU image inventory. No request was sent."
)
_IMAGE_STALE_MESSAGE = (
    "The QEMU image inventory changed after preview. Review the refreshed plan before confirming."
)
_IMAGE_RAW_WARNING = "The controller may reject raw images when allow_raw_images is disabled."
_IMAGE_FULL_PREALLOCATION_WARNING = (
    "Full preallocation can consume approximately the full virtual disk size; free space is not checked by this API."
)
_IMAGE_SCOPE_WARNING = (
    "This creates an image in the controller's default QEMU image directory; "
    "it does not prove availability on a specific compute."
)
_NODE_DISK_OPERATION = "create_blank_qemu_node_disk"
_NODE_DISK_SCOPE_WARNING = (
    "This disk is created inside the selected node's working directory and is not a controller-catalog image."
)
_NODE_DISK_STOPPED_WARNING = (
    "The tool requires the node to be stopped; GNS3 itself does not enforce this guard for disk creation."
)
_NODE_DISK_SPACE_WARNING = (
    "Disk free space is not checked by the GNS3 API; full preallocation may consume the requested virtual size."
)
_NODE_DISK_RAW_WARNING = "The controller may reject raw images when allow_raw_images is disabled."
_NODE_DISK_CONFLICT_MESSAGE = (
    "A file with this name already exists in the node working directory. No request was sent."
)
_NODE_DISK_STALE_MESSAGE = (
    "The node state or disk filename inventory changed after preview. Review the new plan before confirming."
)
_RESIZE_OPERATION = "extend_qemu_node_disk"
_RESIZE_SCOPE = "all_controller_projects_verified_superadmin"
_RESIZE_WARNING_ADDITIVE = "The extension is additive in MiB; this tool does not shrink the disk."
_RESIZE_WARNING_CAPACITY = (
    "GNS3 lists file size and timestamps, not virtual disk capacity. A successful PUT and file-list "
    "reconciliation cannot prove the resulting virtual size."
)
_RESIZE_WARNING_SUPERADMIN = (
    "Reference scanning requires a verified GNS3 superadmin because non-superadmin project listings "
    "may be filtered. Filesystem aliases cannot be ruled out."
)
_RESIZE_WARNING_TARGET_SLOTS = (
    "The target node configuration references this disk through the listed QEMU field(s); "
    "it must remain stopped during the operation."
)
_RESIZE_WARNING_NODE_CHANGED = (
    "The node was no longer stopped during post-operation reconciliation."
)
_RESIZE_WARNING_REFERENCE_CHANGED = (
    "A possible external QEMU reference was observed after the resize request."
)
_RESIZE_ACCEPTED_MESSAGE = (
    "The GNS3 PUT was accepted and the disk file is present in the node inventory. The public API "
    "does not expose its virtual capacity, so inspect the VM/disk before relying on the requested size."
)
_RESIZE_CAPACITY_ERROR = (
    "GNS3 accepted the resize request, but the node file/reference inventory could not verify the result. "
    "Inspect GNS3 before retrying."
)
_RESIZE_ERROR_MESSAGES = {
    "project_not_found": {"Open a GNS3 project before managing node-local QEMU disks"},
    "invalid_project": {"The current GNS3 project identifier is invalid"},
    "invalid_parameters": {
        "node_name must be a non-empty exact node name",
        "disk_name must be a safe filename-only ASCII basename",
        f"extend_mb must be an integer from 1 to {_MAX_SIZE_MB} MiB",
        "confirm must be boolean",
        "expected_plan_sha256 must be a 64-character SHA-256 hexadecimal value",
    },
    "preflight_failed": {
        "Unable to verify the QEMU node, disk file, or complete controller-wide reference scope. No request was sent.",
        "Unable to repeat the disk/reference preflight. No request was sent.",
    },
    "node_not_stopped": {
        "Node-local disk resize is allowed by this tool only when the QEMU node is stopped.",
        "The QEMU node is no longer stopped. No request was sent.",
    },
    "disk_referenced_elsewhere": {
        "The disk is referenced by another QEMU node or may be referenced through custom options. No request was sent.",
        "A QEMU disk reference appeared after preview. No request was sent.",
    },
    "linked_clone_overlay_present": {
        (
            "A linked-clone overlay exists in the selected node. The public file inventory cannot prove "
            "its backing relationship, so resize is blocked."
        ),
        "A linked-clone overlay appeared after preview. No request was sent.",
    },
    "linked_clone_state_unknown": {
        (
            "A possible linked-clone overlay exists but the node's linked_clone property is unavailable. "
            "No request was sent."
        )
    },
    "confirmation_required": {
        "Repeat with confirm=true and the plan_sha256 returned by the preview."
    },
    "stale_plan": {
        (
            "The node, file metadata, or reference inventory changed after preview. "
            "Review the refreshed plan before confirming."
        )
    },
    "resize_outcome_unknown": {
        "The resize request failed and the node file inventory could not be reread. Inspect GNS3 before retrying.",
        (
            "The resize request failed. The named file remains present, but the virtual capacity is not "
            "observable; inspect GNS3 before retrying."
        ),
    },
    "resize_accepted_unverified": {_RESIZE_CAPACITY_ERROR},
}
_RESIZE_ERROR_FIELDS = {
    "project_not_found": ({"status", "error"},),
    "invalid_project": ({"status", "error"},),
    "invalid_parameters": (
        {"status", "error"},
        {"status", "error", "code"},
    ),
    "preflight_failed": (
        {"status", "error", "project_id", "node_name", "disk_name", "error_type"},
    ),
    "node_not_stopped": ({"status", "error", "target", "observed_status"},),
    "disk_referenced_elsewhere": (
        {"status", "error", "target", "references", "scanned_scope"},
        {"status", "error", "target", "references"},
    ),
    "linked_clone_overlay_present": (
        {"status", "error", "target", "reference_fields", "overlay_filenames"},
        {"status", "error", "target", "overlay_filenames"},
    ),
    "linked_clone_state_unknown": (
        {"status", "error", "target", "possible_overlay_filenames"},
    ),
    "confirmation_required": ({"status", "error", "preview"},),
    "stale_plan": ({"status", "error", "target", "current_file", "plan_sha256"},),
    "resize_outcome_unknown": (
        {
            "status", "error", "project_id", "node_name", "disk_name", "request_error_type",
            "reconcile_error_type", "plan_sha256",
        },
        {
            "status", "error", "project_id", "node_name", "disk_name", "file_after_request",
            "possible_references_after_request", "request_error_type", "plan_sha256",
        },
    ),
    "resize_accepted_unverified": (
        {
            "status", "error", "project_id", "node_name", "disk_name", "after_status",
            "verification_error_type", "logical_capacity_verified", "plan_sha256",
        },
    ),
}
_DELETE_OPERATION = "delete_qemu_node_disk"
_DELETE_WARNING_SIDE_CAR = "GNS3 DELETE removes the disk file and its .md5sum sidecar when present."
_DELETE_WARNING_SUPERADMIN = (
    "Reference scanning requires a verified GNS3 superadmin; filesystem aliases cannot be ruled out."
)
_DELETE_WARNING_TOCTOU = (
    "GNS3 exposes no conditional delete token, so another client could add a reference between "
    "the final scan and DELETE."
)
_DELETE_WARNINGS = [
    _DELETE_WARNING_SIDE_CAR,
    _DELETE_WARNING_SUPERADMIN,
    _DELETE_WARNING_TOCTOU,
]
_DELETE_ERROR_MESSAGES = {
    "project_not_found": {"Open a GNS3 project before managing node-local QEMU disks"},
    "invalid_project": {"The current GNS3 project identifier is invalid"},
    "invalid_parameters": {
        "node_name must be a non-empty exact node name",
        "disk_name must be a safe filename-only ASCII basename",
        "confirm must be boolean",
        "expected_plan_sha256 must be a 64-character SHA-256 hexadecimal value",
    },
    "preflight_failed": {
        "Unable to verify the target file or complete controller-wide QEMU reference scope. No request was sent.",
        "Unable to repeat the disk/reference preflight. No request was sent.",
    },
    "node_not_stopped": {
        "Node-local disk deletion is allowed only when the QEMU node is stopped."
    },
    "disk_referenced": {
        "The disk is referenced by the target QEMU node or another QEMU node in the complete "
        "controller-wide scan. No DELETE was sent."
    },
    "linked_clone_overlay_present": {
        "A linked-clone overlay exists in the target node; its backing relation cannot be proven safe for deletion."
    },
    "linked_clone_state_unknown": {
        "A possible linked-clone overlay exists but linked_clone is unavailable. No DELETE was sent."
    },
    "confirmation_required": {
        "Repeat with confirm=true and the plan_sha256 returned by the preview."
    },
    "stale_plan": {
        "The node, disk/sidecar metadata, or reference inventory changed after preview. Review "
        "the refreshed plan before confirming."
    },
    "delete_outcome_unknown": {
        "The DELETE request failed and the node file inventory could not be reread. Inspect GNS3 before retrying.",
        "The DELETE request failed and the disk or sidecar remains present. Inspect GNS3 before retrying.",
    },
    "absent_after_request_error": {
        "The request failed but the disk and sidecar are absent; their origin is uncertain. Do not retry blindly."
    },
    "delete_accepted_unverified": {
        "GNS3 accepted the DELETE request, but the node file inventory could not verify the result.",
        "GNS3 accepted the DELETE request, but the disk or its sidecar remains visible in the node file inventory.",
    },
}
_DELETE_ERROR_FIELDS = {
    "project_not_found": ({"status", "error"},),
    "invalid_project": ({"status", "error"},),
    "invalid_parameters": (
        {"status", "error"},
        {"status", "error", "code"},
    ),
    "preflight_failed": (
        {"status", "error", "project_id", "node_name", "disk_name", "error_type"},
    ),
    "node_not_stopped": ({"status", "error", "target", "observed_status"},),
    "disk_referenced": (
        {"status", "error", "target", "target_references", "other_node_references"},
    ),
    "linked_clone_overlay_present": (
        {"status", "error", "target", "overlay_filenames"},
    ),
    "linked_clone_state_unknown": (
        {"status", "error", "target", "possible_overlay_filenames"},
    ),
    "confirmation_required": ({"status", "error", "preview"},),
    "stale_plan": (
        {"status", "error", "target", "file", "md5_sidecar", "plan_sha256"},
    ),
    "delete_outcome_unknown": (
        {
            "status", "error", "project_id", "node_name", "disk_name", "request_error_type",
            "reconcile_error_type", "plan_sha256",
        },
        {
            "status", "error", "project_id", "node_name", "disk_name", "remaining_files",
            "request_error_type", "plan_sha256",
        },
    ),
    "absent_after_request_error": (
        {
            "status", "error", "project_id", "node_name", "disk_name", "remaining_files",
            "request_error_type", "plan_sha256",
        },
    ),
    "delete_accepted_unverified": (
        {
            "status", "error", "project_id", "node_name", "disk_name",
            "verification_error_type", "plan_sha256",
        },
        {"status", "error", "target", "remaining_files", "plan_sha256"},
    ),
}
_UUID_CANONICAL_PATTERN = (
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
_IMAGE_CREATE_MESSAGES = {
    "invalid_parameters": {
        "One or more QEMU disk settings are invalid or outside the supported limits.",
        "confirm must be boolean",
        "expected_plan_sha256 must be a 64-character SHA-256 hexadecimal value",
    },
    "preflight_failed": {"Unable to read the controller QEMU image inventory"},
    "confirmation_required": {
        "Repeat with confirm=true and the plan_sha256 returned by the preview."
    },
    "creation_outcome_unknown": {
        "The create request failed and the image inventory could not be reread. "
        "Inspect GNS3 before retrying."
    },
    "image_present_after_request_error": {
        "The create request failed. The image was observed after the request; "
        "its origin is uncertain. Do not retry blindly."
    },
    "creation_not_observed": {
        "The create request failed and no image with this filename was observed. "
        "Inspect GNS3 before retrying."
    },
    "creation_accepted_unverified": {
        "GNS3 accepted the create request, but the image inventory could not verify the result. "
        "Inspect GNS3 before retrying.",
        "GNS3 accepted the create request, but the image is not visible in the reread inventory. "
        "Inspect GNS3 before retrying.",
    },
    "creation_ambiguous": {
        "GNS3 accepted the create request, but multiple matching QEMU catalog entries were observed. "
        "Inspect GNS3 before retrying."
    },
}
_IMAGE_ERROR_FIELDS = {
    "invalid_parameters": (
        {"status", "error", "code"},
    ),
    "preflight_failed": ({"status", "error", "error_type", "image_name"},),
    "confirmation_required": ({"status", "error", "preview"},),
    "creation_outcome_unknown": (
        {"status", "error", "image_name", "request_error_type", "reconcile_error_type", "plan_sha256"},
    ),
    "image_present_after_request_error": (
        {"status", "error", "image_name", "existing_images", "request_error_type", "plan_sha256"},
    ),
    "creation_not_observed": (
        {"status", "error", "image_name", "existing_images", "request_error_type", "plan_sha256"},
    ),
    "creation_accepted_unverified": (
        {"status", "error", "image_name", "plan_sha256"},
        {"status", "error", "image_name", "verification_error_type", "plan_sha256"},
    ),
    "creation_ambiguous": (
        {"status", "error", "image_name", "observed_images", "plan_sha256"},
    ),
}

QemuImageName = Annotated[
    StrictStr,
    Field(min_length=1, max_length=_MAX_IMAGE_NAME_LENGTH, pattern=_IMAGE_NAME_PATTERN),
]
QemuSha256 = Annotated[StrictStr, Field(pattern=_SHA256_PATTERN, min_length=64, max_length=64)]
QemuExceptionType = Annotated[StrictStr, Field(pattern=_EXCEPTION_TYPE_PATTERN, max_length=128)]
QemuText = Annotated[StrictStr, Field(min_length=1, max_length=_MAX_OUTPUT_TEXT_BYTES)]
QemuMetadataText = Annotated[StrictStr, Field(max_length=_MAX_OUTPUT_TEXT_BYTES)]
QemuCanonicalUuid = Annotated[StrictStr, Field(pattern=_UUID_CANONICAL_PATTERN, min_length=36, max_length=36)]
QemuDiskReferenceProperty = Literal[
    "hda_disk_image",
    "hda_disk_image_backing_file",
    "hdb_disk_image",
    "hdb_disk_image_backing_file",
    "hdc_disk_image",
    "hdc_disk_image_backing_file",
    "hdd_disk_image",
    "hdd_disk_image_backing_file",
    "cdrom_image",
    "cdrom2_image",
    "kernel_image",
    "initrd",
    "bios_image",
    "options",
]
QemuDiskTargetSlot = Literal[
    "hda_disk_image",
    "hda_disk_image_backing_file",
    "hdb_disk_image",
    "hdb_disk_image_backing_file",
    "hdc_disk_image",
    "hdc_disk_image_backing_file",
    "hdd_disk_image",
    "hdd_disk_image_backing_file",
    "options",
]
QemuDiskOverlayFilename = Literal[
    "hda_disk.qcow2",
    "hdb_disk.qcow2",
    "hdc_disk.qcow2",
    "hdd_disk.qcow2",
]
QemuDiskReferenceCertainty = Literal[
    "exact_path", "possible_path", "possible_command_line_reference"
]


class _QemuDiskOutputModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        serialized = handler(self)
        if not isinstance(serialized, dict):
            return serialized
        return {key: value for key, value in serialized.items() if key in self.model_fields_set}


class QemuCatalogImageOutput(_QemuDiskOutputModel):
    filename: QemuMetadataText
    reference: QemuMetadataText | None = None
    image_type: QemuMetadataText
    image_size: StrictInt
    checksum: QemuMetadataText
    checksum_algorithm: QemuMetadataText
    availability: QemuMetadataText
    last_seen_at: QemuText | None = None
    last_verified_at: QemuText | None = None
    created_at: QemuText | None = None
    updated_at: QemuText | None = None

    @model_validator(mode="after")
    def validate_catalog_image(self) -> "QemuCatalogImageOutput":
        optional = {"reference", "last_seen_at", "last_verified_at", "created_at", "updated_at"}
        if any(key in self.model_fields_set and getattr(self, key) is None for key in optional):
            raise ValueError("QEMU image catalog output must omit null metadata fields")
        if self.reference is not None and (
            ntpath.isabs(self.reference)
            or posixpath.isabs(self.reference.replace("\\", "/"))
        ):
            raise ValueError("QEMU image catalog output cannot contain an absolute reference path")
        return self


class QemuImageParametersOutput(_QemuDiskOutputModel):
    format: Literal["qcow2", "qcow", "vpc", "vdi", "raw"]
    size: Annotated[StrictInt, Field(ge=1, le=_MAX_SIZE_MB)]
    preallocation: Literal["off", "metadata", "falloc", "full"] | None = None
    cluster_size: Annotated[StrictInt, Field(ge=512, le=2_097_152)] | None = None
    refcount_bits: Annotated[StrictInt, Field(ge=1, le=64)] | None = None
    lazy_refcounts: Literal["on", "off"] | None = None
    subformat: Literal[
        "dynamic",
        "fixed",
        "streamOptimized",
        "twoGbMaxExtentSparse",
        "twoGbMaxExtentFlat",
        "monolithicSparse",
        "monolithicFlat",
    ] | None = None
    static: Literal["on", "off"] | None = None
    zeroed_grain: Literal["on", "off"] | None = None

    @model_validator(mode="after")
    def validate_optional_parameters(self) -> "QemuImageParametersOutput":
        optional = {
            "preallocation",
            "cluster_size",
            "refcount_bits",
            "lazy_refcounts",
            "subformat",
            "static",
            "zeroed_grain",
        }
        if any(key in self.model_fields_set and getattr(self, key) is None for key in optional):
            raise ValueError("QEMU image parameters must omit unset optional fields")
        if self.cluster_size is not None and self.cluster_size & (self.cluster_size - 1):
            raise ValueError("QEMU image cluster size must be a power of two")
        return self


class QemuCatalogTargetOutput(_QemuDiskOutputModel):
    scope: Literal[_IMAGE_SCOPE]
    filename: QemuImageName


class QemuImageCreatePreviewOutput(_QemuDiskOutputModel):
    status: Literal["preview", "name_conflict", "stale_plan"]
    operation: Literal[_IMAGE_OPERATION]
    target: QemuCatalogTargetOutput
    parameters: QemuImageParametersOutput
    virtual_size_mb: Annotated[StrictInt, Field(ge=1, le=_MAX_SIZE_MB)]
    max_size_mb: Literal[_MAX_SIZE_MB]
    existing_images: list[QemuCatalogImageOutput] = Field(max_length=_MAX_OUTPUT_ARRAY_ITEMS)
    warnings: list[QemuText] = Field(min_length=1, max_length=3)
    plan_sha256: QemuSha256
    message: Literal[_IMAGE_CONFLICT_MESSAGE, _IMAGE_STALE_MESSAGE] | None = None

    @model_validator(mode="after")
    def validate_catalog_preview(self) -> "QemuImageCreatePreviewOutput":
        if self.virtual_size_mb != self.parameters.size:
            raise ValueError("QEMU image virtual size does not match its format parameters")
        expected_warnings = _qemu_image_warnings(self.parameters)
        if self.warnings != expected_warnings:
            raise ValueError("QEMU image warnings do not match the selected format settings")
        if self.status == "preview":
            if self.existing_images or "message" in self.model_fields_set:
                raise ValueError("QEMU image preview cannot contain a conflict or stale-plan message")
        elif self.status == "name_conflict":
            if not self.existing_images or self.message != _IMAGE_CONFLICT_MESSAGE:
                raise ValueError("QEMU image conflict requires matching inventory and its fixed message")
            _validate_qemu_catalog_matches(self.target.filename, self.existing_images)
        elif self.existing_images or self.message != _IMAGE_STALE_MESSAGE:
            raise ValueError("QEMU stale plan must contain the refreshed empty inventory and message")
        expected_plan = _qemu_image_create_plan_sha256(
            self.target.filename, self.parameters, self.existing_images
        )
        if self.plan_sha256.casefold() != expected_plan:
            raise ValueError("QEMU image preview digest does not match the allowlisted plan")
        return self


class QemuImageCreatedOutput(_QemuDiskOutputModel):
    status: Literal["created_and_verified"]
    operation: Literal[_IMAGE_OPERATION]
    target: QemuCatalogTargetOutput
    image: QemuCatalogImageOutput
    warnings: list[QemuText] = Field(min_length=1, max_length=3)
    plan_sha256: QemuSha256

    @model_validator(mode="after")
    def validate_created_image(self) -> "QemuImageCreatedOutput":
        if self.image.image_type.casefold() != "qemu":
            raise ValueError("Created catalog image is not a QEMU image")
        if self.image.filename.casefold() != self.target.filename.casefold():
            raise ValueError("Created catalog image filename does not match its target")
        if self.warnings != _qemu_image_warnings_from_values(self.warnings):
            raise ValueError("QEMU image warning list is malformed")
        return self


class QemuImageCreateErrorOutput(_QemuDiskOutputModel):
    status: Literal[
        "invalid_parameters",
        "preflight_failed",
        "confirmation_required",
        "creation_outcome_unknown",
        "image_present_after_request_error",
        "creation_not_observed",
        "creation_accepted_unverified",
        "creation_ambiguous",
    ]
    error: QemuText
    code: Literal["INVALID_PARAMETER"] | None = None
    preview: QemuImageCreatePreviewOutput | None = None
    image_name: QemuImageName | None = None
    error_type: QemuExceptionType | None = None
    request_error_type: QemuExceptionType | None = None
    reconcile_error_type: QemuExceptionType | None = None
    plan_sha256: QemuSha256 | None = None
    existing_images: list[QemuCatalogImageOutput] | None = None
    verification_error_type: QemuExceptionType | None = None
    observed_images: list[QemuCatalogImageOutput] | None = None

    @model_validator(mode="after")
    def validate_error_shape(self) -> "QemuImageCreateErrorOutput":
        actual = set(self.model_fields_set)
        if not any(actual == allowed for allowed in _IMAGE_ERROR_FIELDS[self.status]):
            raise ValueError("QEMU image error output field-set does not match its status")
        if any(getattr(self, key) is None for key in actual - {"status", "error"}):
            raise ValueError("QEMU image error output cannot emit explicit null metadata")
        if self.error not in _IMAGE_CREATE_MESSAGES[self.status]:
            raise ValueError("QEMU image error message does not match its status")
        if self.status == "confirmation_required" and self.preview is not None:
            if self.preview.status != "preview":
                raise ValueError("QEMU image confirmation error must include a fresh preview")
        if self.status == "image_present_after_request_error" and not self.existing_images:
            raise ValueError("QEMU image-present error requires an observed catalog image")
        if self.status == "image_present_after_request_error":
            _validate_qemu_catalog_matches(self.image_name, self.existing_images or [])
        if self.status == "creation_not_observed" and self.existing_images:
            raise ValueError("QEMU creation-not-observed error requires an empty catalog match")
        if self.status == "creation_ambiguous" and (
            self.observed_images is None or len(self.observed_images) < 2
        ):
            raise ValueError("QEMU ambiguous creation requires multiple observed catalog images")
        if self.status == "creation_ambiguous":
            _validate_qemu_catalog_matches(self.image_name, self.observed_images or [])
        if self.status == "creation_accepted_unverified" and "verification_error_type" in actual:
            if (
                not self.verification_error_type
                or self.error
                != (
                    "GNS3 accepted the create request, but the image inventory could not verify the result. "
                    "Inspect GNS3 before retrying."
                )
            ):
                raise ValueError("QEMU accepted-unverified error requires its verification exception type")
        elif self.status == "creation_accepted_unverified" and self.error != (
            "GNS3 accepted the create request, but the image is not visible in the reread inventory. "
            "Inspect GNS3 before retrying."
        ):
            raise ValueError("QEMU accepted-unverified error message does not match the read-back state")
        return self


class QemuDiskInvalidResponseOutput(_QemuDiskOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["qemu_disk_output_invalid"]


def _validate_qemu_catalog_matches(
    image_name: str, images: list[QemuCatalogImageOutput]
) -> None:
    if any(
        image.image_type.casefold() != "qemu"
        or image.filename.casefold() != image_name.casefold()
        for image in images
    ):
        raise ValueError("QEMU catalog observations do not match the requested image name")


QemuImageCreateOutput = Union[
    QemuImageCreatePreviewOutput,
    QemuImageCreatedOutput,
    QemuImageCreateErrorOutput,
    QemuDiskInvalidResponseOutput,
]

_NODE_DISK_CREATE_MESSAGES = {
    "project_not_found": {"Open a GNS3 project before managing node-local QEMU disks"},
    "invalid_project": {"The current GNS3 project identifier is invalid"},
    "invalid_parameters": {
        "One or more QEMU disk settings are invalid or outside the supported limits.",
        "node_name must be a non-empty exact node name",
        "confirm must be boolean",
        "expected_plan_sha256 must be a 64-character SHA-256 hexadecimal value",
    },
    "preflight_failed": {
        "Unable to verify the exact QEMU node and its working-directory file inventory. No request was sent.",
        "Unable to repeat the QEMU node/file preflight. No request was sent.",
    },
    "node_not_stopped": {
        "Node-local disk creation is allowed by this tool only when the QEMU node is stopped.",
        "The QEMU node is no longer stopped. No request was sent.",
    },
    "confirmation_required": {
        "Repeat with confirm=true and the plan_sha256 returned by the preview."
    },
    "stale_plan": {
        "The node state or disk filename inventory changed after preview. Review the new plan before confirming."
    },
    "creation_outcome_unknown": {
        "The create request failed and the node file inventory could not be reread. Inspect GNS3 before retrying."
    },
    "disk_present_after_request_error": {
        "The request failed but the named file is present; its origin is uncertain. Do not retry blindly."
    },
    "creation_not_observed": {
        "The request failed and the named file was not observed. Inspect GNS3 before retrying."
    },
    "creation_accepted_unverified": {
        (
            "GNS3 accepted the create request, but the node file inventory could not verify the disk. "
            "Inspect GNS3 before retrying."
        ),
        (
            "GNS3 accepted the create request, but the named file is not visible in the reread inventory. "
            "Inspect GNS3 before retrying."
        ),
    },
    "creation_ambiguous": {
        "GNS3 accepted the create request, but multiple matching filenames were observed. Inspect GNS3 before retrying."
    },
}
_NODE_DISK_CREATE_ERROR_FIELDS = {
    "project_not_found": ({"status", "error"},),
    "invalid_project": ({"status", "error"},),
    "invalid_parameters": (
        {"status", "error"},
        {"status", "error", "code"},
    ),
    "preflight_failed": ({"status", "error", "project_id", "node_name", "error_type"},),
    "node_not_stopped": ({"status", "error", "target", "observed_status"},),
    "confirmation_required": ({"status", "error", "preview"},),
    "stale_plan": ({"status", "error", "target", "existing_files", "plan_sha256"},),
    "creation_outcome_unknown": (
        {
            "status", "error", "project_id", "node_name", "disk_name", "request_error_type",
            "reconcile_error_type", "plan_sha256",
        },
    ),
    "disk_present_after_request_error": (
        {
            "status", "error", "project_id", "node_name", "disk_name", "observed_files",
            "request_error_type", "plan_sha256",
        },
    ),
    "creation_not_observed": (
        {
            "status", "error", "project_id", "node_name", "disk_name", "observed_files",
            "request_error_type", "plan_sha256",
        },
    ),
    "creation_accepted_unverified": (
        {"status", "error", "project_id", "node_name", "disk_name", "plan_sha256"},
        {
            "status", "error", "project_id", "node_name", "disk_name",
            "verification_error_type", "plan_sha256",
        },
    ),
    "creation_ambiguous": (
        {
            "status", "error", "project_id", "node_name", "disk_name", "observed_files",
            "plan_sha256",
        },
    ),
}


class QemuNodeDiskTargetOutput(_QemuDiskOutputModel):
    project_id: QemuCanonicalUuid
    node_id: QemuCanonicalUuid
    name: QemuText
    node_type: Literal["qemu"]
    status: QemuText
    compute_id: QemuText
    disk_name: QemuImageName | None = None

    @model_validator(mode="after")
    def validate_target_metadata(self) -> "QemuNodeDiskTargetOutput":
        if "disk_name" in self.model_fields_set and self.disk_name is None:
            raise ValueError("QEMU node disk target must omit unset disk names")
        return self


class QemuNodeDiskFileOutput(_QemuDiskOutputModel):
    filename: QemuImageName
    size_bytes: Annotated[StrictInt, Field(ge=0)]
    file_type: QemuMetadataText
    created_at: QemuMetadataText | None = None
    modified_at: QemuMetadataText | None = None

    @model_validator(mode="after")
    def validate_optional_metadata(self) -> "QemuNodeDiskFileOutput":
        optional = {"created_at", "modified_at"}
        if any(key in self.model_fields_set and getattr(self, key) is None for key in optional):
            raise ValueError("QEMU node disk file metadata must omit null timestamps")
        return self


class QemuNodeDiskSidecarOutput(_QemuDiskOutputModel):
    filename: Annotated[StrictStr, Field(min_length=8, max_length=134)]
    size_bytes: Annotated[StrictInt, Field(ge=0)]
    file_type: QemuMetadataText
    created_at: QemuMetadataText | None = None
    modified_at: QemuMetadataText | None = None

    @model_validator(mode="after")
    def validate_sidecar_filename(self) -> "QemuNodeDiskSidecarOutput":
        optional = {"created_at", "modified_at"}
        if any(key in self.model_fields_set and getattr(self, key) is None for key in optional):
            raise ValueError("QEMU node disk sidecar metadata must omit null timestamps")
        if (
            not self.filename.casefold().endswith(".md5sum")
            or re.fullmatch(_IMAGE_NAME_PATTERN, self.filename[:-7]) is None
        ):
            raise ValueError("QEMU node disk sidecar filename must be a valid basename plus .md5sum")
        return self


QemuNodeDiskDeleteFileOutput = QemuNodeDiskFileOutput | QemuNodeDiskSidecarOutput


class QemuNodeDiskCreatePreviewOutput(_QemuDiskOutputModel):
    status: Literal["preview", "name_conflict"]
    operation: Literal[_NODE_DISK_OPERATION]
    target: QemuNodeDiskTargetOutput
    parameters: QemuImageParametersOutput
    virtual_size_mb: Annotated[StrictInt, Field(ge=1, le=_MAX_SIZE_MB)]
    max_size_mb: Literal[_MAX_SIZE_MB]
    existing_files: list[QemuNodeDiskFileOutput] = Field(max_length=10_000)
    warnings: list[QemuText] = Field(min_length=3, max_length=4)
    plan_sha256: QemuSha256
    message: Literal[_NODE_DISK_CONFLICT_MESSAGE] | None = None

    @model_validator(mode="after")
    def validate_node_disk_preview(self) -> "QemuNodeDiskCreatePreviewOutput":
        disk_name = self.target.disk_name
        if disk_name is None or self.target.status != "stopped":
            raise ValueError("QEMU node disk preview requires a stopped named target")
        if self.virtual_size_mb != self.parameters.size:
            raise ValueError("QEMU node disk size does not match its format parameters")
        if any(file.filename.casefold() != disk_name.casefold() for file in self.existing_files):
            raise ValueError("QEMU node disk file observations do not match the requested basename")
        if self.warnings != _qemu_node_disk_warnings(self.parameters.format):
            raise ValueError("QEMU node disk warnings do not match the selected format")
        if self.status == "preview":
            if self.existing_files or "message" in self.model_fields_set:
                raise ValueError("QEMU node disk preview cannot include a conflict message")
        else:
            if not self.existing_files or self.message != _NODE_DISK_CONFLICT_MESSAGE:
                raise ValueError("QEMU node disk conflict requires matching files and its fixed message")
        expected_plan = _qemu_node_disk_create_plan_sha256(
            self.target, self.parameters, self.existing_files
        )
        if self.plan_sha256.casefold() != expected_plan:
            raise ValueError("QEMU node disk preview digest does not match the allowlisted plan")
        return self


class QemuNodeDiskCreatedOutput(_QemuDiskOutputModel):
    status: Literal["created_and_verified"]
    operation: Literal[_NODE_DISK_OPERATION]
    target: QemuNodeDiskTargetOutput
    file: QemuNodeDiskFileOutput
    warnings: list[QemuText] = Field(min_length=3, max_length=4)
    plan_sha256: QemuSha256

    @model_validator(mode="after")
    def validate_created_disk(self) -> "QemuNodeDiskCreatedOutput":
        if (
            self.target.disk_name is None
            or self.target.status != "stopped"
            or self.file.filename.casefold() != self.target.disk_name.casefold()
        ):
            raise ValueError("Created QEMU node disk does not match a stopped named target")
        if self.warnings != _qemu_node_disk_warnings_from_values(self.warnings):
            raise ValueError("QEMU node disk warning list is malformed")
        return self


class QemuNodeDiskCreateErrorOutput(_QemuDiskOutputModel):
    status: Literal[
        "project_not_found",
        "invalid_project",
        "invalid_parameters",
        "preflight_failed",
        "node_not_stopped",
        "confirmation_required",
        "stale_plan",
        "creation_outcome_unknown",
        "disk_present_after_request_error",
        "creation_not_observed",
        "creation_accepted_unverified",
        "creation_ambiguous",
    ]
    error: QemuText
    code: Literal["INVALID_PARAMETER"] | None = None
    project_id: QemuCanonicalUuid | None = None
    node_name: QemuText | None = None
    disk_name: QemuImageName | None = None
    error_type: QemuExceptionType | None = None
    target: QemuNodeDiskTargetOutput | None = None
    observed_status: QemuMetadataText | None = None
    preview: QemuNodeDiskCreatePreviewOutput | None = None
    existing_files: list[QemuNodeDiskFileOutput] | None = None
    request_error_type: QemuExceptionType | None = None
    reconcile_error_type: QemuExceptionType | None = None
    verification_error_type: QemuExceptionType | None = None
    observed_files: list[QemuNodeDiskFileOutput] | None = None
    plan_sha256: QemuSha256 | None = None

    @model_validator(mode="after")
    def validate_error_shape(self) -> "QemuNodeDiskCreateErrorOutput":
        actual = set(self.model_fields_set)
        if not any(actual == allowed for allowed in _NODE_DISK_CREATE_ERROR_FIELDS[self.status]):
            raise ValueError("QEMU node disk error output field-set does not match its status")
        if any(getattr(self, key) is None for key in actual - {"status", "error"}):
            raise ValueError("QEMU node disk error output cannot emit explicit null metadata")
        if self.error not in _NODE_DISK_CREATE_MESSAGES[self.status]:
            raise ValueError("QEMU node disk error message does not match its status")
        if self.status == "node_not_stopped":
            if (
                self.target is None
                or self.target.disk_name is not None
                or self.target.status == "stopped"
                or self.observed_status != self.target.status
            ):
                raise ValueError("QEMU node disk stopped-state error has inconsistent target metadata")
        if self.status == "confirmation_required" and self.preview is not None:
            if self.preview.status != "preview":
                raise ValueError("QEMU node disk confirmation error must include a fresh preview")
        if self.status == "stale_plan" and (
            self.target is None
            or self.target.disk_name is None
            or self.target.status != "stopped"
            or self.existing_files is None
        ):
            raise ValueError("QEMU stale node disk plan requires a stopped target and file observations")
        if self.status in {"stale_plan", "disk_present_after_request_error", "creation_ambiguous"}:
            disk_name = self.target.disk_name if self.status == "stale_plan" and self.target else self.disk_name
            files = self.existing_files if self.status == "stale_plan" else self.observed_files
            if disk_name is None or files is None or any(
                file.filename.casefold() != disk_name.casefold() for file in files
            ):
                raise ValueError("QEMU node disk observations do not match the requested basename")
        if self.status == "disk_present_after_request_error" and not self.observed_files:
            raise ValueError("QEMU disk-present error requires an observed file")
        if self.status == "creation_not_observed" and self.observed_files:
            raise ValueError("QEMU creation-not-observed error requires an empty observation")
        if self.status == "creation_ambiguous" and (
            self.observed_files is None or len(self.observed_files) < 2
        ):
            raise ValueError("QEMU ambiguous creation requires multiple observed files")
        if self.status == "creation_accepted_unverified" and "verification_error_type" in actual:
            if self.error != (
                "GNS3 accepted the create request, but the node file inventory could not verify the disk. "
                "Inspect GNS3 before retrying."
            ):
                raise ValueError("QEMU node disk verification error message does not match its outcome")
        elif self.status == "creation_accepted_unverified" and self.error != (
            "GNS3 accepted the create request, but the named file is not visible in the reread inventory. "
            "Inspect GNS3 before retrying."
        ):
            raise ValueError("QEMU node disk unverified error message does not match its outcome")
        return self


QemuNodeDiskCreateOutput = Union[
    QemuNodeDiskCreatePreviewOutput,
    QemuNodeDiskCreatedOutput,
    QemuNodeDiskCreateErrorOutput,
    QemuDiskInvalidResponseOutput,
]


class QemuDiskReferenceOutput(_QemuDiskOutputModel):
    project_id: QemuCanonicalUuid
    node_id: QemuMetadataText
    node_name: QemuMetadataText
    property: QemuDiskReferenceProperty
    certainty: QemuDiskReferenceCertainty


class QemuDiskReferenceScanOutput(_QemuDiskOutputModel):
    status: Literal["clear_for_visible_projects"]
    scope: Literal[_RESIZE_SCOPE]
    other_node_references: list[QemuDiskReferenceOutput] = Field(max_length=_MAX_OUTPUT_ARRAY_ITEMS)


class QemuNodeDiskResizePreviewOutput(_QemuDiskOutputModel):
    status: Literal["preview"]
    operation: Literal[_RESIZE_OPERATION]
    target: QemuNodeDiskTargetOutput
    current_file: QemuNodeDiskFileOutput
    current_virtual_capacity_mb: Literal[None]
    extend_mb: Annotated[StrictInt, Field(ge=1, le=_MAX_SIZE_MB)]
    max_extension_mb: Literal[_MAX_SIZE_MB]
    references_on_target_node: list[QemuDiskTargetSlot] = Field(max_length=9)
    reference_scan: QemuDiskReferenceScanOutput
    warnings: list[QemuText] = Field(min_length=3, max_length=4)
    plan_sha256: QemuSha256

    @model_validator(mode="after")
    def validate_resize_preview(self) -> "QemuNodeDiskResizePreviewOutput":
        disk_name = self.target.disk_name
        if disk_name is None or self.target.status != "stopped":
            raise ValueError("QEMU disk resize preview requires a stopped named target")
        if self.current_file.filename.casefold() != disk_name.casefold():
            raise ValueError("QEMU disk resize file does not match the target basename")
        if self.reference_scan.other_node_references:
            raise ValueError("QEMU disk resize preview cannot report blocking external references")
        if len(self.references_on_target_node) != len(set(self.references_on_target_node)):
            raise ValueError("QEMU disk resize target reference fields must be unique")
        expected_warnings = _qemu_resize_preview_warnings(self.references_on_target_node)
        if self.warnings != expected_warnings:
            raise ValueError("QEMU disk resize warnings do not match the target reference fields")
        return self


class QemuNodeDiskResizeAcceptedOutput(_QemuDiskOutputModel):
    status: Literal["resize_accepted_file_observed", "resize_accepted_state_changed"]
    operation: Literal[_RESIZE_OPERATION]
    target: QemuNodeDiskTargetOutput
    extend_mb: Annotated[StrictInt, Field(ge=1, le=_MAX_SIZE_MB)]
    file_before: QemuNodeDiskFileOutput
    file_after: QemuNodeDiskFileOutput
    file_metadata_changed: StrictBool
    other_node_references_after_request: list[QemuDiskReferenceOutput] = Field(
        max_length=_MAX_OUTPUT_ARRAY_ITEMS
    )
    logical_capacity_verified: Literal[False]
    warnings: list[QemuText] = Field(max_length=2)
    message: Literal[_RESIZE_ACCEPTED_MESSAGE]
    plan_sha256: QemuSha256

    @model_validator(mode="after")
    def validate_resize_accepted(self) -> "QemuNodeDiskResizeAcceptedOutput":
        disk_name = self.target.disk_name
        if disk_name is None:
            raise ValueError("QEMU resize acknowledgement target must include a disk filename")
        if (
            self.file_before.filename.casefold() != disk_name.casefold()
            or self.file_after.filename.casefold() != disk_name.casefold()
        ):
            raise ValueError("QEMU resize acknowledgement files do not match the target basename")
        before = self.file_before.model_dump(mode="json", exclude_unset=True)
        after = self.file_after.model_dump(mode="json", exclude_unset=True)
        if self.file_metadata_changed is not (before != after):
            raise ValueError("QEMU resize file_metadata_changed does not match the file observations")
        expected_status = (
            "resize_accepted_file_observed"
            if self.target.status == "stopped"
            else "resize_accepted_state_changed"
        )
        if self.status != expected_status:
            raise ValueError("QEMU resize acknowledgement status does not match the observed node state")
        expected_warnings = _qemu_resize_post_warnings(
            node_stopped=self.target.status == "stopped",
            has_references=bool(self.other_node_references_after_request),
        )
        if self.warnings != expected_warnings:
            raise ValueError("QEMU resize acknowledgement warnings do not match read-back state")
        return self


class QemuNodeDiskResizeErrorOutput(_QemuDiskOutputModel):
    status: Literal[
        "project_not_found",
        "invalid_project",
        "invalid_parameters",
        "preflight_failed",
        "node_not_stopped",
        "disk_referenced_elsewhere",
        "linked_clone_overlay_present",
        "linked_clone_state_unknown",
        "confirmation_required",
        "stale_plan",
        "resize_outcome_unknown",
        "resize_accepted_unverified",
    ]
    error: QemuText
    code: Literal["INVALID_PARAMETER"] | None = None
    project_id: QemuCanonicalUuid | None = None
    node_name: QemuText | None = None
    disk_name: QemuImageName | None = None
    error_type: QemuExceptionType | None = None
    target: QemuNodeDiskTargetOutput | None = None
    observed_status: QemuMetadataText | None = None
    references: list[QemuDiskReferenceOutput] | None = None
    scanned_scope: Literal[_RESIZE_SCOPE] | None = None
    reference_fields: list[QemuDiskTargetSlot] | None = None
    overlay_filenames: list[QemuDiskOverlayFilename] | None = None
    possible_overlay_filenames: list[QemuDiskOverlayFilename] | None = None
    preview: QemuNodeDiskResizePreviewOutput | None = None
    current_file: QemuNodeDiskFileOutput | None = None
    request_error_type: QemuExceptionType | None = None
    reconcile_error_type: QemuExceptionType | None = None
    file_after_request: QemuNodeDiskFileOutput | None = None
    possible_references_after_request: list[QemuDiskReferenceOutput] | None = None
    after_status: Literal["unknown"] | None = None
    verification_error_type: QemuExceptionType | None = None
    logical_capacity_verified: Literal[False] | None = None
    plan_sha256: QemuSha256 | None = None

    @model_validator(mode="after")
    def validate_resize_error(self) -> "QemuNodeDiskResizeErrorOutput":
        actual = set(self.model_fields_set)
        if not any(actual == allowed for allowed in _RESIZE_ERROR_FIELDS[self.status]):
            raise ValueError("QEMU disk resize error output field-set does not match its status")
        if any(getattr(self, key) is None for key in actual - {"status", "error"}):
            raise ValueError("QEMU disk resize error output cannot emit explicit null metadata")
        if self.error not in _RESIZE_ERROR_MESSAGES[self.status]:
            raise ValueError("QEMU disk resize error message does not match its status")
        if self.status == "node_not_stopped":
            if (
                self.target is None
                or self.target.disk_name is None
                or self.target.status == "stopped"
                or self.observed_status != self.target.status
            ):
                raise ValueError("QEMU resize stopped-state error has inconsistent target metadata")
        if self.status == "disk_referenced_elsewhere" and not self.references:
            raise ValueError("QEMU referenced-disk error requires at least one reference")
        if self.status == "linked_clone_overlay_present" and not self.overlay_filenames:
            raise ValueError("QEMU linked-clone error requires an observed overlay")
        if self.status == "linked_clone_state_unknown" and not self.possible_overlay_filenames:
            raise ValueError("QEMU linked-clone uncertainty requires a possible overlay")
        if self.status == "confirmation_required" and self.preview is not None:
            if self.preview.status != "preview":
                raise ValueError("QEMU resize confirmation error must include a fresh preview")
        if self.status == "stale_plan" and (
            self.target is None
            or self.target.disk_name is None
            or self.target.status != "stopped"
            or self.current_file is None
            or self.current_file.filename.casefold() != self.target.disk_name.casefold()
        ):
            raise ValueError("QEMU stale resize plan requires a stopped target and current file")
        if self.status == "resize_outcome_unknown" and "file_after_request" in actual:
            if (
                self.file_after_request is None
                or self.disk_name is None
                or self.file_after_request.filename.casefold() != self.disk_name.casefold()
            ):
                raise ValueError("QEMU resize unknown outcome has an inconsistent observed file")
        if self.status == "resize_accepted_unverified" and (
            self.after_status != "unknown" or self.logical_capacity_verified is not False
        ):
            raise ValueError("QEMU resize accepted-unverified flags are inconsistent")
        return self


QemuNodeDiskResizeOutput = Union[
    QemuNodeDiskResizePreviewOutput,
    QemuNodeDiskResizeAcceptedOutput,
    QemuNodeDiskResizeErrorOutput,
    QemuDiskInvalidResponseOutput,
]


class QemuNodeDiskDeleteReferenceScanOutput(_QemuDiskOutputModel):
    status: Literal["clear_for_visible_projects"]
    scope: Literal[_RESIZE_SCOPE]
    target_references: list[QemuDiskTargetSlot] = Field(max_length=9)
    other_node_references: list[QemuDiskReferenceOutput] = Field(
        max_length=_MAX_OUTPUT_ARRAY_ITEMS
    )

    @model_validator(mode="after")
    def validate_delete_reference_scan(self) -> "QemuNodeDiskDeleteReferenceScanOutput":
        if len(self.target_references) != len(set(self.target_references)):
            raise ValueError("QEMU delete target reference fields must be unique")
        return self


class QemuNodeDiskDeletePreviewOutput(_QemuDiskOutputModel):
    status: Literal["preview"]
    operation: Literal[_DELETE_OPERATION]
    target: QemuNodeDiskTargetOutput
    file: QemuNodeDiskFileOutput
    md5_sidecar: QemuNodeDiskSidecarOutput | None
    reference_scan: QemuNodeDiskDeleteReferenceScanOutput
    warnings: list[QemuText] = Field(min_length=3, max_length=3)
    plan_sha256: QemuSha256

    @model_validator(mode="after")
    def validate_delete_preview(self) -> "QemuNodeDiskDeletePreviewOutput":
        disk_name = self.target.disk_name
        if disk_name is None or self.target.status != "stopped":
            raise ValueError("QEMU disk delete preview requires a stopped named target")
        if self.file.filename.casefold() != disk_name.casefold():
            raise ValueError("QEMU delete file does not match the target basename")
        _validate_qemu_node_disk_sidecar(self.md5_sidecar, disk_name=disk_name)
        if self.reference_scan.target_references or self.reference_scan.other_node_references:
            raise ValueError("QEMU disk delete preview cannot report blocking references")
        if self.warnings != _DELETE_WARNINGS:
            raise ValueError("QEMU disk delete warnings do not match the runner")
        return self


class QemuNodeDiskDeletedOutput(_QemuDiskOutputModel):
    status: Literal["deleted_and_verified"]
    operation: Literal[_DELETE_OPERATION]
    target: QemuNodeDiskTargetOutput
    disk_absent: Literal[True]
    md5_sidecar_absent: Literal[True]
    reference_scan_scope: Literal[_RESIZE_SCOPE]
    warnings: list[QemuText] = Field(min_length=3, max_length=3)
    plan_sha256: QemuSha256

    @model_validator(mode="after")
    def validate_deleted_output(self) -> "QemuNodeDiskDeletedOutput":
        if self.target.disk_name is None:
            raise ValueError("QEMU deleted target must include a disk filename")
        if self.warnings != _DELETE_WARNINGS:
            raise ValueError("QEMU disk delete warnings do not match the runner")
        return self


class QemuNodeDiskDeleteErrorOutput(_QemuDiskOutputModel):
    status: Literal[
        "project_not_found",
        "invalid_project",
        "invalid_parameters",
        "preflight_failed",
        "node_not_stopped",
        "disk_referenced",
        "linked_clone_overlay_present",
        "linked_clone_state_unknown",
        "confirmation_required",
        "stale_plan",
        "delete_outcome_unknown",
        "absent_after_request_error",
        "delete_accepted_unverified",
    ]
    error: QemuText
    code: Literal["INVALID_PARAMETER"] | None = None
    project_id: QemuCanonicalUuid | None = None
    node_name: QemuText | None = None
    disk_name: QemuImageName | None = None
    error_type: QemuExceptionType | None = None
    target: QemuNodeDiskTargetOutput | None = None
    observed_status: QemuMetadataText | None = None
    target_references: list[QemuDiskTargetSlot] | None = None
    other_node_references: list[QemuDiskReferenceOutput] | None = None
    overlay_filenames: list[QemuDiskOverlayFilename] | None = None
    possible_overlay_filenames: list[QemuDiskOverlayFilename] | None = None
    preview: QemuNodeDiskDeletePreviewOutput | None = None
    file: QemuNodeDiskFileOutput | None = None
    md5_sidecar: QemuNodeDiskSidecarOutput | None = None
    remaining_files: list[QemuNodeDiskDeleteFileOutput] | None = Field(
        default=None, max_length=_MAX_NODE_DISK_FILE_COUNT
    )
    request_error_type: QemuExceptionType | None = None
    reconcile_error_type: QemuExceptionType | None = None
    verification_error_type: QemuExceptionType | None = None
    plan_sha256: QemuSha256 | None = None

    @model_validator(mode="after")
    def validate_delete_error(self) -> "QemuNodeDiskDeleteErrorOutput":
        actual = set(self.model_fields_set)
        if not any(actual == allowed for allowed in _DELETE_ERROR_FIELDS[self.status]):
            raise ValueError("QEMU disk delete error output field-set does not match its status")
        allowed_null = {"md5_sidecar"} if self.status == "stale_plan" else set()
        if any(getattr(self, key) is None for key in actual - {"status", "error"} - allowed_null):
            raise ValueError("QEMU disk delete error output cannot emit explicit null metadata")
        if self.status != "stale_plan" and "md5_sidecar" in actual:
            raise ValueError("QEMU delete sidecar may be null only in a stale plan")
        if self.error not in _DELETE_ERROR_MESSAGES[self.status]:
            raise ValueError("QEMU disk delete error message does not match its status")
        if self.status == "node_not_stopped":
            if (
                self.target is None
                or self.target.disk_name is None
                or self.target.status == "stopped"
                or self.observed_status != self.target.status
            ):
                raise ValueError("QEMU delete stopped-state error has inconsistent target metadata")
        elif self.status in {
            "disk_referenced",
            "linked_clone_overlay_present",
            "linked_clone_state_unknown",
        }:
            if self.target is None or self.target.disk_name is None or self.target.status != "stopped":
                raise ValueError("QEMU delete blocker requires the stopped named target")
        if self.status == "disk_referenced":
            target_references = self.target_references or []
            other_references = self.other_node_references or []
            if (
                not target_references
                and not other_references
            ) or len(target_references) != len(set(target_references)):
                raise ValueError("QEMU referenced-disk error requires a unique observed reference")
        if self.status == "linked_clone_overlay_present" and (
            not self.overlay_filenames
            or len(self.overlay_filenames) != len(set(self.overlay_filenames))
        ):
            raise ValueError("QEMU linked-clone error requires unique observed overlays")
        if self.status == "linked_clone_state_unknown" and (
            not self.possible_overlay_filenames
            or len(self.possible_overlay_filenames) != len(set(self.possible_overlay_filenames))
        ):
            raise ValueError("QEMU linked-clone uncertainty requires unique possible overlays")
        if self.status == "confirmation_required" and (
            self.preview is None or self.preview.status != "preview"
        ):
            raise ValueError("QEMU delete confirmation error requires a fresh preview")
        if self.status == "stale_plan":
            if (
                self.target is None
                or self.target.disk_name is None
                or self.target.status != "stopped"
                or self.file is None
                or self.file.filename.casefold() != self.target.disk_name.casefold()
            ):
                raise ValueError("QEMU stale delete plan requires the stopped target and current file")
            _validate_qemu_node_disk_sidecar(self.md5_sidecar, disk_name=self.target.disk_name)
        if self.status == "delete_outcome_unknown" and "remaining_files" in actual:
            if not self.remaining_files or self.disk_name is None:
                raise ValueError("QEMU delete unknown outcome requires observed remaining files")
            if self.error != (
                "The DELETE request failed and the disk or sidecar remains present. "
                "Inspect GNS3 before retrying."
            ):
                raise ValueError("QEMU delete unknown error message does not match remaining files")
            _validate_qemu_delete_remaining_files(self.remaining_files, disk_name=self.disk_name)
        elif self.status == "delete_outcome_unknown" and self.error != (
            "The DELETE request failed and the node file inventory could not be reread. "
            "Inspect GNS3 before retrying."
        ):
            raise ValueError("QEMU delete unknown error message does not match reconciliation state")
        if self.status == "absent_after_request_error" and self.remaining_files != []:
            raise ValueError("QEMU absent-after-error output must report an empty remaining-file list")
        if self.status == "delete_accepted_unverified":
            if "verification_error_type" in actual:
                if self.project_id is None or self.disk_name is None:
                    raise ValueError("QEMU accepted-unverified delete target is incomplete")
                if self.error != (
                    "GNS3 accepted the DELETE request, but the node file inventory could not "
                    "verify the result."
                ):
                    raise ValueError("QEMU accepted-unverified error does not match read-back failure")
            else:
                if (
                    self.target is None
                    or self.target.disk_name is None
                    or not self.remaining_files
                ):
                    raise ValueError("QEMU accepted-unverified delete requires a target and remaining files")
                if self.error != (
                    "GNS3 accepted the DELETE request, but the disk or its sidecar remains visible "
                    "in the node file inventory."
                ):
                    raise ValueError("QEMU accepted-unverified error does not match remaining files")
                _validate_qemu_delete_remaining_files(
                    self.remaining_files, disk_name=self.target.disk_name
                )
        return self


QemuNodeDiskDeleteOutput = Union[
    QemuNodeDiskDeletePreviewOutput,
    QemuNodeDiskDeletedOutput,
    QemuNodeDiskDeleteErrorOutput,
    QemuDiskInvalidResponseOutput,
]


def _qemu_image_warnings(parameters: QemuImageParametersOutput) -> list[str]:
    warnings: list[str] = []
    if parameters.format == "raw":
        warnings.append(_IMAGE_RAW_WARNING)
    if parameters.preallocation == "full":
        warnings.append(_IMAGE_FULL_PREALLOCATION_WARNING)
    warnings.append(_IMAGE_SCOPE_WARNING)
    return warnings


def _qemu_image_warnings_from_values(warnings: list[str]) -> list[str]:
    allowed = {_IMAGE_RAW_WARNING, _IMAGE_FULL_PREALLOCATION_WARNING, _IMAGE_SCOPE_WARNING}
    if not warnings or warnings[-1] != _IMAGE_SCOPE_WARNING or any(item not in allowed for item in warnings):
        raise ValueError("QEMU image output contains an unknown warning")
    return warnings


def _qemu_image_create_plan_sha256(
    image_name: str,
    parameters: QemuImageParametersOutput,
    existing_images: list[QemuCatalogImageOutput],
) -> str:
    plan_data = {
        "image_name": image_name,
        "parameters": parameters.model_dump(mode="json", exclude_unset=True),
        "existing_image_matches": [
            image.model_dump(mode="json", exclude_unset=True) for image in existing_images
        ],
    }
    plan = json.dumps(plan_data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(plan.encode("utf-8")).hexdigest()


def _qemu_node_disk_create_plan_sha256(
    target: QemuNodeDiskTargetOutput,
    parameters: QemuImageParametersOutput,
    existing_files: list[QemuNodeDiskFileOutput],
) -> str:
    if target.disk_name is None:
        raise ValueError("QEMU node disk plan requires a disk filename")
    node = {
        "node_id": target.node_id,
        "name": target.name,
        "node_type": target.node_type,
        "status": target.status,
        "compute_id": target.compute_id,
    }
    plan_data = {
        "project_id": target.project_id,
        "node": node,
        "disk_name": target.disk_name,
        "parameters": parameters.model_dump(mode="json", exclude_unset=True),
        "existing_file_matches": [
            file.model_dump(mode="json", exclude_unset=True) for file in existing_files
        ],
    }
    plan = json.dumps(plan_data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(plan.encode("utf-8")).hexdigest()


def _qemu_node_disk_warnings(image_format: str) -> list[str]:
    warnings = [_NODE_DISK_SCOPE_WARNING, _NODE_DISK_STOPPED_WARNING, _NODE_DISK_SPACE_WARNING]
    if image_format == "raw":
        warnings.append(_NODE_DISK_RAW_WARNING)
    return warnings


def _qemu_node_disk_warnings_from_values(warnings: list[str]) -> list[str]:
    if tuple(warnings) not in {
        tuple(_qemu_node_disk_warnings("qcow2")),
        tuple(_qemu_node_disk_warnings("raw")),
    }:
        raise ValueError("QEMU node disk output contains an unknown warning")
    return warnings


def _qemu_resize_preview_warnings(reference_fields: list[str]) -> list[str]:
    warnings = [_RESIZE_WARNING_ADDITIVE, _RESIZE_WARNING_CAPACITY, _RESIZE_WARNING_SUPERADMIN]
    if reference_fields:
        warnings.append(_RESIZE_WARNING_TARGET_SLOTS)
    return warnings


def _qemu_resize_post_warnings(*, node_stopped: bool, has_references: bool) -> list[str]:
    warnings: list[str] = []
    if not node_stopped:
        warnings.append(_RESIZE_WARNING_NODE_CHANGED)
    if has_references:
        warnings.append(_RESIZE_WARNING_REFERENCE_CHANGED)
    return warnings


def _reject_duplicate_qemu_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("QEMU disk output contains a duplicate JSON key")
        result[key] = value
    return result


def _reject_qemu_json_constant(value: str) -> None:
    raise ValueError(f"invalid JSON constant: {value}")


def _validate_qemu_json_tree(root: dict[str, object]) -> None:
    stack: list[tuple[object, int]] = [(root, 0)]
    count = 0
    while stack:
        value, depth = stack.pop()
        count += 1
        if depth > 24 or count > _MAX_OUTPUT_JSON_VALUES:
            raise ValueError("QEMU disk output exceeds its JSON tree bounds")
        if type(value) is dict:
            for key, child in value.items():
                if not isinstance(key, str) or len(key) > 256:
                    raise ValueError("QEMU disk output contains an invalid key")
                key.encode("utf-8", errors="strict")
                stack.append((child, depth + 1))
        elif type(value) is list:
            if len(value) > _MAX_OUTPUT_ARRAY_ITEMS:
                raise ValueError("QEMU disk output array exceeds its item limit")
            stack.extend((child, depth + 1) for child in value)
        elif isinstance(value, str):
            if len(value.encode("utf-8", errors="strict")) > _MAX_OUTPUT_TEXT_BYTES:
                raise ValueError("QEMU disk output contains an oversized string")
        elif value is None or type(value) in {bool, int}:
            continue
        elif type(value) is float and math.isfinite(value):
            continue
        else:
            raise ValueError("QEMU disk output contains a non-JSON value")


_QEMU_IMAGE_CREATE_ADAPTERS = {
    "preview": TypeAdapter(QemuImageCreatePreviewOutput),
    "name_conflict": TypeAdapter(QemuImageCreatePreviewOutput),
    "stale_plan": TypeAdapter(QemuImageCreatePreviewOutput),
    "created_and_verified": TypeAdapter(QemuImageCreatedOutput),
    "invalid_parameters": TypeAdapter(QemuImageCreateErrorOutput),
    "preflight_failed": TypeAdapter(QemuImageCreateErrorOutput),
    "confirmation_required": TypeAdapter(QemuImageCreateErrorOutput),
    "creation_outcome_unknown": TypeAdapter(QemuImageCreateErrorOutput),
    "image_present_after_request_error": TypeAdapter(QemuImageCreateErrorOutput),
    "creation_not_observed": TypeAdapter(QemuImageCreateErrorOutput),
    "creation_accepted_unverified": TypeAdapter(QemuImageCreateErrorOutput),
    "creation_ambiguous": TypeAdapter(QemuImageCreateErrorOutput),
}
_QEMU_NODE_DISK_CREATE_ADAPTERS = {
    "preview": TypeAdapter(QemuNodeDiskCreatePreviewOutput),
    "name_conflict": TypeAdapter(QemuNodeDiskCreatePreviewOutput),
    "created_and_verified": TypeAdapter(QemuNodeDiskCreatedOutput),
    "project_not_found": TypeAdapter(QemuNodeDiskCreateErrorOutput),
    "invalid_project": TypeAdapter(QemuNodeDiskCreateErrorOutput),
    "invalid_parameters": TypeAdapter(QemuNodeDiskCreateErrorOutput),
    "preflight_failed": TypeAdapter(QemuNodeDiskCreateErrorOutput),
    "node_not_stopped": TypeAdapter(QemuNodeDiskCreateErrorOutput),
    "confirmation_required": TypeAdapter(QemuNodeDiskCreateErrorOutput),
    "stale_plan": TypeAdapter(QemuNodeDiskCreateErrorOutput),
    "creation_outcome_unknown": TypeAdapter(QemuNodeDiskCreateErrorOutput),
    "disk_present_after_request_error": TypeAdapter(QemuNodeDiskCreateErrorOutput),
    "creation_not_observed": TypeAdapter(QemuNodeDiskCreateErrorOutput),
    "creation_accepted_unverified": TypeAdapter(QemuNodeDiskCreateErrorOutput),
    "creation_ambiguous": TypeAdapter(QemuNodeDiskCreateErrorOutput),
}
_QEMU_NODE_DISK_RESIZE_ADAPTERS = {
    "preview": TypeAdapter(QemuNodeDiskResizePreviewOutput),
    "resize_accepted_file_observed": TypeAdapter(QemuNodeDiskResizeAcceptedOutput),
    "resize_accepted_state_changed": TypeAdapter(QemuNodeDiskResizeAcceptedOutput),
    "project_not_found": TypeAdapter(QemuNodeDiskResizeErrorOutput),
    "invalid_project": TypeAdapter(QemuNodeDiskResizeErrorOutput),
    "invalid_parameters": TypeAdapter(QemuNodeDiskResizeErrorOutput),
    "preflight_failed": TypeAdapter(QemuNodeDiskResizeErrorOutput),
    "node_not_stopped": TypeAdapter(QemuNodeDiskResizeErrorOutput),
    "disk_referenced_elsewhere": TypeAdapter(QemuNodeDiskResizeErrorOutput),
    "linked_clone_overlay_present": TypeAdapter(QemuNodeDiskResizeErrorOutput),
    "linked_clone_state_unknown": TypeAdapter(QemuNodeDiskResizeErrorOutput),
    "confirmation_required": TypeAdapter(QemuNodeDiskResizeErrorOutput),
    "stale_plan": TypeAdapter(QemuNodeDiskResizeErrorOutput),
    "resize_outcome_unknown": TypeAdapter(QemuNodeDiskResizeErrorOutput),
    "resize_accepted_unverified": TypeAdapter(QemuNodeDiskResizeErrorOutput),
}
_QEMU_NODE_DISK_DELETE_ADAPTERS = {
    "preview": TypeAdapter(QemuNodeDiskDeletePreviewOutput),
    "deleted_and_verified": TypeAdapter(QemuNodeDiskDeletedOutput),
    "project_not_found": TypeAdapter(QemuNodeDiskDeleteErrorOutput),
    "invalid_project": TypeAdapter(QemuNodeDiskDeleteErrorOutput),
    "invalid_parameters": TypeAdapter(QemuNodeDiskDeleteErrorOutput),
    "preflight_failed": TypeAdapter(QemuNodeDiskDeleteErrorOutput),
    "node_not_stopped": TypeAdapter(QemuNodeDiskDeleteErrorOutput),
    "disk_referenced": TypeAdapter(QemuNodeDiskDeleteErrorOutput),
    "linked_clone_overlay_present": TypeAdapter(QemuNodeDiskDeleteErrorOutput),
    "linked_clone_state_unknown": TypeAdapter(QemuNodeDiskDeleteErrorOutput),
    "confirmation_required": TypeAdapter(QemuNodeDiskDeleteErrorOutput),
    "stale_plan": TypeAdapter(QemuNodeDiskDeleteErrorOutput),
    "delete_outcome_unknown": TypeAdapter(QemuNodeDiskDeleteErrorOutput),
    "absent_after_request_error": TypeAdapter(QemuNodeDiskDeleteErrorOutput),
    "delete_accepted_unverified": TypeAdapter(QemuNodeDiskDeleteErrorOutput),
}
_INVALID_QEMU_DISK_OUTPUT = QemuDiskInvalidResponseOutput(
    status="invalid_response", failure_category="qemu_disk_output_invalid"
)


def structure_qemu_image_create_output(
    value: str,
    *,
    image_name: str,
    image_format: str,
    size_mb: int,
    preallocation: str | None = None,
    cluster_size: int | None = None,
    refcount_bits: int | None = None,
    lazy_refcounts: str | None = None,
    subformat: str | None = None,
    static: str | None = None,
    zeroed_grain: str | None = None,
    confirm: bool | None = None,
    expected_plan_sha256: str | None = None,
) -> QemuImageCreateOutput:
    """Strictly validate QEMU catalog image create output and the visible plan digest."""
    try:
        if not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_OUTPUT_BYTES:
            raise ValueError("QEMU disk output exceeds its byte limit")
        payload = json.loads(
            value,
            object_pairs_hook=_reject_duplicate_qemu_keys,
            parse_constant=_reject_qemu_json_constant,
        )
        if not isinstance(payload, dict):
            raise ValueError("QEMU disk output must be a JSON object")
        _validate_qemu_json_tree(payload)
        status = payload.get("status")
        if status not in _QEMU_IMAGE_CREATE_ADAPTERS:
            raise ValueError("QEMU image create output status is not supported")
        for key in ("existing_images", "observed_images"):
            records = payload.get(key)
            if records is not None:
                if not isinstance(records, list):
                    raise ValueError("QEMU image catalog observations must be arrays")
                for record in records:
                    if type(record) is not dict:
                        raise ValueError("QEMU image catalog observation must be an object")
        result = _QEMU_IMAGE_CREATE_ADAPTERS[status].validate_python(payload, strict=True)
        if isinstance(result, QemuDiskInvalidResponseOutput):
            return result
        if confirm is not None and type(confirm) is not bool and not (
            isinstance(result, QemuImageCreateErrorOutput)
            and result.status == "invalid_parameters"
        ):
            raise ValueError("QEMU image confirm input must be boolean")
        if expected_plan_sha256 is not None and (
            not isinstance(expected_plan_sha256, str)
            or re.fullmatch(_SHA256_PATTERN, expected_plan_sha256) is None
        ) and not (
            isinstance(result, QemuImageCreateErrorOutput)
            and result.status == "invalid_parameters"
        ):
            raise ValueError("QEMU image confirmation digest input is invalid")
        parameters = getattr(result, "parameters", None)
        target = getattr(result, "target", None)
        if target is not None and target.filename != image_name:
            raise ValueError("QEMU image output filename does not match the request")
        if parameters is not None:
            _validate_qemu_image_request_parameters(
                parameters,
                image_format=image_format,
                size_mb=size_mb,
                preallocation=preallocation,
                cluster_size=cluster_size,
                refcount_bits=refcount_bits,
                lazy_refcounts=lazy_refcounts,
                subformat=subformat,
                static=static,
                zeroed_grain=zeroed_grain,
            )
        if isinstance(result, QemuImageCreatePreviewOutput):
            if confirm is not None and type(confirm) is not bool:
                raise ValueError("QEMU image confirm input must be boolean")
            if type(size_mb) is not int:
                raise ValueError("QEMU image size input must be an integer")
            if any(
                value_in is not None and type(value_in) is not int
                for value_in in (cluster_size, refcount_bits)
            ):
                raise ValueError("QEMU image integer options must be integers")
            if result.status == "preview" and confirm is not False:
                raise ValueError("QEMU image preview requires confirm=false")
            if result.status == "stale_plan":
                if confirm is not True or expected_plan_sha256 is None:
                    raise ValueError("QEMU stale plan requires a confirmed preview digest")
                if re.fullmatch(_SHA256_PATTERN, expected_plan_sha256) is None:
                    raise ValueError("QEMU stale plan used an invalid confirmation digest")
                if expected_plan_sha256.casefold() == result.plan_sha256.casefold():
                    raise ValueError("QEMU stale plan digest must differ from the confirmed digest")
        elif isinstance(result, QemuImageCreatedOutput):
            if confirm is not True:
                raise ValueError("QEMU image create output requires confirm=true")
            if expected_plan_sha256 is not None and (
                re.fullmatch(_SHA256_PATTERN, expected_plan_sha256) is None
            ):
                raise ValueError("QEMU image create used an invalid confirmation digest")
            if confirm is True and expected_plan_sha256 is None:
                raise ValueError("QEMU image create is missing its confirmation digest")
            if expected_plan_sha256 is not None and (
                result.plan_sha256.casefold() != expected_plan_sha256.casefold()
            ):
                raise ValueError("QEMU image create plan does not match the confirmed digest")
            expected_warnings = _qemu_image_warnings_from_request(
                image_format=image_format, preallocation=preallocation
            )
            if result.warnings != expected_warnings:
                raise ValueError("QEMU image create warnings do not match the request")
        elif isinstance(result, QemuImageCreateErrorOutput):
            if result.image_name is not None and result.image_name != image_name:
                raise ValueError("QEMU image error target does not match the request")
            if result.status == "confirmation_required":
                if confirm is not True or expected_plan_sha256 is not None:
                    raise ValueError("QEMU confirmation-required output does not match the request")
                if result.preview is None or result.preview.target.filename != image_name:
                    raise ValueError("QEMU confirmation preview does not match the request")
                _validate_qemu_image_request_parameters(
                    result.preview.parameters,
                    image_format=image_format,
                    size_mb=size_mb,
                    preallocation=preallocation,
                    cluster_size=cluster_size,
                    refcount_bits=refcount_bits,
                    lazy_refcounts=lazy_refcounts,
                    subformat=subformat,
                    static=static,
                    zeroed_grain=zeroed_grain,
                )
                if result.preview.warnings != _qemu_image_warnings_from_request(
                    image_format=image_format, preallocation=preallocation
                ):
                    raise ValueError("QEMU confirmation preview warnings do not match the request")
            elif result.status in {
                "creation_outcome_unknown",
                "image_present_after_request_error",
                "creation_not_observed",
                "creation_accepted_unverified",
                "creation_ambiguous",
            }:
                if confirm is not True:
                    raise ValueError("QEMU image mutation outcome requires confirm=true")
                if expected_plan_sha256 is not None and (
                    re.fullmatch(_SHA256_PATTERN, expected_plan_sha256) is None
                ):
                    raise ValueError("QEMU image create used an invalid confirmation digest")
                if confirm is True and expected_plan_sha256 is None:
                    raise ValueError("QEMU image outcome is missing its confirmation digest")
                if expected_plan_sha256 is not None and (
                    result.plan_sha256.casefold() != expected_plan_sha256.casefold()
                ):
                    raise ValueError(
                        "QEMU image outcome plan does not match the confirmed digest"
                    )
        return result
    except (TypeError, ValueError, OverflowError, ValidationError, RecursionError):
        return _INVALID_QEMU_DISK_OUTPUT


def _validate_qemu_image_request_parameters(
    parameters: QemuImageParametersOutput,
    *,
    image_format: str,
    size_mb: int,
    preallocation: str | None,
    cluster_size: int | None,
    refcount_bits: int | None,
    lazy_refcounts: str | None,
    subformat: str | None,
    static: str | None,
    zeroed_grain: str | None,
) -> None:
    if type(size_mb) is not int or any(
        value_in is not None and type(value_in) is not int
        for value_in in (cluster_size, refcount_bits)
    ):
        raise ValueError("QEMU image integer settings must be integers")
    expected_parameters = {"format": image_format, "size": size_mb}
    for key, value_in in {
        "preallocation": preallocation,
        "cluster_size": cluster_size,
        "refcount_bits": refcount_bits,
        "lazy_refcounts": lazy_refcounts,
        "subformat": subformat,
        "static": static,
        "zeroed_grain": zeroed_grain,
    }.items():
        if value_in is not None:
            expected_parameters[key] = value_in
    if parameters.model_dump(mode="json", exclude_unset=True) != expected_parameters:
        raise ValueError("QEMU image parameters do not match the request")


def _qemu_image_warnings_from_request(
    *, image_format: str, preallocation: str | None
) -> list[str]:
    warnings: list[str] = []
    if image_format == "raw":
        warnings.append(_IMAGE_RAW_WARNING)
    if preallocation == "full":
        warnings.append(_IMAGE_FULL_PREALLOCATION_WARNING)
    warnings.append(_IMAGE_SCOPE_WARNING)
    return warnings


def _qemu_node_disk_parameters_from_request(
    *,
    image_format: str,
    size_mb: int,
    preallocation: str | None,
    cluster_size: int | None,
    refcount_bits: int | None,
    lazy_refcounts: str | None,
    subformat: str | None,
    static: str | None,
    zeroed_grain: str | None,
) -> QemuImageParametersOutput:
    values: dict[str, object] = {"format": image_format, "size": size_mb}
    values.update(
        {
            key: value
            for key, value in {
                "preallocation": preallocation,
                "cluster_size": cluster_size,
                "refcount_bits": refcount_bits,
                "lazy_refcounts": lazy_refcounts,
                "subformat": subformat,
                "static": static,
                "zeroed_grain": zeroed_grain,
            }.items()
            if value is not None
        }
    )
    return QemuImageParametersOutput.model_validate(values, strict=True)


def _validate_qemu_node_disk_target(
    target: QemuNodeDiskTargetOutput,
    *,
    project_id: str,
    node_name: str,
    disk_name: str,
    require_disk_name: bool = True,
) -> None:
    if target.project_id != project_id or target.name != node_name or target.node_type != "qemu":
        raise ValueError("QEMU node disk target does not match the current project and node")
    if require_disk_name and target.disk_name != disk_name:
        raise ValueError("QEMU node disk target filename does not match the request")
    if not require_disk_name and target.disk_name is not None:
        raise ValueError("QEMU node-not-stopped target must omit the requested disk filename")


def _validate_qemu_node_disk_sidecar(
    sidecar: QemuNodeDiskSidecarOutput | None, *, disk_name: str
) -> None:
    if sidecar is not None and sidecar.filename.casefold() != f"{disk_name}.md5sum".casefold():
        raise ValueError("QEMU node disk sidecar does not match the requested basename")


def _validate_qemu_delete_remaining_files(
    files: list[QemuNodeDiskDeleteFileOutput], *, disk_name: str
) -> None:
    sidecar_name = f"{disk_name}.md5sum".casefold()
    for file in files:
        filename = file.filename.casefold()
        if filename == sidecar_name:
            if isinstance(file, QemuNodeDiskSidecarOutput):
                _validate_qemu_node_disk_sidecar(file, disk_name=disk_name)
        elif filename != disk_name.casefold():
            raise ValueError("QEMU delete remaining file does not match the disk or its sidecar")


def structure_qemu_node_disk_create_output(
    value: str,
    *,
    current_project_id: str | None,
    node_name: str,
    disk_name: str,
    image_format: str,
    size_mb: int,
    preallocation: str | None = None,
    cluster_size: int | None = None,
    refcount_bits: int | None = None,
    lazy_refcounts: str | None = None,
    subformat: str | None = None,
    static: str | None = None,
    zeroed_grain: str | None = None,
    confirm: bool | None = None,
    expected_plan_sha256: str | None = None,
) -> QemuNodeDiskCreateOutput:
    """Strictly validate node-local QEMU disk output and its visible plan digest."""
    try:
        if not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_OUTPUT_BYTES:
            raise ValueError("QEMU disk output exceeds its byte limit")
        payload = json.loads(
            value,
            object_pairs_hook=_reject_duplicate_qemu_keys,
            parse_constant=_reject_qemu_json_constant,
        )
        if not isinstance(payload, dict):
            raise ValueError("QEMU node disk output must be a JSON object")
        _validate_qemu_json_tree(payload)
        status = payload.get("status")
        if status not in _QEMU_NODE_DISK_CREATE_ADAPTERS:
            raise ValueError("QEMU node disk create output status is not supported")
        for key in ("existing_files", "observed_files"):
            records = payload.get(key)
            if records is not None:
                if not isinstance(records, list):
                    raise ValueError("QEMU node disk file observations must be arrays")
                if any(type(record) is not dict for record in records):
                    raise ValueError("QEMU node disk file observation must be an object")
        result = _QEMU_NODE_DISK_CREATE_ADAPTERS[status].validate_python(payload, strict=True)
        if isinstance(result, QemuDiskInvalidResponseOutput):
            return result
        if confirm is not None and type(confirm) is not bool and not (
            isinstance(result, QemuNodeDiskCreateErrorOutput)
            and result.status == "invalid_parameters"
        ):
            raise ValueError("QEMU node disk confirm input must be boolean")
        if expected_plan_sha256 is not None and (
            not isinstance(expected_plan_sha256, str)
            or re.fullmatch(_SHA256_PATTERN, expected_plan_sha256) is None
        ) and not (
            isinstance(result, QemuNodeDiskCreateErrorOutput)
            and result.status == "invalid_parameters"
        ):
            raise ValueError("QEMU node disk confirmation digest input is invalid")

        project_missing = not isinstance(current_project_id, str) or not current_project_id
        if project_missing:
            if not isinstance(result, QemuNodeDiskCreateErrorOutput) or result.status != "project_not_found":
                raise ValueError("QEMU node disk output does not match the missing project context")
            return result
        try:
            expected_project_id = str(UUID(current_project_id))
        except (ValueError, TypeError, AttributeError):
            if not isinstance(result, QemuNodeDiskCreateErrorOutput) or result.status != "invalid_project":
                raise ValueError("QEMU node disk output does not match the invalid project context")
            return result
        if isinstance(result, QemuNodeDiskCreateErrorOutput) and result.status in {
            "project_not_found",
            "invalid_project",
        }:
            raise ValueError("QEMU node disk output reports an incorrect project-context error")
        invalid_request_error: str | None = None
        invalid_request_has_code = True
        try:
            if (
                not isinstance(disk_name, str)
                or re.fullmatch(_IMAGE_NAME_PATTERN, disk_name) is None
                or disk_name in {".", ".."}
            ):
                raise ValueError("invalid disk name")
            parameters = _qemu_node_disk_parameters_from_request(
                image_format=image_format,
                size_mb=size_mb,
                preallocation=preallocation,
                cluster_size=cluster_size,
                refcount_bits=refcount_bits,
                lazy_refcounts=lazy_refcounts,
                subformat=subformat,
                static=static,
                zeroed_grain=zeroed_grain,
            )
        except (TypeError, ValueError, ValidationError):
            invalid_request_error = (
                "One or more QEMU disk settings are invalid or outside the supported limits."
            )
        if invalid_request_error is None and (not isinstance(node_name, str) or not node_name.strip()):
            invalid_request_error = "node_name must be a non-empty exact node name"
            invalid_request_has_code = False
        if invalid_request_error is None and type(confirm) is not bool:
            invalid_request_error = "confirm must be boolean"
        if invalid_request_error is None and expected_plan_sha256 is not None and (
            not isinstance(expected_plan_sha256, str)
            or re.fullmatch(_SHA256_PATTERN, expected_plan_sha256) is None
        ):
            invalid_request_error = (
                "expected_plan_sha256 must be a 64-character SHA-256 hexadecimal value"
            )
        if invalid_request_error is not None:
            if (
                not isinstance(result, QemuNodeDiskCreateErrorOutput)
                or result.status != "invalid_parameters"
                or result.error != invalid_request_error
                or ("code" in result.model_fields_set) != invalid_request_has_code
            ):
                raise ValueError("QEMU node disk output does not match the invalid request")
            return result
        if isinstance(result, QemuNodeDiskCreateErrorOutput) and result.status == "invalid_parameters":
            raise ValueError("QEMU node disk output reports invalid parameters for a valid request")

        if isinstance(result, QemuNodeDiskCreatePreviewOutput):
            _validate_qemu_node_disk_target(
                result.target,
                project_id=expected_project_id,
                node_name=node_name,
                disk_name=disk_name,
            )
            _validate_qemu_image_request_parameters(
                result.parameters,
                image_format=image_format,
                size_mb=size_mb,
                preallocation=preallocation,
                cluster_size=cluster_size,
                refcount_bits=refcount_bits,
                lazy_refcounts=lazy_refcounts,
                subformat=subformat,
                static=static,
                zeroed_grain=zeroed_grain,
            )
            if result.warnings != _qemu_node_disk_warnings(image_format):
                raise ValueError("QEMU node disk warnings do not match the request")
            if result.status == "preview" and confirm is not False:
                raise ValueError("QEMU node disk preview requires confirm=false")
        elif isinstance(result, QemuNodeDiskCreatedOutput):
            _validate_qemu_node_disk_target(
                result.target,
                project_id=expected_project_id,
                node_name=node_name,
                disk_name=disk_name,
            )
            if confirm is not True or expected_plan_sha256 is None:
                raise ValueError("QEMU node disk create output requires a confirmed preview digest")
            if result.plan_sha256.casefold() != expected_plan_sha256.casefold():
                raise ValueError("QEMU node disk create plan does not match the confirmed digest")
            if result.warnings != _qemu_node_disk_warnings(image_format):
                raise ValueError("QEMU node disk create warnings do not match the request")
        elif isinstance(result, QemuNodeDiskCreateErrorOutput):
            if result.status == "preflight_failed":
                if result.project_id != expected_project_id or result.node_name != node_name:
                    raise ValueError("QEMU node disk preflight error target does not match the request")
            elif result.status == "node_not_stopped":
                if result.target is None:
                    raise ValueError("QEMU node-not-stopped output is missing its target")
                _validate_qemu_node_disk_target(
                    result.target,
                    project_id=expected_project_id,
                    node_name=node_name,
                    disk_name=disk_name,
                    require_disk_name=False,
                )
            elif result.status == "confirmation_required":
                if confirm is not True or expected_plan_sha256 is not None or result.preview is None:
                    raise ValueError("QEMU node disk confirmation-required output does not match the request")
                _validate_qemu_node_disk_target(
                    result.preview.target,
                    project_id=expected_project_id,
                    node_name=node_name,
                    disk_name=disk_name,
                )
                _validate_qemu_image_request_parameters(
                    result.preview.parameters,
                    image_format=image_format,
                    size_mb=size_mb,
                    preallocation=preallocation,
                    cluster_size=cluster_size,
                    refcount_bits=refcount_bits,
                    lazy_refcounts=lazy_refcounts,
                    subformat=subformat,
                    static=static,
                    zeroed_grain=zeroed_grain,
                )
                if result.preview.warnings != _qemu_node_disk_warnings(image_format):
                    raise ValueError("QEMU node disk confirmation preview warnings do not match the request")
            elif result.status == "stale_plan":
                if result.target is None or result.existing_files is None:
                    raise ValueError("QEMU stale-plan output is missing refreshed state")
                _validate_qemu_node_disk_target(
                    result.target,
                    project_id=expected_project_id,
                    node_name=node_name,
                    disk_name=disk_name,
                )
                if confirm is not True or expected_plan_sha256 is None:
                    raise ValueError("QEMU stale node disk plan requires a confirmed preview digest")
                expected_current_plan = _qemu_node_disk_create_plan_sha256(
                    result.target, parameters, result.existing_files
                )
                if result.plan_sha256 is None or result.plan_sha256.casefold() != expected_current_plan:
                    raise ValueError("QEMU stale node disk digest does not match its refreshed state")
                if result.plan_sha256.casefold() == expected_plan_sha256.casefold():
                    raise ValueError("QEMU stale node disk digest must differ from the confirmed digest")
            elif result.status in {
                "creation_outcome_unknown",
                "disk_present_after_request_error",
                "creation_not_observed",
                "creation_accepted_unverified",
                "creation_ambiguous",
            }:
                if (
                    result.project_id != expected_project_id
                    or result.node_name != node_name
                    or result.disk_name != disk_name
                ):
                    raise ValueError("QEMU node disk mutation outcome target does not match the request")
                if confirm is not True or expected_plan_sha256 is None:
                    raise ValueError("QEMU node disk mutation outcome requires confirm=true and its plan digest")
                if result.plan_sha256 is None or (
                    result.plan_sha256.casefold() != expected_plan_sha256.casefold()
                ):
                    raise ValueError("QEMU node disk mutation plan does not match the confirmed digest")
        return result
    except (TypeError, ValueError, OverflowError, ValidationError, RecursionError):
        return _INVALID_QEMU_DISK_OUTPUT


def structure_qemu_node_disk_resize_output(
    value: str,
    *,
    current_project_id: str | None,
    node_name: str,
    disk_name: str,
    extend_mb: int,
    confirm: bool | None = None,
    expected_plan_sha256: str | None = None,
) -> QemuNodeDiskResizeOutput:
    """Strictly validate QEMU resize outcomes without asserting virtual capacity."""
    try:
        if not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_OUTPUT_BYTES:
            raise ValueError("QEMU disk output exceeds its byte limit")
        payload = json.loads(
            value,
            object_pairs_hook=_reject_duplicate_qemu_keys,
            parse_constant=_reject_qemu_json_constant,
        )
        if not isinstance(payload, dict):
            raise ValueError("QEMU resize output must be a JSON object")
        _validate_qemu_json_tree(payload)
        status = payload.get("status")
        if status not in _QEMU_NODE_DISK_RESIZE_ADAPTERS:
            raise ValueError("QEMU node disk resize output status is not supported")
        for key in (
            "references",
            "other_node_references",
            "other_node_references_after_request",
            "possible_references_after_request",
        ):
            records = payload.get(key)
            if records is not None:
                if not isinstance(records, list) or any(type(record) is not dict for record in records):
                    raise ValueError("QEMU resize reference observations must be arrays of objects")
        result = _QEMU_NODE_DISK_RESIZE_ADAPTERS[status].validate_python(payload, strict=True)
        if isinstance(result, QemuDiskInvalidResponseOutput):
            return result
        if confirm is not None and type(confirm) is not bool and not (
            isinstance(result, QemuNodeDiskResizeErrorOutput)
            and result.status == "invalid_parameters"
        ):
            raise ValueError("QEMU resize confirm input must be boolean")
        if expected_plan_sha256 is not None and (
            not isinstance(expected_plan_sha256, str)
            or re.fullmatch(_SHA256_PATTERN, expected_plan_sha256) is None
        ) and not (
            isinstance(result, QemuNodeDiskResizeErrorOutput)
            and result.status == "invalid_parameters"
        ):
            raise ValueError("QEMU resize confirmation digest input is invalid")

        project_missing = not isinstance(current_project_id, str) or not current_project_id
        if project_missing:
            if not isinstance(result, QemuNodeDiskResizeErrorOutput) or result.status != "project_not_found":
                raise ValueError("QEMU resize output does not match the missing project context")
            return result
        try:
            expected_project_id = str(UUID(current_project_id))
        except (ValueError, TypeError, AttributeError):
            if not isinstance(result, QemuNodeDiskResizeErrorOutput) or result.status != "invalid_project":
                raise ValueError("QEMU resize output does not match the invalid project context")
            return result
        if isinstance(result, QemuNodeDiskResizeErrorOutput) and result.status in {
            "project_not_found",
            "invalid_project",
        }:
            raise ValueError("QEMU resize output reports an incorrect project-context error")

        invalid_request_error: str | None = None
        invalid_request_has_code = True
        if not isinstance(node_name, str) or not node_name.strip():
            invalid_request_error = "node_name must be a non-empty exact node name"
            invalid_request_has_code = False
        elif (
            not isinstance(disk_name, str)
            or re.fullmatch(_IMAGE_NAME_PATTERN, disk_name) is None
            or disk_name in {".", ".."}
        ):
            invalid_request_error = "disk_name must be a safe filename-only ASCII basename"
        elif type(extend_mb) is not int or not 1 <= extend_mb <= _MAX_SIZE_MB:
            invalid_request_error = f"extend_mb must be an integer from 1 to {_MAX_SIZE_MB} MiB"
        elif type(confirm) is not bool:
            invalid_request_error = "confirm must be boolean"
        elif expected_plan_sha256 is not None and (
            not isinstance(expected_plan_sha256, str)
            or re.fullmatch(_SHA256_PATTERN, expected_plan_sha256) is None
        ):
            invalid_request_error = (
                "expected_plan_sha256 must be a 64-character SHA-256 hexadecimal value"
            )
        if invalid_request_error is not None:
            if (
                not isinstance(result, QemuNodeDiskResizeErrorOutput)
                or result.status != "invalid_parameters"
                or result.error != invalid_request_error
                or ("code" in result.model_fields_set) != invalid_request_has_code
            ):
                raise ValueError("QEMU resize output does not match the invalid request")
            return result
        if isinstance(result, QemuNodeDiskResizeErrorOutput) and result.status == "invalid_parameters":
            raise ValueError("QEMU resize output reports invalid parameters for a valid request")

        if isinstance(result, QemuNodeDiskResizePreviewOutput):
            _validate_qemu_node_disk_target(
                result.target,
                project_id=expected_project_id,
                node_name=node_name,
                disk_name=disk_name,
            )
            if result.extend_mb != extend_mb or confirm is not False:
                raise ValueError("QEMU resize preview does not match the requested extension/confirmation")
        elif isinstance(result, QemuNodeDiskResizeAcceptedOutput):
            _validate_qemu_node_disk_target(
                result.target,
                project_id=expected_project_id,
                node_name=node_name,
                disk_name=disk_name,
            )
            if result.extend_mb != extend_mb:
                raise ValueError("QEMU resize acknowledgement extension does not match the request")
            if confirm is not True or expected_plan_sha256 is None:
                raise ValueError("QEMU resize acknowledgement requires confirm=true and its plan digest")
            if result.plan_sha256.casefold() != expected_plan_sha256.casefold():
                raise ValueError("QEMU resize plan does not match the confirmed digest")
        elif isinstance(result, QemuNodeDiskResizeErrorOutput):
            if result.status == "preflight_failed":
                if (
                    result.project_id != expected_project_id
                    or result.node_name != node_name
                    or result.disk_name != disk_name
                ):
                    raise ValueError("QEMU resize preflight error target does not match the request")
            elif result.status in {
                "node_not_stopped",
                "disk_referenced_elsewhere",
                "linked_clone_overlay_present",
                "linked_clone_state_unknown",
            }:
                if result.target is None:
                    raise ValueError("QEMU resize blocker is missing its target")
                _validate_qemu_node_disk_target(
                    result.target,
                    project_id=expected_project_id,
                    node_name=node_name,
                    disk_name=disk_name,
                )
                if result.status != "node_not_stopped" and result.target.status != "stopped":
                    raise ValueError("QEMU resize blocker does not match the stopped-node preflight")
            elif result.status == "confirmation_required":
                if confirm is not True or expected_plan_sha256 is not None or result.preview is None:
                    raise ValueError("QEMU resize confirmation-required output does not match the request")
                _validate_qemu_node_disk_target(
                    result.preview.target,
                    project_id=expected_project_id,
                    node_name=node_name,
                    disk_name=disk_name,
                )
                if result.preview.extend_mb != extend_mb:
                    raise ValueError("QEMU resize confirmation preview extension does not match the request")
            elif result.status == "stale_plan":
                if result.target is None or result.current_file is None:
                    raise ValueError("QEMU stale resize output is missing refreshed state")
                _validate_qemu_node_disk_target(
                    result.target,
                    project_id=expected_project_id,
                    node_name=node_name,
                    disk_name=disk_name,
                )
                if confirm is not True or expected_plan_sha256 is None:
                    raise ValueError("QEMU stale resize plan requires a confirmed preview digest")
                if result.plan_sha256 is None or (
                    result.plan_sha256.casefold() == expected_plan_sha256.casefold()
                ):
                    raise ValueError("QEMU stale resize plan must differ from the confirmed digest")
            elif result.status in {"resize_outcome_unknown", "resize_accepted_unverified"}:
                if (
                    result.project_id != expected_project_id
                    or result.node_name != node_name
                    or result.disk_name != disk_name
                ):
                    raise ValueError("QEMU resize outcome target does not match the request")
                if confirm is not True or expected_plan_sha256 is None:
                    raise ValueError("QEMU resize outcome requires confirm=true and its plan digest")
                if result.plan_sha256 is None or (
                    result.plan_sha256.casefold() != expected_plan_sha256.casefold()
                ):
                    raise ValueError("QEMU resize outcome plan does not match the confirmed digest")
        return result
    except (TypeError, ValueError, OverflowError, ValidationError, RecursionError):
        return _INVALID_QEMU_DISK_OUTPUT


def structure_qemu_node_disk_delete_output(
    value: str,
    *,
    current_project_id: str | None,
    node_name: str,
    disk_name: str,
    confirm: bool | None = None,
    expected_plan_sha256: str | None = None,
) -> QemuNodeDiskDeleteOutput:
    """Strictly validate QEMU node-local disk deletion outcomes without claiming causality."""
    try:
        if not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_OUTPUT_BYTES:
            raise ValueError("QEMU disk output exceeds its byte limit")
        payload = json.loads(
            value,
            object_pairs_hook=_reject_duplicate_qemu_keys,
            parse_constant=_reject_qemu_json_constant,
        )
        if not isinstance(payload, dict):
            raise ValueError("QEMU node disk delete output must be a JSON object")
        _validate_qemu_json_tree(payload)
        status = payload.get("status")
        if status not in _QEMU_NODE_DISK_DELETE_ADAPTERS:
            raise ValueError("QEMU node disk delete output status is not supported")
        for key in ("other_node_references", "remaining_files"):
            records = payload.get(key)
            if records is not None and (
                not isinstance(records, list) or any(type(record) is not dict for record in records)
            ):
                raise ValueError("QEMU delete observations must be arrays of objects")
        result = _QEMU_NODE_DISK_DELETE_ADAPTERS[status].validate_python(payload, strict=True)
        if isinstance(result, QemuDiskInvalidResponseOutput):
            return result

        project_missing = not isinstance(current_project_id, str) or not current_project_id
        if project_missing:
            if not isinstance(result, QemuNodeDiskDeleteErrorOutput) or result.status != "project_not_found":
                raise ValueError("QEMU delete output does not match the missing project context")
            return result
        try:
            expected_project_id = str(UUID(current_project_id))
        except (ValueError, TypeError, AttributeError):
            if not isinstance(result, QemuNodeDiskDeleteErrorOutput) or result.status != "invalid_project":
                raise ValueError("QEMU delete output does not match the invalid project context")
            return result
        if isinstance(result, QemuNodeDiskDeleteErrorOutput) and result.status in {
            "project_not_found",
            "invalid_project",
        }:
            raise ValueError("QEMU delete output reports an incorrect project-context error")

        invalid_request_error: str | None = None
        invalid_request_has_code = True
        if not isinstance(node_name, str) or not node_name.strip():
            invalid_request_error = "node_name must be a non-empty exact node name"
            invalid_request_has_code = False
        elif (
            not isinstance(disk_name, str)
            or re.fullmatch(_IMAGE_NAME_PATTERN, disk_name) is None
            or disk_name in {".", ".."}
        ):
            invalid_request_error = "disk_name must be a safe filename-only ASCII basename"
        elif type(confirm) is not bool:
            invalid_request_error = "confirm must be boolean"
        elif expected_plan_sha256 is not None and (
            not isinstance(expected_plan_sha256, str)
            or re.fullmatch(_SHA256_PATTERN, expected_plan_sha256) is None
        ):
            invalid_request_error = (
                "expected_plan_sha256 must be a 64-character SHA-256 hexadecimal value"
            )
        if invalid_request_error is not None:
            if (
                not isinstance(result, QemuNodeDiskDeleteErrorOutput)
                or result.status != "invalid_parameters"
                or result.error != invalid_request_error
                or ("code" in result.model_fields_set) != invalid_request_has_code
            ):
                raise ValueError("QEMU delete output does not match the invalid request")
            return result
        if isinstance(result, QemuNodeDiskDeleteErrorOutput) and result.status == "invalid_parameters":
            raise ValueError("QEMU delete output reports invalid parameters for a valid request")

        if isinstance(result, QemuNodeDiskDeletePreviewOutput):
            _validate_qemu_node_disk_target(
                result.target,
                project_id=expected_project_id,
                node_name=node_name,
                disk_name=disk_name,
            )
            if confirm is not False:
                raise ValueError("QEMU delete preview requires confirm=false")
        elif isinstance(result, QemuNodeDiskDeletedOutput):
            _validate_qemu_node_disk_target(
                result.target,
                project_id=expected_project_id,
                node_name=node_name,
                disk_name=disk_name,
            )
            if confirm is not True or expected_plan_sha256 is None:
                raise ValueError("QEMU delete success requires confirm=true and its plan digest")
            if result.plan_sha256.casefold() != expected_plan_sha256.casefold():
                raise ValueError("QEMU delete plan does not match the confirmed digest")
        elif isinstance(result, QemuNodeDiskDeleteErrorOutput):
            if result.status == "preflight_failed":
                if (
                    result.project_id != expected_project_id
                    or result.node_name != node_name
                    or result.disk_name != disk_name
                ):
                    raise ValueError("QEMU delete preflight error target does not match the request")
                repeat_message = (
                    "Unable to repeat the disk/reference preflight. No request was sent."
                )
                if result.error == repeat_message and (
                    confirm is not True or expected_plan_sha256 is None
                ):
                    raise ValueError("QEMU repeated delete preflight does not match confirmation state")
            elif result.status in {
                "node_not_stopped",
                "disk_referenced",
                "linked_clone_overlay_present",
                "linked_clone_state_unknown",
            }:
                if result.target is None:
                    raise ValueError("QEMU delete blocker is missing its target")
                _validate_qemu_node_disk_target(
                    result.target,
                    project_id=expected_project_id,
                    node_name=node_name,
                    disk_name=disk_name,
                )
            elif result.status == "confirmation_required":
                if confirm is not True or expected_plan_sha256 is not None or result.preview is None:
                    raise ValueError("QEMU delete confirmation-required output does not match the request")
                _validate_qemu_node_disk_target(
                    result.preview.target,
                    project_id=expected_project_id,
                    node_name=node_name,
                    disk_name=disk_name,
                )
            elif result.status == "stale_plan":
                if result.target is None or result.file is None or result.target.disk_name is None:
                    raise ValueError("QEMU stale delete output is missing refreshed state")
                _validate_qemu_node_disk_target(
                    result.target,
                    project_id=expected_project_id,
                    node_name=node_name,
                    disk_name=disk_name,
                )
                _validate_qemu_node_disk_sidecar(result.md5_sidecar, disk_name=disk_name)
                if confirm is not True or expected_plan_sha256 is None:
                    raise ValueError("QEMU stale delete plan requires a confirmed preview digest")
                if result.plan_sha256 is None or (
                    result.plan_sha256.casefold() == expected_plan_sha256.casefold()
                ):
                    raise ValueError("QEMU stale delete plan must differ from the confirmed digest")
            elif result.status in {
                "delete_outcome_unknown",
                "absent_after_request_error",
                "delete_accepted_unverified",
            }:
                if result.target is not None:
                    _validate_qemu_node_disk_target(
                        result.target,
                        project_id=expected_project_id,
                        node_name=node_name,
                        disk_name=disk_name,
                    )
                elif (
                    result.project_id != expected_project_id
                    or result.node_name != node_name
                    or result.disk_name != disk_name
                ):
                    raise ValueError("QEMU delete outcome target does not match the request")
                if confirm is not True or expected_plan_sha256 is None:
                    raise ValueError("QEMU delete outcome requires confirm=true and its plan digest")
                if result.plan_sha256 is None or (
                    result.plan_sha256.casefold() != expected_plan_sha256.casefold()
                ):
                    raise ValueError("QEMU delete plan does not match the confirmed digest")
        return result
    except (TypeError, ValueError, OverflowError, ValidationError, RecursionError):
        return _INVALID_QEMU_DISK_OUTPUT
