"""Strict structured outputs for bounded project archive actions."""

from __future__ import annotations

import json
import re
from typing import Annotated, Literal, Union
from urllib.parse import urlsplit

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


_MAX_OUTPUT_BYTES = 2 * 1024**2
_MAX_ARCHIVE_BYTES = 100 * 1024**3
_MAX_TOTAL_BYTES = 1_024 * 1024**3
_MAX_ENTRIES = 100_000
_MAX_MEMBER_NAME_CHARS = 1_024
_MAX_LISTED_MEMBERS = 1_000
_MAX_DEPENDENCIES = 1_000
_MAX_PROJECT_RECORDS = 20_000
_UUID_PATTERN = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
_SHA256_PATTERN = r"^[0-9a-f]{64}$"


class _ArchiveOutputModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        serialized = handler(self)
        if not isinstance(serialized, dict):
            return serialized
        return {key: value for key, value in serialized.items() if key in self.model_fields_set}


ArchiveUuid = Annotated[StrictStr, Field(pattern=_UUID_PATTERN, min_length=36, max_length=36)]
ArchiveSha256 = Annotated[StrictStr, Field(pattern=_SHA256_PATTERN, min_length=64, max_length=64)]
ArchiveCount = Annotated[StrictInt, Field(ge=0, le=_MAX_ENTRIES)]
ArchiveBytes = Annotated[StrictInt, Field(ge=0, le=_MAX_TOTAL_BYTES)]
ArchiveOmittedCount = Annotated[StrictInt, Field(ge=0, le=_MAX_PROJECT_RECORDS * 13)]


class ProjectArchiveInspectFileOutput(_ArchiveOutputModel):
    file_name: Annotated[StrictStr, Field(min_length=1, max_length=255)]
    local_path_exposed: Literal[False]
    compressed_bytes: Annotated[StrictInt, Field(ge=0, le=_MAX_ARCHIVE_BYTES)]
    sha256: ArchiveSha256
    format: Literal["ZIP; member payload CRC, size and decompression verified"]

    @model_validator(mode="after")
    def require_basename(self):
        if "/" in self.file_name or "\\" in self.file_name or self.file_name in {".", ".."}:
            raise ValueError("archive file name must not contain a path")
        return self


class ProjectArchiveInspectIntegrityOutput(_ArchiveOutputModel):
    central_directory: Literal["valid_and_bounded"]
    local_records: Literal["non_overlapping_and_validated"]
    member_payloads: Literal["all_decompressed_and_checked"]
    symbolic_links: Literal["relative_contained_targets_only"]


class ProjectArchiveAssetReferenceOutput(_ArchiveOutputModel):
    field: Literal[
        "hda_disk_image",
        "hdb_disk_image",
        "hdc_disk_image",
        "hdd_disk_image",
        "cdrom_image",
        "kernel_image",
        "initrd",
        "bios_image",
        "image",
        "docker_image",
        "vmname",
        "vmx_path",
        "iou_image",
        "path",
    ]
    basename: Annotated[StrictStr, Field(min_length=1, max_length=255)]
    availability: Literal["not_proven_by_archive"]

    @model_validator(mode="after")
    def require_basename(self):
        if "/" in self.basename or "\\" in self.basename or self.basename in {".", ".."}:
            raise ValueError("asset reference must be a basename")
        return self


class ProjectArchiveDependenciesOutput(_ArchiveOutputModel):
    template_ids: Annotated[list[ArchiveUuid], Field(max_length=_MAX_DEPENDENCIES)]
    template_ids_omitted: ArchiveCount
    compute_ids: Annotated[
        list[Union[ArchiveUuid, Literal["local", "vm"]]],
        Field(max_length=_MAX_DEPENDENCIES),
    ]
    compute_ids_omitted: ArchiveCount
    asset_basename_references: Annotated[
        list[ProjectArchiveAssetReferenceOutput], Field(max_length=_MAX_DEPENDENCIES)
    ]
    asset_references_omitted: ArchiveOmittedCount
    unknown_template_reference_count: ArchiveCount
    unknown_compute_reference_count: ArchiveCount
    coverage: Literal["archive metadata only; target-server availability is not checked"]


class ProjectArchiveTopologyCountsOutput(_ArchiveOutputModel):
    nodes: ArchiveCount
    links: ArchiveCount
    drawings: ArchiveCount
    computes: ArchiveCount


class ProjectArchiveProjectOutput(_ArchiveOutputModel):
    project_id: ArchiveUuid
    name: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    format_revision: Annotated[StrictInt, Field(ge=0)]
    gns3_version: Annotated[StrictStr, Field(max_length=64)]
    topology_counts: ProjectArchiveTopologyCountsOutput
    dependencies: ProjectArchiveDependenciesOutput
    sensitive_fields_omitted: Annotated[
        list[
            Literal[
                "node properties except allowlisted asset basenames",
                "variables and their values",
                "guest configuration and credentials",
                "drawing and link payloads",
                "project filesystem paths",
            ]
        ],
        Field(min_length=5, max_length=5),
    ]


class ProjectArchiveCategoryCountsOutput(_ArchiveOutputModel):
    files: ArchiveCount
    directories: ArchiveCount
    compressed_bytes: ArchiveBytes
    uncompressed_bytes: ArchiveBytes


class ProjectArchiveMemberSummaryOutput(_ArchiveOutputModel):
    entry_count: ArchiveCount
    central_directory_bytes: Annotated[StrictInt, Field(ge=0, le=64 * 1024**2)]
    file_count: ArchiveCount
    directory_count: ArchiveCount
    symlink_count: ArchiveCount
    total_uncompressed_bytes: ArchiveBytes
    categories: dict[
        Literal["project_metadata", "project_files", "images", "snapshots", "other"],
        ProjectArchiveCategoryCountsOutput,
    ]


class ProjectArchiveMemberOutput(_ArchiveOutputModel):
    path: Annotated[StrictStr, Field(min_length=1, max_length=_MAX_MEMBER_NAME_CHARS)]
    kind: Literal["directory", "symlink", "file"]
    category: Literal["project_metadata", "project_files", "images", "snapshots", "other"]
    compressed_bytes: ArchiveBytes
    uncompressed_bytes: ArchiveBytes
    compression_method: Literal[0, 8, 12, 14, 93]


class ProjectArchiveInspectSuccessOutput(_ArchiveOutputModel):
    status: Literal["inspected"]
    archive: ProjectArchiveInspectFileOutput
    integrity: ProjectArchiveInspectIntegrityOutput
    project: ProjectArchiveProjectOutput
    member_summary: ProjectArchiveMemberSummaryOutput
    members: Annotated[list[ProjectArchiveMemberOutput], Field(max_length=_MAX_LISTED_MEMBERS)] | None = None
    member_paths_omitted: ArchiveCount
    payload_contents_exposed: Literal[False] | None = None
    extraction_performed: Literal[False] | None = None
    elapsed_seconds: Annotated[StrictFloat, Field(ge=0.0, le=1_800.0)] | None = None
    output_truncated: Literal[True] | None = None


class ProjectArchiveInspectInputErrorOutput(_ArchiveOutputModel):
    error: Literal["file_path is required for action='inspect'"]


class ProjectArchiveInspectErrorOutput(_ArchiveOutputModel):
    error: Annotated[StrictStr, Field(min_length=1, max_length=512)]
    error_code: Annotated[StrictStr, Field(pattern=r"^[A-Z0-9_]{1,64}$", max_length=64)] | None
    details: Annotated[StrictStr, Field(max_length=4_096)] | None
    suggested_action: Annotated[StrictStr, Field(max_length=4_096)] | None
    context: None
    field: Annotated[StrictStr, Field(max_length=256)] | None
    operation_index: Annotated[StrictInt, Field(ge=0)] | None
    server_version: Annotated[StrictStr, Field(max_length=64)]
    timestamp: Annotated[StrictStr, Field(min_length=1, max_length=64)]


class ProjectArchiveInspectInvalidResponseOutput(_ArchiveOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["project_archive_inspect_output_invalid"]


ProjectArchiveInspectOutput = Union[
    ProjectArchiveInspectSuccessOutput,
    ProjectArchiveInspectInputErrorOutput,
    ProjectArchiveInspectErrorOutput,
    ProjectArchiveInspectInvalidResponseOutput,
]


ArchiveExportText = Annotated[StrictStr, Field(min_length=1, max_length=1_024)]
ArchiveLocalName = Annotated[
    StrictStr,
    Field(pattern=r"^[^/\\]{1,255}$", min_length=1, max_length=255),
]
ArchiveRootIndex = Annotated[StrictInt, Field(ge=0, le=100_000)]


class ProjectArchiveExportTargetOutput(_ArchiveOutputModel):
    server: Annotated[StrictStr, Field(max_length=512)] | None
    project_id: ArchiveUuid
    project_name: Annotated[StrictStr, Field(min_length=1, max_length=512)]
    project_status: Annotated[StrictStr, Field(min_length=1, max_length=64)]
    locked: StrictBool
    destination_file_name: ArchiveLocalName
    allowlist_root_index: ArchiveRootIndex
    node_count: ArchiveCount
    link_count: ArchiveCount
    drawing_count: ArchiveCount
    snapshot_count: ArchiveCount

    @model_validator(mode="after")
    def require_safe_origin_and_file_name(self):
        if self.server is not None:
            try:
                parts = urlsplit(self.server)
                if (
                    parts.scheme not in {"http", "https"}
                    or not parts.hostname
                    or parts.username is not None
                    or parts.password is not None
                    or parts.path
                    or parts.query
                    or parts.fragment
                ):
                    raise ValueError("server must be a sanitized HTTP origin")
                _ = parts.port
            except ValueError as exc:
                raise ValueError("server must be a sanitized HTTP origin") from exc
        if (
            "/" in self.destination_file_name
            or "\\" in self.destination_file_name
            or self.destination_file_name in {".", ".."}
            or not self.destination_file_name.casefold().endswith(".gns3project")
        ):
            raise ValueError("destination must be a basename")
        return self


class ProjectArchiveExportOptionsOutput(_ArchiveOutputModel):
    compression: Literal["ZIP_DEFLATED"]
    include_images: StrictBool
    include_snapshots: StrictBool
    max_compressed_bytes: Annotated[StrictInt, Field(ge=1, le=_MAX_ARCHIVE_BYTES)]


class ProjectArchiveExportPlanOutput(_ArchiveOutputModel):
    status: Literal["preview", "blocked", "confirmation_required", "plan_changed"]
    dry_run: Literal[True]
    target: ProjectArchiveExportTargetOutput
    archive_options: ProjectArchiveExportOptionsOutput
    blockers: Annotated[list[ArchiveExportText], Field(max_length=32)]
    effects: Annotated[list[ArchiveExportText], Field(min_length=4, max_length=4)]
    caveats: Annotated[list[ArchiveExportText], Field(min_length=5, max_length=5)]
    confirmation_required: Literal[True]
    plan_hmac_sha256: ArchiveSha256
    confirmation_scope: Literal["This process-local HMAC expires when the MCP server restarts."]
    message: ArchiveExportText
    next_action: ArchiveExportText


class ProjectArchiveExportFailureOutput(_ArchiveOutputModel):
    status: Literal[
        "blocked",
        "destination_exists",
        "blocked_by_policy",
        "destination_changed",
        "project_state_unknown",
        "project_changed_during_export",
        "timed_out",
        "archive_validation_failed",
        "success_with_warning",
        "failed_or_uncertain",
    ]
    local_archive_published: StrictBool
    message: ArchiveExportText
    retry_guidance: ArchiveExportText
    details: Annotated[StrictStr, Field(max_length=4_096)] | None = None
    controller_side_effect: Annotated[StrictStr, Field(max_length=256)] | None = None
    project_id: ArchiveUuid | None = None
    output_file_name: ArchiveLocalName | None = None
    allowlist_root_index: ArchiveRootIndex | None = None
    staged_archive_removed: StrictBool | None = None
    staging_file_name: ArchiveLocalName | None = None
    manual_cleanup_required: StrictBool | None = None

    @model_validator(mode="after")
    def validate_publication_and_cleanup(self):
        if self.status == "success_with_warning" and not self.local_archive_published:
            raise ValueError("success warning must identify a published archive")
        if self.local_archive_published:
            if self.output_file_name is None or self.allowlist_root_index is None:
                raise ValueError("published archive needs basename and allowlist index")
            if not self.output_file_name.casefold().endswith(".gns3project"):
                raise ValueError("published project archive has an invalid filename")
        elif self.output_file_name is not None:
            raise ValueError("unpublished archive must not report an output file")
        if self.staged_archive_removed is False:
            if (
                self.staging_file_name is None
                or self.allowlist_root_index is None
                or self.manual_cleanup_required is not True
            ):
                raise ValueError("uncleaned staging file needs safe cleanup metadata")
        elif self.staging_file_name is not None or self.manual_cleanup_required is True:
            raise ValueError("staging metadata conflicts with cleanup status")
        return self


class ProjectArchiveExportArchiveOutput(_ArchiveOutputModel):
    compressed_bytes: Annotated[StrictInt, Field(ge=1, le=_MAX_ARCHIVE_BYTES)]
    sha256: ArchiveSha256
    compression: Literal["ZIP_DEFLATED"]
    validated_by: Literal["project_archive C3b ZIP/ZIP64 member scanner"]


class ProjectArchiveExportSuccessOutput(_ArchiveOutputModel):
    status: Literal["success", "success_with_warning"]
    local_archive_published: Literal[True]
    output_file_name: ArchiveLocalName
    allowlist_root_index: ArchiveRootIndex
    project_id: ArchiveUuid
    project_name: Annotated[StrictStr, Field(min_length=1, max_length=512)]
    archive: ProjectArchiveExportArchiveOutput
    integrity: ProjectArchiveInspectIntegrityOutput
    project_manifest: ProjectArchiveProjectOutput
    member_summary: ProjectArchiveMemberSummaryOutput
    members: Annotated[list[ProjectArchiveMemberOutput], Field(max_length=_MAX_LISTED_MEMBERS)]
    member_paths_omitted: ArchiveCount
    staged_archive_removed: StrictBool
    staging_file_name: ArchiveLocalName | None = None
    manual_cleanup_required: StrictBool | None = None
    payload_contents_exposed: Literal[False]
    extraction_performed: Literal[False]
    images_included: StrictBool
    snapshots_included: StrictBool
    caveats: Annotated[list[ArchiveExportText], Field(min_length=2, max_length=2)]
    output_truncated: Literal[True] | None = None

    @model_validator(mode="after")
    def validate_identity_and_cleanup(self):
        if self.project_id != self.project_manifest.project_id:
            raise ValueError("export manifest does not match the requested project")
        if not self.output_file_name.casefold().endswith(".gns3project"):
            raise ValueError("published project archive has an invalid filename")
        if self.status == "success" and not self.staged_archive_removed:
            raise ValueError("success requires staging cleanup")
        if self.status == "success_with_warning" and self.staged_archive_removed:
            raise ValueError("success warning must identify incomplete staging cleanup")
        if self.staged_archive_removed:
            if self.staging_file_name is not None or self.manual_cleanup_required is True:
                raise ValueError("cleaned staging must not request manual cleanup")
        elif self.staging_file_name is None or self.manual_cleanup_required is not True:
            raise ValueError("uncleaned staging needs a basename and manual cleanup flag")
        return self


class ProjectArchiveExportInputErrorOutput(_ArchiveOutputModel):
    error: Literal["project_id and output_path are required for action='export'"]


class ProjectArchiveExportInvalidResponseOutput(_ArchiveOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["project_archive_export_output_invalid"]


ProjectArchiveExportOutput = Union[
    ProjectArchiveExportPlanOutput,
    ProjectArchiveExportFailureOutput,
    ProjectArchiveExportSuccessOutput,
    ProjectArchiveExportInputErrorOutput,
    ProjectArchiveInspectErrorOutput,
    ProjectArchiveExportInvalidResponseOutput,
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
    if budget[0] > 100_000 or depth > 24:
        raise ValueError("archive inspection output tree exceeds limits")
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str) or len(key) > 1_024:
                raise ValueError("invalid output object key")
            _check_json_tree(item, depth=depth + 1, budget=budget)
    elif isinstance(value, list):
        if len(value) > _MAX_ENTRIES:
            raise ValueError("archive inspection output array exceeds limits")
        for item in value:
            _check_json_tree(item, depth=depth + 1, budget=budget)
    elif isinstance(value, str) and len(value) > _MAX_OUTPUT_BYTES:
        raise ValueError("archive inspection output string exceeds limits")
    elif value is None or type(value) in {bool, int, float}:
        return
    else:
        raise ValueError("unsupported output value")


def structure_project_archive_inspect_output(value: str) -> ProjectArchiveInspectOutput:
    """Validate one bounded inspect response; return a fixed safe result on mismatch."""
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
            raise ValueError("inspection output must be an object")
        if payload.get("status") == "inspected":
            return ProjectArchiveInspectSuccessOutput.model_validate(payload)
        if set(payload) == {"error"}:
            return ProjectArchiveInspectInputErrorOutput.model_validate(payload)
        if "error" in payload and "status" not in payload:
            return ProjectArchiveInspectErrorOutput.model_validate(payload)
        raise ValueError("unrecognized archive inspection response")
    except (RecursionError, UnicodeError, TypeError, ValueError, ValidationError):
        return ProjectArchiveInspectInvalidResponseOutput(
            status="invalid_response",
            failure_category="project_archive_inspect_output_invalid",
        )


def structure_project_archive_export_output(
    value: str,
    *,
    project_id: str | None,
    confirm: bool,
    expected_plan_hmac_sha256: str | None,
) -> ProjectArchiveExportOutput:
    """Validate one bounded export response and correlate its project/action phase."""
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
            raise ValueError("archive export output must be an object")
        if set(payload) == {"error"}:
            result = ProjectArchiveExportInputErrorOutput.model_validate(payload)
        elif "error" in payload and "status" not in payload:
            result = ProjectArchiveInspectErrorOutput.model_validate(payload)
        elif payload.get("status") in {
            "preview", "blocked", "confirmation_required", "plan_changed"
        } and payload.get("dry_run") is True:
            result = ProjectArchiveExportPlanOutput.model_validate(payload)
        elif payload.get("status") in {"success", "success_with_warning"} and "archive" in payload:
            result = ProjectArchiveExportSuccessOutput.model_validate(payload)
        elif payload.get("status") in {
            "blocked", "destination_exists", "blocked_by_policy", "destination_changed",
            "project_state_unknown", "project_changed_during_export", "timed_out",
            "archive_validation_failed", "success_with_warning", "failed_or_uncertain",
        }:
            result = ProjectArchiveExportFailureOutput.model_validate(payload)
        else:
            raise ValueError("unrecognized archive export response")
        _correlate_export_output(
            result,
            project_id=project_id,
            confirm=confirm,
            expected_plan_hmac_sha256=expected_plan_hmac_sha256,
        )
        return result
    except (RecursionError, UnicodeError, TypeError, ValueError, ValidationError):
        return ProjectArchiveExportInvalidResponseOutput(
            status="invalid_response",
            failure_category="project_archive_export_output_invalid",
        )


def _correlate_export_output(
    result: ProjectArchiveExportOutput,
    *,
    project_id: str | None,
    confirm: bool,
    expected_plan_hmac_sha256: str | None,
) -> None:
    if isinstance(result, ProjectArchiveExportInvalidResponseOutput):
        return
    requested_project_id = project_id if isinstance(project_id, str) else None
    if requested_project_id is not None and not re.fullmatch(_UUID_PATTERN, requested_project_id):
        requested_project_id = None
    output_project_id = None
    if isinstance(result, ProjectArchiveExportPlanOutput):
        output_project_id = result.target.project_id
        if not confirm and result.status not in {"preview", "blocked"}:
            raise ValueError("unconfirmed export returned a confirmation phase")
        if confirm and result.status == "preview":
            raise ValueError("confirmed export returned a fresh preview")
        if (
            confirm
            and result.status == "confirmation_required"
            and isinstance(expected_plan_hmac_sha256, str)
            and re.fullmatch(_SHA256_PATTERN, expected_plan_hmac_sha256.casefold())
        ):
            raise ValueError("valid export confirmation unexpectedly required confirmation")
    elif isinstance(result, ProjectArchiveExportSuccessOutput):
        output_project_id = result.project_id
        if not confirm:
            raise ValueError("unconfirmed export published a local archive")
    elif isinstance(result, ProjectArchiveExportFailureOutput):
        output_project_id = result.project_id
        if result.local_archive_published and not confirm:
            raise ValueError("unconfirmed export reported a published archive")
        if not confirm and result.status not in {"blocked", "destination_exists"}:
            raise ValueError("unconfirmed export returned a post-confirmation outcome")
    if (
        requested_project_id is not None
        and output_project_id is not None
        and requested_project_id != output_project_id
    ):
        raise ValueError("archive export response project does not match the request")
