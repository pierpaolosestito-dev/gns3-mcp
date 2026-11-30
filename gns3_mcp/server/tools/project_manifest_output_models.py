"""Strict structured output models for the bounded project_manifest MCP tool."""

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
    TypeAdapter,
    ValidationError,
    model_serializer,
    model_validator,
)


_UUID_PATTERN = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
_MAX_MANIFEST_OUTPUT_BYTES = 4 * 1024 * 1024
_MAX_NODES = 2_000
_MAX_LINKS = 10_000
_MAX_DRAWINGS = 5_000
_MAX_SNAPSHOTS = 500
_MAX_TEMPLATES = 20_000
_MAX_IMAGES_PER_TYPE = 20_000
_MAX_COMPUTES = 32
_MAX_COMPUTE_RECORDS = _MAX_NODES
_MAX_COMPUTE_ASSET_QUERIES = 64
_MAX_CLOUD_MAPPING_PORTS = 64

ProjectManifestUUID = Annotated[StrictStr, Field(pattern=_UUID_PATTERN)]
ProjectManifestSourceStatus = Literal[
    "observed",
    "partial",
    "error",
    "not_checked",
    "not_requested",
    "unsupported",
]
ProjectManifestEvidence = Literal["observed", "unknown"]
ProjectManifestCount = Annotated[StrictInt, Field(ge=0, le=10_000_000)]


class _ProjectManifestOutputModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, hide_input_in_errors=True)

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        serialized = handler(self)
        if not isinstance(serialized, dict):
            return serialized
        return {key: value for key, value in serialized.items() if key in self.model_fields_set}


class ProjectManifestSourceSummary(_ProjectManifestOutputModel):
    status: ProjectManifestSourceStatus
    evidence: ProjectManifestEvidence
    observed_at: StrictStr | None = Field(default=None, max_length=64)
    api: StrictStr | None = Field(default=None, max_length=512)
    scope: StrictStr | None = Field(default=None, max_length=512)
    count: ProjectManifestCount | None = None
    returned_count: ProjectManifestCount | None = None
    truncated: StrictBool | None = None
    error_type: StrictStr | None = Field(default=None, max_length=128)
    message: StrictStr | None = Field(default=None, max_length=1_024)

    @model_validator(mode="after")
    def validate_record_counts(self) -> "ProjectManifestSourceSummary":
        if self.returned_count is not None:
            if self.count is None or self.truncated is None or self.returned_count > self.count:
                raise ValueError("source record counts are inconsistent")
            if self.truncated != (self.returned_count < self.count):
                raise ValueError("source truncation must match returned and total counts")
            if self.truncated and self.status != "partial":
                raise ValueError("a truncated record source must be partial")
        return self


ProjectManifestImageSources = Annotated[
    dict[Literal["qemu", "ios", "iou"], ProjectManifestSourceSummary],
    Field(max_length=3),
]


class ProjectManifestComputeCapabilities(_ProjectManifestOutputModel):
    version: StrictStr | None = Field(default=None, max_length=128)
    node_types: list[StrictStr] | None = Field(default=None, max_length=128)
    platform: StrictStr | None = Field(default=None, max_length=128)
    cpus: StrictInt | None = Field(
        default=None, ge=-9_000_000_000_000_000_000, le=9_000_000_000_000_000_000
    )
    memory: StrictInt | None = Field(
        default=None, ge=-9_000_000_000_000_000_000, le=9_000_000_000_000_000_000
    )
    disk_size: StrictInt | None = Field(
        default=None, ge=-9_000_000_000_000_000_000, le=9_000_000_000_000_000_000
    )
    ubridge_tc: None = None
    ubridge_tap: StrictBool | None = None
    ubridge_iol_tap: StrictBool | None = None
    ubridge_bridge_tap: StrictBool | None = None
    vpcs_tap: StrictBool | None = None
    ubridge_vxlan: StrictBool | None = None


class ProjectManifestComputeState(_ProjectManifestOutputModel):
    compute_id: StrictStr | None = Field(default=None, min_length=1, max_length=255)
    name: StrictStr | None = Field(default=None, max_length=4_096)
    connected: StrictBool | None = None
    state: Literal["connected", "disconnected", "unknown"] | None = None
    capabilities: ProjectManifestComputeCapabilities | None = None


ProjectManifestComputeAssets = Annotated[
    dict[
        Literal["docker_images", "virtualbox_vms", "vmware_vms", "network_interfaces"],
        ProjectManifestSourceSummary,
    ],
    Field(max_length=4),
]


class ProjectManifestComputeInventory(_ProjectManifestOutputModel):
    compute: ProjectManifestSourceSummary
    state: ProjectManifestComputeState
    assets: ProjectManifestComputeAssets


ProjectManifestComputeInventories = Annotated[
    dict[Annotated[StrictStr, Field(min_length=1, max_length=255)], ProjectManifestComputeInventory],
    Field(max_length=_MAX_COMPUTE_RECORDS),
]


class ProjectManifestSummaryComputeInventory(_ProjectManifestOutputModel):
    compute: ProjectManifestSourceSummary
    assets: ProjectManifestComputeAssets


ProjectManifestSummaryComputeInventories = Annotated[
    dict[
        Annotated[StrictStr, Field(min_length=1, max_length=255)],
        ProjectManifestSummaryComputeInventory,
    ],
    Field(max_length=_MAX_COMPUTES),
]


class ProjectManifestSources(_ProjectManifestOutputModel):
    project_inventory: ProjectManifestSourceSummary
    controller_version: ProjectManifestSourceSummary
    project_lock: ProjectManifestSourceSummary
    nodes: ProjectManifestSourceSummary
    links: ProjectManifestSourceSummary
    drawings: ProjectManifestSourceSummary
    snapshots: ProjectManifestSourceSummary
    templates: ProjectManifestSourceSummary
    images: ProjectManifestImageSources
    compute_inventories: ProjectManifestComputeInventories

    @model_validator(mode="after")
    def match_compute_detail_ids(self) -> "ProjectManifestSources":
        for compute_id, inventory in self.compute_inventories.items():
            if inventory.state.compute_id is not None and inventory.state.compute_id != compute_id:
                raise ValueError("compute inventory state must match its dynamic map key")
        return self


class ProjectManifestLookupSources(_ProjectManifestOutputModel):
    project_inventory: ProjectManifestSourceSummary
    controller_version: ProjectManifestSourceSummary


class ProjectManifestSummarySources(_ProjectManifestOutputModel):
    project_inventory: ProjectManifestSourceSummary
    controller_version: ProjectManifestSourceSummary
    project_lock: ProjectManifestSourceSummary
    nodes: ProjectManifestSourceSummary
    links: ProjectManifestSourceSummary
    drawings: ProjectManifestSourceSummary
    snapshots: ProjectManifestSourceSummary
    templates: ProjectManifestSourceSummary
    images: ProjectManifestImageSources
    compute_inventories: ProjectManifestSummaryComputeInventories


class ProjectManifestProject(_ProjectManifestOutputModel):
    project_id: ProjectManifestUUID
    name: StrictStr | None = Field(default=None, max_length=512)
    status: StrictStr | None = Field(default=None, max_length=512)
    scene_width: StrictInt | None = Field(default=None, ge=-1_000_000, le=1_000_000)
    scene_height: StrictInt | None = Field(default=None, ge=-1_000_000, le=1_000_000)
    auto_close: StrictBool | None = None
    locked: StrictBool | None = None


class ProjectManifestEarlyProject(_ProjectManifestOutputModel):
    status: Literal["unknown", "not_found", "ambiguous"]
    evidence: ProjectManifestEvidence


class ProjectManifestEarlyTarget(_ProjectManifestOutputModel):
    project_id: ProjectManifestUUID


class ProjectManifestTarget(_ProjectManifestOutputModel):
    project_id: ProjectManifestUUID
    project_selection: Literal["explicit_only"]


ProjectManifestControllerVersion = Annotated[
    dict[
        Literal["version", "local", "revision", "build", "code", "major", "minor", "patch"],
        Union[StrictStr, StrictInt],
    ],
    Field(max_length=8),
]


class ProjectManifestTemplateReference(_ProjectManifestOutputModel):
    name: StrictStr | None = Field(default=None, max_length=512)
    template_type: StrictStr | None = Field(default=None, max_length=512)
    compute_id: StrictStr | None = Field(default=None, max_length=512)
    version: StrictStr | None = Field(default=None, max_length=512)
    builtin: StrictBool | None = None


class ProjectManifestControllerImageReference(_ProjectManifestOutputModel):
    kind: Literal["controller_image"]
    slot: Literal[
        "hda_disk_image",
        "hdb_disk_image",
        "hdc_disk_image",
        "hdd_disk_image",
        "cdrom_image",
        "cdrom2_image",
        "cdrom_image2",
        "kernel_image",
        "initrd",
        "bios_image",
        "image",
        "path",
    ]
    image_type: Literal["qemu", "ios", "iou"]
    path: StrictStr = Field(min_length=1, max_length=1_024)
    configuration_source: Literal["node", "template"]
    node_id: StrictStr | None = Field(max_length=255)
    node_type: StrictStr | None = Field(max_length=64)
    catalog_status: Literal[
        "unknown",
        "not_in_catalog",
        "cataloged",
        "catalog_ambiguous",
        "catalog_available",
        "catalog_availability_unknown",
        "catalog_missing",
        "unknown_inventory_truncated",
    ]
    catalog_evidence: ProjectManifestEvidence
    compute_file_presence: Literal["unknown_api_has_no_per_compute_non_docker_inventory"]
    catalog_api: StrictStr | None = Field(max_length=512)
    catalog_observed_at: StrictStr | None = Field(max_length=64)


class ProjectManifestComputeAssetReference(_ProjectManifestOutputModel):
    kind: Literal["docker", "virtualbox", "vmware"]
    reference_key: Literal["image", "vmname", "vmx_path"]
    reference: StrictStr = Field(min_length=1, max_length=1_024)
    configuration_source: Literal["node", "template"]
    presence_status: Literal[
        "unknown_compute_or_asset_type",
        "unknown_not_queried",
        "unknown",
        "present_on_compute",
        "unknown_inventory_truncated",
        "not_listed_on_compute",
    ]
    inventory_status: ProjectManifestSourceStatus | None = None
    inventory_api: StrictStr | None = Field(default=None, max_length=512)
    inventory_observed_at: StrictStr | None = Field(default=None, max_length=64)


class ProjectManifestCloudInterfaceReference(_ProjectManifestOutputModel):
    type: Literal["ethernet", "tap", "udp"] | None = None
    port_number: StrictInt | None = Field(default=None, ge=0, le=63)
    interface: StrictStr | None = Field(default=None, max_length=255)
    bridge: StrictStr | None = Field(default=None, max_length=255)


class ProjectManifestCloudMapping(_ProjectManifestOutputModel):
    status: Literal[
        "unknown",
        "mapping_truncated_not_fully_checked",
        "interfaces_observed_with_warnings",
        "interfaces_observed_partial_inventory",
        "interfaces_observed",
        "interface_mapping_mismatch_or_unknown",
    ]
    evidence: ProjectManifestEvidence
    ports_mapping_count: StrictInt | None = Field(ge=0, le=10_000_000)
    ports_mapping_truncated: StrictBool
    configuration_source: Literal["template", "unknown"]
    node_level_mapping: Literal["not_observed_by_this_join"]
    udp_peer_reachability: Literal["not_checked"]
    interface_references: list[ProjectManifestCloudInterfaceReference] = Field(
        max_length=_MAX_CLOUD_MAPPING_PORTS
    )
    inventory_status: ProjectManifestSourceStatus | None = None
    udp_port_count: StrictInt | None = Field(default=None, ge=0, le=10_000_000)
    udp_port_count_evidence: Literal["unknown_mapping_truncated"] | None = None
    verified_interface_count: StrictInt | None = Field(default=None, ge=0, le=_MAX_CLOUD_MAPPING_PORTS)
    warning_count: StrictInt | None = Field(default=None, ge=0, le=_MAX_CLOUD_MAPPING_PORTS)
    inventory_api: StrictStr | None = Field(default=None, max_length=512)
    inventory_observed_at: StrictStr | None = Field(default=None, max_length=64)


class ProjectManifestNode(_ProjectManifestOutputModel):
    node_id: StrictStr | None = Field(max_length=255)
    name: StrictStr | None = Field(max_length=512)
    node_type: StrictStr | None = Field(max_length=64)
    status: Literal[
        "started",
        "stopped",
        "suspended",
        "starting",
        "stopping",
        "started on compute",
        "stopped on compute",
    ] | None = None
    template_id: StrictStr | None = Field(max_length=255)
    template_resolution: Literal[
        "template_id_not_observed",
        "observed_unique",
        "observed_match_inventory_partial",
        "unknown_inventory_unavailable",
        "unknown_inventory_partial",
        "missing",
        "ambiguous",
    ]
    template: ProjectManifestTemplateReference | None
    compute_id: StrictStr | None = Field(max_length=255)
    asset_references: list[ProjectManifestControllerImageReference] = Field(max_length=20)
    asset_reference_evidence: Literal[
        "unknown_invalid_value_omitted",
        "observed_allowlisted_values",
    ]
    compute_asset_references: list[ProjectManifestComputeAssetReference] | None = Field(
        default=None, max_length=2
    )
    iou_license_status: Literal["unknown_not_exposed_by_project_manifest_api"] | None = None
    asset_requirement: Literal[
        "unknown_no_exact_asset_reference_observed",
        "unknown_no_exact_image_reference_observed",
        "no_external_image_expected_for_known_builtin_type",
        "unknown_node_type_or_external_runtime_requirement",
    ] | None = None
    cloud_mapping: ProjectManifestCloudMapping | None = None
    unclassified_asset_reference_keys: list[StrictStr] | None = Field(default=None, max_length=14)


class ProjectManifestEndpoint(_ProjectManifestOutputModel):
    node_id: StrictStr | None = Field(max_length=255)
    adapter_number: StrictInt | None = Field(ge=0, le=1_000_000)
    port_number: StrictInt | None = Field(ge=0, le=1_000_000)
    adapter_type: StrictStr | None = Field(max_length=128)


class ProjectManifestLink(_ProjectManifestOutputModel):
    link_id: StrictStr | None = Field(max_length=255)
    link_type: StrictStr | None = Field(max_length=64)
    nodes: list[ProjectManifestEndpoint] = Field(max_length=2)


class ProjectManifestDrawing(_ProjectManifestOutputModel):
    drawing_id: StrictStr = Field(min_length=1, max_length=255)
    x: StrictInt = Field(ge=-1_000_000, le=1_000_000)
    y: StrictInt = Field(ge=-1_000_000, le=1_000_000)
    z: StrictInt = Field(ge=-1_000_000, le=1_000_000)
    rotation: StrictInt = Field(ge=-1_000_000, le=1_000_000)
    locked: StrictBool
    content_included: Literal[False]


class ProjectManifestSnapshot(_ProjectManifestOutputModel):
    snapshot_id: ProjectManifestUUID
    created_at: StrictInt = Field(ge=0, le=1_000_000_000_000_000_000)


class ProjectManifestTopology(_ProjectManifestOutputModel):
    nodes: list[ProjectManifestNode] = Field(max_length=_MAX_NODES)
    links: list[ProjectManifestLink] = Field(max_length=_MAX_LINKS)
    drawings: list[ProjectManifestDrawing] = Field(max_length=_MAX_DRAWINGS)
    snapshots: list[ProjectManifestSnapshot] = Field(max_length=_MAX_SNAPSHOTS)


class ProjectManifestOmittedRecords(_ProjectManifestOutputModel):
    nodes: StrictInt = Field(ge=0, le=_MAX_NODES)
    links: StrictInt = Field(ge=0, le=_MAX_LINKS)
    drawings: StrictInt = Field(ge=0, le=_MAX_DRAWINGS)
    snapshots: StrictInt = Field(ge=0, le=_MAX_SNAPSHOTS)
    node_asset_references: StrictInt = Field(ge=0, le=_MAX_NODES * 20)
    compute_asset_references: StrictInt = Field(ge=0, le=_MAX_NODES * 2)
    computes: StrictInt | None = Field(default=None, ge=0, le=_MAX_COMPUTE_RECORDS - _MAX_COMPUTES)


class ProjectManifestFullCoverage(_ProjectManifestOutputModel):
    status: Literal["partial"]
    partial_sources: list[Annotated[StrictStr, Field(max_length=320)]] = Field(max_length=4_096)
    project_topology_truncated: StrictBool
    compute_count: StrictInt = Field(ge=0, le=_MAX_COMPUTE_RECORDS)
    compute_query_limit: Literal[_MAX_COMPUTES]
    compute_asset_inventory_requests_planned: StrictInt = Field(
        ge=0, le=_MAX_COMPUTE_ASSET_QUERIES
    )
    compute_asset_inventory_query_limit: Literal[_MAX_COMPUTE_ASSET_QUERIES]
    max_collection_seconds: Literal[180.0]
    unresolved_dependency_checks: StrictInt = Field(ge=0, le=1_000_000)
    project_files: Literal["not_enumerable"]
    project_readme: Literal["not_read"]
    archive_members: Literal["delegated_to_C3"]
    partial_sources_omitted: StrictInt | None = Field(default=None, ge=1, le=10_000)
    manifest_output_truncated: StrictBool | None = None
    output_byte_limit: Literal[_MAX_MANIFEST_OUTPUT_BYTES] | None = None
    omitted_records: ProjectManifestOmittedRecords | None = None
    dependency_details_omitted: StrictBool | None = None

    @model_validator(mode="after")
    def validate_output_limit_flags(self) -> "ProjectManifestFullCoverage":
        truncated = self.manifest_output_truncated is True
        fallback_fields = (
            self.output_byte_limit,
            self.omitted_records,
            self.dependency_details_omitted,
        )
        if truncated and (
            self.output_byte_limit != _MAX_MANIFEST_OUTPUT_BYTES
            or self.omitted_records is None
            or self.dependency_details_omitted is not True
        ):
            raise ValueError("manifest output-limit fields are incomplete")
        if not truncated and any(value is not None for value in fallback_fields):
            raise ValueError("manifest output-limit fields require truncation status")
        if self.partial_sources_omitted is not None and len(self.partial_sources) != 64:
            raise ValueError("partial source omission count requires the 64-entry prefix")
        return self


class ProjectManifestEarlyCoverage(_ProjectManifestOutputModel):
    status: Literal["partial"]
    project_topology: Literal["not_read_because_exact_visible_project_match_is_unavailable"]
    project_files: Literal["not_enumerable"]
    archive_members: Literal["delegated_to_C3"]


class ProjectManifestEmergencyCoverage(_ProjectManifestOutputModel):
    manifest_output_truncated: Literal[True]
    output_byte_limit: Literal[_MAX_MANIFEST_OUTPUT_BYTES]
    omitted_records: ProjectManifestOmittedRecords
    dependency_details_omitted: Literal[True]


class ProjectManifestFileScope(_ProjectManifestOutputModel):
    status: Literal["not_enumerable", "not_read", "delegated_to_C3"]
    evidence: Literal["unknown"] | None = None
    api: StrictStr | None = Field(default=None, max_length=512)
    scope: StrictStr | None = Field(default=None, max_length=320)
    message: StrictStr = Field(max_length=512)


class ProjectManifestFileCoverage(_ProjectManifestOutputModel):
    project_files: ProjectManifestFileScope
    project_readme: ProjectManifestFileScope
    archive_members: ProjectManifestFileScope


ProjectManifestInterpretationLimit = Annotated[StrictStr, Field(max_length=512)]


class ProjectManifestInvalidTargetOutput(_ProjectManifestOutputModel):
    error: Literal["Invalid project ID"]
    error_code: Literal["INVALID_PARAMETER"]
    details: Literal[
        "project_id must be a canonical UUID.",
        "project_id must use canonical lowercase UUID form.",
    ]
    suggested_action: Literal[
        "Pass an exact project UUID from project(action='list') and review source coverage in the manifest."
    ]
    context: None
    field: None
    operation_index: None
    server_version: StrictStr = Field(max_length=128)
    timestamp: StrictStr = Field(max_length=64)


class ProjectManifestLookupOutput(_ProjectManifestOutputModel):
    status: Literal["partial"]
    read_only: Literal[True]
    collected_at: StrictStr = Field(max_length=64)
    target: ProjectManifestEarlyTarget
    project: ProjectManifestEarlyProject
    sources: ProjectManifestLookupSources
    coverage: ProjectManifestEarlyCoverage


class ProjectManifestFullOutput(_ProjectManifestOutputModel):
    status: Literal["partial"]
    read_only: Literal[True]
    collected_at: StrictStr = Field(max_length=64)
    target: ProjectManifestTarget
    project: ProjectManifestProject
    controller_version: ProjectManifestControllerVersion | None
    topology: ProjectManifestTopology
    coverage: ProjectManifestFullCoverage
    sources: ProjectManifestSources
    file_coverage: ProjectManifestFileCoverage
    interpretation_limits: list[ProjectManifestInterpretationLimit] = Field(max_length=16)


class ProjectManifestOutputLimitOutput(_ProjectManifestOutputModel):
    status: Literal["partial"]
    read_only: Literal[True]
    collected_at: StrictStr = Field(max_length=64)
    target: ProjectManifestTarget
    project: ProjectManifestProject
    controller_version: ProjectManifestControllerVersion | None
    topology: ProjectManifestTopology
    coverage: ProjectManifestFullCoverage
    sources: ProjectManifestSummarySources
    file_coverage: ProjectManifestFileCoverage
    interpretation_limits: list[ProjectManifestInterpretationLimit] = Field(max_length=16)

    @model_validator(mode="after")
    def require_empty_topology(self) -> "ProjectManifestOutputLimitOutput":
        if any((self.topology.nodes, self.topology.links, self.topology.drawings, self.topology.snapshots)):
            raise ValueError("output-limit summary must omit topology details")
        if len(self.coverage.partial_sources) > 64:
            raise ValueError("output-limit summary partial-source list must be capped at 64")
        if self.coverage.manifest_output_truncated is not True:
            raise ValueError("output-limit summary must mark omitted detail")
        return self


class ProjectManifestEmergencyOutput(_ProjectManifestOutputModel):
    status: Literal["partial"]
    read_only: Literal[True]
    target: ProjectManifestTarget
    coverage: ProjectManifestEmergencyCoverage


class ProjectManifestInvalidResponseOutput(_ProjectManifestOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["project_manifest_output_invalid"]


ProjectManifestOutput = Union[
    ProjectManifestInvalidTargetOutput,
    ProjectManifestLookupOutput,
    ProjectManifestFullOutput,
    ProjectManifestOutputLimitOutput,
    ProjectManifestEmergencyOutput,
    ProjectManifestInvalidResponseOutput,
]
_PROJECT_MANIFEST_OUTPUT_ADAPTER = TypeAdapter(ProjectManifestOutput)


def structure_project_manifest_output(value: str) -> ProjectManifestOutput:
    """Validate the existing bounded JSON and return a fixed redacted fallback on mismatch."""
    try:
        if not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_MANIFEST_OUTPUT_BYTES:
            raise ValueError
        payload = json.loads(value)
        return _PROJECT_MANIFEST_OUTPUT_ADAPTER.validate_python(payload, strict=True)
    except (TypeError, ValueError, ValidationError):
        return ProjectManifestInvalidResponseOutput(
            status="invalid_response",
            failure_category="project_manifest_output_invalid",
        )
