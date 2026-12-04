"""Pydantic Data Models for GNS3 MCP Server

Type-safe data models for all GNS3 entities and operations.
"""

import math
import re
from datetime import datetime, timezone
from enum import Enum
from typing import Annotated, Any, Dict, List, Literal, Union
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictInt,
    StrictStr,
    field_validator,
    model_validator,
)

# Project Models

_WINDOWS_RESERVED_PROJECT_NAME = re.compile(
    r"^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?$", re.IGNORECASE
)
_SAFE_CAPTURE_FILE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,249}\.pcap$")


def _redact_unsafe_capture_file_name(value: Any) -> str | None:
    """Keep only a bounded PCAP basename; upstream leaves this field unconstrained."""
    if value is None:
        return None
    if isinstance(value, str) and _SAFE_CAPTURE_FILE_NAME.fullmatch(value):
        return value
    return None


def is_safe_project_name(value: Any) -> bool:
    """Return whether a project name is a portable, single filename component."""
    return (
        isinstance(value, str)
        and 1 <= len(value) <= 128
        and value[0].isalnum()
        and value[-1].isalnum()
        and all(char.isalnum() or char in " ._-" for char in value)
        and value not in {".", ".."}
        and not value.endswith((".", " "))
        and _WINDOWS_RESERVED_PROJECT_NAME.fullmatch(value) is None
    )


class ProjectSummary(BaseModel):
    """Minimal project information for list_projects (lightweight)"""

    status: str  # opened, closed, etc.
    name: str
    project_id: str = Field(exclude=True)  # Store internally, exclude from output

    @property
    def uri(self) -> str:
        """Return project URI with projects:// prefix"""
        return f"projects://{self.project_id}"

    def model_dump(self, **kwargs):
        """Custom serialization to include uri instead of project_id"""
        data = super().model_dump(**kwargs)
        data["uri"] = self.uri
        return data

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "status": "opened",
                "name": "My Network Lab",
                "uri": "projects://a1b2c3d4-e5f6-7890-1234-567890abcdef",
            }
        }
    )


class ProjectInfo(BaseModel):
    """Allowlisted GNS3 project information safe for MCP output."""

    project_id: str
    name: str
    status: Literal["opened", "closed"]
    auto_start: bool = False
    auto_close: bool = True
    auto_open: bool = False

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "project_id": "a1b2c3d4-e5f6-7890-1234-567890abcdef",
                "name": "My Network Lab",
                "status": "opened",
            }
        }
    )


class ProjectStats(BaseModel):
    """Strictly validated native GNS3 project object counts."""

    nodes: int = Field(strict=True, ge=0, le=2_147_483_647)
    links: int = Field(strict=True, ge=0, le=2_147_483_647)
    drawings: int = Field(strict=True, ge=0, le=2_147_483_647)
    snapshots: int = Field(strict=True, ge=0, le=2_147_483_647)
    markers: int = Field(strict=True, ge=0, le=2_147_483_647)

    model_config = ConfigDict(extra="forbid", strict=True)


class ProjectMetadata(BaseModel):
    """Allowlisted project metadata safe for normal MCP reads and update previews."""

    project_id: str = Field(strict=True, min_length=36, max_length=36)
    name: str = Field(strict=True, min_length=1, max_length=512)
    status: Literal["opened", "closed"]
    auto_start: bool = Field(strict=True)
    auto_close: bool = Field(strict=True)
    auto_open: bool = Field(strict=True)
    supplier_configured: bool = Field(strict=True)
    scene_height: int = Field(strict=True, ge=0, le=1_000_000)
    scene_width: int = Field(strict=True, ge=0, le=1_000_000)
    zoom: int = Field(strict=True, ge=1, le=1_000_000)
    show_layers: bool = Field(strict=True)
    snap_to_grid: bool = Field(strict=True)
    show_grid: bool = Field(strict=True)
    grid_size: int = Field(strict=True, ge=0, le=1_000_000)
    drawing_grid_size: int = Field(strict=True, ge=0, le=1_000_000)
    show_interface_labels: bool = Field(strict=True)

    model_config = ConfigDict(extra="forbid", strict=True)


class ProjectMetadataChanges(BaseModel):
    """Partial, strict project update that excludes paths, supplier and variables."""

    name: str | None = Field(default=None, strict=True, min_length=1, max_length=128)
    auto_start: bool | None = Field(default=None, strict=True)
    auto_close: bool | None = Field(default=None, strict=True)
    auto_open: bool | None = Field(default=None, strict=True)
    scene_height: int | None = Field(default=None, strict=True, ge=0, le=1_000_000)
    scene_width: int | None = Field(default=None, strict=True, ge=0, le=1_000_000)
    zoom: int | None = Field(default=None, strict=True, ge=1, le=1_000_000)
    show_layers: bool | None = Field(default=None, strict=True)
    snap_to_grid: bool | None = Field(default=None, strict=True)
    show_grid: bool | None = Field(default=None, strict=True)
    grid_size: int | None = Field(default=None, strict=True, ge=0, le=1_000_000)
    drawing_grid_size: int | None = Field(default=None, strict=True, ge=0, le=1_000_000)
    show_interface_labels: bool | None = Field(default=None, strict=True)

    @field_validator("name")
    @classmethod
    def validate_safe_project_name(cls, value: str | None) -> str | None:
        if value is not None and not is_safe_project_name(value):
            raise ValueError("name must be a safe project name without path separators")
        return value

    @model_validator(mode="after")
    def require_nonempty_nonnull_changes(self) -> "ProjectMetadataChanges":
        if not self.model_fields_set:
            raise ValueError("At least one project metadata field must be supplied")
        if any(getattr(self, field) is None for field in self.model_fields_set):
            raise ValueError("Project metadata fields cannot be cleared with null")
        return self

    model_config = ConfigDict(extra="forbid", strict=True)


GNS3VMEngine = Literal["vmware", "virtualbox", "hyper-v", "none"]
GNS3VMWhenExit = Literal["stop", "suspend", "keep"]


class GNS3VMSettings(BaseModel):
    """Complete strict GNS3 VM settings snapshot used for safe full-state updates."""

    enable: bool = Field(strict=True)
    vmname: str | None = Field(strict=True, max_length=512)
    when_exit: GNS3VMWhenExit = Field(strict=True)
    headless: bool = Field(strict=True)
    engine: GNS3VMEngine = Field(strict=True)
    allocate_vcpus_ram: bool = Field(strict=True)
    vcpus: int = Field(strict=True, ge=0, le=2_147_483_647)
    ram: int = Field(strict=True, ge=0, le=2_147_483_647)
    port: int = Field(strict=True, gt=0, le=65535)

    model_config = ConfigDict(extra="forbid", strict=True)


class GNS3VMSettingsPatch(BaseModel):
    """Allowlisted strict patch; the tool merges it into a complete settings snapshot."""

    enable: bool = Field(default_factory=lambda: None, strict=True)
    vmname: str | None = Field(default=None, strict=True, min_length=1, max_length=512)
    when_exit: GNS3VMWhenExit = Field(default_factory=lambda: None, strict=True)
    headless: bool = Field(default_factory=lambda: None, strict=True)
    engine: GNS3VMEngine = Field(default_factory=lambda: None, strict=True)
    allocate_vcpus_ram: bool = Field(default_factory=lambda: None, strict=True)
    vcpus: int = Field(default_factory=lambda: None, strict=True, ge=0, le=2_147_483_647)
    ram: int = Field(default_factory=lambda: None, strict=True, ge=0, le=2_147_483_647)
    port: int = Field(default_factory=lambda: None, strict=True, gt=0, le=65535)

    model_config = ConfigDict(extra="forbid", strict=True)


class ProjectMetadataSnapshot(BaseModel):
    """Typed project metadata plus private concurrency and variables-safety state."""

    metadata: ProjectMetadata
    etag: str | None = Field(default=None, exclude=True)
    variables_state: Literal["empty", "values_present", "unknown"]
    variable_count: int | None = Field(default=None, ge=0, le=10_000)
    configured_variable_count: int | None = Field(default=None, ge=0, le=10_000)
    project_filename_matches_name: bool | None = Field(default=None, exclude=True)

    model_config = ConfigDict(extra="forbid", strict=True)


class SnapshotInfo(BaseModel):
    """Allowlisted GNS3 project snapshot metadata (v3.1 API shape)."""

    snapshot_id: str
    name: str
    project_id: str
    filename: str | None = None
    description: str | None = None
    created_at: int
    created: str | None = None

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "snapshot_id": "a1b2c3d4-e5f6-7890-1234-567890abcdef",
                "name": "Before Config Change",
                "project_id": "a1b2c3d4-e5f6-7890-1234-567890abc123",
                "filename": "Before Config Change.gns3snapshot",
                "description": "Before changing routing",
                "created_at": 1761402600,
                "created": "2025-10-25T14:30:00.000Z",
            }
        }
    )


# Node Models


class NodeConsole(BaseModel):
    """Node console information"""

    console_type: str
    console: int | None = None
    console_host: str | None = None
    console_auto_start: bool = False


class NodeSummary(BaseModel):
    """Minimal node information for list_nodes (lightweight)"""

    project_id: str = Field(exclude=True)  # Store internally, exclude from output
    node_id: str = Field(exclude=True)  # Store internally, exclude from output
    name: str
    node_type: str
    status: Literal["started", "stopped", "suspended", "starting", "stopping"] | None
    console_type: str | None = None
    console: int | None = None

    @property
    def uri(self) -> str:
        """Return node URI with nodes:// prefix"""
        return f"nodes://{self.project_id}/{self.node_id}"

    def model_dump(self, **kwargs):
        """Custom serialization to include uri instead of node_id/project_id"""
        data = super().model_dump(**kwargs)
        data["uri"] = self.uri
        return data

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "name": "Router1",
                "node_type": "qemu",
                "status": "started",
                "console_type": "telnet",
                "console": 5000,
                "uri": "nodes://project-id/node-id",
            }
        }
    )


class NodeInfo(BaseModel):
    """GNS3 Node information (full details)"""

    node_id: str
    name: str
    node_type: str
    status: Literal["started", "stopped", "suspended", "starting", "stopping"] | None
    console_type: str | None = None
    console: int | None = None
    console_host: str | None = None
    compute_id: str = "local"
    x: int = 0
    y: int = 0
    z: int = 0
    locked: bool = False

    # Optional fields
    ports: List[Dict[str, Any]] | None = None
    label: Dict[str, Any] | None = None
    symbol: str | None = None
    tags: List[StrictStr] | None = Field(default=None, max_length=64)

    # Hardware properties (QEMU nodes)
    ram: int | None = None
    cpus: int | None = None
    adapters: int | None = None
    hdd_disk_image: str | None = None
    hda_disk_image: str | None = None
    hdb_disk_image: str | None = None
    cdrom_image: str | None = None
    options: str | None = None

    @field_validator("tags", mode="before")
    @classmethod
    def validate_native_node_tags(cls, value: Any) -> Any:
        if value is None:
            return None
        if not isinstance(value, list) or len(value) > 64:
            raise ValueError("GNS3 node tags exceed the supported list bound")
        for tag in value:
            if not isinstance(tag, str):
                raise ValueError("GNS3 node tags contain a non-string value")
            try:
                tag_bytes = tag.encode("utf-8")
            except UnicodeError as exc:
                raise ValueError("GNS3 node tag is not valid UTF-8 text") from exc
            if len(tag_bytes) > 128:
                raise ValueError("GNS3 node tag exceeds the supported text bound")
        return value

    def to_detail_view(self) -> Dict[str, Any]:
        """Detail view - show all fields"""
        return self.model_dump()

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "node_id": "a1b2c3d4-e5f6-7890-1234-567890abcdef",
                "name": "Router1",
                "node_type": "qemu",
                "status": "started",
                "console_type": "telnet",
                "console": 5000,
                "console_host": "192.168.1.20",
            }
        }
    )


# Link Models


class LinkEndpoint(BaseModel):
    """Network link endpoint"""

    node_id: str
    node_name: str
    adapter_number: int = Field(ge=0, description="Adapter/interface number")
    port_number: int = Field(ge=0, description="Port number on adapter")
    adapter_type: str | None = None
    port_name: str | None = None

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "node_id": "a1b2c3d4-e5f6-7890-1234-567890abcdef",
                "node_name": "Router1",
                "adapter_number": 0,
                "port_number": 0,
                "port_name": "Ethernet0",
            }
        }
    )


class LinkInfo(BaseModel):
    """Network link information"""

    link_id: str
    link_type: str = "ethernet"
    node_a: LinkEndpoint
    node_b: LinkEndpoint
    capturing: bool = False
    capture_file_name: str | None = None
    capture_compute_id: str | None = None
    suspend: bool = False

    @field_validator("capture_file_name", mode="before")
    @classmethod
    def redact_unsafe_capture_name(cls, value: Any) -> str | None:
        return _redact_unsafe_capture_file_name(value)

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "link_id": "a1b2c3d4-e5f6-7890-1234-567890abcdef",
                "link_type": "ethernet",
                "node_a": {
                    "node_id": "node1-id",
                    "node_name": "Router1",
                    "adapter_number": 0,
                    "port_number": 0,
                },
                "node_b": {
                    "node_id": "node2-id",
                    "node_name": "Router2",
                    "adapter_number": 0,
                    "port_number": 1,
                },
            }
        }
    )


# Operation Models


class ConnectOperation(BaseModel):
    """Connect two nodes operation"""

    action: Literal["connect"]
    node_a: str = Field(description="Name of first node")
    node_b: str = Field(description="Name of second node")
    port_a: Annotated[StrictInt, Field(ge=0)] | Literal["auto"] = Field(
        description="Physical port number or the controller-selected 'auto' port"
    )
    port_b: Annotated[StrictInt, Field(ge=0)] | Literal["auto"] = Field(
        description="Physical port number or the controller-selected 'auto' port"
    )
    adapter_a: Union[str, int] = Field(
        default=0, description="Adapter on node A (name like 'eth0' or number)"
    )
    adapter_b: Union[str, int] = Field(
        default=0, description="Adapter on node B (name like 'eth0' or number)"
    )

    @model_validator(mode="after")
    def validate_auto_port_adapter(self):
        if self.port_a == "auto" and "adapter_a" in self.model_fields_set:
            raise ValueError("adapter_a must be omitted when port_a is auto")
        if self.port_b == "auto" and "adapter_b" in self.model_fields_set:
            raise ValueError("adapter_b must be omitted when port_b is auto")
        return self

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "action": "connect",
                "node_a": "Router1",
                "node_b": "Router2",
                "port_a": 0,
                "port_b": 1,
                "adapter_a": "eth0",
                "adapter_b": "GigabitEthernet0/0",
            }
        }
    )


class DisconnectOperation(BaseModel):
    """Disconnect link operation"""

    action: Literal["disconnect"]
    link_id: str = Field(description="Link ID to disconnect (from get_links)")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {"action": "disconnect", "link_id": "a1b2c3d4-e5f6-7890-1234-567890abcdef"}
        }
    )


# Union type for connection operations
ConnectionOperation = ConnectOperation | DisconnectOperation


class CompletedOperation(BaseModel):
    """Completed operation result"""

    index: int
    action: str
    link_id: str | None = None
    node_a: str | None = None
    node_b: str | None = None
    port_a: int | None = None
    port_b: int | None = None
    adapter_a: int | None = None
    adapter_b: int | None = None
    # Human-readable port names
    port_a_name: str | None = None
    port_b_name: str | None = None


class FailedOperation(BaseModel):
    """Failed operation result"""

    index: int
    action: str
    operation: Dict[str, Any]
    reason: str


class OperationResult(BaseModel):
    """Batch operation result"""

    completed: List[CompletedOperation]
    failed: FailedOperation | None = None

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "completed": [
                    {"index": 0, "action": "disconnect", "link_id": "old-link-id"},
                    {
                        "index": 1,
                        "action": "connect",
                        "link_id": "new-link-id",
                        "node_a": "Router1",
                        "node_b": "Router2",
                        "port_a": 0,
                        "port_b": 1,
                    },
                ],
                "failed": None,
            }
        }
    )


# Image Models


class ImageInfo(BaseModel):
    """Image metadata returned by the GNS3 controller image inventory API."""

    filename: str
    path: str
    reference: str | None = None
    image_type: str
    image_size: int
    checksum: str
    checksum_algorithm: str
    availability: str = "unknown"
    last_seen_at: datetime | None = None
    last_verified_at: datetime | None = None
    last_error: str | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None

    model_config = ConfigDict(extra="allow")


class ImageSyncJobCounts(BaseModel):
    """Allowlisted counters returned by the GNS3 controller image reconciliation job."""

    scanned: int = Field(ge=0, strict=True)
    added: int = Field(ge=0, strict=True)
    updated: int = Field(ge=0, strict=True)
    unchanged: int = Field(ge=0, strict=True)
    missing: int = Field(ge=0, strict=True)
    unavailable: int = Field(ge=0, strict=True)
    invalid: int = Field(ge=0, strict=True)
    deferred: int = Field(ge=0, strict=True)
    out_of_scope: int = Field(ge=0, strict=True)
    errors: int = Field(ge=0, strict=True)
    bytes_hashed: int = Field(ge=0, strict=True)

    model_config = ConfigDict(extra="forbid", strict=True)


class ImageSyncJobError(BaseModel):
    """Raw upstream error details are validated here, then redacted before MCP output."""

    path: str = Field(max_length=8192, strict=True)
    reason: str = Field(max_length=8192, strict=True)

    model_config = ConfigDict(extra="forbid", strict=True)


class ImageSyncJobInfo(BaseModel):
    """Bounded image reconciliation job metadata; controller-only fields are ignored."""

    job_id: str = Field(min_length=36, max_length=36, strict=True)
    status: Literal["queued", "running", "completed", "partial", "failed", "cancelled", "interrupted"]
    dry_run: bool
    force_checksum: bool
    created_at: str | None = Field(default=None, max_length=64, strict=True)
    updated_at: str | None = Field(default=None, max_length=64, strict=True)
    finished_at: str | None = Field(default=None, max_length=64, strict=True)
    counts: ImageSyncJobCounts
    errors: list[ImageSyncJobError] = Field(max_length=100)

    @field_validator("created_at", "updated_at", "finished_at")
    @classmethod
    def validate_timestamp(cls, value: str | None) -> str | None:
        if value is not None:
            datetime.fromisoformat(value.replace("Z", "+00:00"))
        return value

    model_config = ConfigDict(extra="ignore", strict=True)


class SymbolInfo(BaseModel):
    """Allowlisted metadata returned by the GNS3 controller symbol inventory."""

    symbol_id: str = Field(min_length=1, max_length=2048)
    filename: str = Field(min_length=1, max_length=255)
    theme: str = Field(min_length=1, max_length=256)
    builtin: bool

    model_config = ConfigDict(extra="forbid", strict=True)


class NodeFileInfo(BaseModel):
    """Allowlisted metadata using one audited GNS3 NodeFile schema variant."""

    path: str = Field(min_length=1, max_length=1024)
    size: int = Field(ge=0)
    created_at: datetime | None = None
    modified_at: datetime | None = None
    extension: str | None = Field(default=None, min_length=1, max_length=128, strict=True)
    file_type: str | None = Field(default=None, min_length=1, max_length=128, strict=True)

    @field_validator("path")
    @classmethod
    def validate_relative_path(cls, value: str) -> str:
        if (
            value.startswith("/")
            or "\\" in value
            or any(ord(char) < 32 or ord(char) == 127 for char in value)
            or any(part in {"", ".", ".."} for part in value.split("/"))
        ):
            raise ValueError("node file path must be a normalized relative path")
        return value

    @field_validator("size", mode="before")
    @classmethod
    def validate_integer_size(cls, value: Any) -> int:
        if type(value) is not int or value < 0:
            raise ValueError("node file size must be a non-negative integer")
        return value

    @model_validator(mode="after")
    def validate_source_type_field(self) -> "NodeFileInfo":
        supplied = self.model_fields_set & {"extension", "file_type"}
        if len(supplied) != 1 or getattr(self, next(iter(supplied)), None) is None:
            raise ValueError("GNS3 NodeFile must contain exactly one supported type field")
        return self

    model_config = ConfigDict(extra="forbid")


class ComputeCapabilitiesInfo(BaseModel):
    """Hardware and node-type capabilities reported by one connected compute."""

    version: str | None = None
    node_types: List[str] | None = None
    platform: str | None = None
    cpus: int | None = None
    memory: int | None = None
    disk_size: int | None = None
    ubridge_tc: Dict[str, Any] | None = None
    ubridge_tap: bool | None = None
    ubridge_iol_tap: bool | None = None
    ubridge_bridge_tap: bool | None = None
    vpcs_tap: bool | None = None
    ubridge_vxlan: bool | None = None

    model_config = ConfigDict(extra="allow")


class ComputeInfo(BaseModel):
    """Safe compute inventory data; excludes configured username and password."""

    compute_id: str
    name: str
    protocol: str | None = None
    host: str | None = None
    port: int | None = None
    auto_connect: bool | None = None
    connected: bool | None = None
    state: Literal["connected", "disconnected", "unknown"]
    cpu_usage_percent: float | None = None
    memory_usage_percent: float | None = None
    disk_usage_percent: float | None = None
    has_last_error: bool = False
    capabilities: ComputeCapabilitiesInfo | None = None

    model_config = ConfigDict(extra="forbid")


class ResourcePoolInfo(BaseModel):
    """Safe identifying fields returned for one controller resource pool."""

    resource_pool_id: str
    name: str

    model_config = ConfigDict(extra="forbid")


class ResourcePoolMemberInfo(BaseModel):
    """Safe identifying fields for a project attached to a resource pool."""

    resource_id: str
    resource_type: Literal["project"]
    name: str | None = None

    model_config = ConfigDict(extra="forbid")


class ComputeDockerImageInfo(BaseModel):
    """Docker image reference and daemon metadata reported by one compute."""

    image: str = Field(min_length=1, max_length=1024)
    id: str | None = Field(default=None, max_length=256)
    size: int | None = Field(default=None, ge=0)
    created: int | str | None = None

    model_config = ConfigDict(extra="forbid")

    @field_validator("created")
    @classmethod
    def validate_created_length(cls, value: int | str | None) -> int | str | None:
        if isinstance(value, str) and len(value) > 128:
            raise ValueError("Docker image creation timestamp exceeds the configured bound")
        return value


class ComputeVirtualBoxVMInfo(BaseModel):
    """VirtualBox VM record returned by one GNS3 compute."""

    vmname: str = Field(min_length=1, max_length=512)
    ram: int = Field(ge=0)

    model_config = ConfigDict(extra="forbid")


class ComputeVMwareVMInfo(BaseModel):
    """VMware VM record returned by one GNS3 compute."""

    vmname: str = Field(min_length=1, max_length=512)
    vmx_path: str = Field(min_length=1, max_length=4096)

    model_config = ConfigDict(extra="forbid")


class ComputeNetworkInterfaceInfo(BaseModel):
    """Non-sensitive host-interface properties reported by one GNS3 compute."""

    name: str = Field(min_length=1, max_length=512)
    type: str | None = Field(default=None, max_length=128)
    special: bool | None = None
    is_bridge: bool | None = None
    status: Literal["up", "down"] | None = None
    speed: int | None = Field(default=None, ge=0)
    mtu: int | None = Field(default=None, ge=0)
    flags: List[str] | None = Field(default=None, max_length=64)

    # The compute API also reports host IP, MAC and netmask data. Ignore them so
    # this inventory cannot expose those values through model serialization.
    model_config = ConfigDict(extra="ignore")

    @field_validator("flags")
    @classmethod
    def validate_interface_flags(cls, value: List[str] | None) -> List[str] | None:
        if value is not None and any(not isinstance(flag, str) or len(flag) > 128 for flag in value):
            raise ValueError("compute interface flags exceed the configured bounds")
        return value


class ImageCompatibilityMatch(BaseModel):
    """An appliance definition matched against an image checksum."""

    name: str
    version: str
    missing_images: List[str] = Field(default_factory=list)
    downloadable_images: List[str] = Field(default_factory=list)
    model_config = ConfigDict(extra="allow")


class ImageCompatibilityResult(BaseModel):
    """Compatibility matches for one MD5 checksum."""

    checksum: str
    matches: List[ImageCompatibilityMatch]
    model_config = ConfigDict(extra="allow")


class ImageCompatibilityCatalog(BaseModel):
    """Known appliance image sizes used to avoid needless checksum work."""

    image_sizes: List[int]
    has_unknown_sizes: bool
    model_config = ConfigDict(extra="allow")


class ImageInstallCreated(BaseModel):
    """Template created from an image checksum match."""

    template_id: str
    name: str
    version: str
    template_type: str
    model_config = ConfigDict(extra="allow")


class ImageInstallSkipped(BaseModel):
    """Image candidate skipped by GNS3 during template installation."""

    name: str
    reason: str
    model_config = ConfigDict(extra="allow")


class ImageInstallResult(BaseModel):
    """Templates created and candidates skipped by the GNS3 image installer."""

    created: List[ImageInstallCreated]
    skipped: List[ImageInstallSkipped]
    model_config = ConfigDict(extra="allow")


# Template Models


class TemplateInfo(BaseModel):
    """GNS3 Template information"""

    template_id: str
    name: str
    category: str
    node_type: str | None = None
    compute_id: str | None = "local"
    builtin: bool = False
    symbol: str | None = None
    usage: str | None = None  # Template usage notes (credentials, setup instructions)

    @property
    def uri(self) -> str:
        """Return template URI with templates:// prefix"""
        return f"templates://{self.template_id}"

    def to_list_view(self) -> Dict[str, Any]:
        """List view - hide compute_id, symbol, template_id, usage; show uri"""
        data = self.model_dump(exclude={"template_id", "compute_id", "symbol", "usage"})
        data["uri"] = self.uri
        return data

    def to_detail_view(self) -> Dict[str, Any]:
        """Detail view - show all fields"""
        return self.model_dump()

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "template_id": "a1b2c3d4-e5f6-7890-1234-567890abcdef",
                "name": "Ethernet switch",
                "category": "switch",
                "node_type": "ethernet_switch",
                "builtin": True,
                "usage": "Template-specific operational notes",
            }
        }
    )


# Network Configuration Models


class NetworkInterfaceStatic(BaseModel):
    """Static IP network interface configuration"""

    name: str = Field(min_length=1, max_length=64, description="Interface name (eth0, eth1, etc.)")
    mode: Literal["static"] = "static"
    address: str = Field(min_length=1, max_length=64, description="IP address")
    netmask: str = Field(min_length=1, max_length=64, description="Network mask")
    gateway: str | None = Field(default=None, max_length=64, description="Default gateway IP")
    dns: str | None = Field(default="8.8.8.8", max_length=64, description="DNS server IP")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "name": "eth0",
                "mode": "static",
                "address": "10.199.0.254",
                "netmask": "255.255.255.0",
                "gateway": "10.199.0.1",
                "dns": "8.8.8.8",
            }
        }
    )


class NetworkInterfaceDHCP(BaseModel):
    """DHCP network interface configuration"""

    name: str = Field(min_length=1, max_length=64, description="Interface name (eth0, eth1, etc.)")
    mode: Literal["dhcp"] = "dhcp"
    dns: str | None = Field(default="8.8.8.8", max_length=64, description="DNS server IP")

    model_config = ConfigDict(
        json_schema_extra={"example": {"name": "eth0", "mode": "dhcp", "dns": "8.8.8.8"}}
    )


NetworkInterface = Union[NetworkInterfaceStatic, NetworkInterfaceDHCP]


class NetworkConfig(BaseModel):
    """Multi-interface network configuration for Docker nodes"""

    interfaces: List[NetworkInterface] = Field(
        min_length=1,
        max_length=64,
        description="List of network interfaces to configure",
    )

    def to_debian_interfaces(self) -> str:
        """Generate /etc/network/interfaces file content

        Returns:
            Debian-style interfaces configuration file content
        """
        lines = []
        for iface in self.interfaces:
            lines.append(f"auto {iface.name}")

            if iface.mode == "static":
                lines.append(f"iface {iface.name} inet static")
                lines.append(f"    address {iface.address}")
                lines.append(f"    netmask {iface.netmask}")
                if iface.gateway:
                    lines.append(f"    gateway {iface.gateway}")
            else:  # dhcp
                lines.append(f"iface {iface.name} inet dhcp")

            if iface.dns:
                lines.append(f"    up echo nameserver {iface.dns} > /etc/resolv.conf")
            lines.append("")

        return "\n".join(lines)

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "interfaces": [
                    {
                        "name": "eth0",
                        "mode": "static",
                        "address": "10.199.0.254",
                        "netmask": "255.255.255.0",
                        "gateway": "10.199.0.1",
                        "dns": "8.8.8.8",
                    },
                    {"name": "eth1", "mode": "dhcp", "dns": "8.8.8.8"},
                ]
            }
        }
    )


class LinkDetailLabel(BaseModel):
    """Bounded label data returned for a GNS3 link endpoint."""

    text: str = Field(max_length=256)
    style: str | None = Field(default=None, max_length=1024)
    x: int | None = None
    y: int | None = None
    rotation: int | None = Field(default=None, ge=-359, le=360)

    model_config = ConfigDict(extra="forbid", strict=True)


class LinkDetailEndpoint(BaseModel):
    """Allowlisted endpoint fields from the controller link schema."""

    node_id: str = Field(max_length=36)
    adapter_number: int = Field(ge=0)
    port_number: int = Field(ge=0)
    label: LinkDetailLabel | None = None

    model_config = ConfigDict(extra="forbid", strict=True)


class LinkDetailStyle(BaseModel):
    """Allowlisted link display properties."""

    color: str | None = Field(default=None, max_length=64)
    width: int | None = None
    type: int | None = None
    link_type: str | None = Field(default=None, max_length=64)
    bezier_curviness: int | None = None
    flowchart_roundness: int | None = None
    control_offset: List[Union[int, float]] | None = Field(
        default=None, min_length=2, max_length=2
    )

    model_config = ConfigDict(extra="forbid", strict=True)

    @field_validator("control_offset")
    @classmethod
    def validate_control_offset(cls, value: List[Union[int, float]] | None):
        if value is not None and any(
            isinstance(item, float) and not math.isfinite(item) for item in value
        ):
            raise ValueError("link control offset must contain finite numbers")
        return value


class LinkStylePatch(BaseModel):
    """Strict, bounded caller-supplied partial update for link display style."""

    color: str | None = Field(default=None, max_length=64)
    width: int | None = Field(default=None, ge=0, le=1000)
    type: int | None = Field(default=None, ge=0, le=1000)
    link_type: str | None = Field(default=None, max_length=64)
    bezier_curviness: int | None = Field(default=None, ge=-10000, le=10000)
    flowchart_roundness: int | None = Field(default=None, ge=-10000, le=10000)
    control_offset: List[Union[int, float]] | None = Field(
        default=None, min_length=2, max_length=2
    )

    model_config = ConfigDict(extra="forbid", strict=True)

    @field_validator("control_offset")
    @classmethod
    def validate_control_offset(cls, value: List[Union[int, float]] | None):
        if value is not None and any(
            isinstance(item, float) and not math.isfinite(item)
            or abs(item) > 10000
            for item in value
        ):
            raise ValueError("link control offset must contain finite, bounded numbers")
        return value


_LINK_FILTER_NAMES = frozenset(
    {
        "frequency_drop",
        "packet_loss",
        "delay",
        "corrupt",
        "bpf",
        "rate",
        "reorder",
        "gemodel",
        "duplicate",
        "seed",
        "limit",
        "quota",
        "window_drop",
    }
)


class LinkDetailSnapshot(BaseModel):
    """Sanitized, typed and bounded projection of a single controller link."""

    link_id: str = Field(max_length=36)
    project_id: str | None = Field(default=None, max_length=36)
    link_type: Literal["ethernet", "serial"] | None = None
    kernel_datapath: bool | None = None
    capturing: bool | None = None
    capture_file_name: str | None = Field(default=None, max_length=255)
    capture_compute_id: str | None = Field(default=None, max_length=36)
    wireshark: bool | None = None
    nodes: List[LinkDetailEndpoint] | None = Field(default=None, max_length=2)
    suspend: bool | None = None
    link_style: LinkDetailStyle | None = None
    filters: Dict[str, List[Union[str, int, float, bool]]] | None = Field(
        default=None, max_length=13
    )
    show_filters_icon: bool | None = None

    model_config = ConfigDict(extra="forbid", strict=True)

    @field_validator("capture_file_name", mode="before")
    @classmethod
    def redact_unsafe_capture_name(cls, value: Any) -> str | None:
        return _redact_unsafe_capture_file_name(value)

    @field_validator("filters")
    @classmethod
    def validate_filter_projection(
        cls, value: Dict[str, List[Union[str, int, float, bool]]] | None
    ):
        if value is None:
            return value
        if any(name not in _LINK_FILTER_NAMES for name in value):
            raise ValueError("link contains an unsupported filter name")
        for values in value.values():
            if len(values) > 16:
                raise ValueError("link filter value list exceeds the limit")
            for item in values:
                if isinstance(item, str) and len(item) > 1024:
                    raise ValueError("link filter string exceeds the limit")
                if isinstance(item, float) and not math.isfinite(item):
                    raise ValueError("link filter numeric values must be finite")
        return value


class LinkFilterParameterInfo(BaseModel):
    """One bounded parameter descriptor from GNS3 available_filters."""

    name: str = Field(max_length=128)
    type: str = Field(max_length=64)
    minimum: int | None = None
    maximum: int | None = None
    unit: str | None = Field(default=None, max_length=64)

    model_config = ConfigDict(extra="forbid", strict=True)


class LinkAvailableFilter(BaseModel):
    """One bounded per-link filter capability descriptor."""

    type: str = Field(max_length=64)
    name: str = Field(max_length=128)
    description: str = Field(max_length=2048)
    parameters: List[LinkFilterParameterInfo] = Field(max_length=64)

    model_config = ConfigDict(extra="forbid", strict=True)


class TrafficMarkerSnapshot(BaseModel):
    """Allowlisted and bounded marker fields returned by the GNS3 controller."""

    bpf: str = Field(max_length=4096)
    tag: int | None = None
    enabled: bool = True
    color: str | None = Field(default=None, max_length=64)
    highlight_duration: int | None = Field(default=None, ge=1, le=2_147_483_647)
    capture_node_id: str | None = Field(default=None, max_length=36)
    direction: Literal["tx", "rx", "both"] | None = None
    data_link_type: str | None = Field(default=None, max_length=64)
    inherited_from: str | None = Field(default=None, max_length=32)

    model_config = ConfigDict(extra="forbid", strict=True)


class TrafficMarkerCreateRequest(BaseModel):
    """Strict caller request for creating one private per-link traffic marker."""

    marker_name: str = Field(min_length=1, max_length=32, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
    bpf: str = Field(min_length=1, max_length=4096)
    capture_node_id: str = Field(min_length=36, max_length=36)
    tag: int | None = Field(default=None, ge=0, le=2_147_483_647)
    color: str | None = Field(default=None, pattern=r"^#[0-9A-Fa-f]{6}$")
    highlight_duration: int | None = Field(default=None, ge=1, le=86_400_000)
    direction: Literal["tx", "rx", "both"] = "both"
    data_link_type: Literal[
        "DLT_EN10MB",
        "DLT_C_HDLC",
        "DLT_PPP_SERIAL",
        "DLT_FRELAY",
        "DLT_ATM_RFC1483",
    ] = "DLT_EN10MB"

    @field_validator("capture_node_id")
    @classmethod
    def validate_capture_node_id(cls, value: str) -> str:
        try:
            canonical = str(UUID(value))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("capture_node_id must be a canonical UUID") from exc
        if canonical != value:
            raise ValueError("capture_node_id must be a canonical UUID")
        return canonical

    @field_validator("marker_name")
    @classmethod
    def reject_reserved_marker_name(cls, value: str) -> str:
        if value.casefold().startswith("global"):
            raise ValueError("marker_name cannot use the reserved global prefix")
        return value

    @field_validator("bpf")
    @classmethod
    def validate_bpf_text(cls, value: str) -> str:
        if not value.strip() or any(ord(char) < 0x20 or ord(char) > 0x7E for char in value):
            raise ValueError("bpf must be non-empty printable ASCII without control characters")
        return value

    model_config = ConfigDict(extra="forbid", strict=True)


class TrafficMarkerUpdateRequest(BaseModel):
    """Strict partial update for one private per-link traffic marker."""

    bpf: str | None = Field(default=None, min_length=1, max_length=4096)
    tag: int | None = Field(default=None, ge=0, le=2_147_483_647)
    enabled: bool | None = None
    color: str | None = Field(default=None, pattern=r"^#[0-9A-Fa-f]{6}$")
    highlight_duration: int | None = Field(default=None, ge=1, le=86_400_000)
    direction: Literal["tx", "rx", "both"] | None = None

    @field_validator("bpf")
    @classmethod
    def validate_bpf_text(cls, value: str | None) -> str | None:
        if value is None:
            raise ValueError("bpf cannot be cleared; omit it to keep the current expression")
        if not value.strip() or any(ord(char) < 0x20 or ord(char) > 0x7E for char in value):
            raise ValueError("bpf must be non-empty printable ASCII without control characters")
        return value

    @field_validator("tag", "enabled", "color", "highlight_duration")
    @classmethod
    def reject_unsupported_clears(cls, value: Any) -> Any:
        if value is None:
            raise ValueError(
                "null cannot clear this marker field; omit it to keep the current value"
            )
        return value

    @model_validator(mode="after")
    def require_update_field(self) -> "TrafficMarkerUpdateRequest":
        if not self.model_fields_set:
            raise ValueError("at least one marker update field is required")
        return self

    model_config = ConfigDict(extra="forbid", strict=True)


class ProjectTrafficMarkerSnapshot(TrafficMarkerSnapshot):
    """Project-wide marker projection with exact link and optional capture node."""

    link_id: str = Field(min_length=36, max_length=36)
    node_id: str | None = Field(default=None, max_length=36)

    model_config = ConfigDict(extra="forbid", strict=True)


class MarkerDefinitionSnapshot(BaseModel):
    """Allowlisted project marker definition and inherited-link inventory."""

    bpf: str = Field(max_length=4096)
    tag: int | None = None
    direction: Literal["tx", "rx", "both"] | None = None
    color: str | None = Field(default=None, max_length=64)
    highlight_duration: int | None = Field(default=None, ge=1, le=2_147_483_647)
    data_link_type: str | None = Field(default=None, max_length=64)
    paused: bool = False
    link_ids: List[str] = Field(max_length=5000)

    model_config = ConfigDict(extra="forbid", strict=True)


class TrafficMarkerDefinitionCreateRequest(BaseModel):
    """Strict caller request for creating a project-wide inherited marker definition."""

    definition_name: str = Field(
        min_length=1, max_length=32, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]*$"
    )
    bpf: str = Field(min_length=1, max_length=4096)
    tag: int | None = Field(default=None, ge=0, le=2_147_483_647)
    direction: Literal["both"] = "both"
    color: str | None = Field(default=None, pattern=r"^#[0-9A-Fa-f]{6}$")
    highlight_duration: int | None = Field(default=None, ge=1, le=86_400_000)
    data_link_type: Literal[
        "DLT_EN10MB",
        "DLT_C_HDLC",
        "DLT_PPP_SERIAL",
        "DLT_FRELAY",
        "DLT_ATM_RFC1483",
    ] = "DLT_EN10MB"

    @field_validator("definition_name")
    @classmethod
    def reject_reserved_definition_name(cls, value: str) -> str:
        if value.casefold().startswith("global"):
            raise ValueError("definition_name cannot use the reserved global prefix")
        return value

    @field_validator("bpf")
    @classmethod
    def validate_bpf_text(cls, value: str) -> str:
        if not value.strip() or any(ord(char) < 0x20 or ord(char) > 0x7E for char in value):
            raise ValueError("bpf must be non-empty printable ASCII without control characters")
        return value

    model_config = ConfigDict(extra="forbid", strict=True)


class TrafficMarkerDefinitionUpdateRequest(BaseModel):
    """Strict partial update for an existing project-wide marker definition."""

    bpf: str | None = Field(default=None, min_length=1, max_length=4096)
    tag: int | None = Field(default=None, ge=0, le=2_147_483_647)
    direction: Literal["both"] | None = None
    color: str | None = Field(default=None, pattern=r"^#[0-9A-Fa-f]{6}$")
    highlight_duration: int | None = Field(default=None, ge=1, le=86_400_000)
    data_link_type: Literal[
        "DLT_EN10MB",
        "DLT_C_HDLC",
        "DLT_PPP_SERIAL",
        "DLT_FRELAY",
        "DLT_ATM_RFC1483",
    ] | None = None

    @field_validator("bpf")
    @classmethod
    def validate_bpf_text(cls, value: str | None) -> str | None:
        if value is None:
            raise ValueError("bpf cannot be cleared; omit it to keep the current expression")
        if not value.strip() or any(ord(char) < 0x20 or ord(char) > 0x7E for char in value):
            raise ValueError("bpf must be non-empty printable ASCII without control characters")
        return value

    @field_validator("tag", "color", "highlight_duration", "data_link_type")
    @classmethod
    def reject_unsupported_clears(cls, value: Any) -> Any:
        if value is None:
            raise ValueError("null cannot clear this definition field; omit it to keep the current value")
        return value

    @model_validator(mode="after")
    def require_update_field(self) -> "TrafficMarkerDefinitionUpdateRequest":
        if not self.model_fields_set:
            raise ValueError("at least one project marker definition update field is required")
        return self

    model_config = ConfigDict(extra="forbid", strict=True)


class TrafficMarkerDefinitionMutationResponse(BaseModel):
    """Definition state returned by a mutation route (without inherited link IDs)."""

    bpf: str = Field(max_length=4096)
    tag: int | None = Field(default=None, ge=0, le=2_147_483_647)
    direction: Literal["tx", "rx", "both"] | None = None
    color: str | None = Field(default=None, max_length=64)
    highlight_duration: int | None = Field(default=None, ge=1, le=2_147_483_647)
    data_link_type: str | None = Field(default=None, max_length=64)
    paused: bool = False

    model_config = ConfigDict(extra="forbid", strict=True)


# Drawing Models


class DrawingInfo(BaseModel):
    """GNS3 Drawing object information"""

    drawing_id: str
    project_id: str
    x: int
    y: int
    z: int = 0
    rotation: int = 0
    svg: str
    locked: bool = False

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "drawing_id": "a1b2c3d4-e5f6-7890-1234-567890abcdef",
                "project_id": "proj-123",
                "x": 100,
                "y": 200,
                "z": 0,
                "svg": "<svg>...</svg>",
            }
        }
    )


# Console Models


class ConsoleStatus(BaseModel):
    """Console connection status"""

    connected: bool
    node_name: str
    session_id: str | None = None
    host: str | None = None
    port: int | None = None
    buffer_size: int | None = None
    created_at: str | None = None

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "connected": True,
                "node_name": "Router1",
                "session_id": "a1b2c3d4-e5f6-7890-1234-567890abcdef",
                "host": "192.168.1.20",
                "port": 5000,
                "buffer_size": 1024,
                "created_at": "2025-10-23T10:30:00",
            }
        }
    )


# Error Models


class ErrorCode(str, Enum):
    """Standardized error codes for all MCP tools"""

    # Resource Not Found (404-style)
    PROJECT_NOT_FOUND = "PROJECT_NOT_FOUND"
    NODE_NOT_FOUND = "NODE_NOT_FOUND"
    LINK_NOT_FOUND = "LINK_NOT_FOUND"
    TEMPLATE_NOT_FOUND = "TEMPLATE_NOT_FOUND"
    DRAWING_NOT_FOUND = "DRAWING_NOT_FOUND"
    SNAPSHOT_NOT_FOUND = "SNAPSHOT_NOT_FOUND"
    PROXY_NOT_FOUND = "PROXY_NOT_FOUND"

    # Validation Errors (400-style)
    INVALID_PARAMETER = "INVALID_PARAMETER"
    MISSING_PARAMETER = "MISSING_PARAMETER"
    PORT_IN_USE = "PORT_IN_USE"
    NODE_RUNNING = "NODE_RUNNING"
    NODE_STOPPED = "NODE_STOPPED"
    INVALID_NODE_STATE = "INVALID_NODE_STATE"
    INVALID_ADAPTER = "INVALID_ADAPTER"
    INVALID_PORT = "INVALID_PORT"

    # Connection Errors (503-style)
    GNS3_UNREACHABLE = "GNS3_UNREACHABLE"
    GNS3_API_ERROR = "GNS3_API_ERROR"
    CONSOLE_DISCONNECTED = "CONSOLE_DISCONNECTED"
    CONSOLE_CONNECTION_FAILED = "CONSOLE_CONNECTION_FAILED"
    SSH_CONNECTION_FAILED = "SSH_CONNECTION_FAILED"
    SSH_DISCONNECTED = "SSH_DISCONNECTED"
    PROXY_SERVICE_UNREACHABLE = "PROXY_SERVICE_UNREACHABLE"

    # Authentication Errors (401-style)
    AUTH_FAILED = "AUTH_FAILED"
    TOKEN_EXPIRED = "TOKEN_EXPIRED"
    INVALID_CREDENTIALS = "INVALID_CREDENTIALS"

    # Internal Errors (500-style)
    INTERNAL_ERROR = "INTERNAL_ERROR"
    TIMEOUT = "TIMEOUT"
    OPERATION_FAILED = "OPERATION_FAILED"


class ErrorResponse(BaseModel):
    """Standardized error response for all tools"""

    error: str = Field(description="Human-readable error message")
    error_code: str | None = Field(
        default=None, description="Machine-readable error code from ErrorCode enum"
    )
    details: str | None = Field(default=None, description="Additional error details")
    suggested_action: str | None = Field(default=None, description="How to fix the error")
    context: Dict[str, Any] | None = Field(default=None, description="Error context for debugging")
    # Legacy fields for backward compatibility
    field: str | None = None
    operation_index: int | None = None
    # Version tracking
    server_version: str = Field(
        default="unknown", description="Server version that produced this error"
    )
    timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(),
        description="Error timestamp (ISO 8601 UTC)",
    )

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "error": "Node 'Router1' not found in project 'Lab1'",
                "error_code": "NODE_NOT_FOUND",
                "details": "Available nodes: Router2, Router3, Switch1",
                "suggested_action": 'Use node(action="list", project_id=...) to see all nodes in the project',
                "context": {
                    "project_id": "abc123",
                    "node_name": "Router1",
                    "available_nodes": ["Router2", "Router3", "Switch1"],
                },
                "server_version": "0.20.0",
                "timestamp": "2025-10-25T14:30:00.000Z",
            }
        }
    )


# Validation Helper


def validate_connection_operations(
    operations: List[Dict[str, Any]],
) -> tuple[List[ConnectionOperation], str | None]:
    """Validate and parse connection operations

    Args:
        operations: List of raw operation dictionaries

    Returns:
        Tuple of (parsed operations, error message)
        If error message is not None, validation failed
    """
    parsed_ops: List[ConnectionOperation] = []

    for idx, op in enumerate(operations):
        try:
            action = op.get("action", "").lower()

            if action == "connect":
                parsed_ops.append(ConnectOperation(**op))
            elif action == "disconnect":
                parsed_ops.append(DisconnectOperation(**op))
            else:
                return (
                    [],
                    f"Invalid action '{action}' at index {idx}. Valid actions: connect, disconnect",
                )

        except Exception as e:
            return ([], f"Validation error at index {idx}")

    return (parsed_ops, None)
