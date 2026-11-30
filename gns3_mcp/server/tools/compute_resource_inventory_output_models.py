"""Strict structured output models for bounded per-compute inventories."""

import json
from typing import Any, Literal, Union

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StrictStr,
    TypeAdapter,
    ValidationError,
    model_validator,
)

from models import (
    ComputeDockerImageInfo,
    ComputeNetworkInterfaceInfo,
    ComputeVirtualBoxVMInfo,
    ComputeVMwareVMInfo,
    ErrorResponse,
)


class ComputeResourceInventoryOutputModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class ComputeResourceInventoryLimits(ComputeResourceInventoryOutputModel):
    response_bytes: Literal[8_388_608]
    compute_response_bytes: Literal[1_048_576]
    request_timeout_seconds: Literal[20]
    aggregate_deadline_seconds: Literal[45]
    records: Literal[20_000]
    output_bytes: Literal[4_194_304]


class ComputeInventoryCompute(ComputeResourceInventoryOutputModel):
    compute_id: StrictStr = Field(min_length=1, max_length=255)
    name: StrictStr | None = Field(max_length=255)
    connected: StrictBool | None
    vm_type_capability: Literal["supported", "unsupported", "unknown"]


class ComputeNetworkCompute(ComputeResourceInventoryOutputModel):
    compute_id: StrictStr = Field(min_length=1, max_length=255)
    name: StrictStr | None = Field(max_length=255)
    connected: StrictBool | None
    state: Literal["connected", "disconnected", "unknown"]

    @model_validator(mode="after")
    def state_matches_connected(self) -> "ComputeNetworkCompute":
        expected = "connected" if self.connected is True else "disconnected" if self.connected is False else "unknown"
        if self.state != expected:
            raise ValueError("compute state must match its connected flag")
        return self


class ComputeBoundedInventoryOutput(ComputeResourceInventoryOutputModel):
    status: Literal["ok", "partial"]
    count: StrictInt = Field(ge=0, le=10_000_000)
    returned_count: StrictInt = Field(ge=0, le=20_000)
    omitted_count: StrictInt = Field(ge=0, le=10_000_000)
    truncated: StrictBool
    record_limit_reached: StrictBool
    output_limit_reached: StrictBool
    limits: ComputeResourceInventoryLimits

    @model_validator(mode="after")
    def validate_bounds_and_counts(self) -> "ComputeBoundedInventoryOutput":
        if self.count != self.returned_count + self.omitted_count:
            raise ValueError("count must equal returned and omitted record counts")
        if self.truncated != (self.omitted_count > 0):
            raise ValueError("truncated must reflect omitted records")
        if self.record_limit_reached != (self.count > 20_000):
            raise ValueError("record_limit_reached must reflect the source inventory count")
        if self.output_limit_reached != (self.returned_count < min(self.count, 20_000)):
            raise ValueError("output_limit_reached must reflect output truncation")
        if self.status != ("partial" if self.truncated else "ok"):
            raise ValueError("status must reflect omitted records")
        return self


ComputeVMInventoryRecord = Union[ComputeVirtualBoxVMInfo, ComputeVMwareVMInfo]


class ComputeVMInventoryUnavailable(ComputeResourceInventoryOutputModel):
    status: Literal["compute_disconnected", "emulator_unsupported"]
    compute: ComputeInventoryCompute
    vm_type: Literal["virtualbox", "vmware"]
    vms: list[ComputeVMInventoryRecord] = Field(max_length=0)
    message: StrictStr

    @model_validator(mode="after")
    def status_matches_compute(self) -> "ComputeVMInventoryUnavailable":
        if self.status == "compute_disconnected":
            expected = "The compute is disconnected; its VM inventory cannot be verified."
            if self.compute.connected is not False:
                raise ValueError("compute_disconnected requires connected=false")
        else:
            expected = f"The compute's reported capabilities do not include {self.vm_type}."
            if self.compute.vm_type_capability != "unsupported" or self.compute.connected is False:
                raise ValueError("emulator_unsupported requires an observed unsupported compute")
        if self.message != expected:
            raise ValueError("VM inventory message must match its status")
        return self


class ComputeVMInventoryOutput(ComputeBoundedInventoryOutput):
    compute: ComputeInventoryCompute
    vm_type: Literal["virtualbox", "vmware"]
    inventory_note: StrictStr
    capability_note: StrictStr | None
    vms: list[ComputeVMInventoryRecord] = Field(max_length=20_000)

    @model_validator(mode="after")
    def validate_vm_projection(self) -> "ComputeVMInventoryOutput":
        expected_note = (
            "VirtualBox RAM is returned as reported by GNS3; the public schema does not state its unit."
            if self.vm_type == "virtualbox"
            else "vmx_path is the path returned by the selected compute and is not a controller-local path."
        )
        expected_capability_note = (
            "The compute did not report node_types; the inventory endpoint succeeded, "
            "but the capability is recorded as unknown."
            if self.compute.vm_type_capability == "unknown"
            else None
        )
        if self.inventory_note != expected_note or self.capability_note != expected_capability_note:
            raise ValueError("VM inventory notes must match the selected VM type and capability")
        if self.compute.connected is False or self.compute.vm_type_capability == "unsupported":
            raise ValueError("unavailable computes cannot produce a successful VM inventory")
        if len(self.vms) != self.returned_count:
            raise ValueError("returned_count must match the VM records")
        expected_type = ComputeVirtualBoxVMInfo if self.vm_type == "virtualbox" else ComputeVMwareVMInfo
        if any(not isinstance(item, expected_type) for item in self.vms):
            raise ValueError("VM records must match vm_type")
        return self


class ComputeNetworkInventoryUnavailable(ComputeResourceInventoryOutputModel):
    status: Literal["compute_disconnected"]
    compute: ComputeNetworkCompute
    interfaces: list[ComputeNetworkInterfaceInfo] = Field(max_length=0)
    message: Literal[
        "The compute is disconnected; its host interfaces cannot be inventoried."
    ]

    @model_validator(mode="after")
    def compute_is_disconnected(self) -> "ComputeNetworkInventoryUnavailable":
        if self.compute.connected is not False or self.compute.state != "disconnected":
            raise ValueError("compute_disconnected requires a disconnected compute")
        return self


class ComputeNetworkInventoryOutput(ComputeBoundedInventoryOutput):
    compute: ComputeNetworkCompute
    inventory_note: Literal[
        "This is the interface list reported by the selected compute. IP addresses, MAC addresses, "
        "and netmasks are intentionally omitted. is_bridge and link-state fields may be unknown on "
        "older compute responses. The inventory does not prove that a host interface will remain "
        "available when a Cloud node starts."
    ]
    interfaces: list[ComputeNetworkInterfaceInfo] = Field(max_length=20_000)

    @model_validator(mode="after")
    def validate_interface_records(self) -> "ComputeNetworkInventoryOutput":
        if self.compute.connected is False or self.compute.state == "disconnected":
            raise ValueError("disconnected computes cannot produce an interface inventory")
        if len(self.interfaces) != self.returned_count:
            raise ValueError("returned_count must match the interface records")
        return self


class DockerImageInventoryOutput(ComputeBoundedInventoryOutput):
    scope: Literal["compute_docker_image_inventory"]
    compute_id: StrictStr = Field(min_length=1, max_length=255)
    metadata_note: Literal["size is reported in bytes; created is returned as reported by GNS3."]
    mutated: Literal[False]
    images: list[ComputeDockerImageInfo] = Field(max_length=20_000)

    @model_validator(mode="after")
    def validate_image_records(self) -> "DockerImageInventoryOutput":
        if len(self.images) != self.returned_count:
            raise ValueError("returned_count must match the Docker image records")
        return self


class ComputeInventoryOutputLimitError(ComputeResourceInventoryOutputModel):
    status: Literal["error"]
    reason: Literal["compute_inventory_output_exceeds_limit"]


class ComputeResourceInventoryInvalidResponse(ComputeResourceInventoryOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["compute_resource_inventory_output_invalid"]


ComputeVMInventoryResult = Union[
    ComputeVMInventoryUnavailable,
    ComputeVMInventoryOutput,
    ErrorResponse,
    ComputeInventoryOutputLimitError,
    ComputeResourceInventoryInvalidResponse,
]
ComputeNetworkInventoryResult = Union[
    ComputeNetworkInventoryUnavailable,
    ComputeNetworkInventoryOutput,
    ErrorResponse,
    ComputeInventoryOutputLimitError,
    ComputeResourceInventoryInvalidResponse,
]
DockerImageInventoryResult = Union[
    DockerImageInventoryOutput,
    ErrorResponse,
    ComputeInventoryOutputLimitError,
    ComputeResourceInventoryInvalidResponse,
]


def _structure_output(value: str, adapter: TypeAdapter[Any]) -> Any:
    try:
        if not isinstance(value, str):
            raise ValueError
        return adapter.validate_python(json.loads(value), strict=True)
    except (TypeError, ValueError, ValidationError):
        return ComputeResourceInventoryInvalidResponse(
            status="invalid_response",
            failure_category="compute_resource_inventory_output_invalid",
        )


_COMPUTE_VM_INVENTORY_ADAPTER = TypeAdapter(ComputeVMInventoryResult)
_COMPUTE_NETWORK_INVENTORY_ADAPTER = TypeAdapter(ComputeNetworkInventoryResult)
_DOCKER_IMAGE_INVENTORY_ADAPTER = TypeAdapter(DockerImageInventoryResult)


def structure_compute_vm_inventory_output(value: str) -> ComputeVMInventoryResult:
    return _structure_output(value, _COMPUTE_VM_INVENTORY_ADAPTER)


def structure_compute_network_inventory_output(value: str) -> ComputeNetworkInventoryResult:
    return _structure_output(value, _COMPUTE_NETWORK_INVENTORY_ADAPTER)


def structure_docker_image_inventory_output(value: str) -> DockerImageInventoryResult:
    return _structure_output(value, _DOCKER_IMAGE_INVENTORY_ADAPTER)
