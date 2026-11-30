"""Strict output schemas for the Cisco IOS single-interface OSPF workflow."""

from __future__ import annotations

import ipaddress
import json
from typing import Annotated, Literal, Union, cast

from pydantic import (
    Field,
    StrictBool,
    StrictInt,
    StrictStr,
    ValidationError,
    field_validator,
    model_validator,
)

from workflow_output_models import WorkflowOutputInvalidResponse, WorkflowOutputModel


IOS_OSPF_INTERFACE_WORKFLOW_ID = "gns3.guest.routing.ospf_interface.configure.cisco_ios"
_CANONICAL_UUID = Annotated[
    StrictStr,
    Field(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"),
]
_FINGERPRINT = Annotated[StrictStr, Field(pattern=r"^[a-f0-9]{64}$")]
_IPV4 = Annotated[
    StrictStr,
    Field(min_length=7, max_length=15, pattern=r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$"),
]
_REASON = Annotated[
    StrictStr,
    Field(min_length=1, max_length=64, pattern=r"^[a-z0-9_]+$"),
]
_VERSION = Annotated[StrictStr, Field(min_length=1, max_length=32)]
_IOS_RELEASE = Annotated[
    StrictStr,
    Field(min_length=4, max_length=80, pattern=r"^15\.[0-9][A-Za-z0-9()./+_-]*$"),
]
_INTERFACE_NAME = Annotated[
    StrictStr,
    Field(
        min_length=5,
        max_length=48,
        pattern=r"(?i)^(?:GigabitEthernet|FastEthernet|Ethernet|TenGigabitEthernet)\d+(?:/\d+){0,2}$",
    ),
]
_PORT_NAME = Annotated[
    StrictStr,
    Field(min_length=1, max_length=64, pattern=r"^[A-Za-z][A-Za-z0-9./_-]{0,63}$"),
]
_INTERFACE_STATUS = Literal["up", "down", "administratively down"]
_PROTOCOL_STATUS = Literal["up", "down"]
_CONFIG_COMMAND_IDS = [
    "enter_configuration",
    "create_ospf_process",
    "set_planned_router_id",
    "exit_ospf_process",
    "verify_planned_router_id",
    "reenter_configuration",
    "select_data_interface",
    "enable_ospf_on_interface",
    "exit_configuration",
]
_EXISTING_PROCESS_COMMAND_IDS = [
    "enter_configuration",
    "select_data_interface",
    "enable_ospf_on_interface",
    "exit_configuration",
]
_READBACK_COMMAND_IDS = [
    "verify_ios_release",
    "verify_expected_interface_address",
    "verify_ospf_running_configuration",
    "verify_interface_ospf_assignment",
    "verify_ospf_operational_interface",
    "observe_ospf_neighbors",
]
_NEIGHBOR_STATE_PATTERN = (
    r"^(?:FULL|2WAY|INIT|EXSTART|EXCHANGE|LOADING|ATTEMPT|DOWN|DELETED)"
    r"(?:/(?:DR|BDR|DROTHER))?$"
)


class IOSOSPFOutputModel(WorkflowOutputModel):
    pass


class IOSOSPFGNS3Port(WorkflowOutputModel):
    name: _PORT_NAME
    adapter_number: Annotated[StrictInt, Field(ge=0, le=65535)]
    port_number: Annotated[StrictInt, Field(ge=0, le=65535)]
    link_type: Annotated[StrictStr, Field(min_length=1, max_length=32)]

    @field_validator("link_type")
    @classmethod
    def validate_ethernet_port(cls, value: str) -> str:
        if value.casefold() != "ethernet":
            raise ValueError("The selected GNS3 port must be Ethernet")
        return value


class IOSOSPFRequested(WorkflowOutputModel):
    process_id: Annotated[StrictInt, Field(ge=1, le=65535)]
    area_id: Annotated[StrictInt, Field(ge=0, le=4294967295)]
    router_id: _IPV4
    interface_name: _INTERFACE_NAME
    ipv4_address: _IPV4
    prefix_length: Literal[30]

    @field_validator("router_id", "ipv4_address")
    @classmethod
    def validate_canonical_unicast(cls, value: str) -> str:
        try:
            address = ipaddress.IPv4Address(value)
        except ipaddress.AddressValueError as exc:
            raise ValueError("OSPF addresses must be IPv4") from exc
        if str(address) != value:
            raise ValueError("OSPF addresses must be canonical")
        if (
            address.is_unspecified
            or address.is_multicast
            or address.is_loopback
            or address.is_link_local
            or address.is_reserved
            or int(address) == 0xFFFFFFFF
        ):
            raise ValueError("OSPF addresses must be unicast")
        return value

    @model_validator(mode="after")
    def validate_interface_address(self) -> "IOSOSPFRequested":
        address = ipaddress.IPv4Address(self.ipv4_address)
        network = ipaddress.IPv4Network(f"{address}/30", strict=False)
        if address in {network.network_address, network.broadcast_address}:
            raise ValueError("OSPF interface address must be a usable /30 host")
        if self.interface_name.casefold() == "gigabitethernet0/0":
            raise ValueError("The management interface cannot be used for transit OSPF")
        return self


class IOSOSPFPreviewObserved(WorkflowOutputModel):
    interface_ipv4_address: _IPV4
    interface_status: _INTERFACE_STATUS
    protocol_status: _PROTOCOL_STATUS
    ospf_config_state: Literal["absent"]
    router_process_present: StrictBool

    @field_validator("interface_ipv4_address")
    @classmethod
    def validate_canonical_address(cls, value: str) -> str:
        try:
            address = ipaddress.IPv4Address(value)
        except ipaddress.AddressValueError as exc:
            raise ValueError("Observed interface address must be IPv4") from exc
        if str(address) != value:
            raise ValueError("Observed interface address must be canonical")
        return value


class IOSOSPFPreview(IOSOSPFOutputModel):
    status: Literal["preview_ready"]
    workflow_id: Literal["gns3.guest.routing.ospf_interface.configure.cisco_ios"]
    workflow_version: _VERSION
    project_id: _CANONICAL_UUID
    node_id: _CANONICAL_UUID
    node_name: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    template_id: _CANONICAL_UUID
    node_type: Literal["dynamips", "iou", "qemu"]
    ios_release: _IOS_RELEASE
    gns3_port: IOSOSPFGNS3Port
    requested: IOSOSPFRequested
    observed: IOSOSPFPreviewObserved
    server_owned_commands: Annotated[
        list[Annotated[StrictStr, Field(min_length=1, max_length=128, pattern=r"^[ -~]+$")]],
        Field(min_length=4, max_length=9),
    ]
    persistence: Literal["running_configuration_only"]
    interface_admin_state_changed: Literal[False]
    adjacency_verified: Literal[False]
    plan_sha256: _FINGERPRINT
    raw_console_output_included: Literal[False]
    next_action: Literal[
        "Review the exact router ID, interface, area, and commands, then confirm with this plan_sha256."
    ]

    @model_validator(mode="after")
    def validate_preview_plan(self) -> "IOSOSPFPreview":
        request = self.requested
        if self.gns3_port.name != request.interface_name:
            raise ValueError("GNS3 port and IOS interface must match exactly")
        if self.observed.interface_ipv4_address != request.ipv4_address:
            raise ValueError("Preview interface IPv4 does not match the plan")
        common = [
            "configure terminal",
            f"interface {request.interface_name}",
            f"ip ospf {request.process_id} area {request.area_id}",
            "end",
        ]
        if self.observed.router_process_present:
            expected = common
        else:
            expected = [
                "configure terminal",
                f"router ospf {request.process_id}",
                f"router-id {request.router_id}",
                "end",
                f"show ip ospf {request.process_id}",
                *common[:1],
                *common[1:],
            ]
        if self.server_owned_commands != expected:
            raise ValueError("Unexpected server-owned OSPF command plan")
        return self


class IOSOSPFPlanChanged(IOSOSPFOutputModel):
    status: Literal["plan_changed"]
    workflow_id: Literal["gns3.guest.routing.ospf_interface.configure.cisco_ios"]
    project_id: _CANONICAL_UUID
    node_id: _CANONICAL_UUID
    plan_sha256: _FINGERPRINT
    message: Literal[
        "The IOS release, exact port, interface address, or OSPF configuration changed; review a fresh preview."
    ]
    raw_console_output_included: Literal[False]


class IOSOSPFConfigurationEvidence(WorkflowOutputModel):
    workflow_id: Literal["gns3.guest.routing.ospf_interface.configure.cisco_ios"]
    workflow_version: _VERSION
    project_id: _CANONICAL_UUID
    node_id: _CANONICAL_UUID
    operation_id: Literal[
        "workflow_control",
        "configure_ospf_interface",
        "verify_ospf_interface",
    ]
    command_id: Literal[
        "enter_configuration",
        "create_ospf_process",
        "set_planned_router_id",
        "exit_ospf_process",
        "verify_planned_router_id",
        "reenter_configuration",
        "select_data_interface",
        "enable_ospf_on_interface",
        "exit_configuration",
    ]
    command_fingerprint: _FINGERPRINT
    output_fingerprint: _FINGERPRINT
    status: Literal["completed", "unknown"]
    condition: Literal[
        "expected_ios_prompt_observed_without_known_error",
        "planned_runtime_router_id_not_observed_before_interface_enablement",
    ]
    raw_output_included: Literal[False]

    @model_validator(mode="after")
    def validate_command_semantics(self) -> "IOSOSPFConfigurationEvidence":
        expected_operation = (
            "verify_ospf_interface"
            if self.command_id == "verify_planned_router_id"
            else "configure_ospf_interface"
            if self.command_id == "enable_ospf_on_interface"
            else "workflow_control"
        )
        if self.operation_id != expected_operation:
            raise ValueError("OSPF configuration evidence operation mismatch")
        unknown = self.status == "unknown"
        if unknown != (self.condition != "expected_ios_prompt_observed_without_known_error"):
            raise ValueError("OSPF configuration evidence status/condition mismatch")
        if unknown and self.command_id != "verify_planned_router_id":
            raise ValueError("Only the runtime router-ID check may be unknown")
        return self


class IOSOSPFReadbackEvidence(WorkflowOutputModel):
    workflow_id: Literal["gns3.guest.routing.ospf_interface.configure.cisco_ios"]
    workflow_version: _VERSION
    project_id: _CANONICAL_UUID
    node_id: _CANONICAL_UUID
    operation_id: Literal["verify_ospf_interface"]
    command_id: Literal[
        "verify_ios_release",
        "verify_expected_interface_address",
        "verify_ospf_running_configuration",
        "verify_interface_ospf_assignment",
        "verify_ospf_operational_interface",
    ]
    command_fingerprint: _FINGERPRINT
    output_fingerprint: _FINGERPRINT
    status: Literal["completed"]
    condition: Literal[
        "exact_attested_ios_15_release_observed",
        "planned_interface_ipv4_and_status_observed",
        "only_compatible_explicit_router_id_configuration_observed",
        "exact_interface_level_process_and_area_observed",
        "exact_process_router_id_area_and_interface_address_observed",
    ]
    raw_output_included: Literal[False]

    @model_validator(mode="after")
    def validate_condition(self) -> "IOSOSPFReadbackEvidence":
        expected = {
            "verify_ios_release": "exact_attested_ios_15_release_observed",
            "verify_expected_interface_address": "planned_interface_ipv4_and_status_observed",
            "verify_ospf_running_configuration": (
                "only_compatible_explicit_router_id_configuration_observed"
            ),
            "verify_interface_ospf_assignment": "exact_interface_level_process_and_area_observed",
            "verify_ospf_operational_interface": (
                "exact_process_router_id_area_and_interface_address_observed"
            ),
        }
        if expected[self.command_id] != self.condition:
            raise ValueError("OSPF read-back evidence condition mismatch")
        return self


class IOSOSPFNeighborReadbackEvidence(WorkflowOutputModel):
    workflow_id: Literal["gns3.guest.routing.ospf_interface.configure.cisco_ios"]
    workflow_version: _VERSION
    project_id: _CANONICAL_UUID
    node_id: _CANONICAL_UUID
    operation_id: Literal["verify_ospf_interface"]
    command_id: Literal["observe_ospf_neighbors"]
    command_fingerprint: _FINGERPRINT
    output_fingerprint: _FINGERPRINT | None
    status: Literal["completed", "unknown"]
    condition: Literal["neighbor_state_observed", "neighbor_state_unknown"]
    neighbor_count: Annotated[StrictInt, Field(ge=0, le=512)] | None
    full_neighbor_count: Annotated[StrictInt, Field(ge=0, le=512)] | None
    raw_output_included: Literal[False]

    @model_validator(mode="after")
    def validate_neighbor_status(self) -> "IOSOSPFNeighborReadbackEvidence":
        observed = self.status == "completed"
        if observed != (self.condition == "neighbor_state_observed"):
            raise ValueError("OSPF neighbor evidence status/condition mismatch")
        if observed and (
            self.output_fingerprint is None
            or self.neighbor_count is None
            or self.full_neighbor_count is None
        ):
            raise ValueError("Observed neighbor evidence requires output and counts")
        if not observed and (self.neighbor_count is not None or self.full_neighbor_count is not None):
            raise ValueError("Unknown neighbor evidence must omit counts as null")
        if (
            self.neighbor_count is not None
            and self.full_neighbor_count is not None
            and self.full_neighbor_count > self.neighbor_count
        ):
            raise ValueError("Full neighbor count cannot exceed neighbor count")
        return self


class IOSOSPFOperationalState(WorkflowOutputModel):
    interface_name: _INTERFACE_NAME
    ipv4_address: _IPV4
    prefix_length: Literal[30]
    area_id: Annotated[StrictInt, Field(ge=0, le=4294967295)]
    process_id: Annotated[StrictInt, Field(ge=1, le=65535)]
    router_id: _IPV4
    interface_status: _INTERFACE_STATUS
    protocol_status: _PROTOCOL_STATUS

    @field_validator("ipv4_address", "router_id")
    @classmethod
    def validate_canonical_ipv4(cls, value: str) -> str:
        try:
            address = ipaddress.IPv4Address(value)
        except ipaddress.AddressValueError as exc:
            raise ValueError("OSPF operational addresses must be IPv4") from exc
        if str(address) != value:
            raise ValueError("OSPF operational addresses must be canonical")
        return value


class IOSOSPFNeighbor(WorkflowOutputModel):
    neighbor_id: _IPV4
    state: Annotated[StrictStr, Field(min_length=2, max_length=32, pattern=_NEIGHBOR_STATE_PATTERN)]
    address: _IPV4
    interface: _PORT_NAME

    @field_validator("neighbor_id", "address")
    @classmethod
    def validate_canonical_ipv4(cls, value: str) -> str:
        try:
            address = ipaddress.IPv4Address(value)
        except ipaddress.AddressValueError as exc:
            raise ValueError("Neighbor addresses must be IPv4") from exc
        if str(address) != value:
            raise ValueError("Neighbor addresses must be canonical")
        return value


class IOSOSPFAdjacencyUnknown(WorkflowOutputModel):
    status: Literal["unknown"]
    reason: _REASON
    neighbor_count: None
    full_neighbor_count: None
    neighbors: Annotated[list[IOSOSPFNeighbor], Field(max_length=0)]


class IOSOSPFAdjacencyObserved(WorkflowOutputModel):
    status: Literal["observed"]
    state: Literal["no_neighbors", "not_full", "full"]
    neighbor_count: Annotated[StrictInt, Field(ge=0, le=512)]
    full_neighbor_count: Annotated[StrictInt, Field(ge=0, le=512)]
    neighbors: Annotated[list[IOSOSPFNeighbor], Field(max_length=32)]

    @model_validator(mode="after")
    def validate_counts(self) -> "IOSOSPFAdjacencyObserved":
        if self.full_neighbor_count > self.neighbor_count:
            raise ValueError("Full neighbor count cannot exceed neighbor count")
        expected_state = (
            "no_neighbors"
            if self.neighbor_count == 0
            else "full"
            if self.full_neighbor_count
            else "not_full"
        )
        if self.state != expected_state or len(self.neighbors) > self.neighbor_count:
            raise ValueError("OSPF adjacency state/count mismatch")
        return self


IOSOSPFAdjacency = Union[IOSOSPFAdjacencyUnknown, IOSOSPFAdjacencyObserved]
IOSOSPFResultEvidence = Union[
    IOSOSPFConfigurationEvidence,
    IOSOSPFReadbackEvidence,
    IOSOSPFNeighborReadbackEvidence,
]


class IOSOSPFResultFields(IOSOSPFOutputModel):
    workflow_id: Literal["gns3.guest.routing.ospf_interface.configure.cisco_ios"]
    workflow_version: _VERSION
    project_id: _CANONICAL_UUID
    node_id: _CANONICAL_UUID
    node_name: Annotated[StrictStr, Field(min_length=1, max_length=128)] | None
    template_id: _CANONICAL_UUID | None
    requested: IOSOSPFRequested
    raw_console_output_included: Literal[False]
    persistence: Literal["running_configuration_only"]
    interface_admin_state_changed: Literal[False]
    reachability_verified: Literal[False]
    router_id_uniqueness_verified_across_lab: Literal[False]


class IOSOSPFPreflightBlocked(IOSOSPFResultFields):
    status: Literal["preflight_blocked"]
    reason: _REASON


class IOSOSPFPreflightBlockedWithEvidence(IOSOSPFPreflightBlocked):
    evidence: Annotated[list[IOSOSPFConfigurationEvidence], Field(max_length=0)]


class IOSOSPFBlockedByPolicy(IOSOSPFResultFields):
    status: Literal["blocked_by_policy"]
    reason: _REASON
    evidence: Annotated[list[IOSOSPFConfigurationEvidence], Field(max_length=0)]


class IOSOSPFUncertain(IOSOSPFResultFields):
    status: Literal["uncertain"]
    reason: _REASON
    evidence: Annotated[list[IOSOSPFConfigurationEvidence], Field(max_length=9)]

    @model_validator(mode="after")
    def validate_command_prefix(self) -> "IOSOSPFUncertain":
        command_ids = [item.command_id for item in self.evidence]
        plans = (_EXISTING_PROCESS_COMMAND_IDS, _CONFIG_COMMAND_IDS)
        if not any(command_ids == plan[: len(command_ids)] for plan in plans):
            raise ValueError("Invalid uncertain OSPF command evidence prefix")
        unknown = [item for item in self.evidence if item.status == "unknown"]
        if unknown and (
            len(unknown) != 1
            or unknown[0] is not self.evidence[-1]
            or command_ids != _CONFIG_COMMAND_IDS[:5]
        ):
            raise ValueError("Unknown router-ID evidence must terminate its command sequence")
        if any(item.workflow_version != self.workflow_version for item in self.evidence):
            raise ValueError("OSPF command evidence version mismatch")
        if any(
            item.project_id != self.project_id or item.node_id != self.node_id
            for item in self.evidence
        ):
            raise ValueError("OSPF command evidence target mismatch")
        return self


def _validate_readback_identity(
    evidence: list[IOSOSPFResultEvidence],
    workflow_version: str,
    project_id: str,
    node_id: str,
) -> None:
    for item in evidence:
        if (
            item.workflow_version != workflow_version
            or item.project_id != project_id
            or item.node_id != node_id
            or item.operation_id != "verify_ospf_interface"
        ):
            raise ValueError("OSPF read-back evidence target/version mismatch")


def _normalize_interface_name(value: str) -> str:
    aliases = {
        "gi": "gigabitethernet",
        "fa": "fastethernet",
        "et": "ethernet",
        "te": "tengigabitethernet",
    }
    for alias, full_name in aliases.items():
        if value.casefold().startswith(alias):
            suffix = value[len(alias) :]
            if suffix[:1].isdigit():
                return full_name + suffix.casefold()
        if value.casefold().startswith(full_name):
            suffix = value[len(full_name) :]
            if suffix[:1].isdigit():
                return full_name + suffix.casefold()
    return value.casefold()


class IOSOSPFAlreadySatisfied(IOSOSPFResultFields):
    status: Literal["already_satisfied"]
    evidence: Annotated[list[IOSOSPFResultEvidence], Field(min_length=6, max_length=6)]
    ospf_interface_state: IOSOSPFOperationalState
    adjacency_evidence: IOSOSPFAdjacency

    @model_validator(mode="after")
    def validate_readback(self) -> "IOSOSPFAlreadySatisfied":
        if [item.command_id for item in self.evidence] != _READBACK_COMMAND_IDS:
            raise ValueError("Invalid already-satisfied OSPF read-back order")
        if not all(
            isinstance(item, (IOSOSPFReadbackEvidence, IOSOSPFNeighborReadbackEvidence))
            for item in self.evidence
        ):
            raise ValueError("Already-satisfied OSPF output requires read-back evidence")
        _validate_readback_identity(
            self.evidence, self.workflow_version, self.project_id, self.node_id
        )
        _validate_operational_state(self.ospf_interface_state, self.requested)
        _validate_adjacency_evidence(
            self.evidence[-1], self.adjacency_evidence, self.requested.interface_name
        )
        return self


class IOSOSPFCompleted(IOSOSPFResultFields):
    status: Literal["completed"]
    evidence: Annotated[list[IOSOSPFResultEvidence], Field(min_length=10, max_length=15)]
    ospf_interface_state: IOSOSPFOperationalState
    adjacency_evidence: IOSOSPFAdjacency

    @model_validator(mode="after")
    def validate_completion(self) -> "IOSOSPFCompleted":
        command_ids = [item.command_id for item in self.evidence]
        config_count = len(self.evidence) - len(_READBACK_COMMAND_IDS)
        config_ids = command_ids[:config_count]
        config_plan = (
            _EXISTING_PROCESS_COMMAND_IDS
            if config_count == len(_EXISTING_PROCESS_COMMAND_IDS)
            else _CONFIG_COMMAND_IDS
            if config_count == len(_CONFIG_COMMAND_IDS)
            else []
        )
        if config_ids != config_plan or command_ids[config_count:] != _READBACK_COMMAND_IDS:
            raise ValueError("Invalid completed OSPF command/read-back evidence order")
        if not all(
            isinstance(item, IOSOSPFConfigurationEvidence)
            for item in self.evidence[:config_count]
        ) or not all(
            isinstance(item, (IOSOSPFReadbackEvidence, IOSOSPFNeighborReadbackEvidence))
            for item in self.evidence[config_count:]
        ):
            raise ValueError("Completed OSPF output has an invalid evidence family")
        if any(
            item.status != "completed" or item.workflow_version != self.workflow_version
            or item.project_id != self.project_id or item.node_id != self.node_id
            for item in self.evidence[:config_count]
        ):
            raise ValueError("Completed OSPF configuration evidence mismatch")
        _validate_readback_identity(
            self.evidence[config_count:], self.workflow_version, self.project_id, self.node_id
        )
        _validate_operational_state(self.ospf_interface_state, self.requested)
        _validate_adjacency_evidence(
            self.evidence[-1], self.adjacency_evidence, self.requested.interface_name
        )
        return self


def _validate_operational_state(
    observed: IOSOSPFOperationalState, requested: IOSOSPFRequested
) -> None:
    if (
        observed.interface_name.casefold() != requested.interface_name.casefold()
        or observed.ipv4_address != requested.ipv4_address
        or observed.prefix_length != requested.prefix_length
        or observed.process_id != requested.process_id
        or observed.area_id != requested.area_id
        or observed.router_id != requested.router_id
    ):
        raise ValueError("OSPF operational read-back does not match the request")


def _validate_adjacency_evidence(
    evidence: IOSOSPFResultEvidence,
    observed: IOSOSPFAdjacency,
    interface_name: str,
) -> None:
    if not isinstance(evidence, IOSOSPFNeighborReadbackEvidence):
        raise ValueError("Missing OSPF neighbor read-back evidence")
    if isinstance(observed, IOSOSPFAdjacencyObserved):
        if (
            evidence.status != "completed"
            or evidence.neighbor_count != observed.neighbor_count
            or evidence.full_neighbor_count != observed.full_neighbor_count
        ):
            raise ValueError("OSPF neighbor evidence differs from adjacency observation")
        if any(
            _normalize_interface_name(item.interface)
            != _normalize_interface_name(interface_name)
            for item in observed.neighbors
        ):
            raise ValueError("OSPF neighbor interface does not match the requested interface")
    elif evidence.status != "unknown" or evidence.neighbor_count is not None:
        raise ValueError("Unknown OSPF adjacency requires unknown neighbor evidence")


IOSOSPFOutput = Union[
    IOSOSPFPreview,
    IOSOSPFPlanChanged,
    IOSOSPFPreflightBlocked,
    IOSOSPFPreflightBlockedWithEvidence,
    IOSOSPFBlockedByPolicy,
    IOSOSPFUncertain,
    IOSOSPFAlreadySatisfied,
    IOSOSPFCompleted,
]
_MODELS = (
    IOSOSPFPreview,
    IOSOSPFPlanChanged,
    IOSOSPFPreflightBlocked,
    IOSOSPFPreflightBlockedWithEvidence,
    IOSOSPFBlockedByPolicy,
    IOSOSPFUncertain,
    IOSOSPFAlreadySatisfied,
    IOSOSPFCompleted,
)
_MODEL_BY_SHAPE: dict[tuple[str, frozenset[str]], type[WorkflowOutputModel]] = {}
for _model in _MODELS:
    _statuses = getattr(_model.model_fields["status"].annotation, "__args__", ())
    for _status in _statuses:
        _MODEL_BY_SHAPE[(_status, frozenset(_model.model_fields))] = _model


def structure_ios_ospf_output(
    value: object, workflow_id: str | None
) -> IOSOSPFOutput | WorkflowOutputInvalidResponse | str:
    """Validate only the selected IOS OSPF runner's known exact output shapes."""
    if workflow_id != IOS_OSPF_INTERFACE_WORKFLOW_ID or not isinstance(value, str):
        return cast(str, value)
    if len(value) > 65536:
        return value
    try:
        payload = json.loads(value)
    except (TypeError, ValueError):
        return value
    if not isinstance(payload, dict) or not isinstance(payload.get("status"), str):
        return value
    model = _MODEL_BY_SHAPE.get((payload["status"], frozenset(payload)))
    if model is None:
        return value
    try:
        return cast(IOSOSPFOutput, model.model_validate(payload, strict=True))
    except (TypeError, ValueError, ValidationError):
        return WorkflowOutputInvalidResponse(
            status="invalid_response",
            failure_category="workflow_output_invalid",
        )
