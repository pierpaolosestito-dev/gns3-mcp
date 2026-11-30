"""Strict output schemas for the Cisco IOS interface admin-state workflow."""

from __future__ import annotations

import ipaddress
import json
from typing import Annotated, Literal, Union, cast

from pydantic import Field, StrictInt, StrictStr, ValidationError, field_validator, model_validator

from workflow_output_models import WorkflowOutputInvalidResponse, WorkflowOutputModel


IOS_INTERFACE_ADMIN_STATE_WORKFLOW_ID = "gns3.guest.interface_admin_state.configure.cisco_ios"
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
_CONFIG_COMMAND_IDS = [
    "enter_configuration",
    "select_data_interface",
    "set_interface_admin_state",
    "exit_configuration",
]
_READBACK_COMMAND_IDS = [
    "verify_ios_release",
    "verify_interface_admin_and_protocol_state",
    "verify_interface_address_and_configuration",
]
_ADMIN_STATE = Literal["up", "down"]
_PROTOCOL_STATE = Literal["up", "down"]


class IOSInterfaceAdminStateOutputModel(WorkflowOutputModel):
    pass


class IOSInterfaceAdminStateGNS3Port(WorkflowOutputModel):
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


class IOSInterfaceAdminStateRequested(WorkflowOutputModel):
    interface_name: _INTERFACE_NAME
    expected_ipv4_address: _IPV4
    prefix_length: Literal[30]
    desired_admin_state: _ADMIN_STATE

    @field_validator("expected_ipv4_address")
    @classmethod
    def validate_expected_address(cls, value: str) -> str:
        try:
            address = ipaddress.IPv4Address(value)
        except ipaddress.AddressValueError as exc:
            raise ValueError("Expected address must be IPv4") from exc
        if str(address) != value:
            raise ValueError("Expected address must be canonical")
        network = ipaddress.IPv4Network(f"{address}/30", strict=False)
        if (
            address.is_unspecified
            or address.is_multicast
            or address.is_loopback
            or address.is_link_local
            or address.is_reserved
            or address in {network.network_address, network.broadcast_address}
        ):
            raise ValueError("Expected address must be a usable unicast /30 host")
        return value


class IOSInterfaceAdminStatePreviewObserved(WorkflowOutputModel):
    interface_admin_state: _ADMIN_STATE
    interface_protocol_state: _PROTOCOL_STATE
    interface_ipv4_address: _IPV4

    @field_validator("interface_ipv4_address")
    @classmethod
    def validate_ipv4(cls, value: str) -> str:
        try:
            address = ipaddress.IPv4Address(value)
        except ipaddress.AddressValueError as exc:
            raise ValueError("Observed address must be IPv4") from exc
        if str(address) != value:
            raise ValueError("Observed address must be canonical")
        return value


class IOSInterfaceAdminStatePreview(IOSInterfaceAdminStateOutputModel):
    status: Literal["preview_ready"]
    workflow_id: Literal["gns3.guest.interface_admin_state.configure.cisco_ios"]
    workflow_version: _VERSION
    project_id: _CANONICAL_UUID
    node_id: _CANONICAL_UUID
    node_name: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    template_id: _CANONICAL_UUID
    node_type: Literal["dynamips", "iou", "qemu"]
    ios_release: _IOS_RELEASE
    gns3_port: IOSInterfaceAdminStateGNS3Port
    requested: IOSInterfaceAdminStateRequested
    observed: IOSInterfaceAdminStatePreviewObserved
    server_owned_commands: Annotated[
        list[Annotated[StrictStr, Field(min_length=1, max_length=128, pattern=r"^[ -~]+$")]],
        Field(min_length=4, max_length=4),
    ]
    persistence: Literal["running_configuration_only"]
    plan_sha256: _FINGERPRINT
    raw_console_output_included: Literal[False]
    reachability_verified: Literal[False]
    next_action: Literal[
        "Review the exact interface and state change, then confirm with this plan_sha256."
    ]
    impact: Literal[
        "This will administratively disable the selected interface and may interrupt OSPF adjacency.",
        "Administrative up does not prove physical link or protocol state is up.",
    ]

    @model_validator(mode="after")
    def validate_preview_plan(self) -> "IOSInterfaceAdminStatePreview":
        requested = self.requested
        if self.gns3_port.name != requested.interface_name:
            raise ValueError("GNS3 port and guest interface must match exactly")
        state_command = "no shutdown" if requested.desired_admin_state == "up" else "shutdown"
        expected = [
            "configure terminal",
            f"interface {requested.interface_name}",
            state_command,
            "end",
        ]
        if self.server_owned_commands != expected:
            raise ValueError("Unexpected server-owned admin-state command plan")
        if self.observed.interface_admin_state == requested.desired_admin_state:
            raise ValueError("Preview should not be emitted for an already-satisfied state")
        expected_impact = (
            "This will administratively disable the selected interface and may interrupt OSPF adjacency."
            if requested.desired_admin_state == "down"
            else "Administrative up does not prove physical link or protocol state is up."
        )
        if self.impact != expected_impact:
            raise ValueError("Admin-state impact does not match the requested state")
        if self.observed.interface_ipv4_address != requested.expected_ipv4_address:
            raise ValueError("Preview IPv4 read-back does not match the planned /30")
        return self


class IOSInterfaceAdminStatePlanChanged(IOSInterfaceAdminStateOutputModel):
    status: Literal["plan_changed"]
    workflow_id: Literal["gns3.guest.interface_admin_state.configure.cisco_ios"]
    project_id: _CANONICAL_UUID
    node_id: _CANONICAL_UUID
    plan_sha256: _FINGERPRINT
    message: Literal[
        "The IOS release, target, exact port, IPv4, or interface state changed; review a fresh preview."
    ]
    raw_console_output_included: Literal[False]


class IOSInterfaceAdminStateConfigurationEvidence(WorkflowOutputModel):
    workflow_id: Literal["gns3.guest.interface_admin_state.configure.cisco_ios"]
    workflow_version: _VERSION
    operation_id: Literal["configure_interface_admin_state", "workflow_control"]
    command_id: Literal[
        "enter_configuration",
        "select_data_interface",
        "set_interface_admin_state",
        "exit_configuration",
    ]
    command_fingerprint: _FINGERPRINT
    output_fingerprint: _FINGERPRINT
    status: Literal["completed"]
    condition: Literal["expected_ios_prompt_observed_without_known_error"]
    raw_output_included: Literal[False]

    @model_validator(mode="after")
    def validate_operation(self) -> "IOSInterfaceAdminStateConfigurationEvidence":
        expected = (
            "configure_interface_admin_state"
            if self.command_id == "set_interface_admin_state"
            else "workflow_control"
        )
        if self.operation_id != expected:
            raise ValueError("Admin-state configuration evidence operation mismatch")
        return self


class IOSInterfaceAdminStateReadbackEvidence(WorkflowOutputModel):
    workflow_id: Literal["gns3.guest.interface_admin_state.configure.cisco_ios"]
    workflow_version: _VERSION
    project_id: _CANONICAL_UUID
    node_id: _CANONICAL_UUID
    operation_id: Literal["verify_interface_admin_state"]
    command_id: Literal[
        "verify_ios_release",
        "verify_interface_admin_and_protocol_state",
        "verify_interface_address_and_configuration",
    ]
    command_fingerprint: _FINGERPRINT
    output_fingerprint: _FINGERPRINT
    interface_name: _INTERFACE_NAME
    expected_ipv4_address: _IPV4
    status: Literal["completed"]
    condition: Literal[
        "exact_attested_ios_15_release_observed",
        "exact_interface_admin_and_protocol_states_observed",
        "planned_ipv4_and_admin_config_state_observed",
    ]
    raw_output_included: Literal[False]

    @model_validator(mode="after")
    def validate_readback_condition(self) -> "IOSInterfaceAdminStateReadbackEvidence":
        expected = {
            "verify_ios_release": "exact_attested_ios_15_release_observed",
            "verify_interface_admin_and_protocol_state": (
                "exact_interface_admin_and_protocol_states_observed"
            ),
            "verify_interface_address_and_configuration": (
                "planned_ipv4_and_admin_config_state_observed"
            ),
        }
        if expected[self.command_id] != self.condition:
            raise ValueError("Admin-state read-back evidence condition mismatch")
        try:
            address = ipaddress.IPv4Address(self.expected_ipv4_address)
        except ipaddress.AddressValueError as exc:
            raise ValueError("Expected evidence address must be IPv4") from exc
        if str(address) != self.expected_ipv4_address:
            raise ValueError("Expected evidence address must be canonical")
        return self


class IOSInterfaceAdminStateResultFields(IOSInterfaceAdminStateOutputModel):
    workflow_id: Literal["gns3.guest.interface_admin_state.configure.cisco_ios"]
    workflow_version: _VERSION
    project_id: _CANONICAL_UUID
    node_id: _CANONICAL_UUID
    node_name: Annotated[StrictStr, Field(min_length=1, max_length=128)] | None
    template_id: _CANONICAL_UUID | None
    requested: IOSInterfaceAdminStateRequested
    raw_console_output_included: Literal[False]
    persistence: Literal["running_configuration_only"]
    ipv4_configuration_changed: Literal[False]
    ospf_configuration_changed: Literal[False]
    reachability_verified: Literal[False]


class IOSInterfaceAdminStateObserved(IOSInterfaceAdminStateOutputModel):
    interface_admin_state: _ADMIN_STATE
    interface_protocol_state: _PROTOCOL_STATE
    interface_ipv4_address: _IPV4
    address_state: Literal["exact"]

    @field_validator("interface_ipv4_address")
    @classmethod
    def validate_ipv4(cls, value: str) -> str:
        try:
            address = ipaddress.IPv4Address(value)
        except ipaddress.AddressValueError as exc:
            raise ValueError("Observed address must be IPv4") from exc
        if str(address) != value:
            raise ValueError("Observed address must be canonical")
        return value


class IOSInterfaceAdminStatePreflightBlocked(IOSInterfaceAdminStateResultFields):
    status: Literal["preflight_blocked"]
    reason: _REASON


class IOSInterfaceAdminStatePreflightBlockedWithEvidence(IOSInterfaceAdminStatePreflightBlocked):
    evidence: Annotated[list[IOSInterfaceAdminStateConfigurationEvidence], Field(max_length=0)]


class IOSInterfaceAdminStateBlockedByPolicy(IOSInterfaceAdminStateResultFields):
    status: Literal["blocked_by_policy"]
    reason: _REASON
    evidence: Annotated[list[IOSInterfaceAdminStateConfigurationEvidence], Field(max_length=0)]


class IOSInterfaceAdminStateUncertain(IOSInterfaceAdminStateResultFields):
    status: Literal["uncertain"]
    reason: _REASON
    evidence: Annotated[
        list[IOSInterfaceAdminStateConfigurationEvidence], Field(max_length=4)
    ]

    @model_validator(mode="after")
    def validate_config_prefix(self) -> "IOSInterfaceAdminStateUncertain":
        expected = _CONFIG_COMMAND_IDS[: len(self.evidence)]
        if [item.command_id for item in self.evidence] != expected:
            raise ValueError("Invalid uncertain admin-state evidence prefix")
        if any(item.workflow_version != self.workflow_version for item in self.evidence):
            raise ValueError("Admin-state configuration evidence version mismatch")
        return self


class IOSInterfaceAdminStateAlreadySatisfied(IOSInterfaceAdminStateResultFields):
    status: Literal["already_satisfied"]
    evidence: Annotated[
        list[IOSInterfaceAdminStateReadbackEvidence], Field(min_length=3, max_length=3)
    ]
    observed: IOSInterfaceAdminStateObserved

    @model_validator(mode="after")
    def validate_readback(self) -> "IOSInterfaceAdminStateAlreadySatisfied":
        if [item.command_id for item in self.evidence] != _READBACK_COMMAND_IDS:
            raise ValueError("Invalid already-satisfied admin-state evidence order")
        if self.observed.interface_ipv4_address != self.requested.expected_ipv4_address:
            raise ValueError("Observed IPv4 does not match the planned /30")
        if self.observed.interface_admin_state != self.requested.desired_admin_state:
            raise ValueError("Already-satisfied admin state does not match the request")
        for item in self.evidence:
            if (
                item.workflow_version != self.workflow_version
                or item.project_id != self.project_id
                or item.node_id != self.node_id
                or item.interface_name != self.requested.interface_name
                or item.expected_ipv4_address != self.requested.expected_ipv4_address
            ):
                raise ValueError("Admin-state read-back evidence target mismatch")
        return self


class IOSInterfaceAdminStateCompleted(IOSInterfaceAdminStateResultFields):
    status: Literal["completed"]
    evidence: Annotated[
        list[IOSInterfaceAdminStateConfigurationEvidence | IOSInterfaceAdminStateReadbackEvidence],
        Field(min_length=7, max_length=7),
    ]
    observed: IOSInterfaceAdminStateObserved

    @model_validator(mode="after")
    def validate_completion(self) -> "IOSInterfaceAdminStateCompleted":
        if [item.command_id for item in self.evidence] != _CONFIG_COMMAND_IDS + _READBACK_COMMAND_IDS:
            raise ValueError("Invalid completed admin-state evidence order")
        if self.observed.interface_ipv4_address != self.requested.expected_ipv4_address:
            raise ValueError("Observed IPv4 does not match the planned /30")
        if self.observed.interface_admin_state != self.requested.desired_admin_state:
            raise ValueError("Completed admin state does not match the request")
        for item in self.evidence:
            if item.workflow_version != self.workflow_version:
                raise ValueError("Admin-state evidence workflow version mismatch")
            if isinstance(item, IOSInterfaceAdminStateReadbackEvidence) and (
                item.project_id != self.project_id
                or item.node_id != self.node_id
                or item.interface_name != self.requested.interface_name
                or item.expected_ipv4_address != self.requested.expected_ipv4_address
            ):
                raise ValueError("Admin-state read-back evidence target mismatch")
        return self


IOSInterfaceAdminStateOutput = Union[
    IOSInterfaceAdminStatePreview,
    IOSInterfaceAdminStatePlanChanged,
    IOSInterfaceAdminStatePreflightBlocked,
    IOSInterfaceAdminStatePreflightBlockedWithEvidence,
    IOSInterfaceAdminStateBlockedByPolicy,
    IOSInterfaceAdminStateUncertain,
    IOSInterfaceAdminStateAlreadySatisfied,
    IOSInterfaceAdminStateCompleted,
]

_MODELS = (
    IOSInterfaceAdminStatePreview,
    IOSInterfaceAdminStatePlanChanged,
    IOSInterfaceAdminStatePreflightBlocked,
    IOSInterfaceAdminStatePreflightBlockedWithEvidence,
    IOSInterfaceAdminStateBlockedByPolicy,
    IOSInterfaceAdminStateUncertain,
    IOSInterfaceAdminStateAlreadySatisfied,
    IOSInterfaceAdminStateCompleted,
)
_MODEL_BY_SHAPE: dict[tuple[str, frozenset[str]], type[WorkflowOutputModel]] = {}
for _model in _MODELS:
    _statuses = getattr(_model.model_fields["status"].annotation, "__args__", ())
    for _status in _statuses:
        _MODEL_BY_SHAPE[(_status, frozenset(_model.model_fields))] = _model


def structure_ios_interface_admin_state_output(
    value: object, workflow_id: str | None
) -> IOSInterfaceAdminStateOutput | WorkflowOutputInvalidResponse | str:
    """Validate only the selected admin-state runner's exact status/key-set shapes."""
    if workflow_id != IOS_INTERFACE_ADMIN_STATE_WORKFLOW_ID or not isinstance(value, str):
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
        return cast(IOSInterfaceAdminStateOutput, model.model_validate(payload, strict=True))
    except (TypeError, ValueError, ValidationError):
        return WorkflowOutputInvalidResponse(
            status="invalid_response",
            failure_category="workflow_output_invalid",
        )
