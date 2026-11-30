"""Strict output schemas for the Cisco IOS routed-interface IPv4 workflow."""

from __future__ import annotations

import ipaddress
import json
from typing import Annotated, Literal, Union, cast

from pydantic import Field, StrictInt, StrictStr, ValidationError, field_validator, model_validator

from workflow_output_models import WorkflowOutputInvalidResponse, WorkflowOutputModel


IOS_INTERFACE_IPV4_WORKFLOW_ID = "gns3.guest.interface_ipv4.configure.cisco_ios"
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
_IOS_INTERFACE_NAME = Annotated[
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
    "assign_primary_ipv4",
    "exit_configuration",
]
_READBACK_COMMAND_IDS = ["show_version", "interface_brief", "interface_config"]
_INTERFACE_STATUS = Literal["up", "down", "administratively down"]
_PROTOCOL_STATUS = Literal["up", "down"]


class IOSInterfaceIPv4OutputModel(WorkflowOutputModel):
    pass


class IOSInterfaceIPv4GNS3Port(WorkflowOutputModel):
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


class IOSInterfaceIPv4Requested(WorkflowOutputModel):
    interface_name: _IOS_INTERFACE_NAME
    ipv4_address: _IPV4
    prefix_length: Annotated[StrictInt, Field(ge=1, le=30)]
    netmask: _IPV4

    @field_validator("ipv4_address", "netmask")
    @classmethod
    def validate_canonical_ipv4(cls, value: str) -> str:
        try:
            address = ipaddress.IPv4Address(value)
        except ipaddress.AddressValueError as exc:
            raise ValueError("Invalid IPv4 value") from exc
        if str(address) != value:
            raise ValueError("IPv4 value must be canonical")
        return value

    @model_validator(mode="after")
    def validate_netmask(self) -> "IOSInterfaceIPv4Requested":
        expected = str(ipaddress.IPv4Network(f"0.0.0.0/{self.prefix_length}").netmask)
        if self.netmask != expected:
            raise ValueError("Requested netmask does not match prefix length")
        return self


class IOSInterfaceIPv4PreviewObserved(WorkflowOutputModel):
    current_ipv4_address: None
    interface_status: _INTERFACE_STATUS
    protocol_status: _PROTOCOL_STATUS
    overlapping_interfaces: Annotated[list[_PORT_NAME], Field(max_length=0)]


class IOSInterfaceIPv4Preview(IOSInterfaceIPv4OutputModel):
    status: Literal["preview_ready"]
    workflow_id: Literal["gns3.guest.interface_ipv4.configure.cisco_ios"]
    workflow_version: _VERSION
    project_id: _CANONICAL_UUID
    node_id: _CANONICAL_UUID
    node_name: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    template_id: _CANONICAL_UUID
    node_type: Literal["dynamips", "iou", "qemu"]
    ios_release: Annotated[
        StrictStr,
        Field(min_length=4, max_length=80, pattern=r"^15\.[0-9][A-Za-z0-9()./+_-]*$"),
    ]
    gns3_port: IOSInterfaceIPv4GNS3Port
    requested: IOSInterfaceIPv4Requested
    observed: IOSInterfaceIPv4PreviewObserved
    server_owned_commands: Annotated[
        list[Annotated[StrictStr, Field(min_length=1, max_length=128, pattern=r"^[ -~]+$")]],
        Field(min_length=4, max_length=4),
    ]
    persistence: Literal["running_configuration_only"]
    interface_admin_state_changed: Literal[False]
    reachability_verified: Literal[False]
    plan_sha256: _FINGERPRINT
    raw_console_output_included: Literal[False]
    next_action: Literal[
        "Review the exact interface, address, and commands, then confirm with this plan_sha256."
    ]

    @model_validator(mode="after")
    def validate_interface_plan(self) -> "IOSInterfaceIPv4Preview":
        requested = self.requested
        if self.gns3_port.name != requested.interface_name:
            raise ValueError("GNS3 port and guest interface must match exactly")
        if self.observed.current_ipv4_address is not None:
            raise ValueError("Preview is only available for an unaddressed interface")
        expected = [
            "configure terminal",
            f"interface {requested.interface_name}",
            f"ip address {requested.ipv4_address} {requested.netmask}",
            "end",
        ]
        if self.server_owned_commands != expected:
            raise ValueError("Unexpected server-owned interface command plan")
        return self


class IOSInterfaceIPv4PlanChanged(IOSInterfaceIPv4OutputModel):
    status: Literal["plan_changed"]
    workflow_id: Literal["gns3.guest.interface_ipv4.configure.cisco_ios"]
    project_id: _CANONICAL_UUID
    node_id: _CANONICAL_UUID
    plan_sha256: _FINGERPRINT
    message: Literal[
        "The guest release, exact GNS3 port, interface state, or address plan changed; "
        "review a fresh preview."
    ]
    raw_console_output_included: Literal[False]


class IOSInterfaceIPv4ConfigurationEvidence(WorkflowOutputModel):
    workflow_id: Literal["gns3.guest.interface_ipv4.configure.cisco_ios"]
    workflow_version: _VERSION
    project_id: _CANONICAL_UUID
    node_id: _CANONICAL_UUID
    operation_id: Literal["configure_interface_ipv4", "workflow_control"]
    command_id: Literal[
        "enter_configuration",
        "select_data_interface",
        "assign_primary_ipv4",
        "exit_configuration",
    ]
    command_fingerprint: _FINGERPRINT
    output_fingerprint: _FINGERPRINT
    status: Literal["completed"]
    condition: Literal["expected_ios_prompt_observed_without_known_error"]
    raw_output_included: Literal[False]

    @model_validator(mode="after")
    def validate_operation(self) -> "IOSInterfaceIPv4ConfigurationEvidence":
        expected_operation = (
            "configure_interface_ipv4"
            if self.command_id == "assign_primary_ipv4"
            else "workflow_control"
        )
        if self.operation_id != expected_operation:
            raise ValueError("Interface configuration evidence operation mismatch")
        return self


class IOSInterfaceIPv4ReadbackEvidence(WorkflowOutputModel):
    workflow_id: Literal["gns3.guest.interface_ipv4.configure.cisco_ios"]
    workflow_version: _VERSION
    project_id: _CANONICAL_UUID
    node_id: _CANONICAL_UUID
    operation_id: Literal["verify_interface_ipv4"]
    command_id: Literal["show_version", "interface_brief", "interface_config"]
    command_fingerprint: _FINGERPRINT
    output_fingerprint: _FINGERPRINT
    interface_name: _IOS_INTERFACE_NAME
    status: Literal["completed"]
    condition: Literal[
        "ios_15_release_matches_attestation",
        "exact_interface_address_and_state_observed",
        "single_primary_ipv4_configuration_and_no_known_overlap_observed",
    ]
    raw_output_included: Literal[False]

    @model_validator(mode="after")
    def validate_readback_condition(self) -> "IOSInterfaceIPv4ReadbackEvidence":
        expected = {
            "show_version": "ios_15_release_matches_attestation",
            "interface_brief": "exact_interface_address_and_state_observed",
            "interface_config": "single_primary_ipv4_configuration_and_no_known_overlap_observed",
        }
        if expected[self.command_id] != self.condition:
            raise ValueError("Interface read-back evidence condition mismatch")
        return self


class IOSInterfaceIPv4ResultFields(IOSInterfaceIPv4OutputModel):
    workflow_id: Literal["gns3.guest.interface_ipv4.configure.cisco_ios"]
    workflow_version: _VERSION
    project_id: _CANONICAL_UUID
    node_id: _CANONICAL_UUID
    node_name: Annotated[StrictStr, Field(min_length=1, max_length=128)] | None
    template_id: _CANONICAL_UUID | None
    interface_name: _IOS_INTERFACE_NAME
    requested_ipv4_address: _IPV4
    prefix_length: Annotated[StrictInt, Field(ge=1, le=30)]
    netmask: _IPV4
    raw_console_output_included: Literal[False]
    persistence: Literal["running_configuration_only"]
    interface_admin_state_changed: Literal[False]
    reachability_verified: Literal[False]

    @model_validator(mode="after")
    def validate_result_netmask(self) -> "IOSInterfaceIPv4ResultFields":
        expected = str(ipaddress.IPv4Network(f"0.0.0.0/{self.prefix_length}").netmask)
        if self.netmask != expected:
            raise ValueError("Result netmask does not match prefix length")
        return self


class IOSInterfaceIPv4PreflightBlocked(IOSInterfaceIPv4ResultFields):
    status: Literal["preflight_blocked"]
    reason: _REASON


class IOSInterfaceIPv4PreflightBlockedWithEvidence(IOSInterfaceIPv4PreflightBlocked):
    evidence: Annotated[list[IOSInterfaceIPv4ConfigurationEvidence], Field(max_length=1)]

    @model_validator(mode="after")
    def validate_config_prefix(self) -> "IOSInterfaceIPv4PreflightBlockedWithEvidence":
        expected = _CONFIG_COMMAND_IDS[: len(self.evidence)]
        if [item.command_id for item in self.evidence] != expected:
            raise ValueError("Invalid preflight interface evidence prefix")
        return self


class IOSInterfaceIPv4BlockedByPolicy(IOSInterfaceIPv4ResultFields):
    status: Literal["blocked_by_policy"]
    reason: _REASON
    evidence: Annotated[list[IOSInterfaceIPv4ConfigurationEvidence], Field(max_length=0)]


class IOSInterfaceIPv4Uncertain(IOSInterfaceIPv4ResultFields):
    status: Literal["uncertain"]
    reason: _REASON
    evidence: Annotated[
        list[IOSInterfaceIPv4ConfigurationEvidence], Field(min_length=1, max_length=4)
    ]

    @model_validator(mode="after")
    def validate_config_prefix(self) -> "IOSInterfaceIPv4Uncertain":
        expected = _CONFIG_COMMAND_IDS[: len(self.evidence)]
        if [item.command_id for item in self.evidence] != expected:
            raise ValueError("Invalid uncertain interface evidence prefix")
        return self


class IOSInterfaceIPv4AlreadySatisfied(IOSInterfaceIPv4ResultFields):
    status: Literal["already_satisfied"]
    evidence: Annotated[list[IOSInterfaceIPv4ReadbackEvidence], Field(min_length=3, max_length=3)]

    @model_validator(mode="after")
    def validate_readback_order(self) -> "IOSInterfaceIPv4AlreadySatisfied":
        if [item.command_id for item in self.evidence] != _READBACK_COMMAND_IDS:
            raise ValueError("Invalid already-satisfied interface evidence order")
        return self


class IOSInterfaceIPv4Completed(IOSInterfaceIPv4ResultFields):
    status: Literal["completed"]
    evidence: Annotated[
        list[IOSInterfaceIPv4ConfigurationEvidence | IOSInterfaceIPv4ReadbackEvidence],
        Field(min_length=7, max_length=7),
    ]
    ios_release: Annotated[
        StrictStr,
        Field(min_length=4, max_length=80, pattern=r"^15\.[0-9][A-Za-z0-9()./+_-]*$"),
    ]
    gns3_port: IOSInterfaceIPv4GNS3Port
    interface_status: _INTERFACE_STATUS
    protocol_status: _PROTOCOL_STATUS
    observed_ipv4_address: _IPV4
    message: Literal[
        "The exact primary IPv4 address and netmask were observed on the selected interface."
    ]

    @model_validator(mode="after")
    def validate_completion(self) -> "IOSInterfaceIPv4Completed":
        expected = _CONFIG_COMMAND_IDS + _READBACK_COMMAND_IDS
        if [item.command_id for item in self.evidence] != expected:
            raise ValueError("Invalid completed interface evidence order")
        if self.gns3_port.name != self.interface_name:
            raise ValueError("Completed GNS3 port and interface do not match")
        if self.observed_ipv4_address != self.requested_ipv4_address:
            raise ValueError("Completed IPv4 read-back does not match the request")
        return self


IOSInterfaceIPv4Output = Union[
    IOSInterfaceIPv4Preview,
    IOSInterfaceIPv4PlanChanged,
    IOSInterfaceIPv4PreflightBlocked,
    IOSInterfaceIPv4PreflightBlockedWithEvidence,
    IOSInterfaceIPv4BlockedByPolicy,
    IOSInterfaceIPv4Uncertain,
    IOSInterfaceIPv4AlreadySatisfied,
    IOSInterfaceIPv4Completed,
]
_IOS_INTERFACE_IPV4_MODELS = (
    IOSInterfaceIPv4Preview,
    IOSInterfaceIPv4PlanChanged,
    IOSInterfaceIPv4PreflightBlocked,
    IOSInterfaceIPv4PreflightBlockedWithEvidence,
    IOSInterfaceIPv4BlockedByPolicy,
    IOSInterfaceIPv4Uncertain,
    IOSInterfaceIPv4AlreadySatisfied,
    IOSInterfaceIPv4Completed,
)
_IOS_INTERFACE_IPV4_MODEL_BY_SHAPE: dict[
    tuple[str, frozenset[str]], type[WorkflowOutputModel]
] = {}
for _model in _IOS_INTERFACE_IPV4_MODELS:
    _statuses = getattr(_model.model_fields["status"].annotation, "__args__", ())
    for _status in _statuses:
        _IOS_INTERFACE_IPV4_MODEL_BY_SHAPE[
            (_status, frozenset(_model.model_fields))
        ] = _model


def structure_ios_interface_ipv4_output(
    value: object, workflow_id: str | None
) -> IOSInterfaceIPv4Output | WorkflowOutputInvalidResponse | str:
    """Validate only known IOS data-interface status and exact key-set combinations."""
    if workflow_id != IOS_INTERFACE_IPV4_WORKFLOW_ID or not isinstance(value, str):
        return cast(str, value)
    if len(value) > 65536:
        return value
    try:
        payload = json.loads(value)
    except (TypeError, ValueError):
        return value
    if not isinstance(payload, dict) or not isinstance(payload.get("status"), str):
        return value
    model = _IOS_INTERFACE_IPV4_MODEL_BY_SHAPE.get(
        (payload["status"], frozenset(payload))
    )
    if model is None:
        return value
    try:
        return cast(IOSInterfaceIPv4Output, model.model_validate(payload, strict=True))
    except (TypeError, ValueError, ValidationError):
        return WorkflowOutputInvalidResponse(
            status="invalid_response",
            failure_category="workflow_output_invalid",
        )
