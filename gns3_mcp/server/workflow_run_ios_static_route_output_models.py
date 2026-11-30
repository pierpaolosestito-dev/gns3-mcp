"""Strict output schemas for the Cisco IOS static-route workflow runner."""

from __future__ import annotations

import ipaddress
import json
from typing import Annotated, Literal, Union, cast

from pydantic import Field, StrictInt, StrictStr, ValidationError, field_validator, model_validator

from workflow_output_models import WorkflowOutputInvalidResponse, WorkflowOutputModel


IOS_STATIC_ROUTE_WORKFLOW_ID = "gns3.guest.routing.static_ipv4.configure.cisco_ios"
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
_ROUTE_CONFIG_COMMAND_ID = Literal[
    "enter_configuration",
    "add_static_route",
    "exit_configuration",
]
_ROUTE_READBACK_COMMAND_ID = Literal[
    "read_back_static_route_configuration",
    "read_back_active_route_table_entry",
    "verify_directly_connected_next_hop",
]
_ROUTE_CONFIGURATION_STEPS = [
    "enter_configuration",
    "add_static_route",
    "exit_configuration",
]
_ROUTE_READBACK_STEPS = [
    "read_back_static_route_configuration",
    "read_back_active_route_table_entry",
    "verify_directly_connected_next_hop",
]


class IOSStaticRouteOutputModel(WorkflowOutputModel):
    pass


class IOSStaticRouteRequested(WorkflowOutputModel):
    destination_network: _IPV4
    prefix_length: Annotated[StrictInt, Field(ge=1, le=32)]
    next_hop_ipv4: _IPV4

    @field_validator("destination_network")
    @classmethod
    def validate_network_address(cls, value: str) -> str:
        try:
            address = ipaddress.IPv4Address(value)
        except ipaddress.AddressValueError as exc:
            raise ValueError("Invalid route network address") from exc
        if str(address) != value:
            raise ValueError("Route network address must be canonical")
        return value

    @field_validator("next_hop_ipv4")
    @classmethod
    def validate_next_hop_address(cls, value: str) -> str:
        try:
            address = ipaddress.IPv4Address(value)
        except ipaddress.AddressValueError as exc:
            raise ValueError("Invalid route next hop") from exc
        if (
            str(address) != value
            or address.is_unspecified
            or address.is_multicast
            or address.is_loopback
            or address.is_link_local
            or address.is_reserved
        ):
            raise ValueError("Route next hop must be a canonical unicast address")
        return value

    @model_validator(mode="after")
    def validate_route_relationship(self) -> "IOSStaticRouteRequested":
        try:
            network = ipaddress.IPv4Network(
                f"{self.destination_network}/{self.prefix_length}", strict=True
            )
            next_hop = ipaddress.IPv4Address(self.next_hop_ipv4)
        except ValueError as exc:
            raise ValueError("Invalid static-route request") from exc
        if next_hop in network:
            raise ValueError("Static-route next hop is inside destination network")
        return self


class IOSStaticRoutePreviewObserved(WorkflowOutputModel):
    ios_release: Annotated[StrictStr, Field(min_length=1, max_length=80)]
    next_hop_connected: Literal[True]
    destination_route: Literal["absent"]
    matching_static_route: Literal["absent"]


class IOSStaticRoutePreview(IOSStaticRouteOutputModel):
    status: Literal["preview_ready"]
    workflow_id: Literal["gns3.guest.routing.static_ipv4.configure.cisco_ios"]
    workflow_version: _VERSION
    project_id: _CANONICAL_UUID
    node_id: _CANONICAL_UUID
    node_name: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    template_id: _CANONICAL_UUID
    requested: IOSStaticRouteRequested
    observed: IOSStaticRoutePreviewObserved
    server_owned_commands: Annotated[
        list[Annotated[StrictStr, Field(min_length=1, max_length=128, pattern=r"^[ -~]+$")]],
        Field(min_length=3, max_length=3),
    ]
    persistence: Literal["running_configuration_only"]
    plan_sha256: _FINGERPRINT
    raw_console_output_included: Literal[False]
    next_action: Literal[
        "Review the exact route and commands, then confirm with this plan_sha256."
    ]

    @model_validator(mode="after")
    def validate_server_owned_commands(self) -> "IOSStaticRoutePreview":
        requested = self.requested
        network = ipaddress.IPv4Network(
            f"{requested.destination_network}/{requested.prefix_length}", strict=True
        )
        expected = [
            "configure terminal",
            f"ip route {network.network_address} {network.netmask} {requested.next_hop_ipv4}",
            "end",
        ]
        if self.server_owned_commands != expected:
            raise ValueError("Unexpected server-owned static-route command plan")
        return self


class IOSStaticRoutePlanChanged(IOSStaticRouteOutputModel):
    status: Literal["plan_changed"]
    workflow_id: Literal["gns3.guest.routing.static_ipv4.configure.cisco_ios"]
    project_id: _CANONICAL_UUID
    node_id: _CANONICAL_UUID
    plan_sha256: _FINGERPRINT
    message: Literal[
        "The guest version, target, connected next hop, or route table changed; review a fresh preview."
    ]
    raw_console_output_included: Literal[False]


class IOSStaticRouteConfigurationEvidence(WorkflowOutputModel):
    operation_id: Literal["configure_static_ipv4_route", "workflow_control"]
    command_id: _ROUTE_CONFIG_COMMAND_ID
    command_fingerprint: _FINGERPRINT
    output_fingerprint: _FINGERPRINT
    status: Literal["completed"]
    raw_output_included: Literal[False]

    @model_validator(mode="after")
    def validate_operation(self) -> "IOSStaticRouteConfigurationEvidence":
        expected_operation = (
            "configure_static_ipv4_route"
            if self.command_id == "add_static_route"
            else "workflow_control"
        )
        if self.operation_id != expected_operation:
            raise ValueError("Static-route command evidence operation mismatch")
        return self


class IOSStaticRouteReadbackEvidence(WorkflowOutputModel):
    workflow_id: Literal["gns3.guest.routing.static_ipv4.configure.cisco_ios"]
    workflow_version: _VERSION
    project_id: _CANONICAL_UUID
    node_id: _CANONICAL_UUID
    operation_id: Literal["verify_static_ipv4_route"]
    command_id: _ROUTE_READBACK_COMMAND_ID
    command_fingerprint: _FINGERPRINT
    output_fingerprint: _FINGERPRINT
    status: Literal["completed"]
    condition: Literal[
        "exact_global_static_route_configuration_observed",
        "exact_static_route_and_next_hop_active",
        "next_hop_in_connected_network",
    ]
    raw_output_included: Literal[False]

    @model_validator(mode="after")
    def validate_readback_condition(self) -> "IOSStaticRouteReadbackEvidence":
        expected = {
            "read_back_static_route_configuration": "exact_global_static_route_configuration_observed",
            "read_back_active_route_table_entry": "exact_static_route_and_next_hop_active",
            "verify_directly_connected_next_hop": "next_hop_in_connected_network",
        }
        if expected[self.command_id] != self.condition:
            raise ValueError("Static-route read-back evidence condition mismatch")
        return self


class IOSStaticRouteResultFields(IOSStaticRouteOutputModel):
    workflow_id: Literal["gns3.guest.routing.static_ipv4.configure.cisco_ios"]
    workflow_version: _VERSION
    project_id: _CANONICAL_UUID
    node_id: _CANONICAL_UUID
    node_name: Annotated[StrictStr, Field(max_length=128)] | None
    template_id: _CANONICAL_UUID | None
    requested: IOSStaticRouteRequested
    raw_console_output_included: Literal[False]
    persistence: Literal["running_configuration_only"]


class IOSStaticRoutePreflightBlocked(IOSStaticRouteResultFields):
    status: Literal["preflight_blocked"]
    reason: _REASON


class IOSStaticRoutePreflightBlockedWithEvidence(IOSStaticRoutePreflightBlocked):
    evidence: Annotated[list[IOSStaticRouteConfigurationEvidence], Field(max_length=1)]

    @model_validator(mode="after")
    def validate_config_prefix(self) -> "IOSStaticRoutePreflightBlockedWithEvidence":
        expected = _ROUTE_CONFIGURATION_STEPS[: len(self.evidence)]
        if [item.command_id for item in self.evidence] != expected:
            raise ValueError("Invalid preflight configuration evidence prefix")
        return self


class IOSStaticRouteUncertainWithEvidence(IOSStaticRouteResultFields):
    status: Literal["uncertain"]
    reason: _REASON
    evidence: Annotated[list[IOSStaticRouteConfigurationEvidence], Field(min_length=1, max_length=3)]

    @model_validator(mode="after")
    def validate_config_prefix(self) -> "IOSStaticRouteUncertainWithEvidence":
        expected = _ROUTE_CONFIGURATION_STEPS[: len(self.evidence)]
        if [item.command_id for item in self.evidence] != expected:
            raise ValueError("Invalid uncertain configuration evidence prefix")
        return self


class IOSStaticRouteAlreadySatisfied(IOSStaticRouteResultFields):
    status: Literal["already_satisfied"]
    evidence: Annotated[list[IOSStaticRouteReadbackEvidence], Field(min_length=3, max_length=3)]

    @model_validator(mode="after")
    def validate_readback_order(self) -> "IOSStaticRouteAlreadySatisfied":
        if [item.command_id for item in self.evidence] != _ROUTE_READBACK_STEPS:
            raise ValueError("Invalid already-satisfied route evidence order")
        return self


class IOSStaticRouteCompleted(IOSStaticRouteResultFields):
    status: Literal["completed"]
    evidence: Annotated[
        list[IOSStaticRouteConfigurationEvidence | IOSStaticRouteReadbackEvidence],
        Field(min_length=6, max_length=6),
    ]

    @model_validator(mode="after")
    def validate_completion_order(self) -> "IOSStaticRouteCompleted":
        expected = _ROUTE_CONFIGURATION_STEPS + _ROUTE_READBACK_STEPS
        if [item.command_id for item in self.evidence] != expected:
            raise ValueError("Invalid completed static-route evidence order")
        return self


IOSStaticRouteOutput = Union[
    IOSStaticRoutePreview,
    IOSStaticRoutePlanChanged,
    IOSStaticRoutePreflightBlocked,
    IOSStaticRoutePreflightBlockedWithEvidence,
    IOSStaticRouteUncertainWithEvidence,
    IOSStaticRouteAlreadySatisfied,
    IOSStaticRouteCompleted,
]
_IOS_STATIC_ROUTE_MODELS = (
    IOSStaticRoutePreview,
    IOSStaticRoutePlanChanged,
    IOSStaticRoutePreflightBlocked,
    IOSStaticRoutePreflightBlockedWithEvidence,
    IOSStaticRouteUncertainWithEvidence,
    IOSStaticRouteAlreadySatisfied,
    IOSStaticRouteCompleted,
)
_IOS_STATIC_ROUTE_MODEL_BY_SHAPE: dict[
    tuple[str, frozenset[str]], type[WorkflowOutputModel]
] = {}
for _model in _IOS_STATIC_ROUTE_MODELS:
    _statuses = getattr(_model.model_fields["status"].annotation, "__args__", ())
    for _status in _statuses:
        _IOS_STATIC_ROUTE_MODEL_BY_SHAPE[
            (_status, frozenset(_model.model_fields))
        ] = _model


def structure_ios_static_route_output(
    value: object, workflow_id: str | None
) -> IOSStaticRouteOutput | WorkflowOutputInvalidResponse | str:
    """Validate only known static-route status and exact key-set combinations."""
    if workflow_id != IOS_STATIC_ROUTE_WORKFLOW_ID or not isinstance(value, str):
        return cast(str, value)
    if len(value) > 65536:
        return value
    try:
        payload = json.loads(value)
    except (TypeError, ValueError):
        return value
    if not isinstance(payload, dict) or not isinstance(payload.get("status"), str):
        return value
    model = _IOS_STATIC_ROUTE_MODEL_BY_SHAPE.get(
        (payload["status"], frozenset(payload))
    )
    if model is None:
        return value
    try:
        return cast(IOSStaticRouteOutput, model.model_validate(payload, strict=True))
    except (TypeError, ValueError, ValidationError):
        return WorkflowOutputInvalidResponse(
            status="invalid_response",
            failure_category="workflow_output_invalid",
        )
