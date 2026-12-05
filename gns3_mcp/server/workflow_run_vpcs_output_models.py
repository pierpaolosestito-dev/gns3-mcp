"""Strict, bounded output schemas for the registered VPCS IPv4 workflow."""

from __future__ import annotations

import ipaddress
import json
from typing import Annotated, Literal, Union, cast

from pydantic import Field, StrictBool, StrictInt, StrictStr, ValidationError, model_validator

from workflow_catalog import (
    VPCS_DHCP_IPV4_WORKFLOW_ID,
    VPCS_STATIC_IPV4_WORKFLOW_ID,
    VPCS_SUPPORTED_RELEASES,
)
from workflow_output_models import WorkflowOutputInvalidResponse, WorkflowOutputModel


_UUID = Annotated[
    StrictStr,
    Field(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"),
]
_FINGERPRINT = Annotated[StrictStr, Field(pattern=r"^[a-f0-9]{64}$")]
_REASON = Annotated[StrictStr, Field(min_length=1, max_length=64, pattern=r"^[a-z0-9_]+$")]
_VERSION = Annotated[StrictStr, Field(pattern=r"^[1-9][0-9]*\.[0-9]+\.[0-9]+$", max_length=32)]
_IPV4 = Annotated[
    StrictStr,
    Field(min_length=7, max_length=15, pattern=r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$"),
]


class VPCSOutputModel(WorkflowOutputModel):
    pass


class VPCSCommandPreview(WorkflowOutputModel):
    command_id: Literal["configure_vpcs_ipv4", "save_vpcs_startup"]
    command: Annotated[StrictStr, Field(min_length=1, max_length=96)]


class VPCSPreflightEvidence(WorkflowOutputModel):
    command_id: Literal["read_vpcs_version", "read_vpcs_ipv4"]
    output_fingerprint: _FINGERPRINT
    raw_output_included: Literal[False]


class VPCSCommandEvidence(WorkflowOutputModel):
    command_id: Literal[
        "read_vpcs_version",
        "read_vpcs_ipv4_preflight",
        "configure_vpcs_ipv4",
        "verify_vpcs_ipv4_after_configure",
        "save_vpcs_startup",
        "verify_vpcs_ipv4_after_save",
    ]
    command_fingerprint: _FINGERPRINT
    output_fingerprint: _FINGERPRINT
    status: Literal["completed", "uncertain"]


class VPCSPreviewFields(VPCSOutputModel):
    workflow_id: Literal["gns3.guest.management_ipv4.configure.vpcs"]
    workflow_version: _VERSION
    project_id: _UUID
    node_id: _UUID
    node_name: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    node_type: Literal["vpcs"]
    vpcs_pc_index: Literal[1]
    guest_release: StrictStr
    requested_ipv4_address: _IPV4
    prefix_length: Annotated[StrictInt, Field(ge=1, le=30)]
    requested_gateway_ipv4: _IPV4
    configuration_preexisting: StrictBool
    observed_ipv4_address: _IPV4
    observed_prefix_length: Annotated[StrictInt, Field(ge=0, le=32)]
    observed_gateway_ipv4: _IPV4
    commands: Annotated[list[VPCSCommandPreview], Field(min_length=1, max_length=2)]
    preflight_evidence: Annotated[
        list[VPCSPreflightEvidence], Field(min_length=2, max_length=2)
    ]
    plan_sha256: _FINGERPRINT
    confirmation_required: Literal[True]
    raw_console_output_included: Literal[False]
    limitations: Annotated[list[StrictStr], Field(min_length=5, max_length=5)]
    next_action: Literal[
        "Review the two server-owned commands and repeat with confirm=True and this plan_sha256.",
        "Review the save-only command and repeat with confirm=True and this plan_sha256.",
    ]

    @model_validator(mode="after")
    def validate_preview(self) -> "VPCSPreviewFields":
        if self.guest_release not in VPCS_SUPPORTED_RELEASES:
            raise ValueError("unsupported VPCS release")
        address = ipaddress.IPv4Address(self.requested_ipv4_address)
        gateway = ipaddress.IPv4Address(self.requested_gateway_ipv4)
        network = ipaddress.IPv4Network(f"{address}/{self.prefix_length}", strict=False)
        if (
            address not in network
            or gateway not in network
            or address == network.network_address
            or address == network.broadcast_address
            or gateway == network.network_address
            or gateway == network.broadcast_address
            or address == gateway
        ):
            raise ValueError("requested VPCS IPv4 address and gateway must be distinct usable hosts in one subnet")
        expected_command_ids = (
            ["save_vpcs_startup"]
            if self.configuration_preexisting
            else ["configure_vpcs_ipv4", "save_vpcs_startup"]
        )
        if [item.command_id for item in self.commands] != expected_command_ids:
            raise ValueError("VPCS command preview order is invalid")
        expected_commands = (
            ["save startup.vpc"]
            if self.configuration_preexisting
            else [
                f"ip {self.requested_ipv4_address} {self.requested_gateway_ipv4} {self.prefix_length}",
                "save startup.vpc",
            ]
        )
        if [item.command for item in self.commands] != expected_commands:
            raise ValueError("VPCS preview contains a command outside the requested configuration")
        if self.configuration_preexisting and (
            self.observed_ipv4_address != self.requested_ipv4_address
            or self.observed_prefix_length != self.prefix_length
            or self.observed_gateway_ipv4 != self.requested_gateway_ipv4
        ):
            raise ValueError("VPCS pre-existing state does not match the requested configuration")
        if not self.configuration_preexisting and (
            self.observed_ipv4_address != "0.0.0.0"
            or self.observed_prefix_length != 0
            or self.observed_gateway_ipv4 != "0.0.0.0"
        ):
            raise ValueError("VPCS requested state is neither empty nor already configured")
        if [item.command_id for item in self.preflight_evidence] != [
            "read_vpcs_version",
            "read_vpcs_ipv4",
        ]:
            raise ValueError("VPCS preflight evidence order is invalid")
        if self.limitations != [
            "Only source-audited VPCS releases 0.6.1, 0.6.2, and 0.8.1 through 0.8.5 are supported.",
            (
                "The workflow changes one static IPv4 address and same-subnet gateway; DNS, DHCP, IPv6, "
                "and multi-PC selection are out of scope."
            ),
            (
                "The workflow saves startup.vpc and verifies runtime state; it does not restart the node "
                "or test reachability."
            ),
            (
                "Saving startup.vpc replaces any existing VPCS startup script; custom script commands "
                "are not read or merged."
            ),
            (
                "An exact existing assignment skips the IP command and saves current state; "
                "a different non-empty address blocks."
            ),
        ]:
            raise ValueError("VPCS preview limitations are invalid")
        return self


class VPCSPreview(VPCSPreviewFields):
    status: Literal["preview"]


class VPCSPlanChanged(VPCSPreviewFields):
    status: Literal["plan_changed"]
    message: Literal[
        "The VPCS target or IPv4 state changed; review this fresh preview before confirming again.",
        "VPCS state changed during confirmation preflight; review this fresh preview.",
    ]


class VPCSPreflightBlocked(VPCSOutputModel):
    status: Literal["preflight_blocked"]
    workflow_id: Literal["gns3.guest.management_ipv4.configure.vpcs"]
    workflow_version: _VERSION
    project_id: _UUID
    node_id: _UUID
    reason: _REASON
    message: Literal[
        "The exact running VPCS node, supported release, normal prompt, or IPv4 state could not be verified.",
        "The VPCS release does not exactly match the caller attestation; no configuration command was issued.",
        "The VPCS IPv4 state is neither empty nor the exact requested static assignment; no change was made.",
        "The confirmed VPCS target could not be revalidated; no mutation was attempted.",
        "The VPCS release changed or does not match the caller attestation; no mutation was attempted.",
        "A conflicting VPCS IPv4 assignment appeared after preview; no mutation was attempted.",
        "The VPCS target or mutation policy could not be revalidated; the configuration command was not dispatched.",
        "The VPCS target or mutation policy could not be revalidated; save was not dispatched.",
    ]
    raw_console_output_included: Literal[False]


class VPCSUncertain(VPCSOutputModel):
    status: Literal["uncertain"]
    workflow_id: Literal["gns3.guest.management_ipv4.configure.vpcs"]
    workflow_version: _VERSION
    project_id: _UUID
    node_id: _UUID
    node_name: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    phase: Literal["configure", "verify_configuration", "persist", "verify_persistence"]
    reason: _REASON
    command_fingerprint: _FINGERPRINT
    evidence: Annotated[list[VPCSCommandEvidence], Field(max_length=6)] | None = None
    raw_console_output_included: Literal[False]
    no_retry: Literal[True]
    message: Literal[
        "A VPCS command may have changed guest state or its result could not be verified; no retry was attempted."
    ]


class VPCSCompleted(VPCSOutputModel):
    status: Literal["completed"]
    workflow_id: Literal["gns3.guest.management_ipv4.configure.vpcs"]
    workflow_version: _VERSION
    project_id: _UUID
    node_id: _UUID
    node_name: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    vpcs_pc_index: Literal[1]
    guest_release: StrictStr
    requested_ipv4_address: _IPV4
    prefix_length: Annotated[StrictInt, Field(ge=1, le=30)]
    requested_gateway_ipv4: _IPV4
    configuration_preexisting: StrictBool
    observed_ipv4_address: _IPV4
    observed_prefix_length: Annotated[StrictInt, Field(ge=1, le=30)]
    observed_gateway_ipv4: _IPV4
    evidence: Annotated[list[VPCSCommandEvidence], Field(min_length=4, max_length=6)]
    startup_configuration_saved: Literal[True]
    raw_console_output_included: Literal[False]
    reachability_verified: Literal[False]
    message: Literal[
        "The VPCS address and gateway were read back, startup.vpc reported a successful save, "
        "and final runtime state matches the request."
    ]

    @model_validator(mode="after")
    def validate_evidence(self) -> "VPCSCompleted":
        if self.guest_release not in VPCS_SUPPORTED_RELEASES:
            raise ValueError("unsupported VPCS release")
        expected = ["read_vpcs_version", "read_vpcs_ipv4_preflight"]
        if not self.configuration_preexisting:
            expected.extend(
                ["configure_vpcs_ipv4", "verify_vpcs_ipv4_after_configure"]
            )
        expected.extend(["save_vpcs_startup", "verify_vpcs_ipv4_after_save"])
        if [item.command_id for item in self.evidence] != expected:
            raise ValueError("VPCS completion evidence order is invalid")
        if any(item.status != "completed" for item in self.evidence):
            raise ValueError("VPCS completion requires completed command evidence")
        if (
            self.observed_ipv4_address != self.requested_ipv4_address
            or self.observed_prefix_length != self.prefix_length
            or self.observed_gateway_ipv4 != self.requested_gateway_ipv4
        ):
            raise ValueError("VPCS completion read-back does not match the request")
        return self


class VPCSDHCPCommandPreview(WorkflowOutputModel):
    command_id: Literal["configure_vpcs_dhcp", "save_vpcs_startup"]
    command: Annotated[StrictStr, Field(min_length=1, max_length=32)]


class VPCSDHCPPreflightEvidence(WorkflowOutputModel):
    command_id: Literal["read_vpcs_version", "read_vpcs_ipv4"]
    output_fingerprint: _FINGERPRINT
    raw_output_included: Literal[False]


class VPCSDHCPCommandEvidence(WorkflowOutputModel):
    command_id: Literal[
        "read_vpcs_version",
        "read_vpcs_ipv4_preflight",
        "configure_vpcs_dhcp",
        "verify_vpcs_dhcp_after_configure",
        "save_vpcs_startup",
        "verify_vpcs_dhcp_after_save",
    ]
    command_fingerprint: _FINGERPRINT
    output_fingerprint: _FINGERPRINT
    status: Literal["completed", "uncertain"]


_DHCP_LIMITATIONS = [
    "Only source-audited VPCS releases 0.6.1, 0.6.2, and 0.8.1 through 0.8.5 are supported.",
    (
        "The workflow requests one IPv4 configuration from the connected DHCP domain; it does not "
        "configure the server, pool, relay, DNS policy, or IPv6."
    ),
    "The workflow saves startup.vpc and verifies runtime state; it does not restart the node or test reachability.",
    "Saving startup.vpc replaces any existing VPCS startup script; custom script commands are not read or merged.",
    "A valid existing DHCP lease skips DHCP; a different non-empty IPv4 state blocks changes.",
]


def _validate_dhcp_assignment(
    address_text: str,
    prefix: int,
    server_text: str | None,
    lease_seconds: int | None,
) -> None:
    address = ipaddress.IPv4Address(address_text)
    if str(address) != address_text or not 1 <= prefix <= 32:
        raise ValueError("VPCS DHCP address or prefix is invalid")
    if (
        address.is_unspecified
        or address.is_multicast
        or address.is_loopback
        or address.is_link_local
        or address.is_reserved
        or server_text is None
        or lease_seconds is None
        or lease_seconds <= 0
    ):
        raise ValueError("VPCS DHCP address, server, or lease is not valid")
    server = ipaddress.IPv4Address(server_text)
    if (
        str(server) != server_text
        or server.is_unspecified
        or server.is_multicast
        or server.is_loopback
        or server.is_link_local
        or server.is_reserved
    ):
        raise ValueError("VPCS DHCP server address is invalid")
    if prefix <= 30:
        network = ipaddress.IPv4Network(f"{address}/{prefix}", strict=False)
        if address in {network.network_address, network.broadcast_address}:
            raise ValueError("VPCS DHCP address is not a usable host")


class VPCSDHCPPreviewFields(WorkflowOutputModel):
    workflow_id: Literal["gns3.guest.management_ipv4.configure.vpcs_dhcp"]
    workflow_version: _VERSION
    project_id: _UUID
    node_id: _UUID
    node_name: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    node_type: Literal["vpcs"]
    vpcs_pc_index: Literal[1]
    guest_release: StrictStr
    configuration_preexisting: StrictBool
    observed_ipv4_address: _IPV4
    observed_prefix_length: Annotated[StrictInt, Field(ge=0, le=32)]
    observed_gateway_ipv4: _IPV4
    observed_dhcp_server_ipv4: _IPV4 | None
    observed_dhcp_lease_seconds: Annotated[StrictInt, Field(gt=0)] | None
    commands: Annotated[list[VPCSDHCPCommandPreview], Field(min_length=1, max_length=2)]
    preflight_evidence: Annotated[
        list[VPCSDHCPPreflightEvidence], Field(min_length=2, max_length=2)
    ]
    plan_sha256: _FINGERPRINT
    confirmation_required: Literal[True]
    raw_console_output_included: Literal[False]
    limitations: Annotated[list[StrictStr], Field(min_length=5, max_length=5)]
    next_action: Literal[
        "Review the two server-owned commands and repeat with confirm=True and this plan_sha256.",
        "Review the save-only command and repeat with confirm=True and this plan_sha256.",
    ]

    @model_validator(mode="after")
    def validate_preview(self) -> "VPCSDHCPPreviewFields":
        if self.guest_release not in VPCS_SUPPORTED_RELEASES:
            raise ValueError("unsupported VPCS release")
        if self.configuration_preexisting:
            _validate_dhcp_assignment(
                self.observed_ipv4_address,
                self.observed_prefix_length,
                self.observed_dhcp_server_ipv4,
                self.observed_dhcp_lease_seconds,
            )
            expected_commands = ["save startup.vpc"]
            expected_ids = ["save_vpcs_startup"]
        else:
            if (
                self.observed_ipv4_address != "0.0.0.0"
                or self.observed_prefix_length != 0
                or self.observed_gateway_ipv4 != "0.0.0.0"
                or self.observed_dhcp_server_ipv4 is not None
                or self.observed_dhcp_lease_seconds is not None
            ):
                raise ValueError("VPCS DHCP preview does not begin in an empty state")
            expected_commands = ["ip dhcp", "save startup.vpc"]
            expected_ids = ["configure_vpcs_dhcp", "save_vpcs_startup"]
        if [item.command for item in self.commands] != expected_commands or [
            item.command_id for item in self.commands
        ] != expected_ids:
            raise ValueError("VPCS DHCP command preview is invalid")
        if [item.command_id for item in self.preflight_evidence] != [
            "read_vpcs_version",
            "read_vpcs_ipv4",
        ]:
            raise ValueError("VPCS DHCP preflight evidence order is invalid")
        if self.limitations != _DHCP_LIMITATIONS:
            raise ValueError("VPCS DHCP limitations are invalid")
        return self


class VPCSDHCPPreview(VPCSDHCPPreviewFields):
    status: Literal["preview"]


class VPCSDHCPPlanChanged(VPCSDHCPPreviewFields):
    status: Literal["plan_changed"]
    message: Literal[
        "The VPCS target or DHCP state changed; review this fresh preview before confirming again.",
        "VPCS DHCP state changed during confirmation preflight; review this fresh preview.",
    ]


class VPCSDHCPPreflightBlocked(WorkflowOutputModel):
    status: Literal["preflight_blocked"]
    workflow_id: Literal["gns3.guest.management_ipv4.configure.vpcs_dhcp"]
    workflow_version: _VERSION
    project_id: _UUID
    node_id: _UUID
    reason: _REASON
    message: Literal[
        "The exact running VPCS node, supported release, normal prompt, or IPv4 state could not be verified.",
        "The VPCS release does not exactly match the caller attestation; no configuration command was issued.",
        "The VPCS IPv4 state is neither empty nor a valid observed DHCP lease; no change was made.",
        "The confirmed VPCS target could not be revalidated; no mutation was attempted.",
        "The VPCS release changed or does not match the caller attestation; no mutation was attempted.",
        "A conflicting VPCS IPv4 assignment appeared after preview; no mutation was attempted.",
        "The VPCS target or mutation policy could not be revalidated; the DHCP command was not dispatched.",
        "The VPCS target or mutation policy could not be revalidated; save was not dispatched.",
    ]
    raw_console_output_included: Literal[False]


class VPCSDHCPUncertain(WorkflowOutputModel):
    status: Literal["uncertain"]
    workflow_id: Literal["gns3.guest.management_ipv4.configure.vpcs_dhcp"]
    workflow_version: _VERSION
    project_id: _UUID
    node_id: _UUID
    node_name: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    phase: Literal["configure", "verify_configuration", "persist", "verify_persistence"]
    reason: _REASON
    command_fingerprint: _FINGERPRINT
    evidence: Annotated[list[VPCSDHCPCommandEvidence], Field(max_length=6)] | None = None
    raw_console_output_included: Literal[False]
    no_retry: Literal[True]
    message: Literal[
        "A VPCS command may have changed guest state or its result could not be verified; no retry was attempted."
    ]


class VPCSDHCPCompleted(WorkflowOutputModel):
    status: Literal["completed"]
    workflow_id: Literal["gns3.guest.management_ipv4.configure.vpcs_dhcp"]
    workflow_version: _VERSION
    project_id: _UUID
    node_id: _UUID
    node_name: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    vpcs_pc_index: Literal[1]
    guest_release: StrictStr
    configuration_preexisting: StrictBool
    observed_ipv4_address: _IPV4
    observed_prefix_length: Annotated[StrictInt, Field(ge=0, le=32)]
    observed_gateway_ipv4: _IPV4
    observed_dhcp_server_ipv4: _IPV4
    observed_dhcp_lease_seconds: Annotated[StrictInt, Field(gt=0)]
    evidence: Annotated[list[VPCSDHCPCommandEvidence], Field(min_length=4, max_length=6)]
    startup_configuration_saved: Literal[True]
    raw_console_output_included: Literal[False]
    reachability_verified: Literal[False]
    message: Literal[
        "A DHCP server and lease were observed with the assigned VPCS IPv4 state, "
        "startup.vpc reported a successful save, and final runtime state matches."
    ]

    @model_validator(mode="after")
    def validate_evidence(self) -> "VPCSDHCPCompleted":
        if self.guest_release not in VPCS_SUPPORTED_RELEASES:
            raise ValueError("unsupported VPCS release")
        _validate_dhcp_assignment(
            self.observed_ipv4_address,
            self.observed_prefix_length,
            self.observed_dhcp_server_ipv4,
            self.observed_dhcp_lease_seconds,
        )
        expected = ["read_vpcs_version", "read_vpcs_ipv4_preflight"]
        if not self.configuration_preexisting:
            expected.extend(["configure_vpcs_dhcp", "verify_vpcs_dhcp_after_configure"])
        expected.extend(["save_vpcs_startup", "verify_vpcs_dhcp_after_save"])
        if [item.command_id for item in self.evidence] != expected:
            raise ValueError("VPCS DHCP completion evidence order is invalid")
        if any(item.status != "completed" for item in self.evidence):
            raise ValueError("VPCS DHCP completion requires completed command evidence")
        return self


VPCSDHCPWorkflowOutput = Union[
    VPCSDHCPPreview,
    VPCSDHCPPlanChanged,
    VPCSDHCPPreflightBlocked,
    VPCSDHCPUncertain,
    VPCSDHCPCompleted,
]
_DHCP_MODELS = (
    VPCSDHCPPreview,
    VPCSDHCPPlanChanged,
    VPCSDHCPPreflightBlocked,
    VPCSDHCPUncertain,
    VPCSDHCPCompleted,
)
_DHCP_MODEL_BY_SHAPE: dict[tuple[str, frozenset[str]], type[WorkflowOutputModel]] = {}
for _model in _DHCP_MODELS:
    _statuses = getattr(_model.model_fields["status"].annotation, "__args__", ())
    for _status in _statuses:
        _DHCP_MODEL_BY_SHAPE[(_status, frozenset(_model.model_fields))] = _model


VPCSWorkflowOutput = Union[
    VPCSPreview,
    VPCSPlanChanged,
    VPCSPreflightBlocked,
    VPCSUncertain,
    VPCSCompleted,
]
_MODELS = (
    VPCSPreview,
    VPCSPlanChanged,
    VPCSPreflightBlocked,
    VPCSUncertain,
    VPCSCompleted,
)
_MODEL_BY_SHAPE: dict[tuple[str, frozenset[str]], type[WorkflowOutputModel]] = {}
for _model in _MODELS:
    _statuses = getattr(_model.model_fields["status"].annotation, "__args__", ())
    for _status in _statuses:
        _MODEL_BY_SHAPE[(_status, frozenset(_model.model_fields))] = _model


def structure_vpcs_output(
    value: object, workflow_id: str | None
) -> VPCSWorkflowOutput | VPCSDHCPWorkflowOutput | WorkflowOutputInvalidResponse | str:
    """Validate only response shapes owned by the VPCS workflow."""
    if (
        workflow_id not in {VPCS_STATIC_IPV4_WORKFLOW_ID, VPCS_DHCP_IPV4_WORKFLOW_ID}
        or not isinstance(value, str)
    ):
        return cast(str, value)
    if len(value.encode("utf-8", errors="replace")) > 65536:
        return WorkflowOutputInvalidResponse(
            status="invalid_response", failure_category="workflow_output_invalid"
        )
    try:
        payload = json.loads(value)
    except (TypeError, ValueError):
        return cast(str, value)
    if not isinstance(payload, dict) or not isinstance(payload.get("status"), str):
        return cast(str, value)
    models = (
        _DHCP_MODEL_BY_SHAPE
        if workflow_id == VPCS_DHCP_IPV4_WORKFLOW_ID
        else _MODEL_BY_SHAPE
    )
    model = models.get((payload["status"], frozenset(payload)))
    if model is None:
        return cast(str, value)
    try:
        if workflow_id == VPCS_DHCP_IPV4_WORKFLOW_ID:
            return cast(VPCSDHCPWorkflowOutput, model.model_validate(payload, strict=True))
        return cast(VPCSWorkflowOutput, model.model_validate(payload, strict=True))
    except (TypeError, ValueError, ValidationError):
        return WorkflowOutputInvalidResponse(
            status="invalid_response", failure_category="workflow_output_invalid"
        )
