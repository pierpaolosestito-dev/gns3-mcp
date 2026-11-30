"""Strict bounded output models for RouterOS management IPv4 workflow responses."""

from __future__ import annotations

import ipaddress
import json
import re
from typing import Annotated, Literal, Union, cast

from pydantic import Field, StrictInt, StrictStr, ValidationError, field_validator, model_validator

from workflow_output_models import WorkflowOutputInvalidResponse, WorkflowOutputModel


ROUTEROS_MANAGEMENT_IPV4_WORKFLOW_ID = "gns3.guest.management_ipv4.configure.mikrotik_routeros"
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
_ROUTEROS_VERSION = Annotated[
    StrictStr,
    Field(pattern=r"^7\.[0-9]+(?:\.[0-9]+)? \((?:stable|long-term)\)$", max_length=80),
]
_PREFLIGHT_COMMANDS = [
    "read_routeros_version",
    "inspect_management_interface",
    "inspect_management_bridge_membership",
    "inspect_management_addresses",
    "inspect_usable_management_addresses",
]
_CONFIG_READBACK_COMMANDS = [
    "add_management_ipv4",
    "read_back_management_addresses",
    "read_back_usable_management_address",
]


class RouterOSOutputModel(WorkflowOutputModel):
    pass


def _canonical_ipv4(value: str) -> str:
    """Require canonical IPv4 text without adding address usability policy."""
    try:
        address = ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError as exc:
        raise ValueError("RouterOS address must be IPv4") from exc
    if str(address) != value:
        raise ValueError("RouterOS address must be canonical")
    return value


def _supported_routeros_release(value: str) -> str:
    match = re.fullmatch(r"7\.([0-9]+)(?:\.[0-9]+)? \((?:stable|long-term)\)", value)
    if match is None or int(match.group(1)) < 13:
        raise ValueError("RouterOS release must be stable or long-term 7.13 or newer")
    return value


class RouterOSRequested(WorkflowOutputModel):
    ipv4_address: _IPV4
    prefix_length: Annotated[StrictInt, Field(ge=1, le=32)]

    @field_validator("ipv4_address")
    @classmethod
    def validate_address(cls, value: str) -> str:
        return _canonical_ipv4(value)


class RouterOSTarget(WorkflowOutputModel):
    server_origin: Annotated[StrictStr, Field(min_length=1, max_length=512)]
    project_id: _CANONICAL_UUID
    project_name: Annotated[StrictStr, Field(max_length=128)]
    node_id: _CANONICAL_UUID
    node_name: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    node_status: Literal["started"]
    console_type: Literal["telnet"]
    console_port: Annotated[StrictInt, Field(ge=1, le=65535)]
    project_locked: Literal[False]


class RouterOSAttestations(WorkflowOutputModel):
    platform_variant: Literal["mikrotik_routeros"]
    guest_release: _ROUTEROS_VERSION
    management_interface: Literal["ether1"]
    attested_by_caller: Literal[True]
    release_matches_observed: Literal[True]

    @field_validator("guest_release")
    @classmethod
    def validate_supported_release(cls, value: str) -> str:
        return _supported_routeros_release(value)


class RouterOSPreviewObserved(WorkflowOutputModel):
    routeros_version: _ROUTEROS_VERSION
    management_interface: Literal["ether1"]
    interface_type: Literal["ether"]
    is_bridge_port: Literal[False]
    existing_address_count: Literal[0]
    existing_address_state: Literal["empty"]

    @field_validator("routeros_version")
    @classmethod
    def validate_supported_release(cls, value: str) -> str:
        return _supported_routeros_release(value)


class RouterOSPreflightEvidence(WorkflowOutputModel):
    requirement_id: Literal[
        "routeros_release_supported",
        "management_interface_usable",
        "management_ipv4_current_state",
    ]
    operation_id: Literal["verify_management_ipv4"]
    command_id: Literal[
        "read_routeros_version",
        "inspect_management_interface",
        "inspect_management_bridge_membership",
        "inspect_management_addresses",
        "inspect_usable_management_addresses",
    ]
    command_fingerprint: _FINGERPRINT
    output_fingerprint: _FINGERPRINT
    condition: Literal[
        "routeros_stable_or_long_term_7_13_or_newer_observed",
        "exact_ether1_interface_observed",
        "ether1_not_a_bridge_port_observed",
        "no_existing_address_on_ether1_observed",
        "usable_address_inventory_consistent",
    ]
    raw_output_included: Literal[False]

    @model_validator(mode="after")
    def validate_requirement(self) -> "RouterOSPreflightEvidence":
        expected = {
            "read_routeros_version": (
                "routeros_release_supported",
                "routeros_stable_or_long_term_7_13_or_newer_observed",
            ),
            "inspect_management_interface": (
                "management_interface_usable",
                "exact_ether1_interface_observed",
            ),
            "inspect_management_bridge_membership": (
                "management_interface_usable",
                "ether1_not_a_bridge_port_observed",
            ),
            "inspect_management_addresses": (
                "management_ipv4_current_state",
                "no_existing_address_on_ether1_observed",
            ),
            "inspect_usable_management_addresses": (
                "management_ipv4_current_state",
                "usable_address_inventory_consistent",
            ),
        }
        if (self.requirement_id, self.condition) != expected[self.command_id]:
            raise ValueError("RouterOS preflight evidence does not match its command")
        return self


class RouterOSCommandPreview(WorkflowOutputModel):
    step: Literal["add_management_ipv4"]
    command_id: Literal["add_management_ipv4"]
    command: Annotated[StrictStr, Field(min_length=1, max_length=160)]
    effect: Literal["configure_management_ipv4"]


class RouterOSPreviewFields(RouterOSOutputModel):
    workflow_id: Literal["gns3.guest.management_ipv4.configure.mikrotik_routeros"]
    workflow_version: _VERSION
    target: RouterOSTarget
    attestations: RouterOSAttestations
    requested: RouterOSRequested
    observed: RouterOSPreviewObserved
    preflight_evidence: Annotated[
        list[RouterOSPreflightEvidence], Field(min_length=5, max_length=5)
    ]
    commands: Annotated[list[RouterOSCommandPreview], Field(min_length=1, max_length=1)]
    plan_sha256: _FINGERPRINT
    confirmation_required: Literal[True]
    confirmation_scope: Literal[
        "This process-local HMAC expires when the MCP server restarts."
    ]
    limitations: Annotated[list[StrictStr], Field(min_length=3, max_length=3)]
    next_action: Literal[
        "Review the exact server-owned command and repeat with confirm=True and this plan_sha256."
    ]

    @model_validator(mode="after")
    def validate_preview(self) -> "RouterOSPreviewFields":
        expected_command = (
            f"/ip/address/add address={self.requested.ipv4_address}/"
            f"{self.requested.prefix_length} interface=ether1"
        )
        if self.commands[0].command != expected_command:
            raise ValueError("RouterOS preview command does not match the requested address")
        if [item.command_id for item in self.preflight_evidence] != _PREFLIGHT_COMMANDS:
            raise ValueError("RouterOS preview preflight evidence order is invalid")
        if self.attestations.guest_release != self.observed.routeros_version:
            raise ValueError("RouterOS preview release attestation mismatch")
        if self.limitations != [
            "No default gateway, route, persistence/save, or interface enable action is included.",
            "The observed address does not prove interface link state or end-to-end reachability.",
            "Any existing address on ether1 blocks adding another address unless the exact requested address "
            "is already the sole usable static record.",
        ]:
            raise ValueError("RouterOS preview limitations mismatch")
        return self


class RouterOSPreview(RouterOSPreviewFields):
    status: Literal["preview"]


class RouterOSPlanChanged(RouterOSPreviewFields):
    status: Literal["plan_changed"]
    message: Literal[
        "The RouterOS target or observed guest state changed; review this fresh preview before confirming again.",
        "RouterOS state changed during confirmation preflight; no address was added. Review this fresh preview.",
    ]


class RouterOSAlreadySatisfiedEvidence(WorkflowOutputModel):
    requirement_id: Literal["management_ipv4_configured"]
    workflow_id: Literal["gns3.guest.management_ipv4.configure.mikrotik_routeros"]
    workflow_version: _VERSION
    project_id: _CANONICAL_UUID
    node_id: _CANONICAL_UUID
    node_name: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    operation_id: Literal["verify_management_ipv4"]
    command_id: Literal["inspect_management_addresses", "inspect_usable_management_addresses"]
    command_fingerprint: _FINGERPRINT
    output_fingerprint: _FINGERPRINT
    status: Literal["completed"]
    condition: Literal[
        "sole_exact_requested_address_observed",
        "address_enabled_static_and_valid_observed",
    ]
    raw_output_included: Literal[False]

    @model_validator(mode="after")
    def validate_command_condition(self) -> "RouterOSAlreadySatisfiedEvidence":
        expected = {
            "inspect_management_addresses": "sole_exact_requested_address_observed",
            "inspect_usable_management_addresses": "address_enabled_static_and_valid_observed",
        }
        if expected[self.command_id] != self.condition:
            raise ValueError("RouterOS already-satisfied evidence mismatch")
        return self


class RouterOSAlreadySatisfied(RouterOSOutputModel):
    status: Literal["already_satisfied"]
    workflow_id: Literal["gns3.guest.management_ipv4.configure.mikrotik_routeros"]
    workflow_version: _VERSION
    project_id: _CANONICAL_UUID
    node_id: _CANONICAL_UUID
    node_name: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    requirement_id: Literal["management_ipv4_configured"]
    condition: Literal["exact_enabled_static_valid_ipv4_prefix_on_ether1_observed"]
    interface: Literal["ether1"]
    ipv4_address: _IPV4
    prefix_length: Annotated[StrictInt, Field(ge=1, le=32)]
    routeros_version: _ROUTEROS_VERSION
    evidence: Annotated[
        list[RouterOSAlreadySatisfiedEvidence], Field(min_length=2, max_length=2)
    ]
    raw_console_output_included: Literal[False]
    reachability_verified: Literal[False]
    startup_configuration_saved: Literal[False]

    @field_validator("ipv4_address")
    @classmethod
    def validate_address(cls, value: str) -> str:
        return _canonical_ipv4(value)

    @field_validator("routeros_version")
    @classmethod
    def validate_supported_release(cls, value: str) -> str:
        return _supported_routeros_release(value)

    @model_validator(mode="after")
    def validate_evidence(self) -> "RouterOSAlreadySatisfied":
        if [item.command_id for item in self.evidence] != [
            "inspect_management_addresses",
            "inspect_usable_management_addresses",
        ]:
            raise ValueError("RouterOS already-satisfied evidence order is invalid")
        if any(
            item.project_id != self.project_id
            or item.node_id != self.node_id
            or item.workflow_version != self.workflow_version
            for item in self.evidence
        ):
            raise ValueError("RouterOS already-satisfied evidence target mismatch")
        return self


class RouterOSPreflightBlocked(RouterOSOutputModel):
    status: Literal["preflight_blocked"]
    reason: _REASON
    message: Literal[
        "The exact RouterOS target, supported release, normal root-menu prompt, ether1 interface, bridge state, "
        "or address inventory could not be verified.",
        "The observed RouterOS release does not exactly match the caller attestation; no configuration command "
        "was issued.",
        "The confirmed RouterOS target could not be revalidated; no address was added.",
        "The observed RouterOS release does not match the caller attestation; no address was added.",
        "An address appeared on ether1 after preview; no address was added.",
        "The RouterOS target changed before dispatch; no command was sent.",
    ]


class RouterOSPreflightBlockedWithRawFlag(RouterOSPreflightBlocked):
    raw_console_output_included: Literal[False]


class RouterOSAddressConflict(RouterOSOutputModel):
    status: Literal["preflight_blocked"]
    reason: Literal["management_address_conflict"]
    message: Literal[
        "RouterOS reports an existing address on ether1 that is not the sole exact enabled, "
        "static, valid requested assignment; no address was added."
    ]
    existing_address_count: Annotated[StrictInt, Field(ge=1, le=4096)]
    raw_console_output_included: Literal[False]


class RouterOSPreflightConfirmationNotSent(RouterOSOutputModel):
    status: Literal["preflight_blocked"]
    workflow_id: Literal["gns3.guest.management_ipv4.configure.mikrotik_routeros"]
    workflow_version: _VERSION
    project_id: _CANONICAL_UUID
    node_id: _CANONICAL_UUID
    stop_reason: _REASON
    message: Literal[
        "The console payload was not written; no address command was attempted and no retry was made."
    ]


class RouterOSUncertainCommandEvidence(WorkflowOutputModel):
    requirement_id: Literal["management_ipv4_configured"]
    workflow_id: Literal["gns3.guest.management_ipv4.configure.mikrotik_routeros"]
    workflow_version: _VERSION
    project_id: _CANONICAL_UUID
    node_id: _CANONICAL_UUID
    node_name: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    operation_id: Literal["configure_management_ipv4"]
    command_id: Literal["add_management_ipv4"]
    command_fingerprint: _FINGERPRINT
    status: Literal["uncertain"]
    condition: _REASON
    raw_output_included: Literal[False]


class RouterOSUncertainCommand(RouterOSOutputModel):
    status: Literal["uncertain"]
    workflow_id: Literal["gns3.guest.management_ipv4.configure.mikrotik_routeros"]
    workflow_version: _VERSION
    project_id: _CANONICAL_UUID
    node_id: _CANONICAL_UUID
    node_name: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    uncertain_command_evidence: RouterOSUncertainCommandEvidence
    message: Literal[
        "The RouterOS command was dispatched or its prompt could not be verified; no retry was attempted. "
        "Inspect the guest before resuming."
    ]
    raw_console_output_included: Literal[False]
    reachability_verified: Literal[False]


class RouterOSReadbackCommandEvidence(WorkflowOutputModel):
    requirement_id: Literal["management_ipv4_configured"]
    workflow_id: Literal["gns3.guest.management_ipv4.configure.mikrotik_routeros"]
    workflow_version: _VERSION
    node_name: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    operation_id: Literal["configure_management_ipv4"]
    command_id: Literal["add_management_ipv4"]
    command_fingerprint: _FINGERPRINT
    output_fingerprint: _FINGERPRINT
    status: Literal["completed"]
    condition: Literal["root_menu_prompt_observed_after_dispatch"]
    raw_output_included: Literal[False]


class RouterOSReadbackUncertain(RouterOSOutputModel):
    status: Literal["uncertain"]
    project_id: _CANONICAL_UUID
    node_id: _CANONICAL_UUID
    command_evidence: RouterOSReadbackCommandEvidence
    stop_reason: _REASON
    message: Literal[
        "The add command returned to the expected prompt, but exact address read-back could not be verified."
    ]
    raw_console_output_included: Literal[False]
    reachability_verified: Literal[False]


class RouterOSFinalCommandEvidence(WorkflowOutputModel):
    requirement_id: Literal["management_ipv4_configured"]
    workflow_id: Literal["gns3.guest.management_ipv4.configure.mikrotik_routeros"]
    workflow_version: _VERSION
    project_id: _CANONICAL_UUID
    node_id: _CANONICAL_UUID
    node_name: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    operation_id: Literal["configure_management_ipv4"]
    command_id: Literal["add_management_ipv4"]
    command_fingerprint: _FINGERPRINT
    output_fingerprint: _FINGERPRINT
    status: Literal["completed"]
    condition: Literal["root_menu_prompt_observed_after_dispatch"]
    raw_output_included: Literal[False]


class RouterOSFinalReadbackEvidence(WorkflowOutputModel):
    requirement_id: Literal["management_ipv4_configured"]
    workflow_id: Literal["gns3.guest.management_ipv4.configure.mikrotik_routeros"]
    workflow_version: _VERSION
    project_id: _CANONICAL_UUID
    node_id: _CANONICAL_UUID
    node_name: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    operation_id: Literal["verify_management_ipv4"]
    command_id: Literal["read_back_management_addresses", "read_back_usable_management_address"]
    command_fingerprint: _FINGERPRINT
    output_fingerprint: _FINGERPRINT
    status: Literal["completed", "uncertain"]
    condition: Literal[
        "sole_exact_enabled_static_valid_address_observed",
        "requested_address_not_verified_as_sole_usable_assignment",
        "address_enabled_static_and_valid_observed",
        "address_enabled_static_valid_state_not_verified",
    ]
    raw_output_included: Literal[False]

    @model_validator(mode="after")
    def validate_condition(self) -> "RouterOSFinalReadbackEvidence":
        expected = {
            "read_back_management_addresses": {
                "completed": "sole_exact_enabled_static_valid_address_observed",
                "uncertain": "requested_address_not_verified_as_sole_usable_assignment",
            },
            "read_back_usable_management_address": {
                "completed": "address_enabled_static_and_valid_observed",
                "uncertain": "address_enabled_static_valid_state_not_verified",
            },
        }
        if expected[self.command_id][self.status] != self.condition:
            raise ValueError("RouterOS final read-back evidence mismatch")
        return self


class RouterOSFinalResultFields(RouterOSOutputModel):
    workflow_id: Literal["gns3.guest.management_ipv4.configure.mikrotik_routeros"]
    workflow_version: _VERSION
    project_id: _CANONICAL_UUID
    node_id: _CANONICAL_UUID
    node_name: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    requirement_id: Literal["management_ipv4_configured"]
    interface: Literal["ether1"]
    requested_ipv4_address: _IPV4
    prefix_length: Annotated[StrictInt, Field(ge=1, le=32)]
    routeros_version: _ROUTEROS_VERSION
    observed_address_count: Annotated[StrictInt, Field(ge=0, le=4096)]
    evidence: Annotated[
        list[RouterOSFinalCommandEvidence | RouterOSFinalReadbackEvidence],
        Field(min_length=3, max_length=3),
    ]
    raw_console_output_included: Literal[False]
    reachability_verified: Literal[False]
    startup_configuration_saved: Literal[False]

    @field_validator("requested_ipv4_address")
    @classmethod
    def validate_requested_address(cls, value: str) -> str:
        return _canonical_ipv4(value)

    @field_validator("routeros_version")
    @classmethod
    def validate_supported_release(cls, value: str) -> str:
        return _supported_routeros_release(value)

    @model_validator(mode="after")
    def validate_evidence(self) -> "RouterOSFinalResultFields":
        expected = _CONFIG_READBACK_COMMANDS
        if [item.command_id for item in self.evidence] != expected:
            raise ValueError("RouterOS final evidence order is invalid")
        for item in self.evidence:
            if (
                item.project_id != self.project_id
                or item.node_id != self.node_id
                or item.workflow_version != self.workflow_version
            ):
                raise ValueError("RouterOS final evidence target/version mismatch")
        if self.evidence[0].status != "completed":
            raise ValueError("RouterOS add-command evidence must be completed")
        return self


class RouterOSCompleted(RouterOSFinalResultFields):
    status: Literal["completed"]
    condition: Literal["exact_enabled_static_valid_ipv4_prefix_on_ether1_observed"]
    message: Literal[
        "The requested address was observed as the sole enabled, static, valid assignment on ether1."
    ]

    @model_validator(mode="after")
    def validate_completed(self) -> "RouterOSCompleted":
        if self.observed_address_count != 1 or any(
            item.status != "completed" for item in self.evidence[1:]
        ):
            raise ValueError("RouterOS completed result lacks exact sole-address evidence")
        return self


class RouterOSFinalUncertain(RouterOSFinalResultFields):
    status: Literal["uncertain"]
    condition: Literal["requested_address_not_verified_as_sole_usable_assignment"]
    message: Literal[
        "The address is not verified as the sole usable assignment; inspect RouterOS before retrying."
    ]

    @model_validator(mode="after")
    def validate_uncertain_readback(self) -> "RouterOSFinalUncertain":
        if self.evidence[1].status != "uncertain" or self.evidence[2].status != "uncertain":
            raise ValueError("RouterOS uncertain result must retain uncertain read-back evidence")
        return self


RouterOSOutput = Union[
    RouterOSPreview,
    RouterOSPlanChanged,
    RouterOSAlreadySatisfied,
    RouterOSPreflightBlocked,
    RouterOSPreflightBlockedWithRawFlag,
    RouterOSAddressConflict,
    RouterOSPreflightConfirmationNotSent,
    RouterOSUncertainCommand,
    RouterOSReadbackUncertain,
    RouterOSCompleted,
    RouterOSFinalUncertain,
]
_MODELS = (
    RouterOSPreview,
    RouterOSPlanChanged,
    RouterOSAlreadySatisfied,
    RouterOSPreflightBlocked,
    RouterOSPreflightBlockedWithRawFlag,
    RouterOSAddressConflict,
    RouterOSPreflightConfirmationNotSent,
    RouterOSUncertainCommand,
    RouterOSReadbackUncertain,
    RouterOSCompleted,
    RouterOSFinalUncertain,
)
_MODEL_BY_SHAPE: dict[tuple[str, frozenset[str]], type[WorkflowOutputModel]] = {}
for _model in _MODELS:
    _statuses = getattr(_model.model_fields["status"].annotation, "__args__", ())
    for _status in _statuses:
        _MODEL_BY_SHAPE[(_status, frozenset(_model.model_fields))] = _model


def structure_routeros_output(
    value: object, workflow_id: str | None
) -> RouterOSOutput | WorkflowOutputInvalidResponse | str:
    """Validate only known RouterOS management IPv4 output field sets."""
    if workflow_id != ROUTEROS_MANAGEMENT_IPV4_WORKFLOW_ID or not isinstance(value, str):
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
        return cast(RouterOSOutput, model.model_validate(payload, strict=True))
    except (TypeError, ValueError, ValidationError):
        return WorkflowOutputInvalidResponse(
            status="invalid_response",
            failure_category="workflow_output_invalid",
        )
