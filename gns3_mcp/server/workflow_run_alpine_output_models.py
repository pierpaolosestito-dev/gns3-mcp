"""Strict bounded output models for Alpine management IPv4 workflow results."""

from __future__ import annotations

import ipaddress
import json
import re
from typing import Annotated, Literal, Union, cast

from pydantic import Field, StrictInt, StrictStr, ValidationError, field_validator, model_validator

from workflow_output_models import WorkflowOutputInvalidResponse, WorkflowOutputModel


ALPINE_MANAGEMENT_IPV4_WORKFLOW_ID = "gns3.guest.management_ipv4.configure.linux_alpine_openrc"
_UUID = Annotated[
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
_RELEASE = Annotated[
    StrictStr,
    Field(pattern=r"^[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,3}$", max_length=20),
]
_BOOT_COMMAND_ID = "enable_networking_at_boot"
_CONFIG_COMMAND_ID = "write_static_interfaces_and_restart"
_READBACK_COMMAND_ID = "read_interfaces_file_and_eth0_ipv4"
_VALID_COMMAND_SEQUENCES = (
    (_BOOT_COMMAND_ID,),
    (_CONFIG_COMMAND_ID,),
    (_BOOT_COMMAND_ID, _CONFIG_COMMAND_ID),
)


class AlpineOutputModel(WorkflowOutputModel):
    pass


def _canonical_ipv4(value: str) -> str:
    try:
        address = ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError as exc:
        raise ValueError("Alpine address must be IPv4") from exc
    if str(address) != value:
        raise ValueError("Alpine address must be canonical")
    return value


class AlpineIPv4Record(WorkflowOutputModel):
    ipv4_address: _IPV4
    prefix_length: Annotated[StrictInt, Field(ge=0, le=32)]

    @field_validator("ipv4_address")
    @classmethod
    def validate_address(cls, value: str) -> str:
        return _canonical_ipv4(value)


class AlpinePlannedCommand(WorkflowOutputModel):
    command_id: Literal["enable_networking_at_boot", "write_static_interfaces_and_restart"]
    operation_id: Literal["persist_network_configuration", "configure_management_ipv4"]
    command: Annotated[StrictStr, Field(min_length=1, max_length=4096)]

    @model_validator(mode="after")
    def validate_command_mapping(self) -> "AlpinePlannedCommand":
        expected = {
            _BOOT_COMMAND_ID: (
                "persist_network_configuration",
                "rc-update add networking boot",
            ),
            _CONFIG_COMMAND_ID: ("configure_management_ipv4", None),
        }
        operation_id, command = expected[self.command_id]
        if self.operation_id != operation_id:
            raise ValueError("Alpine planned command operation mismatch")
        if command is not None and self.command != command:
            raise ValueError("Alpine boot command mismatch")
        return self


class AlpineCompletedCommandEvidence(WorkflowOutputModel):
    requirement_id: Literal["management_ipv4_configured"]
    workflow_id: Literal["gns3.guest.management_ipv4.configure.linux_alpine_openrc"]
    workflow_version: _VERSION
    project_id: _UUID
    node_id: _UUID
    node_name: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    operation_id: Literal["persist_network_configuration", "configure_management_ipv4"]
    command_id: Literal["enable_networking_at_boot", "write_static_interfaces_and_restart"]
    command_fingerprint: _FINGERPRINT
    output_fingerprint: _FINGERPRINT
    status: Literal["completed"]
    condition: Literal["zero_exit_and_root_prompt_observed"]
    raw_output_included: Literal[False]

    @model_validator(mode="after")
    def validate_command_mapping(self) -> "AlpineCompletedCommandEvidence":
        expected = {
            _BOOT_COMMAND_ID: "persist_network_configuration",
            _CONFIG_COMMAND_ID: "configure_management_ipv4",
        }
        if self.operation_id != expected[self.command_id]:
            raise ValueError("Alpine command evidence operation mismatch")
        return self


def _validate_command_sequence(command_ids: list[str], *, allow_empty: bool = False) -> None:
    if allow_empty and not command_ids:
        return
    if tuple(command_ids) not in _VALID_COMMAND_SEQUENCES:
        raise ValueError("Alpine command evidence order is invalid")


class AlpineUncertainCommandEvidence(WorkflowOutputModel):
    requirement_id: Literal["management_ipv4_configured"]
    workflow_id: Literal["gns3.guest.management_ipv4.configure.linux_alpine_openrc"]
    workflow_version: _VERSION
    project_id: _UUID
    node_id: _UUID
    node_name: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    operation_id: Literal["persist_network_configuration", "configure_management_ipv4"]
    command_id: Literal["enable_networking_at_boot", "write_static_interfaces_and_restart"]
    command_fingerprint: _FINGERPRINT
    output_fingerprint: _FINGERPRINT | None
    status: Literal["uncertain"]
    condition: _REASON
    raw_output_included: Literal[False]

    @model_validator(mode="after")
    def validate_command_mapping(self) -> "AlpineUncertainCommandEvidence":
        expected = {
            _BOOT_COMMAND_ID: "persist_network_configuration",
            _CONFIG_COMMAND_ID: "configure_management_ipv4",
        }
        if self.operation_id != expected[self.command_id]:
            raise ValueError("Alpine uncertain evidence operation mismatch")
        return self


def _validate_command_evidence(
    evidence: list[AlpineCompletedCommandEvidence | AlpineUncertainCommandEvidence],
    *,
    allow_empty: bool = False,
) -> None:
    _validate_command_sequence(
        [item.command_id for item in evidence], allow_empty=allow_empty
    )
    if evidence:
        first = evidence[0]
        if any(
            item.project_id != first.project_id
            or item.node_id != first.node_id
            or item.workflow_version != first.workflow_version
            for item in evidence[1:]
        ):
            raise ValueError("Alpine command evidence target/version mismatch")


class AlpineFinalReadbackEvidence(WorkflowOutputModel):
    requirement_id: Literal["management_ipv4_configured"]
    workflow_id: Literal["gns3.guest.management_ipv4.configure.linux_alpine_openrc"]
    workflow_version: _VERSION
    project_id: _UUID
    node_id: _UUID
    node_name: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    operation_id: Literal["verify_management_ipv4"]
    command_id: Literal["read_interfaces_file_and_eth0_ipv4"]
    output_fingerprint: _FINGERPRINT
    status: Literal["completed", "uncertain"]
    condition: Literal[
        "persistent_file_runtime_address_and_boot_membership_verified",
        "requested_state_not_verified_exactly",
    ]
    raw_output_included: Literal[False]

    @model_validator(mode="after")
    def validate_condition(self) -> "AlpineFinalReadbackEvidence":
        expected = {
            "completed": "persistent_file_runtime_address_and_boot_membership_verified",
            "uncertain": "requested_state_not_verified_exactly",
        }
        if self.condition != expected[self.status]:
            raise ValueError("Alpine final read-back evidence mismatch")
        return self


class AlpineAlreadySatisfiedEvidence(WorkflowOutputModel):
    requirement_id: Literal["management_ipv4_configured"]
    workflow_id: Literal["gns3.guest.management_ipv4.configure.linux_alpine_openrc"]
    workflow_version: _VERSION
    project_id: _UUID
    node_id: _UUID
    operation_id: Literal["verify_management_ipv4"]
    command_id: Literal["read_interfaces_file", "read_eth0_ipv4"]
    output_fingerprint: _FINGERPRINT
    status: Literal["completed"]
    condition: Literal["persistent_static_configuration_observed", "sole_requested_ipv4_observed"]
    raw_output_included: Literal[False]

    @model_validator(mode="after")
    def validate_command_condition(self) -> "AlpineAlreadySatisfiedEvidence":
        expected = {
            "read_interfaces_file": "persistent_static_configuration_observed",
            "read_eth0_ipv4": "sole_requested_ipv4_observed",
        }
        if self.condition != expected[self.command_id]:
            raise ValueError("Alpine already-satisfied evidence mismatch")
        return self


class AlpinePreviewFields(AlpineOutputModel):
    workflow_id: Literal["gns3.guest.management_ipv4.configure.linux_alpine_openrc"]
    workflow_version: _VERSION
    project_id: _UUID
    node_id: _UUID
    node_name: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    interface: Literal["eth0"]
    requested_ipv4_address: _IPV4
    prefix_length: Annotated[StrictInt, Field(ge=1, le=32)]
    alpine_release: _RELEASE
    current_network_config_mode: Literal["dhcp", "static"]
    current_ipv4_records: Annotated[list[AlpineIPv4Record], Field(max_length=4)]
    networking_boot_enabled: bool
    planned_commands: Annotated[list[AlpinePlannedCommand], Field(min_length=1, max_length=2)]
    raw_console_output_included: Literal[False]
    reachability_verified: Literal[False]
    plan_sha256: _FINGERPRINT
    message: StrictStr

    @field_validator("requested_ipv4_address")
    @classmethod
    def validate_address(cls, value: str) -> str:
        return _canonical_ipv4(value)

    @field_validator("alpine_release")
    @classmethod
    def validate_release(cls, value: str) -> str:
        if re.fullmatch(r"[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,3}", value) is None:
            raise ValueError("Alpine release format is invalid")
        return value

    @model_validator(mode="after")
    def validate_preview_plan(self) -> "AlpinePreviewFields":
        expected_ids = []
        if not self.networking_boot_enabled:
            expected_ids.append(_BOOT_COMMAND_ID)
        if self.current_network_config_mode == "dhcp":
            expected_ids.append(_CONFIG_COMMAND_ID)
        if [item.command_id for item in self.planned_commands] != expected_ids:
            raise ValueError("Alpine preview commands do not match observed state")
        if self.current_network_config_mode == "dhcp" and len(self.current_ipv4_records) > 1:
            raise ValueError("Alpine DHCP preview contains a conflicting address inventory")
        if self.current_network_config_mode == "static" and (
            self.networking_boot_enabled
            or len(self.current_ipv4_records) != 1
            or self.current_ipv4_records[0].ipv4_address != self.requested_ipv4_address
            or self.current_ipv4_records[0].prefix_length != self.prefix_length
        ):
            raise ValueError("Alpine static preview is not the exact boot-only state")
        for planned in self.planned_commands:
            if planned.command_id == _CONFIG_COMMAND_ID:
                _validate_configuration_command(
                    planned.command, self.requested_ipv4_address, self.prefix_length
                )
        return self


def _validate_configuration_command(command: str, address: str, prefix: int) -> None:
    netmask = str(ipaddress.IPv4Network(f"0.0.0.0/{prefix}").netmask)
    lines = [
        "auto lo",
        "iface lo inet loopback",
        "",
        "auto eth0",
        "iface eth0 inet static",
        f"    address {address}",
        f"    netmask {netmask}",
    ]
    quoted = " ".join("'" + line + "'" for line in lines)
    prefix_text = f"printf '%s\\n' {quoted} | "
    suffix = " -i -r"
    if not command.startswith(prefix_text) or not command.endswith(suffix):
        raise ValueError("Alpine configuration command does not match the request")
    setup_path = command[len(prefix_text) : -len(suffix)]
    if setup_path not in {"/sbin/setup-interfaces", "/usr/sbin/setup-interfaces"}:
        raise ValueError("Alpine configuration command uses an unsupported tool path")


class AlpinePreview(AlpinePreviewFields):
    status: Literal["preview"]
    message: Literal[
        "Review the persistent Alpine network-file replacement and any boot-runlevel change, then "
        "confirm this exact preview."
    ]


class AlpinePlanChanged(AlpinePreviewFields):
    status: Literal["plan_changed"]
    message: Literal[
        "The Alpine target or observed guest state changed; review this fresh preview before confirming again.",
        "Alpine state changed during confirmation preflight; review this fresh preview before confirming again.",
    ]


class AlpineAlreadySatisfied(AlpineOutputModel):
    status: Literal["already_satisfied"]
    workflow_id: Literal["gns3.guest.management_ipv4.configure.linux_alpine_openrc"]
    workflow_version: _VERSION
    project_id: _UUID
    node_id: _UUID
    node_name: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    requirement_id: Literal["management_ipv4_configured"]
    condition: Literal["persistent_static_ipv4_on_eth0_and_networking_boot_enabled"]
    interface: Literal["eth0"]
    ipv4_address: _IPV4
    prefix_length: Annotated[StrictInt, Field(ge=1, le=32)]
    alpine_release: _RELEASE
    evidence: Annotated[list[AlpineAlreadySatisfiedEvidence], Field(min_length=2, max_length=2)]
    raw_console_output_included: Literal[False]
    reachability_verified: Literal[False]

    @field_validator("ipv4_address")
    @classmethod
    def validate_address(cls, value: str) -> str:
        return _canonical_ipv4(value)

    @field_validator("alpine_release")
    @classmethod
    def validate_release(cls, value: str) -> str:
        if re.fullmatch(r"[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,3}", value) is None:
            raise ValueError("Alpine release format is invalid")
        return value

    @model_validator(mode="after")
    def validate_evidence(self) -> "AlpineAlreadySatisfied":
        if [item.command_id for item in self.evidence] != [
            "read_interfaces_file",
            "read_eth0_ipv4",
        ]:
            raise ValueError("Alpine already-satisfied evidence order is invalid")
        if any(
            item.project_id != self.project_id
            or item.node_id != self.node_id
            or item.workflow_version != self.workflow_version
            for item in self.evidence
        ):
            raise ValueError("Alpine already-satisfied evidence target mismatch")
        return self


class AlpinePreflightBlocked(AlpineOutputModel):
    status: Literal["preflight_blocked"]
    reason: _REASON
    message: Literal[
        "The exact Alpine/OpenRC target, root prompt, release, eth0, networking backend, file, or address "
        "inventory could not be verified.",
        "The observed Alpine release does not exactly match the caller attestation; no guest file was changed.",
        "The existing Alpine network file or eth0 IPv4 state is outside the supported DHCP baseline or exact "
        "desired state; no file was changed.",
        "The current Alpine state has no supported server-owned mutation.",
        "The confirmed Alpine target could not be revalidated; no mutation was attempted.",
        "The observed Alpine release does not match the caller attestation; no mutation was attempted.",
        "The Alpine network file or IPv4 state changed after preview; no mutation was attempted.",
    ]


class AlpinePolicyStop(AlpineOutputModel):
    status: Literal["partial", "blocked_by_policy", "policy_unavailable"]
    completed_commands: Annotated[list[AlpineCompletedCommandEvidence], Field(max_length=1)]
    message: Literal[
        "Mutation policy blocked the next Alpine command before dispatch; inspect the completed step before resuming.",
        "Mutation policy could not be verified before dispatch; inspect the completed step before resuming.",
    ]

    @model_validator(mode="after")
    def validate_policy_state(self) -> "AlpinePolicyStop":
        if self.status == "blocked_by_policy" and (
            self.completed_commands
            or self.message
            != (
                "Mutation policy blocked the next Alpine command before dispatch; inspect the completed "
                "step before resuming."
            )
        ):
            raise ValueError("Alpine policy-blocked shape mismatch")
        if self.status == "policy_unavailable" and (
            self.completed_commands
            or self.message
            != "Mutation policy could not be verified before dispatch; inspect the completed step before resuming."
        ):
            raise ValueError("Alpine policy-unavailable shape mismatch")
        if self.status == "partial" and not self.completed_commands:
            raise ValueError("Alpine partial result requires a completed command")
        _validate_command_evidence(
            self.completed_commands,
            allow_empty=self.status != "partial",
        )
        return self


class AlpineTargetStop(AlpineOutputModel):
    status: Literal["partial", "preflight_blocked"]
    reason: _REASON
    completed_commands: Annotated[list[AlpineCompletedCommandEvidence], Field(max_length=1)]
    message: Literal[
        "The Alpine target changed before dispatch; no further command was sent. Inspect any completed "
        "step before resuming."
    ]

    @model_validator(mode="after")
    def validate_stop_status(self) -> "AlpineTargetStop":
        if (self.status == "partial") != bool(self.completed_commands):
            raise ValueError("Alpine target-stop status does not match completed steps")
        _validate_command_evidence(
            self.completed_commands,
            allow_empty=self.status == "preflight_blocked",
        )
        return self


class AlpineConsoleNotSent(AlpineOutputModel):
    status: Literal["partial", "preflight_blocked"]
    workflow_id: Literal["gns3.guest.management_ipv4.configure.linux_alpine_openrc"]
    project_id: _UUID
    node_id: _UUID
    completed_commands: Annotated[list[AlpineCompletedCommandEvidence], Field(max_length=1)]
    not_attempted_command: Literal["enable_networking_at_boot", "write_static_interfaces_and_restart"]
    stop_reason: Literal["console_send_not_sent"]
    remaining_commands: Annotated[
        list[Literal["enable_networking_at_boot", "write_static_interfaces_and_restart"]],
        Field(min_length=1, max_length=2),
    ]
    message: Literal[
        "The console payload was not written. No retry was attempted; inspect completed commands before resuming."
    ]
    raw_console_output_included: Literal[False]

    @model_validator(mode="after")
    def validate_not_sent_sequence(self) -> "AlpineConsoleNotSent":
        completed = [item.command_id for item in self.completed_commands]
        full = completed + list(self.remaining_commands)
        _validate_command_sequence(full)
        _validate_command_evidence(
            self.completed_commands, allow_empty=self.status == "preflight_blocked"
        )
        if self.remaining_commands[0] != self.not_attempted_command:
            raise ValueError("Alpine not-sent command does not match the remaining plan")
        if (self.status == "partial") != bool(completed):
            raise ValueError("Alpine not-sent status does not match completed steps")
        if any(
            item.project_id != self.project_id or item.node_id != self.node_id
            for item in self.completed_commands
        ):
            raise ValueError("Alpine not-sent evidence target mismatch")
        return self


class AlpineUncertainCommand(AlpineOutputModel):
    status: Literal["uncertain"]
    workflow_id: Literal["gns3.guest.management_ipv4.configure.linux_alpine_openrc"]
    project_id: _UUID
    node_id: _UUID
    completed_commands: Annotated[list[AlpineCompletedCommandEvidence], Field(max_length=1)]
    uncertain_command_evidence: AlpineUncertainCommandEvidence
    message: Literal[
        "An Alpine command was dispatched or its result is unknown; no automatic retry was attempted. "
        "Inspect the guest before resuming."
    ]

    @model_validator(mode="after")
    def validate_command_sequence(self) -> "AlpineUncertainCommand":
        completed = [item.command_id for item in self.completed_commands]
        command_id = self.uncertain_command_evidence.command_id
        sequence = completed + [command_id]
        _validate_command_sequence(sequence)
        _validate_command_evidence(
            [*self.completed_commands, self.uncertain_command_evidence]
        )
        if (
            self.uncertain_command_evidence.project_id != self.project_id
            or self.uncertain_command_evidence.node_id != self.node_id
        ):
            raise ValueError("Alpine uncertain command target mismatch")
        return self


class AlpineBootReadbackUncertain(AlpineOutputModel):
    status: Literal["uncertain"]
    project_id: _UUID
    node_id: _UUID
    evidence: Annotated[list[AlpineCompletedCommandEvidence], Field(min_length=1, max_length=1)]
    stop_reason: _REASON
    message: Literal[
        "The networking boot-runlevel change was dispatched but could not be verified; no network-file "
        "command was sent."
    ]

    @model_validator(mode="after")
    def validate_boot_evidence(self) -> "AlpineBootReadbackUncertain":
        evidence = self.evidence[0]
        if (
            evidence.command_id != _BOOT_COMMAND_ID
            or evidence.project_id != self.project_id
            or evidence.node_id != self.node_id
        ):
            raise ValueError("Alpine boot read-back evidence mismatch")
        return self


class AlpineFinalResultFields(AlpineOutputModel):
    workflow_id: Literal["gns3.guest.management_ipv4.configure.linux_alpine_openrc"]
    workflow_version: _VERSION
    project_id: _UUID
    node_id: _UUID
    node_name: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    requirement_id: Literal["management_ipv4_configured"]
    interface: Literal["eth0"]
    requested_ipv4_address: _IPV4
    prefix_length: Annotated[StrictInt, Field(ge=1, le=32)]
    alpine_release: _RELEASE | None
    evidence: Annotated[
        list[AlpineCompletedCommandEvidence | AlpineFinalReadbackEvidence],
        Field(min_length=1, max_length=3),
    ]
    raw_console_output_included: Literal[False]
    reachability_verified: Literal[False]
    network_file_persisted: bool

    @field_validator("requested_ipv4_address")
    @classmethod
    def validate_address(cls, value: str) -> str:
        return _canonical_ipv4(value)

    @field_validator("alpine_release")
    @classmethod
    def validate_release(cls, value: str | None) -> str | None:
        if value is not None and re.fullmatch(r"[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,3}", value) is None:
            raise ValueError("Alpine release format is invalid")
        return value

    @model_validator(mode="after")
    def validate_evidence(self) -> "AlpineFinalResultFields":
        readbacks = [
            index
            for index, item in enumerate(self.evidence)
            if isinstance(item, AlpineFinalReadbackEvidence)
        ]
        if readbacks and readbacks != [len(self.evidence) - 1]:
            raise ValueError("Alpine final read-back must be the last evidence item")
        if bool(readbacks) != (self.alpine_release is not None):
            raise ValueError("Alpine release observation and final read-back disagree")
        commands = [
            item.command_id
            for item in self.evidence
            if isinstance(item, AlpineCompletedCommandEvidence)
        ]
        _validate_command_sequence(commands)
        for item in self.evidence:
            if item.project_id != self.project_id or item.node_id != self.node_id:
                raise ValueError("Alpine final evidence target mismatch")
            if item.workflow_version != self.workflow_version:
                raise ValueError("Alpine final evidence version mismatch")
        return self


class AlpineCompleted(AlpineFinalResultFields):
    status: Literal["completed"]
    condition: Literal["persistent_static_ipv4_on_eth0_and_networking_boot_enabled"]
    network_file_persisted: Literal[True]
    message: Literal[
        "The persistent Alpine network file, boot service membership, and exact eth0 IPv4 assignment were read back."
    ]

    @model_validator(mode="after")
    def validate_completed_state(self) -> "AlpineCompleted":
        if self.alpine_release is None or not isinstance(self.evidence[-1], AlpineFinalReadbackEvidence):
            raise ValueError("Alpine completed result requires release and final read-back")
        if self.evidence[-1].status != "completed":
            raise ValueError("Alpine completed result has incomplete read-back evidence")
        return self


class AlpineFinalUncertain(AlpineFinalResultFields):
    status: Literal["uncertain"]
    condition: Literal["requested_state_not_verified_exactly"]
    network_file_persisted: Literal[False]
    message: Literal[
        "The Alpine command completed or may have changed state, but the exact persistent and runtime "
        "configuration was not verified; inspect the guest before retrying."
    ]

    @model_validator(mode="after")
    def validate_uncertain_state(self) -> "AlpineFinalUncertain":
        if isinstance(self.evidence[-1], AlpineFinalReadbackEvidence):
            if self.evidence[-1].status != "uncertain":
                raise ValueError("Alpine uncertain result has completed read-back evidence")
        return self


AlpineOutput = Union[
    AlpinePreview,
    AlpinePlanChanged,
    AlpineAlreadySatisfied,
    AlpinePreflightBlocked,
    AlpinePolicyStop,
    AlpineTargetStop,
    AlpineConsoleNotSent,
    AlpineUncertainCommand,
    AlpineBootReadbackUncertain,
    AlpineCompleted,
    AlpineFinalUncertain,
]
_MODELS = (
    AlpinePreview,
    AlpinePlanChanged,
    AlpineAlreadySatisfied,
    AlpinePreflightBlocked,
    AlpinePolicyStop,
    AlpineTargetStop,
    AlpineConsoleNotSent,
    AlpineUncertainCommand,
    AlpineBootReadbackUncertain,
    AlpineCompleted,
    AlpineFinalUncertain,
)
_MODEL_BY_SHAPE: dict[tuple[str, frozenset[str]], type[WorkflowOutputModel]] = {}
for _model in _MODELS:
    _statuses = getattr(_model.model_fields["status"].annotation, "__args__", ())
    for _status in _statuses:
        _MODEL_BY_SHAPE[(_status, frozenset(_model.model_fields))] = _model


def structure_alpine_output(
    value: object, workflow_id: str | None
) -> AlpineOutput | WorkflowOutputInvalidResponse | str:
    """Validate only known Alpine management IPv4 output field sets."""
    if workflow_id != ALPINE_MANAGEMENT_IPV4_WORKFLOW_ID or not isinstance(value, str):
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
        return cast(AlpineOutput, model.model_validate(payload, strict=True))
    except (TypeError, ValueError, ValidationError):
        return WorkflowOutputInvalidResponse(
            status="invalid_response",
            failure_category="workflow_output_invalid",
        )
