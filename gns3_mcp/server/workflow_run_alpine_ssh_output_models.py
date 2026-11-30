"""Strict bounded output models for the Alpine OpenSSH service workflow."""

from __future__ import annotations

import json
import re
from typing import Annotated, Literal, Union, cast

from pydantic import Field, StrictBool, StrictStr, ValidationError, field_validator, model_validator

from workflow_output_models import WorkflowOutputInvalidResponse, WorkflowOutputModel


ALPINE_SSH_SERVICE_WORKFLOW_ID = "gns3.guest.ssh_service.enable.linux_alpine_openrc"
_UUID = Annotated[
    StrictStr,
    Field(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"),
]
_FINGERPRINT = Annotated[StrictStr, Field(pattern=r"^[a-f0-9]{64}$")]
_REASON = Annotated[
    StrictStr,
    Field(min_length=1, max_length=64, pattern=r"^[a-z0-9_]+$"),
]
_VERSION = Annotated[StrictStr, Field(min_length=1, max_length=32)]
_STEP_ORDER = (
    "install_openssh_server",
    "start_sshd",
    "enable_sshd_at_boot",
)
_STEP_COMMANDS = {
    "install_openssh_server": (
        "install_ssh_server_package",
        "apk add openssh",
    ),
    "start_sshd": ("start_ssh_service", "rc-service sshd start"),
    "enable_sshd_at_boot": (
        "enable_ssh_service_at_boot",
        "rc-update add sshd default",
    ),
}
_STATE_EVIDENCE = (
    ("read_alpine_release", "observed_supported_exact_release"),
    ("verify_openssh_server_package", "openssh_server_package_installed"),
    ("verify_sshd_service", "sshd_service_active_and_configuration_valid"),
    ("verify_sshd_boot_membership", "sshd_enabled_in_default_runlevel"),
    ("verify_sshd_host_key", "regular_private_host_key_observed"),
)


class AlpineSSHOutputModel(WorkflowOutputModel):
    pass


def _validate_supported_release(value: str) -> str:
    if re.fullmatch(r"3\.(?:22|23|24)\.[0-9]{1,3}", value) is None:
        raise ValueError("Alpine SSH release is outside the supported range")
    return value


def _validate_step_order(step_ids: list[str], *, allow_empty: bool = False) -> None:
    if allow_empty and not step_ids:
        return
    if not step_ids:
        raise ValueError("Alpine SSH step sequence cannot be empty")
    positions = [_STEP_ORDER.index(step_id) if step_id in _STEP_ORDER else -1 for step_id in step_ids]
    if -1 in positions or positions != sorted(set(positions)):
        raise ValueError("Alpine SSH step order is invalid")


class AlpineSSHPlannedStep(WorkflowOutputModel):
    step_id: Literal["install_openssh_server", "start_sshd", "enable_sshd_at_boot"]
    operation_id: Literal[
        "install_ssh_server_package",
        "start_ssh_service",
        "enable_ssh_service_at_boot",
    ]
    command: Annotated[StrictStr, Field(min_length=1, max_length=128)]

    @model_validator(mode="after")
    def validate_step_mapping(self) -> "AlpineSSHPlannedStep":
        if _STEP_COMMANDS[self.step_id] != (self.operation_id, self.command):
            raise ValueError("Alpine SSH planned step does not match its server-owned command")
        return self


class AlpineSSHStepEvidence(WorkflowOutputModel):
    requirement_id: Literal["ssh_service_enabled"]
    workflow_id: Literal["gns3.guest.ssh_service.enable.linux_alpine_openrc"]
    workflow_version: _VERSION
    project_id: _UUID
    node_id: _UUID
    node_name: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    operation_id: Literal[
        "install_ssh_server_package",
        "start_ssh_service",
        "enable_ssh_service_at_boot",
    ]
    command_id: Literal["install_openssh_server", "start_sshd", "enable_sshd_at_boot"]
    status: Literal["completed", "already_satisfied", "uncertain"]
    condition: _REASON
    raw_output_included: Literal[False]
    command_fingerprint: _FINGERPRINT
    output_fingerprint: _FINGERPRINT | None

    @model_validator(mode="after")
    def validate_step_evidence(self) -> "AlpineSSHStepEvidence":
        operation_id, _ = _STEP_COMMANDS[self.command_id]
        if self.operation_id != operation_id:
            raise ValueError("Alpine SSH step evidence operation mismatch")
        if self.status == "completed" and self.condition != "zero_exit_and_root_prompt_observed":
            raise ValueError("Alpine SSH completed step condition mismatch")
        if self.status == "already_satisfied" and self.condition != "state_already_matches_requested_step":
            raise ValueError("Alpine SSH already-satisfied step condition mismatch")
        if self.status == "uncertain" and self.condition in {
            "zero_exit_and_root_prompt_observed",
            "state_already_matches_requested_step",
        }:
            raise ValueError("Alpine SSH uncertain step condition mismatch")
        return self


class AlpineSSHReadbackEvidence(WorkflowOutputModel):
    requirement_id: Literal["ssh_service_enabled"]
    workflow_id: Literal["gns3.guest.ssh_service.enable.linux_alpine_openrc"]
    workflow_version: _VERSION
    project_id: _UUID
    node_id: _UUID
    node_name: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    operation_id: Literal["verify_ssh_service"]
    command_id: Literal[
        "read_alpine_release",
        "verify_openssh_server_package",
        "verify_sshd_service",
        "verify_sshd_boot_membership",
        "verify_sshd_host_key",
        "verify_final_state",
    ]
    status: Literal["completed", "uncertain"]
    condition: Annotated[StrictStr, Field(min_length=1, max_length=64)]
    raw_output_included: Literal[False]
    output_fingerprint: _FINGERPRINT

    @model_validator(mode="after")
    def validate_readback(self) -> "AlpineSSHReadbackEvidence":
        if self.status == "completed":
            expected = dict(_STATE_EVIDENCE)
            if expected.get(self.command_id) != self.condition:
                raise ValueError("Alpine SSH read-back evidence mismatch")
        elif self.command_id != "verify_final_state" or re.fullmatch(
            r"[a-z0-9_]{1,64}", self.condition
        ) is None:
            raise ValueError("Alpine SSH uncertain read-back evidence mismatch")
        return self


class AlpineSSHPostDispatchState(WorkflowOutputModel):
    package_installed: StrictBool
    service_state: Literal["active", "inactive", "unknown", "unavailable"]
    boot_enabled: StrictBool
    host_key_present: StrictBool
    configuration_valid: StrictBool


class AlpineSSHPreviewFields(AlpineSSHOutputModel):
    workflow_id: Literal["gns3.guest.ssh_service.enable.linux_alpine_openrc"]
    workflow_version: _VERSION
    project_id: _UUID
    node_id: _UUID
    node_name: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    platform_variant: Literal["linux_alpine_openrc"]
    alpine_release: Annotated[
        StrictStr,
        Field(pattern=r"^3\.(?:22|23|24)\.[0-9]{1,3}$", max_length=16),
    ]
    package_repository_reachable_attested: Literal[True]
    ssh_account_provisioned_attested: Literal[True]
    server_package_installed: StrictBool
    service_state: Literal["active", "inactive", "unavailable"]
    boot_enabled: StrictBool
    host_key_present: StrictBool
    planned_steps: Annotated[list[AlpineSSHPlannedStep], Field(min_length=1, max_length=3)]
    plan_sha256: _FINGERPRINT
    remote_login_verified: Literal[False]
    network_reachability_verified: Literal[False]
    raw_console_output_included: Literal[False]
    message: StrictStr

    @field_validator("alpine_release")
    @classmethod
    def validate_release(cls, value: str) -> str:
        return _validate_supported_release(value)

    @model_validator(mode="after")
    def validate_plan(self) -> "AlpineSSHPreviewFields":
        expected = []
        if not self.server_package_installed:
            expected.append("install_openssh_server")
        if self.service_state != "active":
            expected.append("start_sshd")
        if not self.boot_enabled:
            expected.append("enable_sshd_at_boot")
        actual = [item.step_id for item in self.planned_steps]
        if actual != expected or not actual:
            raise ValueError("Alpine SSH preview steps do not match observed state")
        if not self.server_package_installed and self.service_state != "unavailable":
            raise ValueError("Alpine SSH absent package has an unexpected service state")
        if self.server_package_installed and self.service_state == "unavailable":
            raise ValueError("Alpine SSH installed package has no service status")
        if self.service_state == "active" and not self.host_key_present:
            raise ValueError("Active Alpine sshd preview has no host key")
        return self


class AlpineSSHPreview(AlpineSSHPreviewFields):
    status: Literal["preview"]
    message: Literal[
        "Review the Alpine OpenSSH package/service changes and confirm this exact preview. Accounts, "
        "authorized keys, firewall, and remote login are not changed or verified."
    ]


class AlpineSSHPlanChanged(AlpineSSHPreviewFields):
    status: Literal["plan_changed"]
    message: Literal[
        "The Alpine target or OpenSSH state changed; review this fresh preview before confirming again.",
        "The Alpine OpenSSH state changed during confirmation; review this fresh preview before confirming again.",
    ]


class AlpineSSHStateEvidence(WorkflowOutputModel):
    requirement_id: Literal["ssh_service_enabled"]
    workflow_id: Literal["gns3.guest.ssh_service.enable.linux_alpine_openrc"]
    workflow_version: _VERSION
    project_id: _UUID
    node_id: _UUID
    node_name: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    operation_id: Literal["verify_ssh_service"]
    command_id: Literal[
        "read_alpine_release",
        "verify_openssh_server_package",
        "verify_sshd_service",
        "verify_sshd_boot_membership",
        "verify_sshd_host_key",
    ]
    status: Literal["completed"]
    condition: Literal[
        "observed_supported_exact_release",
        "openssh_server_package_installed",
        "sshd_service_active_and_configuration_valid",
        "sshd_enabled_in_default_runlevel",
        "regular_private_host_key_observed",
    ]
    raw_output_included: Literal[False]
    output_fingerprint: _FINGERPRINT

    @model_validator(mode="after")
    def validate_state_evidence(self) -> "AlpineSSHStateEvidence":
        if dict(_STATE_EVIDENCE).get(self.command_id) != self.condition:
            raise ValueError("Alpine SSH state evidence mismatch")
        return self


def _validate_five_readbacks(evidence: list[AlpineSSHStateEvidence]) -> None:
    actual = [(item.command_id, item.condition) for item in evidence]
    if actual != list(_STATE_EVIDENCE):
        raise ValueError("Alpine SSH final read-back sequence is invalid")


class AlpineSSHAlreadySatisfied(AlpineSSHOutputModel):
    status: Literal["already_satisfied"]
    workflow_id: Literal["gns3.guest.ssh_service.enable.linux_alpine_openrc"]
    workflow_version: _VERSION
    project_id: _UUID
    node_id: _UUID
    node_name: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    requirement_id: Literal["ssh_service_enabled"]
    condition: Literal[
        "openssh_package_sshd_active_valid_config_host_key_and_default_runlevel_observed"
    ]
    alpine_release: Annotated[
        StrictStr,
        Field(pattern=r"^3\.(?:22|23|24)\.[0-9]{1,3}$", max_length=16),
    ]
    service: Literal["sshd"]
    boot_runlevel: Literal["default"]
    effective_remote_login_verified: Literal[False]
    network_reachability_verified: Literal[False]
    evidence: Annotated[list[AlpineSSHStateEvidence], Field(min_length=5, max_length=5)]
    raw_console_output_included: Literal[False]

    @field_validator("alpine_release")
    @classmethod
    def validate_release(cls, value: str) -> str:
        return _validate_supported_release(value)

    @model_validator(mode="after")
    def validate_evidence(self) -> "AlpineSSHAlreadySatisfied":
        _validate_five_readbacks(self.evidence)
        if any(
            item.project_id != self.project_id
            or item.node_id != self.node_id
            or item.node_name != self.node_name
            or item.workflow_version != self.workflow_version
            for item in self.evidence
        ):
            raise ValueError("Alpine SSH evidence target/version mismatch")
        return self


class AlpineSSHPreflightBlocked(AlpineSSHOutputModel):
    status: Literal["preflight_blocked"]
    reason: _REASON
    message: Literal[
        "The exact Alpine target, root prompt, release, package manager, or OpenRC service state could not "
        "be verified.",
        "The observed Alpine release does not exactly match the caller attestation.",
        "The Alpine OpenSSH package, service, configuration, host key, or OpenRC state is outside the "
        "supported mapping.",
        "The confirmed Alpine target could not be revalidated; no mutation was attempted.",
        "The observed Alpine release does not match the caller attestation; no mutation was attempted.",
        "The confirmed Alpine OpenSSH state is unsupported; no mutation was attempted.",
    ]


class AlpineSSHPartialStop(AlpineSSHOutputModel):
    status: Literal["partial", "blocked_by_policy", "policy_unavailable", "plan_changed"]
    completed_steps: Annotated[list[AlpineSSHStepEvidence], Field(max_length=3)]
    message: Literal[
        "Mutation policy blocked the next Alpine SSH command before dispatch.",
        "Mutation policy could not be verified before dispatch.",
        "The required Alpine SSH changes no longer match the confirmed plan; review a new preview.",
    ]

    @model_validator(mode="after")
    def validate_policy_stop(self) -> "AlpineSSHPartialStop":
        if self.status == "blocked_by_policy" and (
            self.completed_steps
            or self.message != "Mutation policy blocked the next Alpine SSH command before dispatch."
        ):
            raise ValueError("Alpine SSH policy stop mismatch")
        if self.status == "policy_unavailable" and (
            self.completed_steps
            or self.message != "Mutation policy could not be verified before dispatch."
        ):
            raise ValueError("Alpine SSH policy-unavailable stop mismatch")
        if self.status in {"partial", "plan_changed"} and (
            (self.status == "partial") != bool(self.completed_steps)
        ):
            raise ValueError("Alpine SSH partial output requires completed steps")
        if self.status == "plan_changed" and self.message != (
            "The required Alpine SSH changes no longer match the confirmed plan; review a new preview."
        ):
            raise ValueError("Alpine SSH plan-change message mismatch")
        if self.status == "partial" and not self.completed_steps:
            raise ValueError("Alpine SSH partial output requires completed steps")
        _validate_step_order(
            [item.command_id for item in self.completed_steps],
            allow_empty=self.status != "partial",
        )
        if any(item.status == "uncertain" for item in self.completed_steps):
            raise ValueError("Uncertain Alpine SSH step cannot be listed as completed")
        return self


class AlpineSSHPreDispatchStop(AlpineSSHOutputModel):
    status: Literal["partial", "preflight_blocked"]
    reason: _REASON
    completed_steps: Annotated[list[AlpineSSHStepEvidence], Field(max_length=3)]
    message: Literal[
        "The target or guest state could not be revalidated before the next step; no command was sent.",
        "The guest release changed or no longer matches its attestation.",
        "The guest state is outside the confirmed OpenSSH mapping.",
    ]

    @model_validator(mode="after")
    def validate_pre_dispatch_stop(self) -> "AlpineSSHPreDispatchStop":
        if (self.status == "partial") != bool(self.completed_steps):
            raise ValueError("Alpine SSH pre-dispatch status mismatch")
        _validate_step_order(
            [item.command_id for item in self.completed_steps],
            allow_empty=self.status == "preflight_blocked",
        )
        if any(item.status == "uncertain" for item in self.completed_steps):
            raise ValueError("Uncertain step cannot precede an Alpine SSH pre-dispatch stop")
        return self


class AlpineSSHCommandPolicyStop(AlpineSSHOutputModel):
    status: Literal["partial", "blocked_by_policy"]
    workflow_id: Literal["gns3.guest.ssh_service.enable.linux_alpine_openrc"]
    project_id: _UUID
    node_id: _UUID
    completed_steps: Annotated[list[AlpineSSHStepEvidence], Field(max_length=3)]
    not_attempted_step: Literal["install_openssh_server", "start_sshd", "enable_sshd_at_boot"]
    message: Literal[
        "Mutation policy blocked this guest command before dispatch; no command was sent for this step."
    ]

    @model_validator(mode="after")
    def validate_command_policy(self) -> "AlpineSSHCommandPolicyStop":
        completed = [item.command_id for item in self.completed_steps]
        _validate_step_order(completed, allow_empty=self.status == "blocked_by_policy")
        if (self.status == "partial") != bool(completed):
            raise ValueError("Alpine SSH command-policy status mismatch")
        if any(item.status == "uncertain" for item in self.completed_steps):
            raise ValueError("Uncertain step cannot precede an Alpine SSH policy stop")
        if completed and _STEP_ORDER.index(self.not_attempted_step) <= _STEP_ORDER.index(completed[-1]):
            raise ValueError("Alpine SSH policy stop step order mismatch")
        if any(
            item.project_id != self.project_id or item.node_id != self.node_id
            for item in self.completed_steps
        ):
            raise ValueError("Alpine SSH policy-stop evidence target mismatch")
        return self


class AlpineSSHPostDispatchReadbackEvidence(WorkflowOutputModel):
    status: Literal["observed", "unknown"]
    state: AlpineSSHPostDispatchState | None
    reason: _REASON | None

    @model_validator(mode="after")
    def validate_summary(self) -> "AlpineSSHPostDispatchReadbackEvidence":
        if self.status == "observed" and (self.state is None or self.reason is not None):
            raise ValueError("Alpine SSH post-dispatch summary mismatch")
        if self.status == "unknown" and self.state is not None:
            raise ValueError("Alpine SSH unknown post-dispatch summary has state")
        return self


class AlpineSSHCommandUncertain(AlpineSSHOutputModel):
    status: Literal["uncertain"]
    workflow_id: Literal["gns3.guest.ssh_service.enable.linux_alpine_openrc"]
    project_id: _UUID
    node_id: _UUID
    completed_steps: Annotated[list[AlpineSSHStepEvidence], Field(max_length=3)]
    uncertain_step: AlpineSSHStepEvidence
    post_dispatch_readback: AlpineSSHPostDispatchReadbackEvidence
    message: Literal[
        "The Alpine SSH command returned an error or its outcome is unknown. A bounded read-back was "
        "attempted, but the workflow stopped without sending later steps or retrying automatically."
    ]

    @model_validator(mode="after")
    def validate_uncertain_step(self) -> "AlpineSSHCommandUncertain":
        completed = [item.command_id for item in self.completed_steps]
        _validate_step_order(completed, allow_empty=True)
        if any(item.status == "uncertain" for item in self.completed_steps):
            raise ValueError("Alpine SSH completed prefix contains uncertain evidence")
        if self.uncertain_step.status != "uncertain":
            raise ValueError("Alpine SSH uncertain step is not marked uncertain")
        sequence = completed + [self.uncertain_step.command_id]
        _validate_step_order(sequence)
        if (
            self.uncertain_step.project_id != self.project_id
            or self.uncertain_step.node_id != self.node_id
        ):
            raise ValueError("Alpine SSH uncertain step target mismatch")
        if any(
            item.project_id != self.project_id or item.node_id != self.node_id
            for item in self.completed_steps
        ):
            raise ValueError("Alpine SSH completed prefix target mismatch")
        return self


class AlpineSSHDispatchUncertain(AlpineSSHOutputModel):
    status: Literal["uncertain"]
    workflow_id: Literal["gns3.guest.ssh_service.enable.linux_alpine_openrc"]
    project_id: _UUID
    node_id: _UUID
    completed_steps: Annotated[list[AlpineSSHStepEvidence], Field(max_length=3)]
    stop_reason: _REASON
    message: Literal[
        "The command returned, but its state could not be read back. No automatic retry was attempted."
    ]


class AlpineSSHStateUncertain(AlpineSSHOutputModel):
    status: Literal["uncertain"]
    completed_steps: Annotated[list[AlpineSSHStepEvidence], Field(max_length=3)]
    stop_reason: _REASON
    message: Literal[
        "The guest release no longer matches its attestation after a command.",
        "The guest state after a command is outside the supported mapping; inspect before continuing.",
        "The command completed but the remaining required changes differ from the confirmed plan. "
        "Review a fresh preview before continuing.",
    ]


class AlpineSSHFinalResultFields(AlpineSSHOutputModel):
    workflow_id: Literal["gns3.guest.ssh_service.enable.linux_alpine_openrc"]
    workflow_version: _VERSION
    project_id: _UUID
    node_id: _UUID
    node_name: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    requirement_id: Literal["ssh_service_enabled"]
    condition: StrictStr
    alpine_release: Annotated[
        StrictStr,
        Field(pattern=r"^3\.(?:22|23|24)\.[0-9]{1,3}$", max_length=16),
    ] | None
    service: Literal["sshd"]
    boot_runlevel: Literal["default"]
    remote_login_verified: Literal[False]
    network_reachability_verified: Literal[False]
    evidence: Annotated[
        list[AlpineSSHStepEvidence | AlpineSSHStateEvidence | AlpineSSHReadbackEvidence],
        Field(min_length=1, max_length=8),
    ]
    raw_console_output_included: Literal[False]
    message: StrictStr

    @field_validator("alpine_release")
    @classmethod
    def validate_release(cls, value: str | None) -> str | None:
        return _validate_supported_release(value) if value is not None else None

    @model_validator(mode="after")
    def validate_final_evidence(self) -> "AlpineSSHFinalResultFields":
        step_items = [item for item in self.evidence if isinstance(item, AlpineSSHStepEvidence)]
        step_ids = [item.command_id for item in step_items]
        _validate_step_order(step_ids)
        if any(item.status == "uncertain" for item in step_items):
            raise ValueError("Alpine SSH final evidence contains an uncertain command step")
        readbacks = [item for item in self.evidence if not isinstance(item, AlpineSSHStepEvidence)]
        if readbacks and self.evidence[-len(readbacks) :] != readbacks:
            raise ValueError("Alpine SSH read-back evidence must follow mutation steps")
        complete_reads = [item for item in readbacks if isinstance(item, AlpineSSHStateEvidence)]
        if complete_reads:
            if len(complete_reads) != 5 or len(readbacks) != 5:
                raise ValueError("Alpine SSH final state evidence count mismatch")
            _validate_five_readbacks(complete_reads)
        if readbacks and any(
            item.project_id != self.project_id
            or item.node_id != self.node_id
            or item.node_name != self.node_name
            or item.workflow_version != self.workflow_version
            for item in readbacks
        ):
            raise ValueError("Alpine SSH final read-back target/version mismatch")
        if any(
            item.project_id != self.project_id
            or item.node_id != self.node_id
            or item.node_name != self.node_name
            or item.workflow_version != self.workflow_version
            for item in step_items
        ):
            raise ValueError("Alpine SSH final step target/version mismatch")
        return self


class AlpineSSHCompleted(AlpineSSHFinalResultFields):
    status: Literal["completed"]
    condition: Literal[
        "openssh_server_installed_sshd_active_valid_config_host_key_and_default_runlevel"
    ]
    message: Literal[
        "OpenSSH package, active sshd service, valid configuration, host key presence, and "
        "default-runlevel membership were read back."
    ]
    evidence: Annotated[
        list[AlpineSSHStepEvidence | AlpineSSHStateEvidence],
        Field(min_length=6, max_length=8),
    ]

    @model_validator(mode="after")
    def validate_completed(self) -> "AlpineSSHCompleted":
        if self.alpine_release is None or len(self.evidence) < 6:
            raise ValueError("Alpine SSH completed result requires release and full read-back")
        _validate_five_readbacks(self.evidence[-5:])
        return self


class AlpineSSHFinalUncertain(AlpineSSHFinalResultFields):
    status: Literal["uncertain"]
    condition: Literal["requested_ssh_state_not_verified"]
    message: Literal[
        "The guest command completed or may have changed state, but the complete requested SSH service "
        "state was not verified. Inspect the guest before retrying."
    ]
    evidence: Annotated[
        list[AlpineSSHStepEvidence | AlpineSSHReadbackEvidence],
        Field(min_length=1, max_length=4),
    ]

    @model_validator(mode="after")
    def validate_uncertain(self) -> "AlpineSSHFinalUncertain":
        if self.evidence and isinstance(self.evidence[-1], AlpineSSHReadbackEvidence):
            if self.evidence[-1].status != "uncertain":
                raise ValueError("Alpine SSH uncertain final read-back is marked completed")
        return self


AlpineSSHOutput = Union[
    AlpineSSHPreview,
    AlpineSSHPlanChanged,
    AlpineSSHAlreadySatisfied,
    AlpineSSHPreflightBlocked,
    AlpineSSHPartialStop,
    AlpineSSHPreDispatchStop,
    AlpineSSHCommandPolicyStop,
    AlpineSSHCommandUncertain,
    AlpineSSHDispatchUncertain,
    AlpineSSHStateUncertain,
    AlpineSSHAlreadySatisfied,
    AlpineSSHCompleted,
    AlpineSSHFinalUncertain,
]
_MODELS = (
    AlpineSSHPreview,
    AlpineSSHPlanChanged,
    AlpineSSHAlreadySatisfied,
    AlpineSSHPreflightBlocked,
    AlpineSSHPartialStop,
    AlpineSSHPreDispatchStop,
    AlpineSSHCommandPolicyStop,
    AlpineSSHCommandUncertain,
    AlpineSSHDispatchUncertain,
    AlpineSSHStateUncertain,
    AlpineSSHAlreadySatisfied,
    AlpineSSHCompleted,
    AlpineSSHFinalUncertain,
)
_MODEL_BY_SHAPE: dict[tuple[str, frozenset[str]], type[WorkflowOutputModel]] = {}
for _model in _MODELS:
    _statuses = getattr(_model.model_fields["status"].annotation, "__args__", ())
    for _status in _statuses:
        _MODEL_BY_SHAPE[(_status, frozenset(_model.model_fields))] = _model


def structure_alpine_ssh_output(
    value: object, workflow_id: str | None
) -> AlpineSSHOutput | WorkflowOutputInvalidResponse | str:
    """Validate only known Alpine OpenSSH output field sets."""
    if workflow_id != ALPINE_SSH_SERVICE_WORKFLOW_ID or not isinstance(value, str):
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
        return cast(AlpineSSHOutput, model.model_validate(payload, strict=True))
    except (TypeError, ValueError, ValidationError):
        return WorkflowOutputInvalidResponse(
            status="invalid_response",
            failure_category="workflow_output_invalid",
        )
