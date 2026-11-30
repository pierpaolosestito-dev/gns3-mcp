"""Fail-closed Alpine/OpenRC OpenSSH service workflow runner."""

from __future__ import annotations

import asyncio
import hmac
import re
from typing import Any

from mutation_policy import MutationPolicyError, ensure_mutations_allowed
from tools.console_tools import read_console_impl
from tools.workflow_runner_alpine import (
    _parse_os_release,
    _parse_release,
    _read_prompt,
    _run_command,
)
from workflow_catalog import ALPINE_SSH_SERVICE_WORKFLOW_ID

from tools.workflow_runner_tools import (
    _COMMAND_TIMEOUT_SECONDS,
    _MAX_CONSOLE_OUTPUT_BYTES,
    _bounded,
    _fingerprint,
    _json,
    _target_snapshot,
)


_WORKFLOW_ID = ALPINE_SSH_SERVICE_WORKFLOW_ID
_SUPPORTED_RELEASE_RE = re.compile(r"^3\.(?:22|23|24)\.\d{1,3}$")
_PACKAGE_INSTALL_TIMEOUT_SECONDS = 120
_SERVICE_START_TIMEOUT_SECONDS = 60
_STATE_READ_TIMEOUT_SECONDS = 12
_STATE_COMMAND = (
    "printf '%s\\n' 'OS_RELEASE_BEGIN'; cat /etc/os-release 2>/dev/null; "
    "printf '%s\\n' 'OS_RELEASE_END'; "
    "printf 'ALPINE_RELEASE='; cat /etc/alpine-release 2>/dev/null; printf '\\n'; "
    "printf 'UID='; id -u 2>/dev/null || printf unknown; printf '\\n'; "
    "if command -v apk >/dev/null 2>&1; then "
    "if apk info -e openssh-server >/dev/null 2>&1; then printf 'SERVER_PACKAGE=present\\n'; "
    "else printf 'SERVER_PACKAGE=absent\\n'; fi; "
    "else printf 'SERVER_PACKAGE=unknown\\n'; fi; "
    "if command -v sshd >/dev/null 2>&1; then printf 'SSHD=present\\n'; "
    "else printf 'SSHD=absent\\n'; fi; "
    "if [ -f /etc/init.d/sshd ] && [ ! -L /etc/init.d/sshd ] && "
    "[ -x /etc/init.d/sshd ]; then printf 'INIT=present\\n'; "
    "elif [ -e /etc/init.d/sshd ] || [ -L /etc/init.d/sshd ]; then printf 'INIT=invalid\\n'; "
    "else printf 'INIT=absent\\n'; fi; "
    "if command -v rc-service >/dev/null 2>&1 && command -v rc-update >/dev/null 2>&1; "
    "then printf 'OPENRC=present\\n'; else printf 'OPENRC=absent\\n'; fi; "
    "if [ -x /etc/init.d/sshd ] && command -v rc-service >/dev/null 2>&1; then "
    "rc-service sshd status >/dev/null 2>&1; service_status=$?; "
    "case \"$service_status\" in "
    "0) printf 'SERVICE=active\\n' ;; "
    "3|16) printf 'SERVICE=inactive\\n' ;; "
    "*) printf 'SERVICE=unknown\\n' ;; esac; "
    "else printf 'SERVICE=unavailable\\n'; fi; "
    "if [ -L /etc/runlevels/default/sshd ]; then "
    "if [ \"$(readlink -f /etc/runlevels/default/sshd 2>/dev/null)\" = '/etc/init.d/sshd' ]; "
    "then printf 'BOOT=enabled\\n'; else printf 'BOOT=conflict\\n'; fi; "
    "elif [ -e /etc/runlevels/default/sshd ]; then printf 'BOOT=conflict\\n'; "
    "else printf 'BOOT=disabled\\n'; fi; "
    "host_key_state=absent; "
    "for host_key in /etc/ssh/ssh_host_*_key; do "
    "if [ -f \"$host_key\" ] && [ ! -L \"$host_key\" ]; "
    "then host_key_state=present; break; fi; done; "
    "printf 'HOST_KEYS=%s\\n' \"$host_key_state\"; "
    "if command -v sshd >/dev/null 2>&1; then "
    "if sshd -T >/dev/null 2>&1; then printf 'CONFIG_SYNTAX=valid\\n'; "
    "else printf 'CONFIG_SYNTAX=invalid\\n'; fi; "
    "if sshd -t >/dev/null 2>&1; then printf 'CONFIG_TEST=valid\\n'; "
    "else printf 'CONFIG_TEST=invalid\\n'; fi; "
    "else printf 'CONFIG_SYNTAX=unavailable\\n'; printf 'CONFIG_TEST=unavailable\\n'; fi"
)
_FIELD_NAMES = (
    "ALPINE_RELEASE",
    "UID",
    "SERVER_PACKAGE",
    "SSHD",
    "INIT",
    "OPENRC",
    "SERVICE",
    "BOOT",
    "HOST_KEYS",
    "CONFIG_SYNTAX",
    "CONFIG_TEST",
)
_MUTATIONS = {
    "install_openssh_server": (
        "install_ssh_server_package",
        "apk add openssh",
    ),
    "start_sshd": (
        "start_ssh_service",
        "rc-service sshd start",
    ),
    "enable_sshd_at_boot": (
        "enable_ssh_service_at_boot",
        "rc-update add sshd default",
    ),
}


def _parse_state_output(output: str) -> dict[str, str] | None:
    lines = [line.rstrip("\r") for line in output.replace("\r\n", "\n").split("\n")]
    begin_indexes = [i for i, line in enumerate(lines) if line == "OS_RELEASE_BEGIN"]
    end_indexes = [i for i, line in enumerate(lines) if line == "OS_RELEASE_END"]
    if len(begin_indexes) != 1 or len(end_indexes) != 1:
        return None
    begin, end = begin_indexes[0], end_indexes[0]
    if end <= begin or any(line for line in lines[:begin]):
        return None
    release_text = "\n".join(lines[begin + 1 : end])
    if not _parse_os_release(release_text):
        return None

    fields: dict[str, str] = {}
    for line in lines[end + 1 :]:
        if not line:
            continue
        match = re.fullmatch(r"([A-Z_]+)=([A-Za-z0-9._-]{1,80})", line)
        if match is None or match.group(1) not in _FIELD_NAMES or match.group(1) in fields:
            return None
        fields[match.group(1)] = match.group(2)
    if set(fields) != set(_FIELD_NAMES):
        return None
    release = _parse_release(fields["ALPINE_RELEASE"])
    if release is None:
        return None
    accepted = {
        "SERVER_PACKAGE": {"present", "absent", "unknown"},
        "SSHD": {"present", "absent"},
        "INIT": {"present", "absent", "invalid"},
        "OPENRC": {"present", "absent"},
        "SERVICE": {"active", "inactive", "unknown", "unavailable"},
        "BOOT": {"enabled", "disabled", "conflict"},
        "HOST_KEYS": {"present", "absent"},
        "CONFIG_SYNTAX": {"valid", "invalid", "unavailable"},
        "CONFIG_TEST": {"valid", "invalid", "unavailable"},
    }
    for field, values in accepted.items():
        if fields[field] not in values:
            return None
    if fields["UID"] != "0":
        return None
    return {
        "alpine_release": release,
        "server_package": fields["SERVER_PACKAGE"],
        "sshd_binary": fields["SSHD"],
        "init_script": fields["INIT"],
        "openrc_tools": fields["OPENRC"],
        "service_state": fields["SERVICE"],
        "boot_enabled": "true" if fields["BOOT"] == "enabled" else "false",
        "boot_state": fields["BOOT"],
        "host_keys": fields["HOST_KEYS"],
        "config_syntax": fields["CONFIG_SYNTAX"],
        "config_test": fields["CONFIG_TEST"],
    }


async def _observe_state(
    app: Any,
    project_id: str,
    node_id: str,
    deadline: float,
    operation_token: object,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, str | None]:
    target, target_error = await _target_snapshot(app, project_id, node_id, deadline)
    if target_error or target is None:
        return None, None, target_error or "target_unknown"
    prompt, prompt_error = await _read_prompt(app, target, deadline, operation_token)
    if prompt_error or not prompt:
        return None, None, prompt_error or "root_prompt_not_observed"
    try:
        drained = await _bounded(
            read_console_impl(
                app,
                target["node_name"],
                mode="diff",
                _console_operation_token=operation_token,
            ),
            deadline,
        )
    except asyncio.TimeoutError:
        return None, None, "console_read_timeout"
    except Exception:
        return None, None, "console_read_error"
    if not isinstance(drained, str):
        return None, None, "console_read_error"
    try:
        if len(drained.encode("utf-8")) > _MAX_CONSOLE_OUTPUT_BYTES:
            return None, None, "console_output_too_large"
    except UnicodeEncodeError:
        return None, None, "console_output_invalid_encoding"

    result, command_error = await _run_command(
        app,
        target,
        prompt,
        _STATE_COMMAND,
        deadline,
        operation_token,
        timeout_seconds=_STATE_READ_TIMEOUT_SECONDS,
    )
    if command_error or result is None:
        return None, None, command_error or "guest_state_unknown"
    if result["exit_code"] != 0:
        return None, None, "guest_state_command_failed"
    state = _parse_state_output(result["output"])
    if state is None:
        return None, None, "guest_state_output_unrecognized"
    state["state_output_fingerprint"] = result["output_fingerprint"]
    state["prompt"] = prompt
    return target, state, None


def _state_error(state: dict[str, Any]) -> str | None:
    release = state["alpine_release"]
    if _SUPPORTED_RELEASE_RE.fullmatch(release) is None:
        return "unsupported_alpine_release"
    if state["openrc_tools"] != "present":
        return "openrc_tools_unavailable"
    if state["server_package"] == "unknown":
        return "apk_unavailable"
    if state["server_package"] == "absent":
        if (
            state["sshd_binary"] != "absent"
            or state["init_script"] != "absent"
            or state["service_state"] != "unavailable"
            or state["boot_state"] != "disabled"
        ):
            return "openssh_package_state_conflict"
        return None
    if (
        state["sshd_binary"] != "present"
        or state["init_script"] != "present"
        or state["service_state"] not in {"active", "inactive"}
        or state["boot_state"] == "conflict"
        or state["config_syntax"] != "valid"
    ):
        return "openssh_service_state_unknown_or_conflicting"
    if state["service_state"] == "active":
        if state["host_keys"] != "present" or state["config_test"] != "valid":
            return "active_sshd_postcondition_invalid"
    elif state["host_keys"] == "present" and state["config_test"] != "valid":
        return "sshd_host_key_or_config_invalid"
    return None


def _required_steps(state: dict[str, Any]) -> list[str]:
    steps: list[str] = []
    if state["server_package"] == "absent":
        steps.append("install_openssh_server")
    if state["service_state"] != "active":
        steps.append("start_sshd")
    if state["boot_state"] != "enabled":
        steps.append("enable_sshd_at_boot")
    return steps


def _evidence(
    target: dict[str, Any],
    state: dict[str, Any],
    definition_version: str,
    operation_id: str,
    command_id: str,
    command: str | None,
    status: str,
    condition: str,
    output_fingerprint: str | None = None,
) -> dict[str, Any]:
    item: dict[str, Any] = {
        "requirement_id": "ssh_service_enabled",
        "workflow_id": _WORKFLOW_ID,
        "workflow_version": definition_version,
        "project_id": target["project_id"],
        "node_id": target["node_id"],
        "node_name": target["node_name"],
        "operation_id": operation_id,
        "command_id": command_id,
        "status": status,
        "condition": condition,
        "raw_output_included": False,
    }
    if command is not None:
        item["command_fingerprint"] = _fingerprint(command, "console-command")
    item["output_fingerprint"] = (
        output_fingerprint or state.get("state_output_fingerprint")
    )
    return item


def _state_evidence(
    target: dict[str, Any], state: dict[str, Any], definition_version: str
) -> list[dict[str, Any]]:
    checks = (
        ("read_alpine_release", "observed_supported_exact_release"),
        ("verify_openssh_server_package", "openssh_server_package_installed"),
        ("verify_sshd_service", "sshd_service_active_and_configuration_valid"),
        ("verify_sshd_boot_membership", "sshd_enabled_in_default_runlevel"),
        ("verify_sshd_host_key", "regular_private_host_key_observed"),
    )
    return [
        _evidence(
            target,
            state,
            definition_version,
            "verify_ssh_service",
            command_id,
            None,
            "completed",
            condition,
        )
        for command_id, condition in checks
    ]


def _plan(
    target: dict[str, Any],
    state: dict[str, Any],
    attestations: dict[str, Any],
    version: str,
) -> dict[str, Any]:
    steps = _required_steps(state)
    return {
        "workflow_id": _WORKFLOW_ID,
        "workflow_version": version,
        "target": target,
        "platform_variant": attestations["platform_variant"],
        "guest_release_attestation": attestations["guest_release"],
        "package_repository_reachable_attested": attestations[
            "package_repository_reachable"
        ],
        "ssh_account_provisioned_attested": attestations[
            "ssh_account_provisioned"
        ],
        "observed_state": {
            key: value
            for key, value in state.items()
            if key not in {"prompt", "state_output_fingerprint"}
        },
        "planned_steps": [
            {
                "step_id": step_id,
                "operation_id": _MUTATIONS[step_id][0],
                "command": _MUTATIONS[step_id][1],
            }
            for step_id in steps
        ],
    }


def _preview(plan: dict[str, Any]) -> dict[str, Any]:
    observed = plan["observed_state"]
    return {
        "status": "preview",
        "workflow_id": _WORKFLOW_ID,
        "workflow_version": plan["workflow_version"],
        "project_id": plan["target"]["project_id"],
        "node_id": plan["target"]["node_id"],
        "node_name": plan["target"]["node_name"],
        "platform_variant": plan["platform_variant"],
        "alpine_release": observed["alpine_release"],
        "package_repository_reachable_attested": plan[
            "package_repository_reachable_attested"
        ],
        "ssh_account_provisioned_attested": plan[
            "ssh_account_provisioned_attested"
        ],
        "server_package_installed": observed["server_package"] == "present",
        "service_state": observed["service_state"],
        "boot_enabled": observed["boot_enabled"] == "true",
        "host_key_present": observed["host_keys"] == "present",
        "planned_steps": [
            {
                "step_id": item["step_id"],
                "operation_id": item["operation_id"],
                "command": item["command"],
            }
            for item in plan["planned_steps"]
        ],
        "plan_sha256": _fingerprint(plan, "workflow-plan"),
        "remote_login_verified": False,
        "network_reachability_verified": False,
        "raw_console_output_included": False,
        "message": "Review the Alpine OpenSSH package/service changes and confirm this exact preview. Accounts, authorized keys, firewall, and remote login are not changed or verified.",
    }


def _done(
    target: dict[str, Any], state: dict[str, Any], version: str, evidence: list[dict[str, Any]]
) -> dict[str, Any]:
    return {
        "status": "already_satisfied",
        "workflow_id": _WORKFLOW_ID,
        "workflow_version": version,
        "project_id": target["project_id"],
        "node_id": target["node_id"],
        "node_name": target["node_name"],
        "requirement_id": "ssh_service_enabled",
        "condition": "openssh_package_sshd_active_valid_config_host_key_and_default_runlevel_observed",
        "alpine_release": state["alpine_release"],
        "service": "sshd",
        "boot_runlevel": "default",
        "effective_remote_login_verified": False,
        "network_reachability_verified": False,
        "evidence": evidence,
        "raw_console_output_included": False,
    }


async def workflow_run_alpine_ssh_locked_impl(
    *,
    app: Any,
    workflow_id: str,
    project_id: str,
    node_id: str,
    attestations: dict[str, Any],
    definition: Any,
    confirm: bool,
    expected_plan_sha256: str | None,
    operation_token: object,
    deadline: float,
) -> str:
    """Preview or execute the confirmed Alpine/OpenRC OpenSSH service mapping."""
    if workflow_id != _WORKFLOW_ID:
        return _json({"status": "unknown_workflow", "message": "The Alpine SSH workflow ID is not supported by this runner."})
    if attestations.get("platform_variant") != "linux_alpine_openrc":
        return _json({"status": "invalid_attestations", "message": "Confirm the exact Alpine/OpenRC platform variant."})

    try:
        target, observed, error = await _observe_state(
            app, project_id, node_id, deadline, operation_token
        )
    except asyncio.TimeoutError:
        target, observed, error = None, None, "preflight_timeout"
    except Exception:
        target, observed, error = None, None, "preflight_read_error"
    if error or target is None or observed is None:
        return _json({"status": "preflight_blocked", "reason": error or "guest_state_unknown", "message": "The exact Alpine target, root prompt, release, package manager, or OpenRC service state could not be verified."})
    if observed["alpine_release"] != attestations["guest_release"]:
        return _json({"status": "preflight_blocked", "reason": "release_attestation_mismatch", "message": "The observed Alpine release does not exactly match the caller attestation."})
    state_error = _state_error(observed)
    if state_error:
        return _json({"status": "preflight_blocked", "reason": state_error, "message": "The Alpine OpenSSH package, service, configuration, host key, or OpenRC state is outside the supported mapping."})

    if not _required_steps(observed):
        return _json(_done(target, observed, definition.version, _state_evidence(target, observed, definition.version)))

    plan = _plan(target, observed, attestations, definition.version)
    plan_hash = _fingerprint(plan, "workflow-plan")
    if not confirm:
        preview = _preview(plan)
        preview["plan_sha256"] = plan_hash
        return _json(preview)
    if not isinstance(expected_plan_sha256, str) or not hmac.compare_digest(
        expected_plan_sha256.casefold(), plan_hash
    ):
        preview = _preview(plan)
        preview["status"] = "plan_changed"
        preview["message"] = "The Alpine target or OpenSSH state changed; review this fresh preview before confirming again."
        return _json(preview)

    try:
        confirmed_target, confirmed_state, error = await _observe_state(
            app, project_id, node_id, deadline, operation_token
        )
    except asyncio.TimeoutError:
        confirmed_target, confirmed_state, error = None, None, "confirmation_preflight_timeout"
    except Exception:
        confirmed_target, confirmed_state, error = None, None, "confirmation_preflight_read_error"
    if error or confirmed_target != target or confirmed_state is None:
        return _json({"status": "preflight_blocked", "reason": error or "target_changed_after_preview", "message": "The confirmed Alpine target could not be revalidated; no mutation was attempted."})
    if confirmed_state["alpine_release"] != attestations["guest_release"]:
        return _json({"status": "preflight_blocked", "reason": "release_attestation_mismatch", "message": "The observed Alpine release does not match the caller attestation; no mutation was attempted."})
    state_error = _state_error(confirmed_state)
    if state_error:
        return _json({"status": "preflight_blocked", "reason": state_error, "message": "The confirmed Alpine OpenSSH state is unsupported; no mutation was attempted."})
    confirmed_plan = _plan(target, confirmed_state, attestations, definition.version)
    if not hmac.compare_digest(plan_hash, _fingerprint(confirmed_plan, "workflow-plan")):
        changed = _preview(confirmed_plan)
        changed["status"] = "plan_changed"
        changed["message"] = "The Alpine OpenSSH state changed during confirmation; review this fresh preview before confirming again."
        return _json(changed)

    evidence: list[dict[str, Any]] = []
    planned_ids = [item["step_id"] for item in confirmed_plan["planned_steps"]]
    for index, step_id in enumerate(planned_ids):
        operation_id, command = _MUTATIONS[step_id]
        try:
            ensure_mutations_allowed("Alpine OpenSSH service workflow")
        except MutationPolicyError:
            return _json({"status": "partial" if evidence else "blocked_by_policy", "completed_steps": evidence, "message": "Mutation policy blocked the next Alpine SSH command before dispatch."})
        except Exception:
            return _json({"status": "partial" if evidence else "policy_unavailable", "completed_steps": evidence, "message": "Mutation policy could not be verified before dispatch."})

        try:
            current_target, current_state, state_error = await _observe_state(
                app, project_id, node_id, deadline, operation_token
            )
        except asyncio.TimeoutError:
            current_target, current_state, state_error = None, None, "pre_dispatch_read_timeout"
        except Exception:
            current_target, current_state, state_error = None, None, "pre_dispatch_read_error"
        if state_error or current_target != target or current_state is None:
            return _json({"status": "partial" if evidence else "preflight_blocked", "reason": state_error or "target_changed_before_dispatch", "completed_steps": evidence, "message": "The target or guest state could not be revalidated before the next step; no command was sent."})
        if current_state["alpine_release"] != attestations["guest_release"]:
            return _json({"status": "partial" if evidence else "preflight_blocked", "reason": "release_attestation_mismatch", "completed_steps": evidence, "message": "The guest release changed or no longer matches its attestation."})
        state_error = _state_error(current_state)
        if state_error:
            return _json({"status": "partial" if evidence else "preflight_blocked", "reason": state_error, "completed_steps": evidence, "message": "The guest state is outside the confirmed OpenSSH mapping."})

        required = _required_steps(current_state)
        remaining_planned = set(planned_ids[index:])
        if any(required_step not in remaining_planned for required_step in required):
            return _json({"status": "partial" if evidence else "plan_changed", "completed_steps": evidence, "message": "The required Alpine SSH changes no longer match the confirmed plan; review a new preview."})
        if step_id not in required:
            evidence.extend(
                [
                    _evidence(
                        target,
                        current_state,
                        definition.version,
                        operation_id,
                        step_id,
                        command,
                        "already_satisfied",
                        "state_already_matches_requested_step",
                    )
                ]
            )
            continue

        timeout_seconds = (
            _PACKAGE_INSTALL_TIMEOUT_SECONDS
            if step_id == "install_openssh_server"
            else _SERVICE_START_TIMEOUT_SECONDS
            if step_id == "start_sshd"
            else _COMMAND_TIMEOUT_SECONDS
        )
        result, command_error = await _run_command(
            app,
            target,
            current_state["prompt"],
            command,
            deadline,
            operation_token,
            timeout_seconds=timeout_seconds,
            mutation=True,
        )
        if command_error == "blocked_by_policy":
            return _json(
                {
                    "status": "partial" if evidence else "blocked_by_policy",
                    "workflow_id": _WORKFLOW_ID,
                    "project_id": project_id,
                    "node_id": node_id,
                    "completed_steps": evidence,
                    "not_attempted_step": step_id,
                    "message": "Mutation policy blocked this guest command before dispatch; no command was sent for this step.",
                }
            )
        if command_error or result is None or result.get("exit_code") != 0:
            try:
                observed_target, observed_after, readback_error = await _observe_state(
                    app, project_id, node_id, deadline, operation_token
                )
            except asyncio.TimeoutError:
                observed_target, observed_after, readback_error = None, None, "post_dispatch_read_timeout"
            except Exception:
                observed_target, observed_after, readback_error = None, None, "post_dispatch_read_error"
            observed_after_summary = None
            if observed_target == target and observed_after is not None:
                observed_after_summary = {
                    "package_installed": observed_after["server_package"] == "present",
                    "service_state": observed_after["service_state"],
                    "boot_enabled": observed_after["boot_enabled"] == "true",
                    "host_key_present": observed_after["host_keys"] == "present",
                    "configuration_valid": (
                        observed_after["config_syntax"] == "valid"
                        and observed_after["config_test"] == "valid"
                    ),
                }
            uncertain = _evidence(
                target,
                current_state,
                definition.version,
                operation_id,
                step_id,
                command,
                "uncertain",
                command_error or "guest_command_nonzero_exit_or_outcome_unknown",
                result.get("output_fingerprint") if result else None,
            )
            return _json({"status": "uncertain", "workflow_id": _WORKFLOW_ID, "project_id": project_id, "node_id": node_id, "completed_steps": evidence, "uncertain_step": uncertain, "post_dispatch_readback": {"status": "observed" if observed_after_summary is not None else "unknown", "state": observed_after_summary, "reason": readback_error if observed_after_summary is None else None}, "message": "The Alpine SSH command returned an error or its outcome is unknown. A bounded read-back was attempted, but the workflow stopped without sending later steps or retrying automatically."})

        evidence.append(
            _evidence(
                target,
                current_state,
                definition.version,
                operation_id,
                step_id,
                command,
                "completed",
                "zero_exit_and_root_prompt_observed",
                result["output_fingerprint"],
            )
        )
        try:
            verified_target, verified_state, verify_error = await _observe_state(
                app, project_id, node_id, deadline, operation_token
            )
        except asyncio.TimeoutError:
            verified_target, verified_state, verify_error = None, None, "post_dispatch_read_timeout"
        except Exception:
            verified_target, verified_state, verify_error = None, None, "post_dispatch_read_error"
        if verify_error or verified_target != target or verified_state is None:
            return _json({"status": "uncertain", "workflow_id": _WORKFLOW_ID, "project_id": project_id, "node_id": node_id, "completed_steps": evidence, "stop_reason": verify_error or "target_changed_after_dispatch", "message": "The command returned, but its state could not be read back. No automatic retry was attempted."})
        if verified_state["alpine_release"] != attestations["guest_release"]:
            return _json({"status": "uncertain", "completed_steps": evidence, "stop_reason": "release_attestation_mismatch_after_dispatch", "message": "The guest release no longer matches its attestation after a command."})
        state_error = _state_error(verified_state)
        if state_error:
            return _json({"status": "uncertain", "completed_steps": evidence, "stop_reason": state_error, "message": "The guest state after a command is outside the supported mapping; inspect before continuing."})
        still_required = _required_steps(verified_state)
        remaining = set(planned_ids[index + 1 :])
        if any(required_step not in remaining for required_step in still_required):
            return _json({"status": "uncertain", "completed_steps": evidence, "stop_reason": "postcondition_does_not_match_confirmed_plan", "message": "The command completed but the remaining required changes differ from the confirmed plan. Review a fresh preview before continuing."})
        current_state = verified_state

    try:
        final_target, final_state, final_error = await _observe_state(
            app, project_id, node_id, deadline, operation_token
        )
    except asyncio.TimeoutError:
        final_target, final_state, final_error = None, None, "final_readback_timeout"
    except Exception:
        final_target, final_state, final_error = None, None, "final_readback_error"
    verified = (
        not final_error
        and final_target == target
        and final_state is not None
        and final_state["alpine_release"] == attestations["guest_release"]
        and _state_error(final_state) is None
        and not _required_steps(final_state)
    )
    if final_state is not None and final_target == target:
        if verified:
            evidence.extend(_state_evidence(target, final_state, definition.version))
        else:
            evidence.append(
                _evidence(
                    target,
                    final_state,
                    definition.version,
                    "verify_ssh_service",
                    "verify_final_state",
                    None,
                    "uncertain",
                    final_error or _state_error(final_state) or "requested_ssh_state_not_observed",
                )
            )
    return _json(
        {
            "status": "completed" if verified else "uncertain",
            "workflow_id": _WORKFLOW_ID,
            "workflow_version": definition.version,
            "project_id": project_id,
            "node_id": node_id,
            "node_name": target["node_name"],
            "requirement_id": "ssh_service_enabled",
            "condition": "openssh_server_installed_sshd_active_valid_config_host_key_and_default_runlevel" if verified else "requested_ssh_state_not_verified",
            "alpine_release": final_state["alpine_release"] if final_state else None,
            "service": "sshd",
            "boot_runlevel": "default",
            "remote_login_verified": False,
            "network_reachability_verified": False,
            "evidence": evidence,
            "raw_console_output_included": False,
            "message": "OpenSSH package, active sshd service, valid configuration, host key presence, and default-runlevel membership were read back." if verified else "The guest command completed or may have changed state, but the complete requested SSH service state was not verified. Inspect the guest before retrying.",
        }
    )
