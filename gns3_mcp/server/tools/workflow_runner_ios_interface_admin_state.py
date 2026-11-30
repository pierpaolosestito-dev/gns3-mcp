"""Bounded Cisco IOS 15.x single-interface administrative-state workflow."""

from __future__ import annotations

import asyncio
import hmac
import ipaddress
import re
from typing import Any

from mutation_policy import ensure_mutations_allowed
from workflow_catalog import IOS_INTERFACE_ADMIN_STATE_WORKFLOW_ID
from tools import workflow_runner_ios_interface_ipv4 as ios_ipv4
from tools import workflow_runner_tools as core


_WORKFLOW_ID = IOS_INTERFACE_ADMIN_STATE_WORKFLOW_ID
_MAX_INTERFACE_STANZAS = 512


def _parse_interface_admin_config(
    output: str, hostname: str, command: str, interface_name: str
) -> dict[str, str] | None:
    if core._has_ios_error(output) or "--More--" in output:
        return None
    inventory: dict[str, dict[str, Any]] = {}
    current: str | None = None
    for line in ios_ipv4._lines_without_cli(output, hostname, command):
        stripped = line.strip()
        if not stripped or stripped == "!":
            current = None
            continue
        if stripped.casefold() == "end":
            break
        header = re.fullmatch(r"interface\s+(\S+)", stripped, flags=re.IGNORECASE)
        if header is not None:
            name = header.group(1)
            key = name.casefold()
            if key in inventory or len(inventory) >= _MAX_INTERFACE_STANZAS:
                return None
            inventory[key] = {
                "name": name,
                "admin_state": "unspecified",
                "state_directives": 0,
            }
            current = key
            continue
        if stripped.casefold().startswith("interface"):
            return None
        if current is None:
            if stripped.startswith(("Building configuration", "Current configuration :")):
                continue
            return None
        folded = stripped.casefold()
        if folded in {"shutdown", "no shutdown"}:
            stanza = inventory[current]
            stanza["state_directives"] += 1
            if stanza["state_directives"] > 1:
                return None
            stanza["admin_state"] = "down" if folded == "shutdown" else "up"
        elif folded.startswith("shutdown") or folded.startswith("no shutdown"):
            return None
    selected = inventory.get(interface_name.casefold())
    if selected is None:
        return None
    return {"interface_name": selected["name"], "admin_state": selected["admin_state"]}


def _admin_state_from_brief(row: dict[str, Any]) -> str | None:
    status = row.get("interface_status")
    if not isinstance(status, str):
        return None
    folded = status.casefold()
    if folded == "administratively down":
        return "down"
    if folded in {"up", "down"}:
        return "up"
    return None


def _parse_admin_evidence(
    definition: Any,
    project_id: str,
    node_id: str,
    output_fingerprints: dict[str, str],
    interface_name: str,
    expected_address: str,
) -> list[dict[str, Any]]:
    commands = (
        (
            "verify_ios_release",
            "show_version",
            "show version",
            "exact_attested_ios_15_release_observed",
        ),
        (
            "verify_interface_admin_and_protocol_state",
            "interface_brief",
            "show ip interface brief",
            "exact_interface_admin_and_protocol_states_observed",
        ),
        (
            "verify_interface_address_and_configuration",
            "interface_config",
            "show running-config | section ^interface",
            "planned_ipv4_and_admin_config_state_observed",
        ),
    )
    evidence = []
    for command_id, key, command, condition in commands:
        evidence.append(
            {
                "workflow_id": _WORKFLOW_ID,
                "workflow_version": definition.version,
                "project_id": project_id,
                "node_id": node_id,
                "operation_id": "verify_interface_admin_state",
                "command_id": command_id,
                "command_fingerprint": core._fingerprint(command, "console-command"),
                "output_fingerprint": output_fingerprints.get(key),
                "interface_name": interface_name,
                "expected_ipv4_address": expected_address,
                "status": "completed",
                "condition": condition,
                "raw_output_included": False,
            }
        )
    return evidence


async def _read_interface_admin_state(
    app: Any,
    project_id: str,
    node_id: str,
    interface_name: str,
    expected_address: str,
    attestations: dict[str, Any],
    deadline: float,
    operation_token: object,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, dict[str, Any] | None, str | None]:
    target, port, error = await ios_ipv4._read_target_port(
        app, project_id, node_id, interface_name, deadline
    )
    if error or target is None or port is None:
        return None, None, None, error or "target_unknown"
    hostname, error = await core._read_prompt(app, target, deadline, operation_token)
    if error or not hostname:
        return None, None, None, error or "normal_prompt_not_observed"
    try:
        drained = await core._bounded(
            core.read_console_impl(
                app,
                target["node_name"],
                mode="diff",
                _console_operation_token=operation_token,
            ),
            deadline,
        )
    except asyncio.TimeoutError:
        return None, None, None, "console_read_timeout"
    except Exception:
        return None, None, None, "console_read_error"
    if not isinstance(drained, str):
        return None, None, None, "console_read_error"
    try:
        if len(drained.encode("utf-8")) > core._MAX_CONSOLE_OUTPUT_BYTES:
            return None, None, None, "console_output_too_large"
    except UnicodeEncodeError:
        return None, None, None, "console_output_invalid_encoding"
    drained_payload = core._parse_console_json(drained)
    if drained_payload and drained_payload.get("error"):
        return None, None, None, "console_unavailable"

    commands = {
        "show_version": "show version",
        "interface_brief": "show ip interface brief",
        "interface_config": "show running-config | section ^interface",
    }
    results: dict[str, dict[str, Any]] = {}
    for key, command in commands.items():
        latest_target, latest_port, target_error = await ios_ipv4._read_target_port(
            app, project_id, node_id, interface_name, deadline
        )
        if target_error or latest_target != target or latest_port != port:
            return None, None, None, target_error or "target_or_port_changed_during_preflight"
        result, command_error = await core._run_console_command(
            app,
            target,
            command,
            core._show_prompt_pattern(hostname),
            deadline,
            operation_token,
        )
        if command_error or result is None:
            return None, None, None, command_error or f"{key}_unreadable"
        if core._prompt_state(result["output"]) != ("privileged_prompt", hostname):
            return None, None, None, "normal_prompt_not_observed_after_read"
        results[key] = result

    release = ios_ipv4._observed_release(results["show_version"]["output"])
    if release is None or release != attestations["guest_release"]:
        return None, None, None, "ios_release_not_supported_or_attestation_mismatch"
    row = ios_ipv4._parse_interface_row(
        results["interface_brief"]["output"],
        hostname,
        commands["interface_brief"],
        interface_name,
    )
    if row is None:
        return None, None, None, "ios_interface_row_unknown_or_ambiguous"
    inventory = ios_ipv4._parse_interface_config_inventory(
        results["interface_config"]["output"], hostname, commands["interface_config"]
    )
    if inventory is None:
        return None, None, None, "ios_interface_configuration_inventory_unknown"
    address_state, address_reason, overlaps = ios_ipv4._address_state(
        interface_name, expected_address, 30, row, inventory
    )
    if address_state != "exact":
        return None, None, None, address_reason or f"expected_ipv4_state_{address_state}"
    config_admin = _parse_interface_admin_config(
        results["interface_config"]["output"],
        hostname,
        commands["interface_config"],
        interface_name,
    )
    brief_admin = _admin_state_from_brief(row)
    if config_admin is None or brief_admin is None:
        return None, None, None, "ios_interface_admin_state_unknown_or_ambiguous"
    if config_admin["admin_state"] != "unspecified" and config_admin["admin_state"] != brief_admin:
        return None, None, None, "interface_admin_config_and_operational_state_mismatch"
    latest_target, latest_port, target_error = await ios_ipv4._read_target_port(
        app, project_id, node_id, interface_name, deadline
    )
    if target_error or latest_target != target or latest_port != port:
        return None, None, None, target_error or "target_or_port_changed_during_preflight"
    observed = {
        "prompt_hostname": hostname,
        "ios_release": release,
        "template_id": target["template_id"],
        "node_type": target["node_type"],
        "interface_name": interface_name,
        "ipv4_address": row["ipv4_address"],
        "address_state": address_state,
        "overlapping_interfaces": overlaps,
        "admin_state": brief_admin,
        "protocol_state": row["protocol_status"],
        "config_admin_state": config_admin["admin_state"],
        "output_fingerprints": {
            key: result["output_fingerprint"] for key, result in results.items()
        },
    }
    return target, port, observed, None


def _command_plan(interface_name: str, desired_state: str) -> tuple[tuple[str, str, str], ...]:
    state_command = "no shutdown" if desired_state == "up" else "shutdown"
    return (
        ("enter_configuration", "configure terminal", r"\(config\)#"),
        ("select_data_interface", f"interface {interface_name}", r"\(config-if\)#"),
        ("set_interface_admin_state", state_command, r"\(config-if\)#"),
        ("exit_configuration", "end", r"#"),
    )


def _plan_payload(
    definition: Any,
    target: dict[str, Any],
    port: dict[str, Any],
    observed: dict[str, Any],
    attestations: dict[str, Any],
    expected_address: str,
    desired_state: str,
    commands: tuple[tuple[str, str, str], ...],
) -> dict[str, Any]:
    return {
        "workflow_id": _WORKFLOW_ID,
        "workflow_version": definition.version,
        "target": target,
        "gns3_port": port,
        "attestations": attestations,
        "requested": {
            "interface_name": observed["interface_name"],
            "expected_ipv4_address": expected_address,
            "prefix_length": 30,
            "desired_admin_state": desired_state,
        },
        "observed": observed,
        "server_owned_commands": [command for _, command, _ in commands],
        "persistence": "running_configuration_only",
    }


def _result(
    status: str,
    definition: Any,
    project_id: str,
    node_id: str,
    target: dict[str, Any] | None,
    interface_name: str,
    expected_address: str,
    desired_state: str,
    reason: str | None = None,
    evidence: list[dict[str, Any]] | None = None,
    observed: dict[str, Any] | None = None,
) -> str:
    payload: dict[str, Any] = {
        "status": status,
        "workflow_id": _WORKFLOW_ID,
        "workflow_version": definition.version,
        "project_id": project_id,
        "node_id": node_id,
        "node_name": target.get("node_name") if target else None,
        "template_id": target.get("template_id") if target else None,
        "requested": {
            "interface_name": interface_name,
            "expected_ipv4_address": expected_address,
            "prefix_length": 30,
            "desired_admin_state": desired_state,
        },
        "raw_console_output_included": False,
        "persistence": "running_configuration_only",
        "ipv4_configuration_changed": False,
        "ospf_configuration_changed": False,
        "reachability_verified": False,
    }
    if reason:
        payload["reason"] = reason
    if evidence is not None:
        payload["evidence"] = evidence
    if observed is not None:
        payload["observed"] = {
            "interface_admin_state": observed["admin_state"],
            "interface_protocol_state": observed["protocol_state"],
            "interface_ipv4_address": observed["ipv4_address"],
            "address_state": observed["address_state"],
        }
    return core._json(payload)


async def workflow_run_ios_interface_admin_state_locked_impl(
    app: Any,
    project_id: str,
    node_id: str,
    parameters: Any,
    attestations: dict[str, Any],
    definition: Any,
    confirm: bool,
    expected_plan_sha256: str | None,
    operation_token: object,
    deadline: float,
) -> str:
    interface_name = parameters.interface_name
    expected_address = str(ipaddress.IPv4Address(parameters.expected_ipv4_address))
    desired_state = parameters.desired_admin_state
    if parameters.prefix_length != 30:
        return core._json(
            {
                "status": "invalid_parameters",
                "message": "The interface admin-state workflow requires the planned transit /30.",
            }
        )
    try:
        target, port, observed, error = await _read_interface_admin_state(
            app,
            project_id,
            node_id,
            interface_name,
            expected_address,
            attestations,
            deadline,
            operation_token,
        )
    except asyncio.TimeoutError:
        target, port, observed, error = None, None, None, "preflight_timeout"
    if error or target is None or port is None or observed is None:
        return _result(
            "preflight_blocked", definition, project_id, node_id, target,
            interface_name, expected_address, desired_state, error or "preflight_unknown",
        )
    if observed["admin_state"] == desired_state:
        return _result(
            "already_satisfied", definition, project_id, node_id, target,
            interface_name, expected_address, desired_state,
            evidence=_parse_admin_evidence(
                definition, project_id, node_id, observed["output_fingerprints"],
                interface_name, expected_address,
            ),
            observed=observed,
        )

    commands = _command_plan(interface_name, desired_state)
    plan = _plan_payload(
        definition, target, port, observed, attestations,
        expected_address, desired_state, commands,
    )
    plan_hash = core._fingerprint(plan, "workflow-plan")
    if not confirm:
        preview: dict[str, Any] = {
            "status": "preview_ready",
            "workflow_id": _WORKFLOW_ID,
            "workflow_version": definition.version,
            "project_id": project_id,
            "node_id": node_id,
            "node_name": target["node_name"],
            "template_id": target["template_id"],
            "node_type": target["node_type"],
            "ios_release": observed["ios_release"],
            "gns3_port": port,
            "requested": plan["requested"],
            "observed": {
                "interface_admin_state": observed["admin_state"],
                "interface_protocol_state": observed["protocol_state"],
                "interface_ipv4_address": observed["ipv4_address"],
            },
            "server_owned_commands": plan["server_owned_commands"],
            "persistence": "running_configuration_only",
            "plan_sha256": plan_hash,
            "raw_console_output_included": False,
            "reachability_verified": False,
            "next_action": "Review the exact interface and state change, then confirm with this plan_sha256.",
        }
        if desired_state == "down":
            preview["impact"] = "This will administratively disable the selected interface and may interrupt OSPF adjacency."
        else:
            preview["impact"] = "Administrative up does not prove physical link or protocol state is up."
        return core._json(preview)

    if not isinstance(expected_plan_sha256, str) or not hmac.compare_digest(
        expected_plan_sha256.casefold(), plan_hash
    ):
        return core._json(
            {
                "status": "plan_changed",
                "workflow_id": _WORKFLOW_ID,
                "project_id": project_id,
                "node_id": node_id,
                "plan_sha256": plan_hash,
                "message": "The IOS release, target, exact port, IPv4, or interface state changed; review a fresh preview.",
                "raw_console_output_included": False,
            }
        )

    try:
        current_target, current_port, current_observed, error = await _read_interface_admin_state(
            app, project_id, node_id, interface_name,
            expected_address, attestations, deadline, operation_token,
        )
    except asyncio.TimeoutError:
        current_target, current_port, current_observed, error = None, None, None, "confirmation_preflight_timeout"
    if (
        error
        or current_target != target
        or current_port != port
        or current_observed != observed
        or current_observed is None
        or current_observed.get("admin_state") == desired_state
    ):
        return _result(
            "preflight_blocked", definition, project_id, node_id, current_target,
            interface_name, expected_address, desired_state,
            error or "plan_changed_before_dispatch",
        )

    evidence: list[dict[str, Any]] = []
    hostname = observed["prompt_hostname"]
    for step_id, command, prompt_suffix in commands:
        try:
            ensure_mutations_allowed("Cisco IOS interface admin-state workflow")
        except Exception:
            return _result(
                "blocked_by_policy" if not evidence else "uncertain",
                definition, project_id, node_id, target, interface_name,
                expected_address, desired_state,
                "mutation_policy_changed_or_unavailable", evidence,
            )
        latest_target, latest_port, error = await ios_ipv4._read_target_port(
            app, project_id, node_id, interface_name, deadline
        )
        if error or latest_target != target or latest_port != port:
            return _result(
                "preflight_blocked" if not evidence else "uncertain",
                definition, project_id, node_id, target, interface_name,
                expected_address, desired_state,
                error or "target_or_port_changed_before_dispatch", evidence,
            )
        result, command_error = await core._run_console_command(
            app,
            target,
            command,
            rf"(?m)^{re.escape(hostname)}{prompt_suffix}\s*$",
            deadline,
            operation_token,
            mutation=True,
        )
        if command_error or result is None:
            return _result(
                "uncertain", definition, project_id, node_id, target,
                interface_name, expected_address, desired_state,
                command_error or "console_command_outcome_unknown", evidence,
            )
        evidence.append(
            {
                "workflow_id": _WORKFLOW_ID,
                "workflow_version": definition.version,
                "operation_id": "configure_interface_admin_state" if step_id == "set_interface_admin_state" else "workflow_control",
                "command_id": step_id,
                "command_fingerprint": core._fingerprint(command, "console-command"),
                "output_fingerprint": result["output_fingerprint"],
                "status": "completed",
                "condition": "expected_ios_prompt_observed_without_known_error",
                "raw_output_included": False,
            }
        )

    try:
        final_target, final_port, final_observed, error = await _read_interface_admin_state(
            app, project_id, node_id, interface_name,
            expected_address, attestations, deadline, operation_token,
        )
    except asyncio.TimeoutError:
        final_target, final_port, final_observed, error = None, None, None, "readback_timeout"
    if (
        error
        or final_target != target
        or final_port != port
        or final_observed is None
        or final_observed["admin_state"] != desired_state
    ):
        return _result(
            "uncertain", definition, project_id, node_id, target,
            interface_name, expected_address, desired_state,
            error or "requested_interface_admin_state_not_observed_after_dispatch", evidence,
        )
    evidence.extend(
        _parse_admin_evidence(
            definition, project_id, node_id, final_observed["output_fingerprints"],
            interface_name, expected_address,
        )
    )
    return _result(
        "completed", definition, project_id, node_id, target,
        interface_name, expected_address, desired_state,
        evidence=evidence,
        observed=final_observed,
    )
