"""Bounded Cisco IOS 15.x single-interface OSPFv2 workflow."""

from __future__ import annotations

import asyncio
import hmac
import ipaddress
import re
from typing import Any

from mutation_policy import ensure_mutations_allowed
from workflow_catalog import IOS_OSPF_INTERFACE_WORKFLOW_ID
from tools import workflow_runner_ios_interface_ipv4 as ios_ipv4
from tools import workflow_runner_tools as core


_WORKFLOW_ID = IOS_OSPF_INTERFACE_WORKFLOW_ID
_MAX_OSPF_PROCESSES = 32
_MAX_OSPF_ASSIGNMENTS = 512
_ROUTER_PROCESS = re.compile(r"router\s+ospf\s+([0-9]{1,5})", re.IGNORECASE)
_ROUTER_ID = re.compile(r"router-id\s+(\S+)", re.IGNORECASE)
_PROCESS_READBACK = re.compile(
    r"Routing Process\s+['\"]ospf\s+([0-9]+)['\"]\s+with ID\s+([0-9.]+)(?:\s+and Domain ID\s+[0-9.]+)?",
    re.IGNORECASE,
)
_INTERFACE_HEADER = re.compile(r"interface\s+(\S+)", re.IGNORECASE)
_OSPF_INTERFACE = re.compile(
    r"ip\s+ospf\s+([0-9]{1,5})\s+area\s+([0-9]{1,10})",
    re.IGNORECASE,
)
_OSPF_NEIGHBOR_STATE = re.compile(
    r"(?:FULL|2WAY|INIT|EXSTART|EXCHANGE|LOADING|ATTEMPT|DOWN|DELETED)"
    r"(?:/(?:DR|BDR|DROTHER))?",
    re.IGNORECASE,
)


def _ipv4(value: str) -> str | None:
    try:
        address = ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError:
        return None
    return str(address) if str(address) == value else None


def _parse_router_ospf_config(
    output: str, hostname: str, command: str
) -> list[dict[str, Any]] | None:
    if core._has_ios_error(output) or "--More--" in output:
        return None
    lines = ios_ipv4._lines_without_cli(output, hostname, command)
    stanzas: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped == "!":
            current = None
            continue
        if stripped.casefold() == "end":
            break
        process_match = _ROUTER_PROCESS.fullmatch(stripped)
        if process_match is not None:
            process_id = int(process_match.group(1))
            if not 1 <= process_id <= 65535 or len(stanzas) >= _MAX_OSPF_PROCESSES:
                return None
            current = {
                "process_id": process_id,
                "router_ids": [],
                "unknown_directives": [],
            }
            stanzas.append(current)
            continue
        if current is None:
            if stripped.startswith(("Building configuration", "Current configuration :")):
                continue
            return None
        router_id_match = _ROUTER_ID.fullmatch(stripped)
        if router_id_match is None:
            current["unknown_directives"].append(stripped[:160])
            continue
        router_id = _ipv4(router_id_match.group(1))
        if router_id is None:
            return None
        current["router_ids"].append(router_id)
    if len(stanzas) > _MAX_OSPF_PROCESSES:
        return None
    process_ids = [item["process_id"] for item in stanzas]
    if len(process_ids) != len(set(process_ids)):
        return None
    return stanzas


def _parse_interface_ospf_config(
    output: str, hostname: str, command: str
) -> dict[str, dict[str, Any]] | None:
    if core._has_ios_error(output) or "--More--" in output:
        return None
    lines = ios_ipv4._lines_without_cli(output, hostname, command)
    inventory: dict[str, dict[str, Any]] = {}
    current: str | None = None
    assignment_count = 0
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped == "!":
            current = None
            continue
        if stripped.casefold() == "end":
            break
        header = _INTERFACE_HEADER.fullmatch(stripped)
        if header is not None:
            name = header.group(1)
            key = name.casefold()
            if key in inventory or len(inventory) >= ios_ipv4._MAX_NODE_PORTS * 2:
                return None
            inventory[key] = {"name": name, "assignments": []}
            current = key
            continue
        if current is None:
            if stripped.startswith(("Building configuration", "Current configuration :")):
                continue
            return None
        if stripped.casefold().startswith("no ip ospf"):
            return None
        if not stripped.casefold().startswith("ip ospf"):
            continue
        match = _OSPF_INTERFACE.fullmatch(stripped)
        if match is None:
            return None
        process_id, area_id = int(match.group(1)), int(match.group(2))
        if not 1 <= process_id <= 65535 or not 0 <= area_id <= 4294967295:
            return None
        inventory[current]["assignments"].append(
            {"process_id": process_id, "area_id": area_id}
        )
        assignment_count += 1
        if assignment_count > _MAX_OSPF_ASSIGNMENTS:
            return None
    if not inventory:
        return None
    if any(len(item["assignments"]) > 1 for item in inventory.values()):
        return None
    return inventory


def _parse_ospf_process_readback(
    output: str, hostname: str, command: str
) -> dict[str, Any] | None:
    if core._has_ios_error(output) or "--More--" in output:
        return None
    lines = ios_ipv4._lines_without_cli(output, hostname, command)
    matches = [_PROCESS_READBACK.fullmatch(line) for line in lines]
    process_lines = [match for match in matches if match is not None]
    if len(process_lines) != 1:
        return None
    process_id = int(process_lines[0].group(1))
    router_id = _ipv4(process_lines[0].group(2))
    if not 1 <= process_id <= 65535 or router_id is None:
        return None
    return {"process_id": process_id, "router_id": router_id}


def _evaluate_ospf_config(
    routers: list[dict[str, Any]],
    interfaces: dict[str, dict[str, Any]],
    process_id: int,
    area_id: int,
    router_id: str,
    interface_name: str,
) -> tuple[str, str | None, bool]:
    if len(routers) > 1:
        return "unknown", "multiple_ospf_processes_present", False
    router_exists = bool(routers)
    if router_exists:
        router = routers[0]
        if router["process_id"] != process_id:
            return "conflict", "different_ospf_process_present", True
        if router["unknown_directives"]:
            return "unknown", "unsupported_ospf_router_directive_present", True
        router_ids = router["router_ids"]
        if len(router_ids) != 1:
            return "conflict", "existing_ospf_process_has_no_unique_explicit_router_id", True
        if router_ids[0] != router_id:
            return "conflict", "existing_ospf_router_id_differs_from_plan", True

    selected_assignments: list[dict[str, Any]] = []
    assignment_found = False
    for key, stanza in interfaces.items():
        assignments = stanza["assignments"]
        if not assignments:
            continue
        assignment_found = True
        assignment = assignments[0]
        if assignment["process_id"] != process_id:
            return "conflict", "different_interface_ospf_process_present", router_exists
        if key == interface_name.casefold():
            selected_assignments.append(assignment)

    if not router_exists and assignment_found:
        return "conflict", "interface_ospf_assignment_has_no_explicit_router_process_id", False
    selected = interfaces.get(interface_name.casefold())
    if selected is None:
        return "unknown", "selected_interface_missing_from_running_config", router_exists
    if not selected_assignments:
        return "absent", None, router_exists
    if len(selected_assignments) != 1:
        return "unknown", "selected_interface_ospf_assignment_ambiguous", router_exists
    if selected_assignments[0]["area_id"] != area_id:
        return "conflict", "selected_interface_ospf_area_differs_from_plan", router_exists
    return "exact", None, router_exists


def _parse_ospf_interface_readback(
    output: str,
    hostname: str,
    command: str,
    interface_name: str,
    process_id: int,
    area_id: int,
    router_id: str,
    expected_address: str,
) -> dict[str, Any] | None:
    if core._has_ios_error(output) or "--More--" in output:
        return None
    lines = ios_ipv4._lines_without_cli(output, hostname, command)
    interface_lines = [
        line
        for line in lines
        if re.match(r"(?i)^\S+\s+is\s+(?:up|down|administratively down),\s*line protocol is\s+(?:up|down)$", line)
    ]
    address_lines = [line for line in lines if line.casefold().startswith("internet address ")]
    process_lines = [line for line in lines if line.casefold().startswith("process id ")]
    if len(interface_lines) != 1 or len(address_lines) != 1 or len(process_lines) != 1:
        return None

    interface_match = re.fullmatch(
        r"(\S+) is (up|down|administratively down), line protocol is (up|down)",
        interface_lines[0],
        flags=re.IGNORECASE,
    )
    address_match = re.fullmatch(
        r"Internet Address\s+([0-9.]+)/([0-9]{1,2}),\s*Area\s+([0-9]+)",
        address_lines[0],
        flags=re.IGNORECASE,
    )
    process_match = re.match(
        r"Process ID\s+([0-9]+),\s*Router ID\s+([0-9.]+),",
        process_lines[0],
        flags=re.IGNORECASE,
    )
    if interface_match is None or address_match is None or process_match is None:
        return None
    observed_interface, admin_state, protocol_state = interface_match.groups()
    observed_address, prefix, observed_area = address_match.groups()
    observed_process, observed_router_id = process_match.groups()
    canonical_address = _ipv4(observed_address)
    canonical_router_id = _ipv4(observed_router_id)
    if (
        observed_interface.casefold() != interface_name.casefold()
        or canonical_address != expected_address
        or int(prefix) != 30
        or int(observed_area) != area_id
        or int(observed_process) != process_id
        or canonical_router_id != router_id
    ):
        return None
    return {
        "interface_name": observed_interface,
        "ipv4_address": canonical_address,
        "prefix_length": 30,
        "area_id": int(observed_area),
        "process_id": int(observed_process),
        "router_id": canonical_router_id,
        "interface_status": admin_state[:48],
        "protocol_status": protocol_state[:32],
    }


def _normalized_interface_name(value: str) -> str:
    aliases = {
        "gi": "gigabitethernet",
        "fa": "fastethernet",
        "et": "ethernet",
        "te": "tengigabitethernet",
    }
    match = re.fullmatch(r"([A-Za-z]+)([0-9]+(?:/[0-9]+){0,2})", value)
    if match is None:
        return value.casefold()
    prefix, suffix = match.groups()
    folded = prefix.casefold()
    for alias, full_name in aliases.items():
        if folded == alias or folded == full_name.casefold():
            return full_name + suffix
    return value.casefold()


def _parse_neighbor_evidence(
    output: str | None,
    hostname: str,
    command: str,
    interface_name: str,
) -> dict[str, Any]:
    unknown = {
        "status": "unknown",
        "reason": "neighbor_output_unavailable_or_unrecognized",
        "neighbor_count": None,
        "full_neighbor_count": None,
        "neighbors": [],
    }
    if output is None or core._has_ios_error(output) or "--More--" in output:
        return unknown
    lines = ios_ipv4._lines_without_cli(output, hostname, command)
    header_indexes = [
        index
        for index, line in enumerate(lines)
        if "neighbor id" in line.casefold()
        and "state" in line.casefold()
        and "interface" in line.casefold()
    ]
    if len(header_indexes) != 1:
        return unknown
    neighbors: list[dict[str, str]] = []
    for line in lines[header_indexes[0] + 1 :]:
        stripped = line.strip()
        if not stripped:
            continue
        if re.fullmatch(r"Total number of neighbors:\s*[0-9]+", stripped, re.IGNORECASE):
            continue
        fields = stripped.split()
        if len(fields) != 6:
            return unknown
        neighbor_id, priority, state, dead_time, address, neighbor_interface = fields
        if (
            _ipv4(neighbor_id) is None
            or not priority.isdigit()
            or not 0 <= int(priority) <= 255
            or _OSPF_NEIGHBOR_STATE.fullmatch(state) is None
            or re.fullmatch(r"[0-9]{2}:[0-9]{2}:[0-9]{2}", dead_time) is None
            or _ipv4(address) is None
            or re.fullmatch(r"[A-Za-z][A-Za-z0-9./_-]{0,63}", neighbor_interface) is None
        ):
            return unknown
        if _normalized_interface_name(neighbor_interface) == _normalized_interface_name(interface_name):
            if len(neighbors) >= 512:
                return unknown
            neighbors.append(
                {
                    "neighbor_id": neighbor_id,
                    "state": state[:32].upper(),
                    "address": address,
                    "interface": neighbor_interface,
                }
            )
    full_count = sum(1 for item in neighbors if item["state"].startswith("FULL"))
    state = "no_neighbors" if not neighbors else "full" if full_count else "not_full"
    return {
        "status": "observed",
        "state": state,
        "neighbor_count": len(neighbors),
        "full_neighbor_count": full_count,
        "neighbors": neighbors[:32],
    }


async def _read_ospf_state(
    app: Any,
    project_id: str,
    node_id: str,
    interface_name: str,
    expected_address: str,
    process_id: int,
    area_id: int,
    router_id: str,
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
        "router_config": "show running-config | section ^router ospf",
    }
    results: dict[str, dict[str, Any]] = {}
    prompt = core._show_prompt_pattern(hostname)
    for key, command in commands.items():
        target_now, port_now, target_error = await ios_ipv4._read_target_port(
            app, project_id, node_id, interface_name, deadline
        )
        if target_error or target_now != target or port_now != port:
            return None, None, None, target_error or "target_or_port_changed_during_preflight"
        result, command_error = await core._run_console_command(
            app, target, command, prompt, deadline, operation_token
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
    interface_inventory = ios_ipv4._parse_interface_config_inventory(
        results["interface_config"]["output"], hostname, commands["interface_config"]
    )
    if interface_inventory is None:
        return None, None, None, "ios_interface_configuration_inventory_unknown"
    address_state, address_reason, overlaps = ios_ipv4._address_state(
        interface_name, expected_address, 30, row, interface_inventory
    )
    if address_state != "exact":
        return None, None, None, address_reason or f"expected_ipv4_state_{address_state}"

    routers = _parse_router_ospf_config(
        results["router_config"]["output"], hostname, commands["router_config"]
    )
    ospf_interfaces = _parse_interface_ospf_config(
        results["interface_config"]["output"], hostname, commands["interface_config"]
    )
    if routers is None or ospf_interfaces is None:
        return None, None, None, "ios_ospf_configuration_inventory_unknown"
    ospf_state, ospf_reason, router_exists = _evaluate_ospf_config(
        routers, ospf_interfaces, process_id, area_id, router_id, interface_name
    )
    process_runtime: dict[str, Any] | None = None
    if router_exists and ospf_state not in {"unknown", "conflict"}:
        process_command = f"show ip ospf {process_id}"
        target_now, port_now, target_error = await ios_ipv4._read_target_port(
            app, project_id, node_id, interface_name, deadline
        )
        if target_error or target_now != target or port_now != port:
            return None, None, None, target_error or "target_or_port_changed_during_preflight"
        process_result, process_error = await core._run_console_command(
            app, target, process_command, prompt, deadline, operation_token
        )
        if process_error or process_result is None:
            return None, None, None, process_error or "ospf_process_readback_unavailable"
        process_runtime = _parse_ospf_process_readback(
            process_result["output"], hostname, process_command
        )
        if (
            process_runtime is None
            or process_runtime["process_id"] != process_id
            or process_runtime["router_id"] != router_id
        ):
            return None, None, None, "ospf_process_runtime_id_differs_from_explicit_configuration"
        target_now, port_now, target_error = await ios_ipv4._read_target_port(
            app, project_id, node_id, interface_name, deadline
        )
        if target_error or target_now != target or port_now != port:
            return None, None, None, target_error or "target_or_port_changed_during_preflight"
    target_now, port_now, target_error = await ios_ipv4._read_target_port(
        app, project_id, node_id, interface_name, deadline
    )
    if target_error or target_now != target or port_now != port:
        return None, None, None, target_error or "target_or_port_changed_during_preflight"
    observed = {
        "prompt_hostname": hostname,
        "ios_release": release,
        "template_id": target["template_id"],
        "node_type": target["node_type"],
        "interface_name": interface_name,
        "interface_status": row["interface_status"],
        "protocol_status": row["protocol_status"],
        "current_ipv4_address": row["ipv4_address"],
        "address_state": address_state,
        "address_reason": address_reason,
        "overlapping_interfaces": overlaps,
        "ospf_config_state": ospf_state,
        "ospf_config_reason": ospf_reason,
        "router_process_present": router_exists,
        "process_runtime": process_runtime,
        "process_id": process_id,
        "area_id": area_id,
        "router_id": router_id,
        "output_fingerprints": {
            key: result["output_fingerprint"] for key, result in results.items()
        },
    }
    return target, port, observed, None


def _command_plan(
    process_id: int,
    area_id: int,
    router_id: str,
    interface_name: str,
    router_process_present: bool,
) -> tuple[tuple[str, str, str], ...]:
    commands: list[tuple[str, str, str]] = [
        ("enter_configuration", "configure terminal", r"\(config\)#"),
    ]
    if not router_process_present:
        commands.extend(
            (
                ("create_ospf_process", f"router ospf {process_id}", r"\(config-router\)#"),
                ("set_planned_router_id", f"router-id {router_id}", r"\(config-router\)#"),
                ("exit_ospf_process", "end", r"#"),
                (
                    "verify_planned_router_id",
                    f"show ip ospf {process_id}",
                    r"#",
                ),
                ("reenter_configuration", "configure terminal", r"\(config\)#"),
            )
        )
    commands.extend(
        (
            ("select_data_interface", f"interface {interface_name}", r"\(config-if\)#"),
            (
                "enable_ospf_on_interface",
                f"ip ospf {process_id} area {area_id}",
                r"\(config-if\)#",
            ),
            ("exit_configuration", "end", r"#"),
        )
    )
    return tuple(commands)


def _plan_payload(
    definition: Any,
    target: dict[str, Any],
    port: dict[str, Any],
    observed: dict[str, Any],
    attestations: dict[str, Any],
    process_id: int,
    area_id: int,
    router_id: str,
    interface_name: str,
    address: str,
    commands: tuple[tuple[str, str, str], ...],
) -> dict[str, Any]:
    return {
        "workflow_id": _WORKFLOW_ID,
        "workflow_version": definition.version,
        "target": target,
        "gns3_port": port,
        "attestations": attestations,
        "requested": {
            "process_id": process_id,
            "area_id": area_id,
            "router_id": router_id,
            "interface_name": interface_name,
            "ipv4_address": address,
            "prefix_length": 30,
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
    process_id: int,
    area_id: int,
    router_id: str,
    interface_name: str,
    address: str,
    reason: str | None = None,
    evidence: list[dict[str, Any]] | None = None,
    operational: dict[str, Any] | None = None,
    adjacency: dict[str, Any] | None = None,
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
            "process_id": process_id,
            "area_id": area_id,
            "router_id": router_id,
            "interface_name": interface_name,
            "ipv4_address": address,
            "prefix_length": 30,
        },
        "raw_console_output_included": False,
        "persistence": "running_configuration_only",
        "interface_admin_state_changed": False,
        "reachability_verified": False,
        "router_id_uniqueness_verified_across_lab": False,
    }
    if reason:
        payload["reason"] = reason
    if evidence is not None:
        payload["evidence"] = evidence
    if operational is not None:
        payload["ospf_interface_state"] = operational
    if adjacency is not None:
        payload["adjacency_evidence"] = adjacency
    return core._json(payload)


async def _read_operational_state(
    app: Any,
    target: dict[str, Any],
    port: dict[str, Any],
    interface_name: str,
    process_id: int,
    area_id: int,
    router_id: str,
    address: str,
    deadline: float,
    operation_token: object,
) -> tuple[dict[str, Any] | None, dict[str, Any], dict[str, str], str | None]:
    hostname = target.get("node_name")
    if not isinstance(hostname, str):
        return None, _parse_neighbor_evidence(None, "", "", interface_name), {}, "target_name_unknown"
    commands = {
        "ospf_interface": f"show ip ospf interface {interface_name}",
        "ospf_neighbors": "show ip ospf neighbor",
    }
    results: dict[str, dict[str, Any]] = {}
    neighbor_read_error: str | None = None
    for key, command in commands.items():
        latest_target, latest_port, error = await ios_ipv4._read_target_port(
            app, target["project_id"], target["node_id"], interface_name, deadline
        )
        if error or latest_target != target or latest_port != port:
            return (
                None,
                _parse_neighbor_evidence(None, hostname, command, interface_name),
                {},
                error or "target_or_port_changed_before_readback",
            )
        result, command_error = await core._run_console_command(
            app,
            target,
            command,
            core._show_prompt_pattern(hostname),
            deadline,
            operation_token,
        )
        latest_target, latest_port, error = await ios_ipv4._read_target_port(
            app, target["project_id"], target["node_id"], interface_name, deadline
        )
        if error or latest_target != target or latest_port != port:
            return (
                None,
                _parse_neighbor_evidence(None, hostname, command, interface_name),
                {},
                error or "target_or_port_changed_after_readback",
            )
        if command_error or result is None:
            if key == "ospf_interface":
                return (
                    None,
                    _parse_neighbor_evidence(
                        None, hostname, commands["ospf_neighbors"], interface_name
                    ),
                    {},
                    command_error or "ospf_interface_readback_unavailable",
                )
            neighbor_read_error = command_error or "neighbor_readback_unavailable"
            break
        if core._prompt_state(result["output"]) != ("privileged_prompt", hostname):
            if key == "ospf_interface":
                return (
                    None,
                    _parse_neighbor_evidence(
                        None, hostname, commands["ospf_neighbors"], interface_name
                    ),
                    {},
                    "normal_prompt_not_observed_after_read",
                )
            neighbor_read_error = "normal_prompt_not_observed_after_read"
            break
        results[key] = result

    operational = _parse_ospf_interface_readback(
        results["ospf_interface"]["output"],
        hostname,
        commands["ospf_interface"],
        interface_name,
        process_id,
        area_id,
        router_id,
        address,
    )
    if operational is None:
        return None, _parse_neighbor_evidence(
            results.get("ospf_neighbors", {}).get("output"),
            hostname,
            commands["ospf_neighbors"],
            interface_name,
        ), {}, "exact_ospf_interface_readback_not_observed"
    adjacency = _parse_neighbor_evidence(
        results.get("ospf_neighbors", {}).get("output"),
        hostname,
        commands["ospf_neighbors"],
        interface_name,
    )
    if neighbor_read_error:
        adjacency["reason"] = neighbor_read_error
    fingerprints = {
        key: result["output_fingerprint"] for key, result in results.items()
    }
    return operational, adjacency, fingerprints, None


def _readback_evidence(
    definition: Any,
    project_id: str,
    node_id: str,
    interface_name: str,
    observed: dict[str, Any],
    operational_fingerprints: dict[str, str],
    adjacency: dict[str, Any],
) -> list[dict[str, Any]]:
    evidence = [
        {
            "workflow_id": _WORKFLOW_ID,
            "workflow_version": definition.version,
            "project_id": project_id,
            "node_id": node_id,
            "operation_id": "verify_ospf_interface",
            "command_id": command_id,
            "command_fingerprint": core._fingerprint(command, "console-command"),
            "output_fingerprint": observed["output_fingerprints"][key],
            "status": "completed",
            "condition": condition,
            "raw_output_included": False,
        }
        for command_id, key, command, condition in (
            (
                "verify_ios_release",
                "show_version",
                "show version",
                "exact_attested_ios_15_release_observed",
            ),
            (
                "verify_expected_interface_address",
                "interface_brief",
                "show ip interface brief",
                "planned_interface_ipv4_and_status_observed",
            ),
            (
                "verify_ospf_running_configuration",
                "router_config",
                "show running-config | section ^router ospf",
                "only_compatible_explicit_router_id_configuration_observed",
            ),
            (
                "verify_interface_ospf_assignment",
                "interface_config",
                "show running-config | section ^interface",
                "exact_interface_level_process_and_area_observed",
            ),
        )
    ]
    evidence.append(
        {
            "workflow_id": _WORKFLOW_ID,
            "workflow_version": definition.version,
            "project_id": project_id,
            "node_id": node_id,
            "operation_id": "verify_ospf_interface",
            "command_id": "verify_ospf_operational_interface",
            "command_fingerprint": core._fingerprint(
                f"show ip ospf interface {interface_name}", "console-command"
            ),
            "output_fingerprint": operational_fingerprints.get("ospf_interface"),
            "status": "completed",
            "condition": "exact_process_router_id_area_and_interface_address_observed",
            "raw_output_included": False,
        }
    )
    neighbor_status = adjacency.get("status")
    evidence.append(
        {
            "workflow_id": _WORKFLOW_ID,
            "workflow_version": definition.version,
            "project_id": project_id,
            "node_id": node_id,
            "operation_id": "verify_ospf_interface",
            "command_id": "observe_ospf_neighbors",
            "command_fingerprint": core._fingerprint("show ip ospf neighbor", "console-command"),
            "output_fingerprint": operational_fingerprints.get("ospf_neighbors"),
            "status": "completed" if neighbor_status == "observed" else "unknown",
            "condition": "neighbor_state_observed" if neighbor_status == "observed" else "neighbor_state_unknown",
            "neighbor_count": adjacency.get("neighbor_count"),
            "full_neighbor_count": adjacency.get("full_neighbor_count"),
            "raw_output_included": False,
        }
    )
    return evidence


async def workflow_run_ios_ospf_locked_impl(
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
    process_id = parameters.process_id
    area_id = parameters.area_id
    router_id = str(ipaddress.IPv4Address(parameters.router_id))
    interface_name = parameters.interface_name
    address = str(ipaddress.IPv4Address(parameters.expected_ipv4_address))
    if parameters.prefix_length != 30:
        return core._json(
            {
                "status": "invalid_parameters",
                "message": "The IOS OSPF workflow accepts transit /30 addresses only.",
            }
        )

    try:
        target, port, observed, error = await _read_ospf_state(
            app,
            project_id,
            node_id,
            interface_name,
            address,
            process_id,
            area_id,
            router_id,
            attestations,
            deadline,
            operation_token,
        )
    except asyncio.TimeoutError:
        target, port, observed, error = None, None, None, "preflight_timeout"
    if error or target is None or port is None or observed is None:
        return _result(
            "preflight_blocked", definition, project_id, node_id, target,
            process_id, area_id, router_id, interface_name, address,
            error or "preflight_unknown",
        )
    if observed["ospf_config_state"] == "unknown" or observed["ospf_config_state"] == "conflict":
        return _result(
            "preflight_blocked", definition, project_id, node_id, target,
            process_id, area_id, router_id, interface_name, address,
            observed.get("ospf_config_reason") or "ospf_configuration_not_safe_to_extend",
        )
    if observed["ospf_config_state"] == "exact":
        try:
            operational, adjacency, fingerprints, error = await _read_operational_state(
                app, target, port, interface_name, process_id, area_id,
                router_id, address, deadline, operation_token,
            )
        except asyncio.TimeoutError:
            operational, adjacency, fingerprints, error = None, {}, {}, "readback_timeout"
        if error or operational is None:
            return _result(
                "preflight_blocked", definition, project_id, node_id, target,
                process_id, area_id, router_id, interface_name, address,
                error or "exact_ospf_interface_readback_not_observed",
            )
        return _result(
            "already_satisfied", definition, project_id, node_id, target,
            process_id, area_id, router_id, interface_name, address,
            evidence=_readback_evidence(
                definition, project_id, node_id, interface_name, observed,
                fingerprints, adjacency,
            ),
            operational=operational,
            adjacency=adjacency,
        )

    commands = _command_plan(
        process_id, area_id, router_id, interface_name,
        observed["router_process_present"],
    )
    plan = _plan_payload(
        definition, target, port, observed, attestations,
        process_id, area_id, router_id, interface_name, address, commands,
    )
    plan_hash = core._fingerprint(plan, "workflow-plan")
    if not confirm:
        return core._json(
            {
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
                    "interface_ipv4_address": observed["current_ipv4_address"],
                    "interface_status": observed["interface_status"],
                    "protocol_status": observed["protocol_status"],
                    "ospf_config_state": observed["ospf_config_state"],
                    "router_process_present": observed["router_process_present"],
                },
                "server_owned_commands": plan["server_owned_commands"],
                "persistence": "running_configuration_only",
                "interface_admin_state_changed": False,
                "adjacency_verified": False,
                "plan_sha256": plan_hash,
                "raw_console_output_included": False,
                "next_action": (
                    "Review the exact router ID, interface, area, and commands, then "
                    "confirm with this plan_sha256."
                ),
            }
        )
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
                "message": (
                    "The IOS release, exact port, interface address, or OSPF configuration "
                    "changed; review a fresh preview."
                ),
                "raw_console_output_included": False,
            }
        )

    try:
        current_target, current_port, current_observed, error = await _read_ospf_state(
            app, project_id, node_id, interface_name, address, process_id,
            area_id, router_id, attestations, deadline, operation_token,
        )
    except asyncio.TimeoutError:
        current_target, current_port, current_observed, error = None, None, None, "confirmation_preflight_timeout"
    if (
        error
        or current_target != target
        or current_port != port
        or current_observed != observed
        or current_observed is None
        or current_observed.get("ospf_config_state") != "absent"
    ):
        return _result(
            "preflight_blocked", definition, project_id, node_id, current_target,
            process_id, area_id, router_id, interface_name, address,
            error or "plan_changed_before_dispatch",
        )

    evidence: list[dict[str, Any]] = []
    hostname = observed["prompt_hostname"]
    for step_id, command, prompt_suffix in commands:
        try:
            ensure_mutations_allowed("Cisco IOS OSPF interface workflow")
        except Exception:
            return _result(
                "blocked_by_policy" if not evidence else "uncertain",
                definition, project_id, node_id, target, process_id,
                area_id, router_id, interface_name, address,
                "mutation_policy_changed_or_unavailable", evidence,
            )
        latest_target, latest_port, error = await ios_ipv4._read_target_port(
            app, project_id, node_id, interface_name, deadline
        )
        if error or latest_target != target or latest_port != port:
            return _result(
                "preflight_blocked" if not evidence else "uncertain",
                definition, project_id, node_id, target, process_id,
                area_id, router_id, interface_name, address,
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
                process_id, area_id, router_id, interface_name, address,
                command_error or "console_command_outcome_unknown", evidence,
            )
        if step_id == "verify_planned_router_id":
            process_readback = _parse_ospf_process_readback(
                result["output"], hostname, command
            )
            if (
                process_readback is None
                or process_readback["process_id"] != process_id
                or process_readback["router_id"] != router_id
            ):
                evidence.append(
                    {
                        "workflow_id": _WORKFLOW_ID,
                        "workflow_version": definition.version,
                        "project_id": project_id,
                        "node_id": node_id,
                        "operation_id": "verify_ospf_interface",
                        "command_id": step_id,
                        "command_fingerprint": core._fingerprint(command, "console-command"),
                        "output_fingerprint": result["output_fingerprint"],
                        "status": "unknown",
                        "condition": "planned_runtime_router_id_not_observed_before_interface_enablement",
                        "raw_output_included": False,
                    }
                )
                return _result(
                    "uncertain", definition, project_id, node_id, target,
                    process_id, area_id, router_id, interface_name, address,
                    "planned_router_id_not_observed_before_interface_ospf_assignment",
                    evidence,
                )
        evidence.append(
            {
                "workflow_id": _WORKFLOW_ID,
                "workflow_version": definition.version,
                "project_id": project_id,
                "node_id": node_id,
                "operation_id": (
                    "verify_ospf_interface"
                    if step_id == "verify_planned_router_id"
                    else "configure_ospf_interface"
                    if step_id == "enable_ospf_on_interface"
                    else "workflow_control"
                ),
                "command_id": step_id,
                "command_fingerprint": core._fingerprint(command, "console-command"),
                "output_fingerprint": result["output_fingerprint"],
                "status": "completed",
                "condition": "expected_ios_prompt_observed_without_known_error",
                "raw_output_included": False,
            }
        )

    try:
        final_target, final_port, final_observed, error = await _read_ospf_state(
            app, project_id, node_id, interface_name, address, process_id,
            area_id, router_id, attestations, deadline, operation_token,
        )
    except asyncio.TimeoutError:
        final_target, final_port, final_observed, error = None, None, None, "readback_timeout"
    if (
        error
        or final_target != target
        or final_port != port
        or final_observed is None
        or final_observed.get("ospf_config_state") != "exact"
    ):
        return _result(
            "uncertain", definition, project_id, node_id, target,
            process_id, area_id, router_id, interface_name, address,
            error or "exact_ospf_configuration_readback_not_observed", evidence,
        )
    try:
        operational, adjacency, fingerprints, error = await _read_operational_state(
            app, target, port, interface_name, process_id, area_id,
            router_id, address, deadline, operation_token,
        )
    except asyncio.TimeoutError:
        operational, adjacency, fingerprints, error = None, {}, {}, "operational_readback_timeout"
    if error or operational is None:
        return _result(
            "uncertain", definition, project_id, node_id, target,
            process_id, area_id, router_id, interface_name, address,
            error or "exact_ospf_interface_readback_not_observed", evidence,
        )
    evidence.extend(
        _readback_evidence(
            definition, project_id, node_id, interface_name, final_observed,
            fingerprints, adjacency,
        )
    )
    return _result(
        "completed", definition, project_id, node_id, target,
        process_id, area_id, router_id, interface_name, address,
        evidence=evidence,
        operational=operational,
        adjacency=adjacency,
    )
