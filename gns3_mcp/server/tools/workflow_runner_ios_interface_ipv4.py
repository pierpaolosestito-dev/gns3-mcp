"""Bounded Cisco IOS data-interface IPv4 workflow."""

from __future__ import annotations

import asyncio
import hmac
import ipaddress
import re
from typing import Any

from mutation_policy import ensure_mutations_allowed
from workflow_catalog import IOS_INTERFACE_IPV4_WORKFLOW_ID
from tools import workflow_runner_tools as core


_WORKFLOW_ID = IOS_INTERFACE_IPV4_WORKFLOW_ID
_SUPPORTED_NODE_TYPES = frozenset({"dynamips", "iou", "qemu"})
_MAX_NODE_BYTES = 512 * 1024
_MAX_NODE_PORTS = 256
_INTERFACE_NAME = re.compile(
    r"^(?:GigabitEthernet|FastEthernet|Ethernet|TenGigabitEthernet)\d+(?:/\d+){0,2}$",
    re.IGNORECASE,
)
_PORT_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9./_-]{0,63}$")
_IOS_VERSION_LINE = re.compile(
    r"(?im)^\s*Cisco IOS Software\b[^\r\n]*?\bVersion\s+"
    r"([0-9][A-Za-z0-9()./+_-]{0,63})"
)


def _lines_without_cli(output: str, hostname: str, command: str) -> list[str]:
    result = []
    prompt = re.compile(rf"^{re.escape(hostname)}#\s*$", re.IGNORECASE)
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if line.startswith(hostname + "#"):
            line = line[len(hostname) + 1 :].strip()
        if not line or line == command or prompt.fullmatch(line):
            continue
        result.append(line)
    return result


def _observed_release(output: str) -> str | None:
    if "Cisco IOS Software" not in output:
        return None
    versions = set(_IOS_VERSION_LINE.findall(output))
    if len(versions) != 1:
        return None
    release = versions.pop()
    return release if release.startswith("15.") else None


def _parse_gns3_port_inventory(
    node: object, target: dict[str, Any], interface_name: str
) -> tuple[dict[str, Any] | None, str | None]:
    if not isinstance(node, dict):
        return None, "gns3_node_detail_unknown"
    if (
        node.get("project_id") != target["project_id"]
        or node.get("node_id") != target["node_id"]
        or node.get("name") != target["node_name"]
        or node.get("node_type") != target["node_type"]
        or node.get("template_id") != target["template_id"]
        or node.get("status") != "started"
        or node.get("console_type") != "telnet"
        or node.get("console") != target["console_port"]
    ):
        return None, "gns3_node_detail_changed_or_mismatched"
    raw_ports = node.get("ports")
    if not isinstance(raw_ports, list) or not 1 <= len(raw_ports) <= _MAX_NODE_PORTS:
        return None, "gns3_port_inventory_unknown"

    names: set[str] = set()
    coordinates: set[tuple[int, int]] = set()
    matches: list[dict[str, Any]] = []
    for raw_port in raw_ports:
        if not isinstance(raw_port, dict):
            return None, "gns3_port_inventory_incomplete"
        name = raw_port.get("name")
        adapter = raw_port.get("adapter_number")
        port_number = raw_port.get("port_number")
        link_type = raw_port.get("link_type")
        if (
            not isinstance(name, str)
            or not _PORT_NAME.fullmatch(name)
            or isinstance(adapter, bool)
            or not isinstance(adapter, int)
            or not 0 <= adapter <= 65535
            or isinstance(port_number, bool)
            or not isinstance(port_number, int)
            or not 0 <= port_number <= 65535
            or not isinstance(link_type, str)
            or not 1 <= len(link_type) <= 32
        ):
            return None, "gns3_port_inventory_incomplete"
        coordinate = (adapter, port_number)
        if name in names or coordinate in coordinates:
            return None, "gns3_port_inventory_ambiguous"
        names.add(name)
        coordinates.add(coordinate)
        if name == interface_name:
            matches.append(
                {
                    "name": name,
                    "adapter_number": adapter,
                    "port_number": port_number,
                    "link_type": link_type,
                }
            )
    if len(matches) != 1:
        return None, "gns3_interface_name_not_unique_or_missing"
    if matches[0]["link_type"].casefold() != "ethernet":
        return None, "gns3_interface_is_not_ethernet"
    return matches[0], None


async def _read_exact_gns3_port(
    app: Any,
    target: dict[str, Any],
    interface_name: str,
    deadline: float,
) -> tuple[dict[str, Any] | None, str | None]:
    try:
        node = await core._bounded(
            app.gns3.get_node(
                target["project_id"],
                target["node_id"],
                max_response_bytes=_MAX_NODE_BYTES,
            ),
            deadline,
        )
    except asyncio.TimeoutError:
        return None, "gns3_node_detail_timeout"
    except Exception:
        return None, "gns3_node_detail_read_error"
    return _parse_gns3_port_inventory(node, target, interface_name)


async def _read_target_port(
    app: Any,
    project_id: str,
    node_id: str,
    interface_name: str,
    deadline: float,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, str | None]:
    target, error = await core._target_snapshot(app, project_id, node_id, deadline)
    if error or target is None:
        return None, None, error or "target_unknown"
    if not core._valid_uuid(target.get("template_id")):
        return None, None, "target_template_unknown"
    if target.get("node_type") not in _SUPPORTED_NODE_TYPES:
        return None, None, "unsupported_gns3_node_type"
    port, error = await _read_exact_gns3_port(app, target, interface_name, deadline)
    if error or port is None:
        return None, None, error or "gns3_port_unknown"
    return target, port, None


def _parse_interface_row(
    output: str, hostname: str, command: str, interface_name: str
) -> dict[str, Any] | None:
    rows = []
    for line in _lines_without_cli(output, hostname, command):
        fields = line.split()
        if fields and fields[0].casefold() == interface_name.casefold():
            rows.append(fields)
    if len(rows) != 1:
        return None
    fields = rows[0]
    if len(fields) < 6:
        return None
    if fields[4].casefold() == "administratively":
        if len(fields) != 7 or fields[5].casefold() != "down":
            return None
        status, protocol = "administratively down", fields[6]
    else:
        if len(fields) != 6:
            return None
        status, protocol = fields[4], fields[5]
    if status.casefold() not in {"up", "down", "administratively down"}:
        return None
    if protocol.casefold() not in {"up", "down"}:
        return None
    raw_address = fields[1]
    if raw_address.casefold() == "unassigned":
        address = None
    else:
        try:
            parsed = ipaddress.IPv4Address(raw_address)
        except ipaddress.AddressValueError:
            return None
        if str(parsed) != raw_address:
            return None
        address = str(parsed)
    return {
        "interface": fields[0],
        "ipv4_address": address,
        "interface_status": status[:48],
        "protocol_status": protocol[:32],
    }


def _parse_interface_config_inventory(
    output: str, hostname: str, command: str
) -> dict[str, dict[str, Any]] | None:
    if core._has_ios_error(output) or "--More--" in output:
        return None
    inventory: dict[str, dict[str, Any]] = {}
    current: str | None = None
    known_headers = (
        "Building configuration...",
        "Current configuration :",
        "!",
        "end",
    )
    for line in _lines_without_cli(output, hostname, command):
        stripped = line.strip()
        if not stripped or stripped == "!":
            current = None
            continue
        if stripped.casefold() == "end":
            break
        header = re.fullmatch(r"interface\s+(\S+)", stripped, flags=re.IGNORECASE)
        if header:
            name = header.group(1)
            key = name.casefold()
            if key in inventory:
                return None
            inventory[key] = {"name": name, "addresses": [], "no_address_count": 0}
            current = key
            continue
        if current is None:
            if any(stripped.startswith(item) for item in known_headers):
                continue
            return None
        stanza = inventory[current]
        if re.match(r"(?i)^no\s+ip\s+address\b", stripped):
            if stripped.casefold() != "no ip address":
                return None
            stanza["no_address_count"] += 1
            if stanza["no_address_count"] > 1:
                return None
            continue
        if re.match(r"(?i)^ip\s+unnumbered\b", stripped):
            return None
        if not re.match(r"(?i)^ip\s+address\b", stripped):
            continue
        address_match = re.fullmatch(
            r"ip\s+address\s+(\S+)\s+(\S+)(?:\s+(secondary))?",
            stripped,
            flags=re.IGNORECASE,
        )
        if address_match is None:
            return None
        raw_address, raw_mask, secondary = address_match.groups()
        try:
            address = ipaddress.IPv4Address(raw_address)
            network = ipaddress.IPv4Network(f"{address}/{raw_mask}", strict=False)
        except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, ValueError):
            return None
        if str(address) != raw_address or str(network.netmask) != raw_mask:
            return None
        if stanza["no_address_count"]:
            return None
        stanza["addresses"].append(
            {
                "address": str(address),
                "netmask": str(network.netmask),
                "network": network,
                "secondary": secondary is not None,
            }
        )
        if len(stanza["addresses"]) > 16:
            return None
    if not inventory or len(inventory) > _MAX_NODE_PORTS * 2:
        return None
    return inventory


def _address_state(
    interface_name: str,
    requested_address: str,
    requested_prefix: int,
    row: dict[str, Any],
    inventory: dict[str, dict[str, Any]],
) -> tuple[str, str | None, list[str]]:
    requested_network = ipaddress.IPv4Network(
        f"{requested_address}/{requested_prefix}", strict=False
    )
    target_config = inventory.get(interface_name.casefold())
    configured = target_config["addresses"] if target_config else []
    if target_config and len(configured) > 1:
        return "conflict", "interface_has_multiple_ipv4_assignments", []
    if configured and configured[0]["secondary"]:
        return "conflict", "interface_has_secondary_ipv4_assignment", []
    if target_config and target_config["no_address_count"] and configured:
        return "unknown", "interface_configuration_parser_disagrees", []
    observed_address = configured[0]["address"] if configured else None
    observed_mask = configured[0]["netmask"] if configured else None
    if row["ipv4_address"] != observed_address:
        return "unknown", "interface_config_and_oper_state_disagree", []

    overlaps = []
    for key, stanza in inventory.items():
        if key == interface_name.casefold():
            continue
        if any(address["network"].overlaps(requested_network) for address in stanza["addresses"]):
            overlaps.append(stanza["name"][:64])
    if overlaps:
        return "conflict", "requested_subnet_overlaps_existing_interface_network", sorted(overlaps)
    if not configured:
        return "absent", None, []
    if (
        observed_address == requested_address
        and observed_mask == str(requested_network.netmask)
    ):
        return "exact", None, []
    return "conflict", "interface_already_has_a_different_ipv4_assignment", []


async def _read_interface_state(
    app: Any,
    project_id: str,
    node_id: str,
    interface_name: str,
    address: str,
    prefix: int,
    attestations: dict[str, Any],
    deadline: float,
    operation_token: object,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, dict[str, Any] | None, str | None]:
    target, port, error = await _read_target_port(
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
        latest_target, latest_port, target_error = await _read_target_port(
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

    release = _observed_release(results["show_version"]["output"])
    if release is None or release != attestations["guest_release"]:
        return None, None, None, "ios_release_not_supported_or_attestation_mismatch"
    row = _parse_interface_row(
        results["interface_brief"]["output"],
        hostname,
        commands["interface_brief"],
        interface_name,
    )
    if row is None:
        return None, None, None, "ios_interface_row_unknown_or_ambiguous"
    inventory = _parse_interface_config_inventory(
        results["interface_config"]["output"], hostname, commands["interface_config"]
    )
    if inventory is None:
        return None, None, None, "ios_interface_configuration_inventory_unknown"
    state, state_reason, overlaps = _address_state(
        interface_name, address, prefix, row, inventory
    )
    current_target, current_port, error = await _read_target_port(
        app, project_id, node_id, interface_name, deadline
    )
    if error or current_target != target or current_port != port:
        return None, None, None, error or "target_or_port_changed_during_preflight"
    observed = {
        "prompt_hostname": hostname,
        "ios_release": release,
        "template_id": target["template_id"],
        "node_type": target["node_type"],
        "interface_name": interface_name,
        "interface_status": row["interface_status"],
        "protocol_status": row["protocol_status"],
        "current_ipv4_address": row["ipv4_address"],
        "requested_subnet_cidr": str(
            ipaddress.IPv4Network(f"{address}/{prefix}", strict=False)
        ),
        "address_state": state,
        "state_reason": state_reason,
        "overlapping_interfaces": overlaps,
        "output_fingerprints": {
            key: result["output_fingerprint"] for key, result in results.items()
        },
    }
    return target, port, observed, None


def _command_plan(interface_name: str, address: str, prefix: int) -> tuple[str, ...]:
    netmask = ipaddress.IPv4Network(f"0.0.0.0/{prefix}").netmask
    return (
        "configure terminal",
        f"interface {interface_name}",
        f"ip address {address} {netmask}",
        "end",
    )


def _plan_payload(
    definition: Any,
    target: dict[str, Any],
    port: dict[str, Any],
    observed: dict[str, Any],
    attestations: dict[str, Any],
    interface_name: str,
    address: str,
    prefix: int,
    commands: tuple[str, ...],
) -> dict[str, Any]:
    return {
        "workflow_id": _WORKFLOW_ID,
        "workflow_version": definition.version,
        "target": target,
        "gns3_port": port,
        "attestations": attestations,
        "requested": {
            "interface_name": interface_name,
            "ipv4_address": address,
            "prefix_length": prefix,
            "netmask": str(ipaddress.IPv4Network(f"0.0.0.0/{prefix}").netmask),
        },
        "observed": observed,
        "server_owned_commands": list(commands),
        "persistence": "running_configuration_only",
    }


def _result(
    status: str,
    definition: Any,
    project_id: str,
    node_id: str,
    target: dict[str, Any] | None,
    interface_name: str,
    address: str,
    prefix: int,
    reason: str | None = None,
    evidence: list[dict[str, Any]] | None = None,
) -> str:
    payload: dict[str, Any] = {
        "status": status,
        "workflow_id": _WORKFLOW_ID,
        "workflow_version": definition.version,
        "project_id": project_id,
        "node_id": node_id,
        "node_name": target.get("node_name") if target else None,
        "template_id": target.get("template_id") if target else None,
        "interface_name": interface_name,
        "requested_ipv4_address": address,
        "prefix_length": prefix,
        "netmask": str(ipaddress.IPv4Network(f"0.0.0.0/{prefix}").netmask),
        "raw_console_output_included": False,
        "persistence": "running_configuration_only",
        "interface_admin_state_changed": False,
        "reachability_verified": False,
    }
    if reason:
        payload["reason"] = reason
    if evidence is not None:
        payload["evidence"] = evidence
    return core._json(payload)


def _readback_evidence(
    definition: Any,
    project_id: str,
    node_id: str,
    interface_name: str,
    observed: dict[str, Any],
) -> list[dict[str, Any]]:
    commands = (
        ("show version", "show_version", "ios_15_release_matches_attestation"),
        (
            "show ip interface brief",
            "interface_brief",
            "exact_interface_address_and_state_observed",
        ),
        (
            "show running-config | section ^interface",
            "interface_config",
            "single_primary_ipv4_configuration_and_no_known_overlap_observed",
        ),
    )
    return [
        {
            "workflow_id": _WORKFLOW_ID,
            "workflow_version": definition.version,
            "project_id": project_id,
            "node_id": node_id,
            "operation_id": "verify_interface_ipv4",
            "command_id": key,
            "command_fingerprint": core._fingerprint(command, "console-command"),
            "output_fingerprint": observed["output_fingerprints"][output_key],
            "interface_name": interface_name,
            "status": "completed",
            "condition": condition,
            "raw_output_included": False,
        }
        for command, output_key, condition in commands
        for key in (output_key,)
    ]


async def workflow_run_ios_interface_ipv4_locked_impl(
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
    address = str(ipaddress.IPv4Address(parameters.ipv4_address))
    prefix = parameters.prefix_length
    try:
        target, port, observed, error = await _read_interface_state(
            app,
            project_id,
            node_id,
            interface_name,
            address,
            prefix,
            attestations,
            deadline,
            operation_token,
        )
    except asyncio.TimeoutError:
        target, port, observed, error = None, None, None, "preflight_timeout"
    if error or target is None or port is None or observed is None:
        return _result(
            "preflight_blocked", definition, project_id, node_id, target,
            interface_name, address, prefix, error or "preflight_unknown",
        )
    if observed["address_state"] == "exact":
        return _result(
            "already_satisfied", definition, project_id, node_id, target,
            interface_name, address, prefix,
            evidence=_readback_evidence(definition, project_id, node_id, interface_name, observed),
        )
    if observed["address_state"] != "absent":
        return _result(
            "preflight_blocked", definition, project_id, node_id, target,
            interface_name, address, prefix,
            observed.get("state_reason") or "interface_ipv4_state_not_safe",
        )

    commands = _command_plan(interface_name, address, prefix)
    plan = _plan_payload(
        definition, target, port, observed, attestations, interface_name, address, prefix, commands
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
                    "current_ipv4_address": observed["current_ipv4_address"],
                    "interface_status": observed["interface_status"],
                    "protocol_status": observed["protocol_status"],
                    "overlapping_interfaces": [],
                },
                "server_owned_commands": list(commands),
                "persistence": "running_configuration_only",
                "interface_admin_state_changed": False,
                "reachability_verified": False,
                "plan_sha256": plan_hash,
                "raw_console_output_included": False,
                "next_action": "Review the exact interface, address, and commands, then confirm with this plan_sha256.",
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
                    "The guest release, exact GNS3 port, interface state, or address plan changed; "
                    "review a fresh preview."
                ),
                "raw_console_output_included": False,
            }
        )

    try:
        current_target, current_port, current_observed, error = await _read_interface_state(
            app,
            project_id,
            node_id,
            interface_name,
            address,
            prefix,
            attestations,
            deadline,
            operation_token,
        )
    except asyncio.TimeoutError:
        current_target, current_port, current_observed, error = None, None, None, "confirmation_preflight_timeout"
    if (
        error
        or current_target != target
        or current_port != port
        or current_observed != observed
    ):
        return _result(
            "preflight_blocked", definition, project_id, node_id, current_target,
            interface_name, address, prefix, error or "plan_changed_before_dispatch",
        )

    evidence: list[dict[str, Any]] = []
    command_ids = (
        "enter_configuration",
        "select_data_interface",
        "assign_primary_ipv4",
        "exit_configuration",
    )
    prompts = (
        r"\(config\)#",
        r"\(config-if\)#",
        r"\(config-if\)#",
        r"#",
    )
    hostname = observed["prompt_hostname"]
    for index, command in enumerate(commands):
        try:
            ensure_mutations_allowed("Cisco IOS interface IPv4 workflow")
        except Exception:
            return _result(
                "blocked_by_policy" if index == 0 else "uncertain",
                definition, project_id, node_id, target, interface_name, address, prefix,
                "mutation_policy_changed_or_unavailable", evidence,
            )
        latest_target, latest_port, error = await _read_target_port(
            app, project_id, node_id, interface_name, deadline
        )
        if error or latest_target != target or latest_port != port:
            return _result(
                "preflight_blocked" if index < 2 else "uncertain",
                definition, project_id, node_id, target, interface_name, address, prefix,
                error or "target_or_port_changed_before_dispatch", evidence,
            )
        wait_pattern = rf"(?m)^{re.escape(hostname)}{prompts[index]}\s*$"
        result, command_error = await core._run_console_command(
            app, target, command, wait_pattern, deadline, operation_token,
            mutation=True,
        )
        if command_error or result is None:
            return _result(
                "preflight_blocked" if index < 2 else "uncertain",
                definition, project_id, node_id, target, interface_name, address, prefix,
                command_error or "console_command_outcome_unknown", evidence,
            )
        evidence.append(
            {
                "workflow_id": _WORKFLOW_ID,
                "workflow_version": definition.version,
                "project_id": project_id,
                "node_id": node_id,
                "operation_id": "configure_interface_ipv4" if index == 2 else "workflow_control",
                "command_id": command_ids[index],
                "command_fingerprint": core._fingerprint(command, "console-command"),
                "output_fingerprint": result["output_fingerprint"],
                "status": "completed",
                "condition": "expected_ios_prompt_observed_without_known_error",
                "raw_output_included": False,
            }
        )

    try:
        final_target, final_port, final_observed, error = await _read_interface_state(
            app,
            project_id,
            node_id,
            interface_name,
            address,
            prefix,
            attestations,
            deadline,
            operation_token,
        )
    except asyncio.TimeoutError:
        final_target, final_port, final_observed, error = None, None, None, "readback_timeout"
    if (
        error
        or final_target != target
        or final_port != port
        or final_observed is None
        or final_observed["address_state"] != "exact"
    ):
        return _result(
            "uncertain", definition, project_id, node_id, target, interface_name,
            address, prefix, error or "exact_interface_ipv4_readback_not_observed", evidence,
        )
    evidence.extend(
        _readback_evidence(definition, project_id, node_id, interface_name, final_observed)
    )
    result = _result(
        "completed", definition, project_id, node_id, target,
        interface_name, address, prefix, evidence=evidence,
    )
    payload = core._parse_console_json(result)
    if payload is None:
        return result
    payload.update(
        {
            "ios_release": final_observed["ios_release"],
            "gns3_port": port,
            "interface_status": final_observed["interface_status"],
            "protocol_status": final_observed["protocol_status"],
            "observed_ipv4_address": final_observed["current_ipv4_address"],
            "message": "The exact primary IPv4 address and netmask were observed on the selected interface.",
        }
    )
    return core._json(payload)
