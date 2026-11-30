"""Bounded Cisco IOS static IPv4 route workflow."""

from __future__ import annotations

import asyncio
import hmac
import ipaddress
import re
from typing import Any

from mutation_policy import ensure_mutations_allowed
from workflow_catalog import IOS_STATIC_IPV4_ROUTE_WORKFLOW_ID
from tools import workflow_runner_tools as core


_WORKFLOW_ID = IOS_STATIC_IPV4_ROUTE_WORKFLOW_ID
_SUPPORTED_NODE_TYPES = frozenset({"dynamips", "iou", "qemu"})
_IOS_VERSION_LINE = re.compile(
    r"(?im)^\s*Cisco IOS Software\b[^\r\n]*?\bVersion\s+"
    r"([0-9][A-Za-z0-9()./+_-]{0,63})"
)
_ROUTE_ENTRY = re.compile(r"(?im)^\s*Routing entry for\s+([^\s]+)")
_ROUTE_PROTOCOL = re.compile(r'(?im)^\s*Known via\s+"([^"]+)"')
_IPV4_TOKEN = re.compile(r"(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9.])")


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
    if not release.startswith("15."):
        return None
    return release


def _parse_static_route_config(
    output: str, hostname: str, command: str, wanted: ipaddress.IPv4Network
) -> tuple[str, str | None]:
    matching_routes: list[str | None] = []
    for line in _lines_without_cli(output, hostname, command):
        fields = line.split()
        if len(fields) < 2 or fields[0].casefold() != "ip" or fields[1].casefold() != "route":
            return "unknown", None
        offset = 2
        is_vrf = len(fields) > 2 and fields[2].casefold() == "vrf"
        if is_vrf:
            if len(fields) < 7:
                return "unknown", None
            offset = 4
        if len(fields) < offset + 2:
            return "unknown", None
        try:
            network = ipaddress.IPv4Network(
                f"{fields[offset]}/{fields[offset + 1]}", strict=True
            )
        except ValueError:
            return "unknown", None
        if is_vrf or network != wanted:
            continue
        if len(fields) != offset + 3:
            matching_routes.append(None)
            continue
        try:
            next_hop = str(ipaddress.IPv4Address(fields[offset + 2]))
        except ipaddress.AddressValueError:
            matching_routes.append(None)
            continue
        matching_routes.append(next_hop)
    if not matching_routes:
        return "absent", None
    if len(matching_routes) == 1 and matching_routes[0] is not None:
        return "exact", matching_routes[0]
    return "conflict", None


def _parse_route_table(
    output: str,
    hostname: str,
    command: str,
    exact_network: ipaddress.IPv4Network | None = None,
) -> tuple[str, ipaddress.IPv4Network | None, frozenset[str]]:
    lines = _lines_without_cli(output, hostname, command)
    entries = []
    for index, line in enumerate(lines):
        match = _ROUTE_ENTRY.match(line)
        if not match:
            continue
        try:
            entry_network = ipaddress.IPv4Network(match.group(1), strict=False)
        except ValueError:
            return "unknown", None, frozenset()
        entries.append((index, entry_network))
    if not entries:
        if any("network not in table" in line.casefold() for line in lines):
            return "absent", None, frozenset()
        return "unknown", None, frozenset()

    all_entries = entries
    if exact_network is not None:
        entries = [entry for entry in all_entries if entry[1] == exact_network]
        if not entries:
            return "absent", None, frozenset()
    if len(entries) != 1:
        return "unknown", None, frozenset()
    start, network = entries[0]
    following_entries = [index for index, _ in all_entries if index > start]
    end = min(following_entries) if following_entries else len(lines)
    route_lines = lines[start:end]
    protocols = _ROUTE_PROTOCOL.findall("\n".join(route_lines))
    if len(set(protocols)) != 1:
        return "unknown", network, frozenset()
    protocol = protocols[0].casefold()
    gateways: set[str] = set()
    descriptor_section = False
    for line in route_lines:
        if line.casefold().startswith("routing descriptor blocks:"):
            descriptor_section = True
            continue
        if descriptor_section and line.casefold().startswith("route metric"):
            descriptor_section = False
        via_matches = _IPV4_TOKEN.findall(line)
        if re.search(r"\bvia\s+", line, re.IGNORECASE):
            gateways.update(via_matches)
        elif descriptor_section:
            match = re.fullmatch(r"\*?\s*((?:[0-9]{1,3}\.){3}[0-9]{1,3})", line)
            if match:
                gateways.add(match.group(1))
    return protocol, network, frozenset(gateways)


def _route_command_plan(
    network: ipaddress.IPv4Network, next_hop: str
) -> tuple[str, ...]:
    return (
        "configure terminal",
        f"ip route {network.network_address} {network.netmask} {next_hop}",
        "end",
    )


def _route_state_ready(observed: dict[str, Any]) -> tuple[bool, str | None]:
    if observed["route_config_state"] == "conflict":
        return False, "same_prefix_static_route_conflict"
    if observed["route_config_state"] == "unknown":
        return False, "static_route_config_unknown"
    if observed["route_config_state"] == "exact":
        if (
            observed["route_config_next_hop"] == observed["next_hop_ipv4"]
            and observed["destination_route_protocol"] == "static"
            and observed["destination_route_network"] == observed["destination_network_cidr"]
            and observed["destination_route_next_hops"] == [observed["next_hop_ipv4"]]
            and observed["next_hop_connected"]
        ):
            return True, "already_satisfied"
        return False, "configured_route_not_active_or_disagrees"
    if observed["destination_route_protocol"] == "unknown":
        return False, "destination_route_unknown"
    if observed["destination_route_protocol"] not in {"absent"}:
        return False, "destination_route_already_exists"
    if not observed["next_hop_connected"]:
        return False, "next_hop_not_directly_connected"
    return True, None


async def _read_route_state(
    app: Any,
    project_id: str,
    node_id: str,
    attestations: dict[str, Any],
    network: ipaddress.IPv4Network,
    next_hop: str,
    deadline: float,
    operation_token: object,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, str | None]:
    target, error = await core._target_snapshot(app, project_id, node_id, deadline)
    if error or target is None:
        return None, None, error or "target_unknown"
    if not core._valid_uuid(target.get("template_id")):
        return None, None, "target_template_unknown"
    if target.get("node_type") not in _SUPPORTED_NODE_TYPES:
        return None, None, "unsupported_gns3_node_type"
    hostname, error = await core._read_prompt(app, target, deadline, operation_token)
    if error or not hostname:
        return None, None, error or "normal_prompt_not_observed"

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
        return None, None, "console_read_timeout"
    except Exception:
        return None, None, "console_read_error"
    if not isinstance(drained, str):
        return None, None, "console_read_error"
    try:
        if len(drained.encode("utf-8")) > core._MAX_CONSOLE_OUTPUT_BYTES:
            return None, None, "console_output_too_large"
    except UnicodeEncodeError:
        return None, None, "console_output_invalid_encoding"
    drained_payload = core._parse_console_json(drained)
    if drained_payload and drained_payload.get("error"):
        return None, None, "console_unavailable"

    current_target, error = await core._target_snapshot(app, project_id, node_id, deadline)
    if error or current_target != target:
        return None, None, error or "target_changed_during_preflight"

    commands = {
        "show_version": "show version",
        "route_config": "show running-config | include ^ip route",
        "destination_route": (
            f"show ip route {network.network_address} {network.netmask} longer-prefixes"
        ),
        "next_hop_route": f"show ip route {next_hop}",
    }
    results: dict[str, dict[str, Any]] = {}
    prompt = core._show_prompt_pattern(hostname)
    for key, command in commands.items():
        target_now, target_error = await core._target_snapshot(
            app, project_id, node_id, deadline
        )
        if target_error or target_now != target:
            return None, None, target_error or "target_changed_during_preflight"
        result, command_error = await core._run_console_command(
            app, target, command, prompt, deadline, operation_token
        )
        if command_error or result is None:
            return None, None, command_error or f"{key}_unreadable"
        if core._prompt_state(result["output"]) != ("privileged_prompt", hostname):
            return None, None, "normal_prompt_not_observed_after_read"
        results[key] = result

    version = _observed_release(results["show_version"]["output"])
    if version is None or version != attestations["guest_release"]:
        return None, None, "ios_release_not_supported_or_attestation_mismatch"

    route_config_state, route_config_next_hop = _parse_static_route_config(
        results["route_config"]["output"],
        hostname,
        commands["route_config"],
        network,
    )
    dest_protocol, dest_network, dest_hops = _parse_route_table(
        results["destination_route"]["output"],
        hostname,
        commands["destination_route"],
        exact_network=network,
    )
    hop_protocol, hop_network, _ = _parse_route_table(
        results["next_hop_route"]["output"], hostname, commands["next_hop_route"]
    )
    next_hop_connected = (
        hop_protocol == "connected"
        and hop_network is not None
        and ipaddress.IPv4Address(next_hop) in hop_network
    )
    observed = {
        "prompt_hostname": hostname,
        "ios_release": version,
        "template_id": target["template_id"],
        "node_type": target["node_type"],
        "destination_network_cidr": str(network),
        "next_hop_ipv4": next_hop,
        "route_config_state": route_config_state,
        "route_config_next_hop": route_config_next_hop,
        "destination_route_protocol": dest_protocol,
        "destination_route_network": str(dest_network) if dest_network else None,
        "destination_route_next_hops": sorted(dest_hops),
        "next_hop_connected": next_hop_connected,
        "output_fingerprints": {
            key: result["output_fingerprint"] for key, result in results.items()
        },
    }
    final_target, error = await core._target_snapshot(app, project_id, node_id, deadline)
    if error or final_target != target:
        return None, None, error or "target_changed_during_preflight"
    return target, observed, None


def _plan_payload(
    workflow_id: str,
    definition: Any,
    target: dict[str, Any],
    observed: dict[str, Any],
    attestations: dict[str, Any],
    network: ipaddress.IPv4Network,
    next_hop: str,
    commands: tuple[str, ...],
) -> dict[str, Any]:
    return {
        "workflow_id": workflow_id,
        "workflow_version": definition.version,
        "target": target,
        "attestations": attestations,
        "requested": {
            "destination_network": str(network.network_address),
            "prefix_length": network.prefixlen,
            "next_hop_ipv4": next_hop,
        },
        "observed": observed,
        "server_owned_commands": list(commands),
        "persistence": "running_configuration_only",
    }


def _result(
    status: str,
    workflow_id: str,
    definition: Any,
    project_id: str,
    node_id: str,
    target: dict[str, Any] | None,
    network: ipaddress.IPv4Network,
    next_hop: str,
    reason: str | None = None,
    evidence: list[dict[str, Any]] | None = None,
) -> str:
    payload: dict[str, Any] = {
        "status": status,
        "workflow_id": workflow_id,
        "workflow_version": definition.version,
        "project_id": project_id,
        "node_id": node_id,
        "node_name": target.get("node_name") if target else None,
        "template_id": target.get("template_id") if target else None,
        "requested": {
            "destination_network": str(network.network_address),
            "prefix_length": network.prefixlen,
            "next_hop_ipv4": next_hop,
        },
        "raw_console_output_included": False,
        "persistence": "running_configuration_only",
    }
    if reason:
        payload["reason"] = reason
    if evidence is not None:
        payload["evidence"] = evidence
    return core._json(payload)


def _route_readback_evidence(
    workflow_id: str,
    definition: Any,
    project_id: str,
    node_id: str,
    observed: dict[str, Any],
    network: ipaddress.IPv4Network,
    next_hop: str,
) -> list[dict[str, Any]]:
    commands = (
        (
            "read_back_static_route_configuration",
            "show running-config | include ^ip route",
            "route_config",
            "exact_global_static_route_configuration_observed",
        ),
        (
            "read_back_active_route_table_entry",
            f"show ip route {network.network_address} {network.netmask} longer-prefixes",
            "destination_route",
            "exact_static_route_and_next_hop_active",
        ),
        (
            "verify_directly_connected_next_hop",
            f"show ip route {next_hop}",
            "next_hop_route",
            "next_hop_in_connected_network",
        ),
    )
    return [
        {
            "workflow_id": workflow_id,
            "workflow_version": definition.version,
            "project_id": project_id,
            "node_id": node_id,
            "operation_id": "verify_static_ipv4_route",
            "command_id": command_id,
            "command_fingerprint": core._fingerprint(command, "console-command"),
            "output_fingerprint": observed["output_fingerprints"][output_key],
            "status": "completed",
            "condition": condition,
            "raw_output_included": False,
        }
        for command_id, command, output_key, condition in commands
    ]


async def workflow_run_ios_static_route_locked_impl(
    app: Any,
    workflow_id: str,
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
    try:
        network = ipaddress.IPv4Network(
            f"{parameters.destination_network}/{parameters.prefix_length}", strict=True
        )
        next_hop = str(ipaddress.IPv4Address(parameters.next_hop_ipv4))
    except (AttributeError, ValueError):
        return core._json({"status": "invalid_parameters", "message": "The strict IPv4 route parameters are invalid."})

    try:
        target, observed, error = await _read_route_state(
            app,
            project_id,
            node_id,
            attestations,
            network,
            next_hop,
            deadline,
            operation_token,
        )
    except asyncio.TimeoutError:
        target, observed, error = None, None, "preflight_timeout"
    if error or target is None or observed is None:
        return _result(
            "preflight_blocked", workflow_id, definition, project_id, node_id,
            target, network, next_hop, error or "preflight_unknown",
        )

    ready, state = _route_state_ready(observed)
    if state == "already_satisfied":
        return _result(
            "already_satisfied", workflow_id, definition, project_id, node_id,
            target, network, next_hop,
            evidence=_route_readback_evidence(
                workflow_id,
                definition,
                project_id,
                node_id,
                observed,
                network,
                next_hop,
            ),
        )
    if not ready:
        return _result(
            "preflight_blocked", workflow_id, definition, project_id, node_id,
            target, network, next_hop, state or "route_state_not_safe",
        )

    commands = _route_command_plan(network, next_hop)
    plan = _plan_payload(
        workflow_id, definition, target, observed, attestations, network, next_hop, commands
    )
    plan_hash = core._fingerprint(plan, "workflow-plan")
    if not confirm:
        return core._json({
            "status": "preview_ready",
            "workflow_id": workflow_id,
            "workflow_version": definition.version,
            "project_id": project_id,
            "node_id": node_id,
            "node_name": target["node_name"],
            "template_id": target["template_id"],
            "requested": plan["requested"],
            "observed": {
                "ios_release": observed["ios_release"],
                "next_hop_connected": True,
                "destination_route": "absent",
                "matching_static_route": "absent",
            },
            "server_owned_commands": list(commands),
            "persistence": "running_configuration_only",
            "plan_sha256": plan_hash,
            "raw_console_output_included": False,
            "next_action": "Review the exact route and commands, then confirm with this plan_sha256.",
        })
    if not isinstance(expected_plan_sha256, str) or not hmac.compare_digest(
        expected_plan_sha256.casefold(), plan_hash
    ):
        return core._json({
            "status": "plan_changed",
            "workflow_id": workflow_id,
            "project_id": project_id,
            "node_id": node_id,
            "plan_sha256": plan_hash,
            "message": "The guest version, target, connected next hop, or route table changed; review a fresh preview.",
            "raw_console_output_included": False,
        })

    try:
        current_target, current_observed, error = await _read_route_state(
            app,
            project_id,
            node_id,
            attestations,
            network,
            next_hop,
            deadline,
            operation_token,
        )
    except asyncio.TimeoutError:
        current_target, current_observed, error = None, None, "confirmation_preflight_timeout"
    if error or current_target != target or current_observed != observed:
        return _result(
            "preflight_blocked", workflow_id, definition, project_id, node_id,
            current_target, network, next_hop, error or "plan_changed_before_dispatch",
        )

    evidence: list[dict[str, Any]] = []
    hostname = observed["prompt_hostname"]
    command_ids = (
        "enter_configuration",
        "add_static_route",
        "exit_configuration",
    )
    for index, command in enumerate(commands):
        if index == 1:
            try:
                ensure_mutations_allowed("Cisco IOS static route workflow")
            except Exception:
                return _result(
                    "uncertain",
                    workflow_id,
                    definition,
                    project_id,
                    node_id,
                    target,
                    network,
                    next_hop,
                    "mutation_policy_changed_or_unavailable",
                    evidence,
                )
        current_target, target_error = await core._target_snapshot(
            app, project_id, node_id, deadline
        )
        if target_error or current_target != target:
            return _result(
                "uncertain" if index > 1 else "preflight_blocked",
                workflow_id, definition, project_id, node_id, target, network,
                next_hop, target_error or "target_changed_before_dispatch", evidence,
            )
        wait_pattern = (
            rf"(?m)^{re.escape(hostname)}\(config\)#\s*$"
            if index < 2
            else core._show_prompt_pattern(hostname)
        )
        result, command_error = await core._run_console_command(
            app, target, command, wait_pattern, deadline, operation_token,
            mutation=True,
        )
        if command_error or result is None:
            if index < 2:
                return _result(
                    "preflight_blocked" if index == 0 else "uncertain",
                    workflow_id, definition, project_id, node_id, target, network,
                    next_hop, command_error or "console_command_error", evidence,
                )
            break
        evidence.append({
            "operation_id": "configure_static_ipv4_route" if index == 1 else "workflow_control",
            "command_id": command_ids[index],
            "command_fingerprint": core._fingerprint(command, "console-command"),
            "output_fingerprint": result["output_fingerprint"],
            "status": "completed",
            "raw_output_included": False,
        })

    if len(evidence) < len(commands):
        return _result(
            "uncertain", workflow_id, definition, project_id, node_id, target,
            network, next_hop, "dispatch_or_prompt_outcome_uncertain", evidence,
        )

    try:
        final_target, final_observed, error = await _read_route_state(
            app,
            project_id,
            node_id,
            attestations,
            network,
            next_hop,
            deadline,
            operation_token,
        )
    except asyncio.TimeoutError:
        final_target, final_observed, error = None, None, "readback_timeout"
    if error or final_target != target or final_observed is None:
        return _result(
            "uncertain", workflow_id, definition, project_id, node_id, target,
            network, next_hop, error or "readback_target_changed", evidence,
        )
    final_ready, final_state = _route_state_ready(final_observed)
    if not final_ready or final_state == "already_satisfied":
        # The exact route must be active and uniquely present after this dispatch.
        if final_state == "already_satisfied":
            evidence.extend(
                _route_readback_evidence(
                    workflow_id,
                    definition,
                    project_id,
                    node_id,
                    final_observed,
                    network,
                    next_hop,
                )
            )
            return _result(
                "completed", workflow_id, definition, project_id, node_id, target,
                network, next_hop, evidence=evidence,
            )
        return _result(
            "uncertain", workflow_id, definition, project_id, node_id, target,
            network, next_hop, final_state or "route_readback_disagrees", evidence,
        )
    return _result(
        "uncertain", workflow_id, definition, project_id, node_id, target,
        network, next_hop, "route_readback_not_satisfied", evidence,
    )
