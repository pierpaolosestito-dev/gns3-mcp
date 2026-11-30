"""Strict RouterOS IPv4 workflow runner used by workflow_runner_tools."""

from __future__ import annotations

import asyncio
import hmac
import ipaddress
import json
import re
import time
from typing import Any

from mutation_policy import MutationPolicyError, ensure_mutations_allowed
from tools.console_tools import read_console_impl, send_and_wait_console_impl
from workflow_catalog import ROUTEROS_MANAGEMENT_IPV4_WORKFLOW_ID

from tools.workflow_runner_tools import (
    _COMMAND_TIMEOUT_SECONDS,
    _MAX_CONSOLE_OUTPUT_BYTES,
    _PROMPT_WAIT_SECONDS,
    _bounded,
    _fingerprint,
    _json,
    _parse_console_json,
    _remaining,
    _target_snapshot,
)


_WORKFLOW_ID = ROUTEROS_MANAGEMENT_IPV4_WORKFLOW_ID
_INTERFACE = "ether1"
_VERSION_COMMAND = ":put [/system/resource/get version]"
_INTERFACE_COMMAND = (
    ':put [:serialize to=json [/interface/print as-value '
    'proplist=name,type where name="ether1"]]'
)
_BRIDGE_PORTS_COMMAND = (
    ':put [:serialize to=json [/interface/bridge/port/print as-value '
    'proplist=interface where interface="ether1"]]'
)
_ALL_ADDRESSES_COMMAND = (
    ':put [:serialize to=json [/ip/address/print as-value '
    'proplist=address,interface,actual-interface where interface="ether1"]]'
)
_USABLE_ADDRESSES_COMMAND = (
    ':put [:serialize to=json [/ip/address/print as-value '
    'proplist=address,interface,actual-interface where interface="ether1" '
    '&& disabled=no && dynamic=no && invalid=no]]'
)
_PROMPT_PATTERN = r"(?m)^\[[^\r\n]{1,128}\] >\s*$"
_PROMPT_RE = re.compile(r"^\[([^\r\n\]]{1,128})\] >\s*$")
_VERSION_RE = re.compile(r"^(7)\.(\d+)(?:\.(\d+))? \((stable|long-term)\)$")
_COMMAND_ERROR_RE = re.compile(
    r"(?im)^\s*(?:bad command name|syntax error|failure:\s*|expected end of command|"
    r"input does not match|no such item|invalid value|expected value|"
    r"not enough permissions|permission denied)\b"
)


def _prompt_from_output(output: str) -> tuple[str | None, str | None]:
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    if not lines:
        return None, "prompt_missing"
    if any(re.fullmatch(r"(?i)(?:login|username|password)\s*:", line) for line in lines[-3:]):
        return None, "login_challenge"
    match = _PROMPT_RE.fullmatch(lines[-1])
    if match is None:
        return None, "root_menu_prompt_not_observed"
    identity = match.group(1)
    if identity.count("@") != 1:
        return None, "prompt_identity_unknown"
    user, system_identity = identity.split("@", 1)
    if not user.strip() or not system_identity.strip():
        return None, "prompt_identity_unknown"
    return lines[-1], None


async def _read_routeros_prompt(
    app: Any, target: dict[str, Any], deadline: float, operation_token: object
) -> tuple[str | None, str | None]:
    try:
        raw = await _bounded(
            read_console_impl(
                app,
                target["node_name"],
                mode="last_page",
                _console_operation_token=operation_token,
            ),
            deadline,
            12.0,
        )
    except asyncio.TimeoutError:
        return None, "console_read_timeout"
    except Exception:
        return None, "console_read_error"
    if not isinstance(raw, str):
        return None, "console_read_error"
    try:
        if len(raw.encode("utf-8")) > _MAX_CONSOLE_OUTPUT_BYTES:
            return None, "console_output_too_large"
    except UnicodeEncodeError:
        return None, "console_output_invalid_encoding"
    payload = _parse_console_json(raw)
    if payload and payload.get("error"):
        return None, "console_unavailable"
    output = payload.get("output") if payload and isinstance(payload.get("output"), str) else raw
    prompt, error = _prompt_from_output(output)
    if prompt:
        return prompt, None
    if error in {"login_challenge", "prompt_identity_unknown"}:
        return None, error

    try:
        response = await _bounded(
            send_and_wait_console_impl(
                app,
                target["node_name"],
                command=None,
                wait_pattern=_PROMPT_PATTERN,
                timeout=_PROMPT_WAIT_SECONDS,
                _console_operation_token=operation_token,
            ),
            deadline,
            _PROMPT_WAIT_SECONDS + 2.0,
        )
    except asyncio.TimeoutError:
        return None, "prompt_wait_timeout"
    except Exception:
        return None, "prompt_wait_error"
    wait_payload = _parse_console_json(response)
    if not wait_payload or not isinstance(wait_payload.get("output"), str):
        return None, "prompt_wait_error"
    prompt, error = _prompt_from_output(wait_payload["output"])
    if error or not prompt:
        return None, error or "root_menu_prompt_not_observed"
    if wait_payload.get("timeout_occurred") is True or wait_payload.get("pattern_found") is not True:
        return None, "prompt_wait_timeout"
    return prompt, None


async def _run_routeros_command(
    app: Any,
    target: dict[str, Any],
    prompt: str,
    command: str,
    deadline: float,
    operation_token: object,
    mutation: bool = False,
) -> tuple[dict[str, Any] | None, str | None]:
    try:
        response = await _bounded(
            send_and_wait_console_impl(
                app,
                target["node_name"],
                command=command + "\n",
                wait_pattern=rf"(?m)^{re.escape(prompt)}\s*$",
                timeout=_COMMAND_TIMEOUT_SECONDS,
                raw=True,
                handle_pagination=False,
                _console_operation_token=operation_token,
                _operation_mutation=mutation,
            ),
            deadline,
            _COMMAND_TIMEOUT_SECONDS + 2.0,
        )
    except asyncio.TimeoutError:
        return None, "console_command_timeout"
    except MutationPolicyError:
        return None, "blocked_by_policy"
    except Exception:
        return None, "console_command_error"
    payload = _parse_console_json(response)
    if not payload or not isinstance(payload.get("output"), str):
        return None, "console_response_invalid"
    output = payload["output"]
    try:
        if len(output.encode("utf-8")) > _MAX_CONSOLE_OUTPUT_BYTES:
            return None, "console_output_too_large"
    except UnicodeEncodeError:
        return None, "console_output_invalid_encoding"
    if payload.get("send_status") == "uncertain":
        return None, "console_send_uncertain"
    if payload.get("send_status") == "not_sent":
        return None, "console_send_not_sent"
    if payload.get("error"):
        return None, payload["error"] if payload.get("status") == "uncertain" else "console_command_error"
    if payload.get("timeout_occurred") is True or payload.get("pattern_found") is not True:
        return None, "console_prompt_not_observed"
    if _COMMAND_ERROR_RE.search(output):
        return None, "guest_command_reported_error"
    if _prompt_from_output(output)[0] != prompt:
        return None, "root_menu_prompt_changed"
    return {"output": output, "output_fingerprint": _fingerprint(output, "console-output")}, None


def _strict_json_array(output: str) -> list[dict[str, Any]] | None:
    def reject_constant(value: str) -> None:
        raise ValueError(f"unsupported JSON constant: {value}")

    parsed_values: list[Any] = []
    for line in output.splitlines():
        candidate = line.strip()
        if not candidate or _PROMPT_RE.fullmatch(candidate):
            continue
        if not candidate.startswith("["):
            continue
        try:
            parsed = json.loads(candidate, parse_constant=reject_constant)
        except (json.JSONDecodeError, ValueError):
            return None
        if not isinstance(parsed, list):
            return None
        parsed_values.append(parsed)
    if len(parsed_values) != 1:
        return None
    result = parsed_values[0]
    if len(result) > 4096 or any(not isinstance(item, dict) for item in result):
        return None
    return result


def _parse_version(output: str) -> tuple[str | None, str | None]:
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    matches: list[tuple[str, re.Match[str]]] = []
    for line in lines:
        match = _VERSION_RE.fullmatch(line)
        if match:
            matches.append((line, match))
    if len(matches) != 1:
        return None, "routeros_version_unknown"
    version, match = matches[0]
    major, minor = int(match.group(1)), int(match.group(2))
    if major != 7 or minor < 13:
        return version, "routeros_release_unsupported"
    return version, None


def _parse_interface_rows(rows: list[dict[str, Any]]) -> dict[str, str] | None:
    if len(rows) != 1:
        return None
    row = rows[0]
    name = row.get("name")
    interface_type = row.get("type")
    if name != _INTERFACE or not isinstance(interface_type, str) or interface_type.casefold() != "ether":
        return None
    return {"name": name, "type": interface_type}


def _parse_address_rows(rows: list[dict[str, Any]]) -> list[dict[str, str]] | None:
    parsed_rows: list[dict[str, str]] = []
    for row in rows:
        interface = row.get("interface")
        address_text = row.get("address")
        actual_interface = row.get("actual-interface")
        if interface != _INTERFACE or not isinstance(address_text, str):
            return None
        if not isinstance(actual_interface, str) or actual_interface != _INTERFACE:
            return None
        try:
            parsed_address = ipaddress.IPv4Interface(address_text)
        except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, ValueError):
            return None
        if str(parsed_address) != address_text:
            return None
        parsed_rows.append(
            {
                "interface": interface,
                "actual_interface": actual_interface,
                "address": str(parsed_address.ip),
                "prefix_length": str(parsed_address.network.prefixlen),
            }
        )
    return parsed_rows


def _same_address_record(left: dict[str, str], right: dict[str, str]) -> bool:
    return all(left.get(key) == right.get(key) for key in ("interface", "actual_interface", "address", "prefix_length"))


async def _observe_routeros_state(
    app: Any,
    project_id: str,
    node_id: str,
    deadline: float,
    operation_token: object,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, str | None]:
    target, error = await _target_snapshot(app, project_id, node_id, deadline)
    if error or target is None:
        return None, None, error or "target_unknown"
    prompt, prompt_error = await _read_routeros_prompt(app, target, deadline, operation_token)
    if prompt_error or not prompt:
        return None, None, prompt_error or "normal_routeros_prompt_not_observed"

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
    drained_payload = _parse_console_json(drained)
    if drained_payload and drained_payload.get("error"):
        return None, None, "console_unavailable"

    fingerprints: dict[str, str] = {}

    async def read_command(command_id: str, command: str) -> tuple[str | None, str | None]:
        current_target, target_error = await _target_snapshot(app, project_id, node_id, deadline)
        if target_error or current_target != target:
            return None, target_error or "target_changed_during_preflight"
        result, command_error = await _run_routeros_command(
            app, target, prompt, command, deadline, operation_token
        )
        if command_error or result is None:
            return None, command_error or "console_command_unknown"
        fingerprints[command_id] = result["output_fingerprint"]
        return result["output"], None

    version_output, error = await read_command("read_routeros_version", _VERSION_COMMAND)
    if error or version_output is None:
        return None, None, error or "routeros_version_unreadable"
    version, error = _parse_version(version_output)
    if error or not version:
        return None, None, error or "routeros_version_unknown"

    interface_output, error = await read_command("inspect_management_interface", _INTERFACE_COMMAND)
    if error or interface_output is None:
        return None, None, error or "management_interface_unreadable"
    interface_rows = _strict_json_array(interface_output)
    if interface_rows is None:
        return None, None, "management_interface_json_unknown"
    interface = _parse_interface_rows(interface_rows)
    if interface is None:
        return None, None, "management_interface_missing_ambiguous_or_unsupported"

    bridge_output, error = await read_command("inspect_management_bridge_membership", _BRIDGE_PORTS_COMMAND)
    if error or bridge_output is None:
        return None, None, error or "bridge_port_state_unreadable"
    bridge_rows = _strict_json_array(bridge_output)
    if bridge_rows is None or any(row.get("interface") != _INTERFACE for row in bridge_rows):
        return None, None, "bridge_port_json_unknown"
    if bridge_rows:
        return None, None, "management_interface_is_bridge_port"

    address_output, error = await read_command("inspect_management_addresses", _ALL_ADDRESSES_COMMAND)
    if error or address_output is None:
        return None, None, error or "management_addresses_unreadable"
    address_rows = _strict_json_array(address_output)
    if address_rows is None:
        return None, None, "management_address_json_unknown"
    all_addresses = _parse_address_rows(address_rows)
    if all_addresses is None:
        return None, None, "management_address_record_unknown"

    usable_output, error = await read_command("inspect_usable_management_addresses", _USABLE_ADDRESSES_COMMAND)
    if error or usable_output is None:
        return None, None, error or "usable_management_addresses_unreadable"
    usable_rows = _strict_json_array(usable_output)
    if usable_rows is None:
        return None, None, "usable_management_address_json_unknown"
    usable_addresses = _parse_address_rows(usable_rows)
    if usable_addresses is None:
        return None, None, "usable_management_address_record_unknown"
    for usable in usable_addresses:
        if not any(_same_address_record(usable, observed) for observed in all_addresses):
            return None, None, "address_inventories_disagree"

    return target, {
        "prompt": prompt,
        "routeros_version": version,
        "interface_type": interface["type"],
        "bridge_port_count": len(bridge_rows),
        "all_address_count": len(all_addresses),
        "usable_address_count": len(usable_addresses),
        "all_addresses": all_addresses,
        "usable_addresses": usable_addresses,
        "command_output_fingerprints": fingerprints,
    }, None


def _address_state(
    observed: dict[str, Any], address: str, prefix: int
) -> str:
    all_addresses = observed["all_addresses"]
    usable_addresses = observed["usable_addresses"]
    if not all_addresses:
        return "empty"
    if len(all_addresses) != 1 or len(usable_addresses) != 1:
        return "conflict"
    record = all_addresses[0]
    if (
        record["address"] == address
        and record["prefix_length"] == str(prefix)
        and _same_address_record(record, usable_addresses[0])
    ):
        return "already_satisfied"
    return "conflict"


def _routeros_command(address: str, prefix: int) -> str:
    return f"/ip/address/add address={address}/{prefix} interface={_INTERFACE}"


def _routeros_plan(
    target: dict[str, Any],
    observed: dict[str, Any],
    attestations: dict[str, str],
    address: str,
    prefix: int,
    command: str,
    workflow_version: str,
) -> dict[str, Any]:
    return {
        "workflow_id": _WORKFLOW_ID,
        "workflow_version": workflow_version,
        "target": target,
        "attestations": attestations,
        "requested": {"ipv4_address": address, "prefix_length": prefix},
        "observed": {
            "routeros_version": observed["routeros_version"],
            "interface_type": observed["interface_type"],
            "bridge_port_count": observed["bridge_port_count"],
            "all_address_count": observed["all_address_count"],
            "usable_address_count": observed["usable_address_count"],
            "command_output_fingerprints": observed["command_output_fingerprints"],
        },
        "server_owned_commands": [command],
    }


def _routeros_preview(
    plan: dict[str, Any], address: str, prefix: int, command: str
) -> dict[str, Any]:
    target = plan["target"]
    observed = plan["observed"]
    return {
        "status": "preview",
        "workflow_id": _WORKFLOW_ID,
        "workflow_version": plan["workflow_version"],
        "target": {
            key: target[key]
            for key in (
                "server_origin",
                "project_id",
                "project_name",
                "node_id",
                "node_name",
                "node_status",
                "console_type",
                "console_port",
                "project_locked",
            )
        },
        "attestations": {
            "platform_variant": "mikrotik_routeros",
            "guest_release": plan["attestations"]["guest_release"],
            "management_interface": _INTERFACE,
            "attested_by_caller": True,
            "release_matches_observed": True,
        },
        "requested": {"ipv4_address": address, "prefix_length": prefix},
        "observed": {
            "routeros_version": observed["routeros_version"],
            "management_interface": _INTERFACE,
            "interface_type": observed["interface_type"],
            "is_bridge_port": False,
            "existing_address_count": observed["all_address_count"],
            "existing_address_state": "empty",
        },
        "preflight_evidence": [
            {
                "requirement_id": "routeros_release_supported",
                "operation_id": "verify_management_ipv4",
                "command_id": "read_routeros_version",
                "command_fingerprint": _fingerprint(_VERSION_COMMAND, "console-command"),
                "output_fingerprint": observed["command_output_fingerprints"]["read_routeros_version"],
                "condition": "routeros_stable_or_long_term_7_13_or_newer_observed",
                "raw_output_included": False,
            },
            {
                "requirement_id": "management_interface_usable",
                "operation_id": "verify_management_ipv4",
                "command_id": "inspect_management_interface",
                "command_fingerprint": _fingerprint(_INTERFACE_COMMAND, "console-command"),
                "output_fingerprint": observed["command_output_fingerprints"]["inspect_management_interface"],
                "condition": "exact_ether1_interface_observed",
                "raw_output_included": False,
            },
            {
                "requirement_id": "management_interface_usable",
                "operation_id": "verify_management_ipv4",
                "command_id": "inspect_management_bridge_membership",
                "command_fingerprint": _fingerprint(_BRIDGE_PORTS_COMMAND, "console-command"),
                "output_fingerprint": observed["command_output_fingerprints"]["inspect_management_bridge_membership"],
                "condition": "ether1_not_a_bridge_port_observed",
                "raw_output_included": False,
            },
            {
                "requirement_id": "management_ipv4_current_state",
                "operation_id": "verify_management_ipv4",
                "command_id": "inspect_management_addresses",
                "command_fingerprint": _fingerprint(_ALL_ADDRESSES_COMMAND, "console-command"),
                "output_fingerprint": observed["command_output_fingerprints"]["inspect_management_addresses"],
                "condition": "no_existing_address_on_ether1_observed",
                "raw_output_included": False,
            },
            {
                "requirement_id": "management_ipv4_current_state",
                "operation_id": "verify_management_ipv4",
                "command_id": "inspect_usable_management_addresses",
                "command_fingerprint": _fingerprint(_USABLE_ADDRESSES_COMMAND, "console-command"),
                "output_fingerprint": observed["command_output_fingerprints"]["inspect_usable_management_addresses"],
                "condition": "usable_address_inventory_consistent",
                "raw_output_included": False,
            },
        ],
        "commands": [
            {
                "step": "add_management_ipv4",
                "command_id": "add_management_ipv4",
                "command": command,
                "effect": "configure_management_ipv4",
            }
        ],
        "plan_sha256": _fingerprint(plan, "workflow-plan"),
        "confirmation_required": True,
        "confirmation_scope": "This process-local HMAC expires when the MCP server restarts.",
        "limitations": [
            "No default gateway, route, persistence/save, or interface enable action is included.",
            "The observed address does not prove interface link state or end-to-end reachability.",
            "Any existing address on ether1 blocks adding another address unless the exact requested address is already the sole usable static record.",
        ],
        "next_action": "Review the exact server-owned command and repeat with confirm=True and this plan_sha256.",
    }


def _already_satisfied(
    target: dict[str, Any], observed: dict[str, Any], address: str, prefix: int, version: str
) -> dict[str, Any]:
    evidence = []
    for command_id, command, condition in (
        (
            "inspect_management_addresses",
            _ALL_ADDRESSES_COMMAND,
            "sole_exact_requested_address_observed",
        ),
        (
            "inspect_usable_management_addresses",
            _USABLE_ADDRESSES_COMMAND,
            "address_enabled_static_and_valid_observed",
        ),
    ):
        evidence.append(
            {
                "requirement_id": "management_ipv4_configured",
                "workflow_id": _WORKFLOW_ID,
                "workflow_version": "1.0.0",
                "project_id": target["project_id"],
                "node_id": target["node_id"],
                "node_name": target["node_name"],
                "operation_id": "verify_management_ipv4",
                "command_id": command_id,
                "command_fingerprint": _fingerprint(command, "console-command"),
                "output_fingerprint": observed["command_output_fingerprints"][command_id],
                "status": "completed",
                "condition": condition,
                "raw_output_included": False,
            }
        )
    return {
        "status": "already_satisfied",
        "workflow_id": _WORKFLOW_ID,
        "workflow_version": "1.0.0",
        "project_id": target["project_id"],
        "node_id": target["node_id"],
        "node_name": target["node_name"],
        "requirement_id": "management_ipv4_configured",
        "condition": "exact_enabled_static_valid_ipv4_prefix_on_ether1_observed",
        "interface": _INTERFACE,
        "ipv4_address": address,
        "prefix_length": prefix,
        "routeros_version": version,
        "evidence": evidence,
        "raw_console_output_included": False,
        "reachability_verified": False,
        "startup_configuration_saved": False,
    }


async def workflow_run_routeros_locked_impl(
    *,
    app: Any,
    workflow_id: str,
    project_id: str,
    node_id: str,
    address: str,
    prefix: int,
    attestations: dict[str, str],
    definition: Any,
    confirm: bool,
    expected_plan_sha256: str | None,
    operation_token: object,
    deadline: float,
) -> str:
    """Preview or execute RouterOS IPv4 mapping under the shared console lock."""
    try:
        initial_target, observed, error = await _observe_routeros_state(
            app, project_id, node_id, deadline, operation_token
        )
    except asyncio.TimeoutError:
        return _json({"status": "preflight_timeout", "message": "RouterOS preflight exceeded its bounded deadline; no configuration command was issued."})
    if error or initial_target is None or observed is None:
        return _json(
            {
                "status": "preflight_blocked",
                "reason": error or "routeros_state_unknown",
                "message": "The exact RouterOS target, supported release, normal root-menu prompt, ether1 interface, bridge state, or address inventory could not be verified.",
                "raw_console_output_included": False,
            }
        )
    if observed["routeros_version"] != attestations["guest_release"]:
        return _json(
            {
                "status": "preflight_blocked",
                "reason": "release_attestation_mismatch",
                "message": "The observed RouterOS release does not exactly match the caller attestation; no configuration command was issued.",
                "raw_console_output_included": False,
            }
        )

    state = _address_state(observed, address, prefix)
    if state == "already_satisfied":
        return _json(_already_satisfied(initial_target, observed, address, prefix, observed["routeros_version"]))
    if state != "empty":
        return _json(
            {
                "status": "preflight_blocked",
                "reason": "management_address_conflict",
                "message": "RouterOS reports an existing address on ether1 that is not the sole exact enabled, static, valid requested assignment; no address was added.",
                "existing_address_count": observed["all_address_count"],
                "raw_console_output_included": False,
            }
        )

    command = _routeros_command(address, prefix)
    plan = _routeros_plan(
        initial_target, observed, attestations, address, prefix, command, definition.version
    )
    plan_hash = _fingerprint(plan, "workflow-plan")
    if not confirm:
        preview = _routeros_preview(plan, address, prefix, command)
        preview["plan_sha256"] = plan_hash
        return _json(preview)
    if not isinstance(expected_plan_sha256, str) or not hmac.compare_digest(
        expected_plan_sha256.casefold(), plan_hash
    ):
        preview = _routeros_preview(plan, address, prefix, command)
        preview["status"] = "plan_changed"
        preview["message"] = "The RouterOS target or observed guest state changed; review this fresh preview before confirming again."
        return _json(preview)

    try:
        current_target, current_observed, error = await _observe_routeros_state(
            app, project_id, node_id, deadline, operation_token
        )
    except asyncio.TimeoutError:
        return _json({"status": "preflight_timeout", "message": "Confirmation preflight exceeded its bounded deadline; no address was added."})
    if error or current_target is None or current_observed is None:
        return _json({"status": "preflight_blocked", "reason": error or "routeros_state_unknown", "message": "The confirmed RouterOS target could not be revalidated; no address was added."})
    if current_observed["routeros_version"] != attestations["guest_release"]:
        return _json({"status": "preflight_blocked", "reason": "release_attestation_mismatch", "message": "The observed RouterOS release does not match the caller attestation; no address was added."})
    current_state = _address_state(current_observed, address, prefix)
    if current_state == "already_satisfied":
        return _json(_already_satisfied(current_target, current_observed, address, prefix, current_observed["routeros_version"]))
    if current_state != "empty":
        return _json({"status": "preflight_blocked", "reason": "management_address_conflict", "message": "An address appeared on ether1 after preview; no address was added."})
    current_plan = _routeros_plan(
        current_target,
        current_observed,
        attestations,
        address,
        prefix,
        command,
        definition.version,
    )
    if not hmac.compare_digest(plan_hash, _fingerprint(current_plan, "workflow-plan")):
        preview = _routeros_preview(current_plan, address, prefix, command)
        preview["status"] = "plan_changed"
        preview["message"] = "RouterOS state changed during confirmation preflight; no address was added. Review this fresh preview."
        return _json(preview)

    try:
        ensure_mutations_allowed("MikroTik RouterOS management IPv4 workflow")
    except MutationPolicyError:
        return _json({"status": "blocked_by_policy", "message": "The mutation policy blocked the RouterOS command before dispatch; no address was added."})
    except Exception:
        return _json({"status": "policy_unavailable", "message": "Mutation policy could not be verified before dispatch; no address was added."})
    latest_target, target_error = await _target_snapshot(app, project_id, node_id, deadline)
    if target_error or latest_target != current_target:
        return _json({"status": "preflight_blocked", "reason": target_error or "target_changed_before_dispatch", "message": "The RouterOS target changed before dispatch; no command was sent."})

    command_result, command_error = await _run_routeros_command(
        app, current_target, current_observed["prompt"], command, deadline, operation_token,
        mutation=True,
    )
    if command_error or command_result is None:
        if command_error == "blocked_by_policy":
            return _json({"status": "blocked_by_policy", "message": "The mutation policy blocked the RouterOS command before it was sent; no address was added."})
        if command_error == "console_send_not_sent":
            return _json(
                {
                    "status": "preflight_blocked",
                    "workflow_id": _WORKFLOW_ID,
                    "workflow_version": definition.version,
                    "project_id": project_id,
                    "node_id": node_id,
                    "stop_reason": command_error,
                    "message": (
                        "The console payload was not written; no address command was "
                        "attempted and no retry was made."
                    ),
                }
            )
        return _json(
            {
                "status": "uncertain",
                "workflow_id": _WORKFLOW_ID,
                "workflow_version": definition.version,
                "project_id": project_id,
                "node_id": node_id,
                "node_name": current_target["node_name"],
                "uncertain_command_evidence": {
                    "requirement_id": "management_ipv4_configured",
                    "workflow_id": _WORKFLOW_ID,
                    "workflow_version": definition.version,
                    "project_id": project_id,
                    "node_id": node_id,
                    "node_name": current_target["node_name"],
                    "operation_id": "configure_management_ipv4",
                    "command_id": "add_management_ipv4",
                    "command_fingerprint": _fingerprint(command, "console-command"),
                    "status": "uncertain",
                    "condition": command_error or "command_outcome_unknown",
                    "raw_output_included": False,
                },
                "message": "The RouterOS command was dispatched or its prompt could not be verified; no retry was attempted. Inspect the guest before resuming.",
                "raw_console_output_included": False,
                "reachability_verified": False,
            }
        )

    try:
        verify_target, final_observed, verify_error = await _observe_routeros_state(
            app, project_id, node_id, deadline, operation_token
        )
    except asyncio.TimeoutError:
        verify_target, final_observed, verify_error = None, None, "readback_timeout"
    if verify_error or verify_target != current_target or final_observed is None:
        return _json(
            {
                "status": "uncertain",
                "project_id": project_id,
                "node_id": node_id,
                "command_evidence": {
                    "requirement_id": "management_ipv4_configured",
                    "workflow_id": _WORKFLOW_ID,
                    "workflow_version": definition.version,
                    "node_name": current_target["node_name"],
                    "operation_id": "configure_management_ipv4",
                    "command_id": "add_management_ipv4",
                    "command_fingerprint": _fingerprint(command, "console-command"),
                    "output_fingerprint": command_result["output_fingerprint"],
                    "status": "completed",
                    "condition": "root_menu_prompt_observed_after_dispatch",
                    "raw_output_included": False,
                },
                "stop_reason": verify_error or "target_changed_before_readback",
                "message": "The add command returned to the expected prompt, but exact address read-back could not be verified.",
                "raw_console_output_included": False,
                "reachability_verified": False,
            }
        )
    final_state = _address_state(final_observed, address, prefix)
    verified = final_state == "already_satisfied"
    evidence = [
        {
            "requirement_id": "management_ipv4_configured",
            "workflow_id": _WORKFLOW_ID,
            "workflow_version": definition.version,
            "project_id": project_id,
            "node_id": node_id,
            "node_name": current_target["node_name"],
            "operation_id": "configure_management_ipv4",
            "command_id": "add_management_ipv4",
            "command_fingerprint": _fingerprint(command, "console-command"),
            "output_fingerprint": command_result["output_fingerprint"],
            "status": "completed",
            "condition": "root_menu_prompt_observed_after_dispatch",
            "raw_output_included": False,
        },
        {
            "requirement_id": "management_ipv4_configured",
            "workflow_id": _WORKFLOW_ID,
            "workflow_version": definition.version,
            "project_id": project_id,
            "node_id": node_id,
            "node_name": current_target["node_name"],
            "operation_id": "verify_management_ipv4",
            "command_id": "read_back_management_addresses",
            "command_fingerprint": _fingerprint(_ALL_ADDRESSES_COMMAND, "console-command"),
            "output_fingerprint": final_observed["command_output_fingerprints"]["inspect_management_addresses"],
            "status": "completed" if verified else "uncertain",
            "condition": "sole_exact_enabled_static_valid_address_observed" if verified else "requested_address_not_verified_as_sole_usable_assignment",
            "raw_output_included": False,
        },
        {
            "requirement_id": "management_ipv4_configured",
            "workflow_id": _WORKFLOW_ID,
            "workflow_version": definition.version,
            "project_id": project_id,
            "node_id": node_id,
            "node_name": current_target["node_name"],
            "operation_id": "verify_management_ipv4",
            "command_id": "read_back_usable_management_address",
            "command_fingerprint": _fingerprint(_USABLE_ADDRESSES_COMMAND, "console-command"),
            "output_fingerprint": final_observed["command_output_fingerprints"]["inspect_usable_management_addresses"],
            "status": "completed" if verified else "uncertain",
            "condition": "address_enabled_static_and_valid_observed" if verified else "address_enabled_static_valid_state_not_verified",
            "raw_output_included": False,
        },
    ]
    return _json(
        {
            "status": "completed" if verified else "uncertain",
            "workflow_id": _WORKFLOW_ID,
            "workflow_version": definition.version,
            "project_id": project_id,
            "node_id": node_id,
            "node_name": current_target["node_name"],
            "requirement_id": "management_ipv4_configured",
            "condition": "exact_enabled_static_valid_ipv4_prefix_on_ether1_observed" if verified else "requested_address_not_verified_as_sole_usable_assignment",
            "interface": _INTERFACE,
            "requested_ipv4_address": address,
            "prefix_length": prefix,
            "routeros_version": final_observed["routeros_version"],
            "observed_address_count": final_observed["all_address_count"],
            "evidence": evidence,
            "raw_console_output_included": False,
            "reachability_verified": False,
            "startup_configuration_saved": False,
            "message": "The requested address was observed as the sole enabled, static, valid assignment on ether1." if verified else "The address is not verified as the sole usable assignment; inspect RouterOS before retrying.",
        }
    )
