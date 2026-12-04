"""Confirmed, fingerprinted plans for project link batches."""

import asyncio
import hashlib
import hmac
import json
import logging
import re
import secrets
import time
from typing import Any
from uuid import UUID

from exceptions import GNS3LinkCreateResponseError
from link_validator import LinkValidator
from models import ConnectOperation, DisconnectOperation, validate_connection_operations
from operation_receipts import active_operation_receipt

logger = logging.getLogger(__name__)

_LINK_PLAN_KEY = secrets.token_bytes(32)
_MAX_LINK_OPERATIONS = 64
_LINK_PLAN_INVENTORY_MAX_BYTES = 8 * 1024 * 1024
_LINK_PLAN_PROJECT_MAX_RECORDS = 20_000
_LINK_PLAN_NODE_MAX_RECORDS = 2_000
_LINK_PLAN_LINK_MAX_RECORDS = 10_000
_LINK_PLAN_SNAPSHOT_TIMEOUT_SECONDS = 60.0
_LINK_PLAN_EXECUTION_TIMEOUT_SECONDS = 900.0
_LINK_PLAN_REQUEST_TIMEOUT_SECONDS = 10.0
_LINK_PLAN_CREATE_RESPONSE_MAX_BYTES = 512 * 1024
_LINK_PLAN_OUTPUT_MAX_BYTES = 1024 * 1024


def _link_plan_fingerprint(value: Any) -> str:
    canonical = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return hmac.new(_LINK_PLAN_KEY, canonical.encode("utf-8"), hashlib.sha256).hexdigest()


def _endpoint_key(endpoint: dict[str, Any]) -> tuple[str, int, int]:
    return (endpoint["node_id"], endpoint["adapter_number"], endpoint["port_number"])


def _canonical_link(link: dict[str, Any]) -> dict[str, Any]:
    canonical = dict(link)
    canonical["nodes"] = sorted(
        link["nodes"],
        key=lambda endpoint: (
            endpoint["node_id"],
            endpoint["adapter_number"],
            endpoint["port_number"],
        ),
    )
    return canonical


def _canonical_node(node: dict[str, Any]) -> dict[str, Any]:
    canonical = dict(node)
    ports = canonical.get("ports")
    if isinstance(ports, list):
        canonical["ports"] = sorted(
            ports,
            key=lambda port: (
                port.get("adapter_number", 0),
                port.get("port_number", 0),
                str(port.get("name", "")),
            ),
        )
    return canonical


def _canonical_nodes(nodes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(
        (_canonical_node(node) for node in nodes),
        key=lambda node: node["node_id"],
    )


def _node_inventory_fingerprint(nodes: list[dict[str, Any]]) -> str:
    return _link_plan_fingerprint(_canonical_nodes(nodes))


def _snapshot_fingerprint(snapshot: dict[str, Any]) -> str:
    canonical = {
        "project": snapshot["project"],
        "nodes": _canonical_nodes(snapshot["nodes"]),
        "links": sorted(
            (_canonical_link(link) for link in snapshot["links"]),
            key=lambda link: link["link_id"],
        ),
    }
    return _link_plan_fingerprint(canonical)


def _confirmation_fingerprint(plan: dict[str, Any]) -> str:
    return _link_plan_fingerprint(
        {
            "operation": plan["operation"],
            "server": plan["server"],
            "project_id": plan["project_id"],
            "snapshot_fingerprint": _snapshot_fingerprint(plan["snapshot"]),
            "request": plan["request"],
            "operations": plan["operations"],
            "resulting_link_count": plan["resulting_link_count"],
        }
    )


def _link_plan_json(payload: dict[str, Any], *, indent: int = 2) -> str:
    encoded = json.dumps(payload, indent=indent, allow_nan=False)
    if len(encoded.encode("utf-8")) > _LINK_PLAN_OUTPUT_MAX_BYTES:
        return json.dumps(
            {"status": "invalid_response", "failure_category": "link_batch_output_over_limit"},
            separators=(",", ":"),
        )
    return encoded


def _snapshot_link_map(snapshot: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {link["link_id"]: link for link in snapshot["links"]}


def _safe_project(project: dict[str, Any]) -> dict[str, Any]:
    return {key: project.get(key) for key in ("project_id", "name", "path", "status", "locked") if key in project}


def _safe_node(node: dict[str, Any]) -> dict[str, Any]:
    return {
        key: node.get(key)
        for key in ("node_id", "name", "node_type", "status", "compute_id", "template_id")
        if key in node
    }


def _safe_link(link: dict[str, Any], nodes_by_id: dict[str, dict[str, Any]]) -> dict[str, Any]:
    endpoints = []
    for endpoint in link["nodes"]:
        node = nodes_by_id.get(endpoint["node_id"], {})
        endpoints.append(
            {
                "node_id": endpoint["node_id"],
                "node_name": node.get("name"),
                "adapter_number": endpoint["adapter_number"],
                "port_number": endpoint["port_number"],
                "port_name": endpoint.get("name"),
            }
        )
    endpoints.sort(key=lambda endpoint: (endpoint["node_id"], endpoint["adapter_number"], endpoint["port_number"]))
    return {
        "link_id": link["link_id"],
        "link_type": link.get("link_type"),
        "capturing": link.get("capturing"),
        "suspend": link.get("suspend"),
        "endpoints": endpoints,
    }


async def _read_link_snapshot(gns3: Any, project_id: str) -> dict[str, Any]:
    try:
        project_uuid = str(UUID(project_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("The selected project ID is not a valid UUID") from exc

    projects = await gns3.get_projects(max_response_bytes=_LINK_PLAN_INVENTORY_MAX_BYTES)
    if not isinstance(projects, list) or any(
        not isinstance(project, dict)
        or not isinstance(project.get("project_id"), str)
        or not isinstance(project.get("name"), str)
        or not isinstance(project.get("status"), str)
        for project in projects
    ):
        raise ValueError("GNS3 project inventory is incomplete")
    if len(projects) > _LINK_PLAN_PROJECT_MAX_RECORDS:
        raise ValueError("GNS3 project inventory exceeds the link-plan record limit")
    try:
        project_matches = [
            project for project in projects if str(UUID(project["project_id"])) == project_uuid
        ]
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("GNS3 project inventory contains an invalid project ID") from exc
    if len(project_matches) != 1:
        raise ValueError("The selected project is missing or ambiguous in the controller inventory")
    project = _safe_project(project_matches[0])

    nodes = await gns3.get_nodes(
        project_uuid,
        max_response_bytes=_LINK_PLAN_INVENTORY_MAX_BYTES,
    )
    if not isinstance(nodes, list) or any(
        not isinstance(node, dict)
        or not isinstance(node.get("node_id"), str)
        or not node.get("node_id")
        or not isinstance(node.get("name"), str)
        or not node.get("name")
        for node in nodes
    ):
        raise ValueError("GNS3 node inventory is incomplete")
    if len(nodes) > _LINK_PLAN_NODE_MAX_RECORDS:
        raise ValueError("GNS3 node inventory exceeds the link-plan record limit")
    node_ids = [node["node_id"] for node in nodes]
    node_names = [node["name"] for node in nodes]
    if len(set(node_ids)) != len(node_ids) or len(set(node_names)) != len(node_names):
        raise ValueError("GNS3 node inventory contains duplicate IDs or names")
    for node in nodes:
        ports = node.get("ports")
        if ports is None:
            continue
        if not isinstance(ports, list) or any(not isinstance(port, dict) for port in ports):
            raise ValueError("GNS3 node port inventory is incomplete")
        for port in ports:
            adapter_number = port.get("adapter_number", 0)
            port_number = port.get("port_number")
            if (
                isinstance(adapter_number, bool)
                or not isinstance(adapter_number, int)
                or adapter_number < 0
                or isinstance(port_number, bool)
                or not isinstance(port_number, int)
                or port_number < 0
            ):
                raise ValueError("GNS3 node port inventory contains invalid coordinates")

    links = await gns3.get_links(
        project_uuid,
        max_response_bytes=_LINK_PLAN_INVENTORY_MAX_BYTES,
    )
    if not isinstance(links, list) or any(
        not isinstance(link, dict)
        or not isinstance(link.get("link_id"), str)
        or not link.get("link_id")
        or not isinstance(link.get("nodes"), list)
        or len(link["nodes"]) < 2
        for link in links
    ):
        raise ValueError("GNS3 link inventory is incomplete")
    if len(links) > _LINK_PLAN_LINK_MAX_RECORDS:
        raise ValueError("GNS3 link inventory exceeds the link-plan record limit")
    link_ids = [link["link_id"] for link in links]
    if len(set(link_ids)) != len(link_ids):
        raise ValueError("GNS3 link inventory contains duplicate IDs")
    known_node_ids = set(node_ids)
    for link in links:
        endpoint_keys = []
        for endpoint in link["nodes"]:
            if not isinstance(endpoint, dict) or endpoint.get("node_id") not in known_node_ids:
                raise ValueError("GNS3 link inventory contains an unknown or invalid endpoint")
            adapter_number = endpoint.get("adapter_number")
            port_number = endpoint.get("port_number")
            if (
                isinstance(adapter_number, bool)
                or not isinstance(adapter_number, int)
                or adapter_number < 0
                or isinstance(port_number, bool)
                or not isinstance(port_number, int)
                or port_number < 0
            ):
                raise ValueError("GNS3 link inventory contains invalid endpoint coordinates")
            endpoint_keys.append((endpoint["node_id"], adapter_number, port_number))
        if len(set(endpoint_keys)) != len(endpoint_keys):
            raise ValueError("GNS3 link inventory repeats an endpoint within one link")

    return {"project": project, "nodes": nodes, "links": links}


async def _read_bounded_link_snapshot(gns3: Any, project_id: str) -> dict[str, Any]:
    return await asyncio.wait_for(
        _read_link_snapshot(gns3, project_id),
        timeout=_LINK_PLAN_SNAPSHOT_TIMEOUT_SECONDS,
    )


def _build_link_plan(
    project_id: str,
    server: str | None,
    snapshot: dict[str, Any],
    operations: list[ConnectOperation | DisconnectOperation],
) -> tuple[dict[str, Any], list[str]]:
    project = snapshot["project"]
    nodes = snapshot["nodes"]
    links = snapshot["links"]
    blockers: list[str] = []
    if project.get("status") != "opened":
        blockers.append("The selected project is not open; link changes are blocked.")
    if project.get("locked") is True:
        blockers.append("The selected project is locked; link changes are blocked.")

    validator = LinkValidator(nodes, links)
    nodes_by_name = {node["name"]: node for node in nodes}
    nodes_by_id = {node["node_id"]: node for node in nodes}
    simulated_links = {link["link_id"]: link for link in links}
    occupied: dict[tuple[str, int, int], set[str]] = {}
    for link in links:
        for endpoint in link["nodes"]:
            occupied.setdefault(_endpoint_key(endpoint), set()).add(link["link_id"])

    resolved_operations: list[dict[str, Any]] = []
    plan_warnings: list[str] = []
    for index, operation in enumerate(operations):
        if isinstance(operation, DisconnectOperation):
            current_link = simulated_links.get(operation.link_id)
            if current_link is None:
                blockers.append(
                    f"Operation {index} disconnects link {operation.link_id!r}, which is not present at this point in the ordered plan."
                )
                break
            resolved_operations.append(
                {
                    "index": index,
                    "action": "disconnect",
                    "link_id": operation.link_id,
                    "link": _safe_link(current_link, nodes_by_id),
                }
            )
            for endpoint in current_link["nodes"]:
                key = _endpoint_key(endpoint)
                occupied.setdefault(key, set()).discard(operation.link_id)
                if not occupied[key]:
                    del occupied[key]
            del simulated_links[operation.link_id]
            continue

        node_a = nodes_by_name.get(operation.node_a)
        node_b = nodes_by_name.get(operation.node_b)
        if node_a is None or node_b is None:
            blockers.append(f"Operation {index} refers to a node name not found in this project.")
            break
        auto_a = operation.port_a == "auto"
        auto_b = operation.port_b == "auto"
        if auto_a:
            adapter_a = port_a = None
            port_a_name = None
            error = None
        else:
            adapter_a, port_a, port_a_name, error = validator.resolve_adapter_identifier(
                operation.node_a, operation.adapter_a, operation.port_a
            )
            if error:
                blockers.append(f"Operation {index} cannot resolve endpoint A: {error}")
                break
        if auto_b:
            adapter_b = port_b = None
            port_b_name = None
            error = None
        else:
            adapter_b, port_b, port_b_name, error = validator.resolve_adapter_identifier(
                operation.node_b, operation.adapter_b, operation.port_b
            )
            if error:
                blockers.append(f"Operation {index} cannot resolve endpoint B: {error}")
                break
        if (
            not auto_a
            and not auto_b
            and (node_a["node_id"], adapter_a, port_a)
            == (node_b["node_id"], adapter_b, port_b)
        ):
            blockers.append(f"Operation {index} uses the same physical port for both link endpoints.")
            break
        ports_a = node_a.get("ports")
        ports_b = node_b.get("ports")
        if isinstance(ports_a, list) and not ports_a:
            blockers.append(f"Operation {index} endpoint A node has an observed empty port list.")
            break
        if isinstance(ports_b, list) and not ports_b:
            blockers.append(f"Operation {index} endpoint B node has an observed empty port list.")
            break
        if not auto_a:
            port_error = validator._validate_port_exists(node_a, adapter_a, port_a, operation.node_a)
            if port_error:
                blockers.append(f"Operation {index} endpoint A is invalid: {port_error}")
                break
        if not auto_b:
            port_error = validator._validate_port_exists(node_b, adapter_b, port_b, operation.node_b)
            if port_error:
                blockers.append(f"Operation {index} endpoint B is invalid: {port_error}")
                break

        endpoint_a = {
            "node_id": node_a["node_id"],
            "node_name": node_a["name"],
            "adapter_number": adapter_a,
            "port_number": port_a,
            "port_name": port_a_name,
            "port_existence": (
                "controller_selects"
                if auto_a
                else "observed"
                if isinstance(ports_a, list)
                else "unknown"
            ),
            **({"port_selector": "auto"} if auto_a else {}),
        }
        endpoint_b = {
            "node_id": node_b["node_id"],
            "node_name": node_b["name"],
            "adapter_number": adapter_b,
            "port_number": port_b,
            "port_name": port_b_name,
            "port_existence": (
                "controller_selects"
                if auto_b
                else "observed"
                if isinstance(ports_b, list)
                else "unknown"
            ),
            **({"port_selector": "auto"} if auto_b else {}),
        }
        if not isinstance(ports_a, list) or not isinstance(ports_b, list):
            plan_warnings.append(
                f"Operation {index} uses an endpoint whose node does not expose a complete port list; port existence is unknown."
            )
        key_a = (node_a["node_id"], adapter_a, port_a) if not auto_a else None
        key_b = (node_b["node_id"], adapter_b, port_b) if not auto_b else None
        occupied_by_a = sorted(occupied.get(key_a, set())) if key_a is not None else []
        occupied_by_b = sorted(occupied.get(key_b, set())) if key_b is not None else []
        if occupied_by_a or occupied_by_b:
            blockers.append(
                f"Operation {index} uses an occupied endpoint (A: {occupied_by_a or 'free'}, B: {occupied_by_b or 'free'})."
            )
            break
        if key_a is not None:
            occupied[key_a] = {f"planned:{index}"}
        if key_b is not None:
            occupied[key_b] = {f"planned:{index}"}
        resolved_operations.append(
            {
                "index": index,
                "action": "connect",
                "node_a": operation.node_a,
                "node_a_id": node_a["node_id"],
                "endpoint_a": endpoint_a,
                "node_b": operation.node_b,
                "node_b_id": node_b["node_id"],
                "endpoint_b": endpoint_b,
            }
        )

    request = [operation.model_dump() for operation in operations]
    plan = {
        "operation": "link.batch",
        "server": server,
        "project_id": project_id,
        "snapshot": snapshot,
        "request": request,
        "operations": resolved_operations,
        "warnings": list(dict.fromkeys(plan_warnings)),
        "resulting_link_count": (
            len(snapshot["links"])
            + sum(item["action"] == "connect" for item in resolved_operations)
            - sum(item["action"] == "disconnect" for item in resolved_operations)
            if len(resolved_operations) == len(request)
            else None
        ),
    }
    return plan, blockers


def _link_plan_preview(
    plan: dict[str, Any],
    plan_sha256: str,
    *,
    status: str = "preview",
    message: str | None = None,
    blockers: list[str] | None = None,
) -> str:
    project = plan["snapshot"]["project"]
    return _link_plan_json(
        {
            "status": status,
            "dry_run": True,
            "message": message,
            "target": {
                "server": plan["server"],
                "project_id": project["project_id"],
                "project_name": project.get("name"),
                "project_path": project.get("path"),
                "project_status": project.get("status"),
            },
            "operations": plan["operations"],
            "impact": {
                "current_link_count": len(plan["snapshot"]["links"]),
                "requested_operation_count": len(plan["request"]),
                "resolved_operation_count": len(plan["operations"]),
                "connect_count": sum(item["action"] == "connect" for item in plan["operations"]),
                "disconnect_count": sum(item["action"] == "disconnect" for item in plan["operations"]),
                "resulting_link_count": plan["resulting_link_count"],
                "execution_order": "Sequential in the order shown; stop after the first failed or uncertain outcome.",
            },
            "blockers": blockers or [],
            "warnings": [
                *plan["warnings"],
                "GNS3 link create/delete calls are not conditional on this fingerprint and do not form a transaction.",
                "Project, node, and link reads are separate requests, so the snapshot is not atomic.",
                "No rollback is attempted; already completed operations remain applied after a later failure.",
                "The native GNS3 link batch route is not used because this plan supports ordered connect/disconnect and reconciles each request.",
                "This process-local HMAC confirmation becomes invalid when the MCP server restarts.",
            ],
            "plan_sha256": plan_sha256,
            "confirmation": {
                "required": True,
                "next_action": "Review each operation, then repeat with confirm=True and this exact expected_plan_sha256.",
            },
        },
        indent=2,
    )


def _link_endpoints_match(link: dict[str, Any], expected: list[dict[str, Any]]) -> bool:
    actual = link.get("nodes")
    if not isinstance(actual, list) or len(actual) != 2 or len(expected) != 2:
        return False

    def matches(wanted: dict[str, Any], observed: dict[str, Any]) -> bool:
        if wanted.get("node_id") != observed.get("node_id"):
            return False
        if wanted.get("port_selector") == "auto":
            return True
        return (
            wanted.get("adapter_number") == observed.get("adapter_number")
            and wanted.get("port_number") == observed.get("port_number")
        )

    return (
        matches(expected[0], actual[0]) and matches(expected[1], actual[1])
    ) or (matches(expected[0], actual[1]) and matches(expected[1], actual[0]))


def _link_create_endpoint(endpoint: dict[str, Any]) -> dict[str, Any]:
    if endpoint.get("port_selector") == "auto":
        return {"node_id": endpoint["node_id"], "port": "auto"}
    return {
        "node_id": endpoint["node_id"],
        "adapter_number": endpoint["adapter_number"],
        "port_number": endpoint["port_number"],
    }


def _assigned_endpoint_summaries(
    link: dict[str, Any], nodes_by_id: dict[str, dict[str, Any]]
) -> list[dict[str, Any]]:
    summaries = [
        {
            "node_id": endpoint["node_id"],
            "node_name": nodes_by_id.get(endpoint["node_id"], {}).get("name"),
            "adapter_number": endpoint["adapter_number"],
            "port_number": endpoint["port_number"],
            "port_name": endpoint.get("name"),
        }
        for endpoint in link["nodes"]
    ]
    return sorted(
        summaries,
        key=lambda endpoint: (
            endpoint["node_id"], endpoint["adapter_number"], endpoint["port_number"]
        ),
    )


def _verify_operation_delta(
    before: dict[str, Any],
    after: dict[str, Any],
    operation: dict[str, Any],
    response_link_id: str | None,
) -> tuple[bool, str | None, str]:
    if before["project"] != after["project"]:
        return False, None, "Project metadata changed while applying the operation."
    if _node_inventory_fingerprint(before["nodes"]) != _node_inventory_fingerprint(after["nodes"]):
        return False, None, "Node state changed while applying the operation."

    before_links = _snapshot_link_map(before)
    after_links = _snapshot_link_map(after)
    before_ids = set(before_links)
    after_ids = set(after_links)
    removed_ids = before_ids - after_ids
    added_ids = after_ids - before_ids
    changed_ids = {
        link_id
        for link_id in before_ids & after_ids
        if _link_plan_fingerprint(_canonical_link(before_links[link_id]))
        != _link_plan_fingerprint(_canonical_link(after_links[link_id]))
    }
    if changed_ids:
        return False, None, "An existing link changed during the operation."

    if operation["action"] == "disconnect":
        target_id = operation["link_id"]
        if target_id not in before_ids or target_id in after_ids:
            return False, None, "The requested link removal was not observed."
        if removed_ids != {target_id} or added_ids:
            return False, None, "Unexpected link changes occurred during the disconnect."
        return True, target_id, "The requested link is absent and other links are unchanged."

    if removed_ids or len(added_ids) != 1:
        return False, None, "The create did not produce exactly one new link without removing existing links."
    created_id = next(iter(added_ids))
    created_link = after_links[created_id]
    expected_endpoints = [operation["endpoint_a"], operation["endpoint_b"]]
    if not _link_endpoints_match(created_link, expected_endpoints):
        return False, created_id, "A new link was observed, but its endpoints do not match the confirmed plan."
    if response_link_id is not None and response_link_id != created_id:
        return False, created_id, "The API response link ID does not match the link observed in the project."
    return True, created_id, "The requested link and endpoints are present."


def _remaining_not_attempted(
    operations: list[dict[str, Any]], start_index: int, reason: str
) -> list[dict[str, Any]]:
    return [
        {
            "index": operation["index"],
            "action": operation["action"],
            "status": "not_attempted",
            "reason": reason,
        }
        for operation in operations[start_index:]
    ]


async def link_batch_plan_impl(
    gns3: Any,
    project_id: str,
    connections: list[dict[str, Any]],
    *,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview or apply a link batch after exact plan confirmation and reconciliation."""
    if not isinstance(connections, list) or not connections:
        return _link_plan_json(
            {"status": "invalid_request", "message": "connections must contain at least one operation."},
            indent=2,
        )
    if len(connections) > _MAX_LINK_OPERATIONS:
        return _link_plan_json(
            {
                "status": "invalid_request",
                "message": f"A link plan may contain at most {_MAX_LINK_OPERATIONS} operations.",
            },
            indent=2,
        )
    try:
        project_id = str(UUID(project_id))
    except (ValueError, TypeError, AttributeError):
        return _link_plan_json(
            {
                "status": "invalid_request",
                "message": "project_id must be a valid GNS3 project UUID.",
                "dry_run": True,
            },
            indent=2,
        )
    parsed_operations, parser_error = validate_connection_operations(connections)
    if parser_error:
        return _link_plan_json(
            {
                "status": "invalid_request",
                "message": "One or more connection operations do not match the supported schema.",
            },
            indent=2,
        )

    has_auto_port = any(
        isinstance(operation, ConnectOperation)
        and (operation.port_a == "auto" or operation.port_b == "auto")
        for operation in parsed_operations
    )
    if has_auto_port and (
        len(parsed_operations) != 1
        or not isinstance(parsed_operations[0], ConnectOperation)
    ):
        return _link_plan_json(
            {
                "status": "invalid_request",
                "message": "Automatic port selection is limited to one standalone connect operation.",
                "dry_run": True,
            },
            indent=2,
        )

    auto_release_supported = True
    if has_auto_port:
        try:
            await gns3.require_controller_release_feature("link_port_auto")
        except Exception:
            auto_release_supported = False

    try:
        snapshot = await _read_bounded_link_snapshot(gns3, project_id)
        plan, blockers = _build_link_plan(
            project_id,
            getattr(gns3, "base_url", None),
            snapshot,
            parsed_operations,
        )
        if has_auto_port and not auto_release_supported:
            blockers.append(
                "Automatic port selection requires the exact source-audited "
                "GNS3 v3.1.0a7 release; no link request was sent."
            )
        if has_auto_port:
            plan["warnings"].append(
                "The preview records the controller auto selector; GNS3 chooses the "
                "concrete port during dispatch and read-back reports the assigned port."
            )
    except Exception as exc:
        logger.warning("Could not build link plan (%s)", type(exc).__name__)
        return _link_plan_json(
            {
                "status": "read_failed",
                "dry_run": True,
                "message": "Required project, node, or link state could not be read completely; no operation was sent.",
                "error_type": type(exc).__name__,
                "target": {"server": getattr(gns3, "base_url", None), "project_id": project_id},
            },
            indent=2,
        )

    plan_sha256 = _confirmation_fingerprint(plan)
    if blockers:
        return _link_plan_preview(
            plan,
            plan_sha256,
            status="blocked",
            message="No link operations have been applied. Resolve the blockers and request a new plan.",
            blockers=blockers,
        )
    if not confirm:
        return _link_plan_preview(plan, plan_sha256)
    if expected_plan_sha256 is None:
        return _link_plan_preview(
            plan,
            plan_sha256,
            status="confirmation_required",
            message="Link changes require the exact fingerprint from the latest preview.",
        )
    if not isinstance(expected_plan_sha256, str) or re.fullmatch(
        r"[a-fA-F0-9]{64}", expected_plan_sha256
    ) is None:
        return _link_plan_json(
            {
                "status": "invalid_request",
                "message": "expected_plan_sha256 must be a 64-character hexadecimal fingerprint.",
                "dry_run": True,
            },
            indent=2,
        )
    if not hmac.compare_digest(expected_plan_sha256.casefold(), plan_sha256):
        return _link_plan_preview(
            plan,
            plan_sha256,
            status="plan_changed",
            message="Project, node, link, port, or requested-operation state changed; no operation was applied.",
        )

    outcomes: list[dict[str, Any]] = []
    baseline = plan["snapshot"]
    operations = plan["operations"]
    execution_deadline = time.monotonic() + _LINK_PLAN_EXECUTION_TIMEOUT_SECONDS
    for position, operation in enumerate(operations):
        receipt = active_operation_receipt()
        if receipt is not None and receipt.scope == "link_mutation":
            receipt.begin_link_target(
                "connect" if operation["action"] == "connect" else "disconnect",
                target_id=operation.get("link_id"),
                target_index=operation["index"],
            )
        if time.monotonic() >= execution_deadline:
            outcomes.extend(
                _remaining_not_attempted(
                    operations,
                    position,
                    "The bounded batch deadline expired before this operation was dispatched.",
                )
            )
            break
        try:
            before = await _read_bounded_link_snapshot(gns3, project_id)
        except Exception as exc:
            outcomes.append(
                {
                    "index": operation["index"],
                    "action": operation["action"],
                    "status": "unknown_before_attempt",
                    "reason": f"Fresh state could not be read ({type(exc).__name__}); request was not sent.",
                }
            )
            outcomes.extend(
                _remaining_not_attempted(operations, position + 1, "A preceding operation could not be safely checked.")
            )
            break
        if time.monotonic() >= execution_deadline:
            outcomes.extend(
                _remaining_not_attempted(
                    operations,
                    position,
                    "The bounded batch deadline expired before this operation was dispatched.",
                )
            )
            break
        if not hmac.compare_digest(_snapshot_fingerprint(before), _snapshot_fingerprint(baseline)):
            outcomes.append(
                {
                    "index": operation["index"],
                    "action": operation["action"],
                    "status": "plan_changed_before_attempt",
                    "reason": "Project, nodes, or links changed after the preceding operation; request was not sent.",
                }
            )
            outcomes.extend(
                _remaining_not_attempted(operations, position + 1, "The confirmed topology changed before this operation.")
            )
            break

        api_error_type: str | None = None
        api_failure_category: str | None = None
        api_http_status: int | None = None
        response_link_id: str | None = None
        request_timeout = execution_deadline - time.monotonic()
        if request_timeout <= 0:
            outcomes.extend(
                _remaining_not_attempted(
                    operations,
                    position,
                    "The bounded batch deadline expired before this operation was dispatched.",
                )
            )
            break
        request_timeout = min(_LINK_PLAN_REQUEST_TIMEOUT_SECONDS, request_timeout)
        try:
            if operation["action"] == "disconnect":
                await gns3.delete_link(
                    project_id,
                    operation["link_id"],
                    timeout=request_timeout,
                )
            else:
                link_spec = {
                    "nodes": [
                        _link_create_endpoint(operation["endpoint_a"]),
                        _link_create_endpoint(operation["endpoint_b"]),
                    ]
                }
                response = await gns3.create_link(
                    project_id,
                    link_spec,
                    timeout=request_timeout,
                    max_response_bytes=_LINK_PLAN_CREATE_RESPONSE_MAX_BYTES,
                )
                if not isinstance(response, dict):
                    raise GNS3LinkCreateResponseError("response_schema_mismatch", None)
                raw_link_id = response.get("link_id")
                if not isinstance(raw_link_id, str):
                    raise GNS3LinkCreateResponseError("resource_identity_invalid", None)
                try:
                    response_link_id = str(UUID(raw_link_id))
                except ValueError as exc:
                    raise GNS3LinkCreateResponseError(
                        "resource_identity_invalid", None
                    ) from exc
        except Exception as exc:
            api_error_type = type(exc).__name__
            if isinstance(exc, GNS3LinkCreateResponseError):
                api_failure_category = exc.failure_category
                api_http_status = exc.status_code

        if receipt is not None and receipt.scope == "link_mutation":
            receipt.set_phase("readback")
        try:
            after = await _read_bounded_link_snapshot(gns3, project_id)
        except Exception as exc:
            outcomes.append(
                {
                    "index": operation["index"],
                    "action": operation["action"],
                    "status": "uncertain",
                    "link_id": response_link_id or operation.get("link_id"),
                    "reason": f"The API request outcome could not be reconciled ({type(exc).__name__}); do not retry blindly.",
                }
            )
            outcomes.extend(
                _remaining_not_attempted(operations, position + 1, "A preceding operation has an uncertain outcome.")
            )
            break

        changed, observed_link_id, verification = _verify_operation_delta(
            before, after, operation, response_link_id
        )
        if api_error_type is not None:
            no_change = hmac.compare_digest(
                _snapshot_fingerprint(before), _snapshot_fingerprint(after)
            )
            api_error_outcome = {
                "index": operation["index"],
                "action": operation["action"],
                "status": (
                    "failed_no_change"
                    if no_change
                    else "effect_observed_after_api_error"
                    if changed
                    else "uncertain"
                ),
                "link_id": observed_link_id or response_link_id or operation.get("link_id"),
                "api_error_type": api_error_type,
                "reason": (
                    verification
                    if changed
                    else "The API call failed; inspect the current topology before retrying."
                ),
            }
            if changed and operation["action"] == "connect":
                api_error_outcome["assigned_endpoints"] = _assigned_endpoint_summaries(
                    _snapshot_link_map(after)[observed_link_id],
                    {node["node_id"]: node for node in after["nodes"]},
                )
            if api_failure_category is not None:
                api_error_outcome["api_failure_category"] = api_failure_category
            if api_http_status is not None:
                api_error_outcome["api_http_status"] = api_http_status
            outcomes.append(api_error_outcome)
            outcomes.extend(
                _remaining_not_attempted(operations, position + 1, "A preceding API call failed or could not be attributed safely.")
            )
            break
        if not changed:
            outcomes.append(
                {
                    "index": operation["index"],
                    "action": operation["action"],
                    "status": "uncertain",
                    "link_id": observed_link_id or response_link_id or operation.get("link_id"),
                    "reason": verification,
                }
            )
            outcomes.extend(
                _remaining_not_attempted(operations, position + 1, "A preceding operation could not be verified.")
            )
            break

        outcomes.append(
            {
                "index": operation["index"],
                "action": operation["action"],
                "status": "completed",
                "link_id": observed_link_id,
                "verification": verification,
                **(
                    {
                        "assigned_endpoints": _assigned_endpoint_summaries(
                            _snapshot_link_map(after)[observed_link_id],
                            {node["node_id"]: node for node in after["nodes"]},
                        )
                    }
                    if operation["action"] == "connect"
                    else {}
                ),
            }
        )
        if receipt is not None and receipt.scope == "link_mutation":
            receipt.set_link_target_id(observed_link_id)
            receipt.mark_readback(True)
            receipt.finish("completed")
        baseline = after

    incomplete = any(
        outcome["status"] != "completed" for outcome in outcomes
    )
    return _link_plan_json(
        {
            "status": "partial_or_uncertain" if incomplete else "success",
            "dry_run": False,
            "target": {
                "server": plan["server"],
                "project_id": plan["project_id"],
                "project_name": plan["snapshot"]["project"].get("name"),
            },
            "plan_sha256": plan_sha256,
            "outcomes": outcomes,
            "completed_count": sum(outcome["status"] == "completed" for outcome in outcomes),
            "not_attempted_count": sum(outcome["status"] == "not_attempted" for outcome in outcomes),
            "warnings": [
                "Each operation is a separate GNS3 request; no rollback is available.",
                "An observed change after an API error is not proof that this request caused it.",
                "Create/delete endpoints do not accept a conditional fingerprint; concurrent writers can still race after a read.",
            ],
        },
        indent=2,
    )
