"""Node management tools for GNS3 MCP Server

Provides tools for listing, creating, modifying, and deleting GNS3 nodes.
"""

import asyncio
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import time
from typing import TYPE_CHECKING, Any, Dict, List
from uuid import UUID

import httpx
from exceptions import (
    GNS3ControllerReleaseFeatureUnsupportedError,
    GNS3NodeCreateResponseError,
    GNS3NodeLifecycleResponseError,
    GNS3NodeUpdateResponseError,
)
from gns3_client import GNS3NodeFileLimitError
from error_utils import (
    create_error_response,
    node_not_found_error,
    project_not_found_error,
    redacted_exception_summary,
    template_not_found_error,
    validation_error,
)
from console_operation_locks import serialized_console_operation
from fastmcp import Context
from models import ErrorCode, NodeInfo, NodeSummary
from mutation_policy import MutationPolicyError
from operation_receipts import active_operation_receipt, node_mutation_target_context
from ssh_proxy_client import create_ssh_proxy_client
from ssh_proxy_state import (
    disconnect_ssh_proxy_session,
    recover_ssh_proxy_mapping,
    serialize_ssh_proxy_node,
    ssh_mapping_key,
)
from wait_utils import StateObservation, StateWaitResult, wait_for_state
from tools.lab_preflight_tools import (
    lab_preflight_for_client_impl,
    preflight_property_overrides,
)

if TYPE_CHECKING:
    from interfaces import IAppContext, IGns3Client

logger = logging.getLogger(__name__)

MAX_NODE_FILE_PROJECT_LIST_BYTES = 4 * 1024 * 1024
MAX_NODE_FILE_NODE_LIST_BYTES = 4 * 1024 * 1024
MAX_NODE_FILE_CONTENT_BYTES = 1024 * 1024


def _node_file_limit_error(node_name: str, limit_kind: str) -> str:
    return create_error_response(
        error="Node file payload exceeds its configured byte limit",
        error_code=ErrorCode.INVALID_PARAMETER.value,
        details=(
            f"{limit_kind} is limited to {MAX_NODE_FILE_CONTENT_BYTES} bytes. "
            "Use a smaller file or an appropriate guest transfer workflow."
        ),
        suggested_action="Reduce the file to the documented byte limit, then retry.",
        context={
            "node_name": node_name,
            "limit_bytes": MAX_NODE_FILE_CONTENT_BYTES,
            "limit_kind": limit_kind,
        },
    )

# SSH Proxy API URL (defaults to GNS3 host IP)
_gns3_host = os.getenv("GNS3_HOST", "localhost")
SSH_PROXY_URL = os.getenv("SSH_PROXY_URL", f"http://{_gns3_host}:8022")
_NODE_CREATE_PLAN_KEY = secrets.token_bytes(32)
_NODE_STATE_WAIT_TIMEOUT_SECONDS = 60
_NODE_CREATE_INVENTORY_MAX_BYTES = 8 * 1024 * 1024
_NODE_CREATE_INVENTORY_MAX_RECORDS = 20_000
_NODE_CREATE_INVENTORY_TIMEOUT_SECONDS = 20.0
_NODE_CREATE_UPDATE_RESPONSE_MAX_BYTES = 8 * 1024 * 1024
_NODE_CREATE_UPDATE_TIMEOUT_SECONDS = 30.0
_NODE_CREATE_UPDATE_READBACK_TIMEOUT_SECONDS = 20.0
_NODE_CREATE_LIFECYCLE_RESPONSE_MAX_BYTES = 512 * 1024
_NODE_CREATE_LIFECYCLE_TIMEOUT_SECONDS = 30.0
_NODE_CREATE_LIFECYCLE_WAIT_SECONDS = 60
_NODE_LIFECYCLE_STATES = frozenset(
    {"stopped", "started", "suspended", "starting", "stopping"}
)


def _begin_node_mutation_receipt(
    action: str,
    *,
    target_id: str | None = None,
    target_index: int | None = None,
):
    receipt = active_operation_receipt()
    if receipt is not None and receipt.scope == "node_mutation":
        receipt.begin_node_target(
            action,
            target_id=target_id,
            target_index=target_index,
        )
        return receipt
    return None


async def _read_node_state(
    gns3: "IGns3Client", project_id: str, node_id: str
) -> StateObservation:
    nodes = await gns3.get_nodes(project_id)
    if not isinstance(nodes, list):
        raise ValueError("Invalid node inventory response")
    matches = [
        node
        for node in nodes
        if isinstance(node, dict) and node.get("node_id") == node_id
    ]
    if not matches:
        return StateObservation(found=False, state=None)
    if len(matches) != 1:
        raise ValueError("Node ID is ambiguous in the project inventory")
    status = matches[0].get("status")
    return StateObservation(
        found=True,
        state=status if isinstance(status, str) and status else None,
    )


async def _wait_for_node_state(
    gns3: "IGns3Client",
    project_id: str,
    node_id: str,
    target_state: str,
    timeout_seconds: int | float = _NODE_STATE_WAIT_TIMEOUT_SECONDS,
    *,
    ctx: Context | None = None,
    progress_label: str | None = None,
) -> StateWaitResult:
    on_poll = None
    last_progress_at = -5.0
    if ctx is not None and timeout_seconds > 0:
        async def _report_wait_progress(elapsed: float) -> None:
            nonlocal last_progress_at
            if elapsed - last_progress_at < 5 and elapsed < timeout_seconds:
                return
            last_progress_at = elapsed
            await ctx.report_progress(
                progress=min(elapsed, float(timeout_seconds)),
                total=float(timeout_seconds),
                message=(
                    f"Waiting for {progress_label or node_id} to reach "
                    f"'{target_state}' ({elapsed:.0f}s)"
                ),
            )

        on_poll = _report_wait_progress

    result = await wait_for_state(
        lambda: _read_node_state(gns3, project_id, node_id),
        target_state,
        timeout_seconds,
        on_poll=on_poll,
    )
    if ctx is not None and timeout_seconds > 0:
        final_message = (
            f"{progress_label or node_id} reached '{target_state}'"
            if result.status == "reached"
            else f"Wait for {progress_label or node_id} ended with '{result.status}'"
        )
        try:
            await ctx.report_progress(
                progress=float(timeout_seconds),
                total=float(timeout_seconds),
                message=final_message,
            )
        except Exception:
            pass
    return result


async def _wait_for_exact_node_state(
    gns3: "IGns3Client",
    project_id: str,
    node_id: str,
    target_state: str,
    timeout_seconds: int | float,
) -> tuple[StateWaitResult, Dict[str, Any] | None]:
    """Poll one exact bounded Node GET and retain its final verified representation."""
    receipt = active_operation_receipt()
    if receipt is not None and receipt.scope == "node_mutation":
        receipt.set_phase("readback")
    last_node: Dict[str, Any] | None = None

    async def read_exact_state() -> StateObservation:
        nonlocal last_node
        raw_node, _etag = await gns3.get_node_with_etag(
            project_id,
            node_id,
            expected_node_id=node_id,
            max_response_bytes=_NODE_CREATE_INVENTORY_MAX_BYTES,
            timeout=_NODE_CREATE_UPDATE_READBACK_TIMEOUT_SECONDS,
        )
        observed_node = _validate_node_update_response(raw_node, node_id)
        status = observed_node.get("status")
        if status not in _NODE_LIFECYCLE_STATES:
            raise ValueError("Exact node response has no supported lifecycle state")
        last_node = observed_node
        if receipt is not None and receipt.scope == "node_mutation":
            receipt.mark_readback(True)
        return StateObservation(found=True, state=status)

    result = await wait_for_state(
        read_exact_state,
        target_state,
        timeout_seconds,
        read_timeout_seconds=_NODE_CREATE_UPDATE_READBACK_TIMEOUT_SECONDS,
    )
    if result.status in {"not_found", "unknown", "read_error"}:
        last_node = None
        if receipt is not None and receipt.scope == "node_mutation":
            receipt.mark_readback(None)
    return result, last_node


def _node_wait_warning(label: str, result: StateWaitResult) -> str:
    observed = result.observed_state or "unknown"
    if result.status == "timed_out":
        return (
            f"Warning: {label} was accepted, but node state '{result.target_state}' was not "
            f"observed within the wait window (last state: {observed})."
        )
    if result.status == "not_found":
        return f"Warning: node disappeared while waiting for state '{result.target_state}'."
    if result.status == "read_error":
        return (
            f"Warning: node state could not be verified while waiting for "
            f"'{result.target_state}' ({result.read_error_type or 'read error'})."
        )
    return f"Warning: node state is unknown while waiting for '{result.target_state}'."


async def node_wait_impl(
    gns3: "IGns3Client",
    project_id: str,
    node_id: str,
    target_status: str,
    timeout_seconds: int | float = _NODE_STATE_WAIT_TIMEOUT_SECONDS,
) -> str:
    """Wait read-only for one node's exact controller-reported state."""
    for value in (project_id, node_id):
        if not isinstance(value, str):
            return create_error_response(
                error="Invalid node wait target",
                error_code=ErrorCode.INVALID_PARAMETER.value,
                details="project_id and node_id must be canonical UUIDs.",
            )
        try:
            if str(UUID(value)) != value:
                raise ValueError
        except (ValueError, AttributeError):
            return create_error_response(
                error="Invalid node wait target",
                error_code=ErrorCode.INVALID_PARAMETER.value,
                details="project_id and node_id must be canonical lowercase UUIDs.",
            )
    if not isinstance(target_status, str) or target_status not in {
        "started",
        "stopped",
        "suspended",
        "starting",
        "stopping",
    }:
        return create_error_response(
            error="Invalid target node status",
            error_code=ErrorCode.INVALID_PARAMETER.value,
            details=(
                "target_status must be started, stopped, suspended, starting, or stopping."
            ),
        )
    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, int | float)
        or not 0 <= timeout_seconds <= 300
    ):
        return create_error_response(
            error="Invalid node wait duration",
            error_code=ErrorCode.INVALID_PARAMETER.value,
            details="timeout_seconds must be between 0 and 300.",
        )
    result = await _wait_for_node_state(
        gns3, project_id, node_id, target_status, timeout_seconds
    )
    response = {
        "status": result.status,
        "project_id": project_id,
        "node_id": node_id,
        "target_status": target_status,
        "observed_status": result.observed_state,
        "state_observed": result.state_observed,
        "read_count": result.read_count,
        "elapsed_seconds": result.elapsed_seconds,
        "read_error_type": result.read_error_type,
        "read_only": True,
        "message": (
            "The controller-reported node state matched the target."
            if result.status == "reached"
            else "The requested controller-reported node state was not confirmed."
        ),
        "caveat": "A GNS3 node status does not prove guest OS or application readiness.",
    }
    return json.dumps(response, indent=2, ensure_ascii=False)


def _node_plan_fingerprint(value: Any) -> str:
    canonical = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return hmac.new(_NODE_CREATE_PLAN_KEY, canonical.encode("utf-8"), hashlib.sha256).hexdigest()


def _node_project_state(project: dict[str, Any]) -> dict[str, Any]:
    return {
        key: project.get(key)
        for key in ("project_id", "name", "path", "status")
        if key in project
    }


def _node_compute_state(compute: dict[str, Any]) -> dict[str, Any]:
    return {
        key: compute.get(key)
        for key in (
            "compute_id",
            "name",
            "protocol",
            "host",
            "port",
            "connected",
            "capabilities",
        )
        if key in compute
    }


def _node_property_keys(properties: Any) -> list[str]:
    if not isinstance(properties, dict):
        return []
    return sorted(str(key) for key in properties)


def _node_properties_summary(properties: dict[str, Any]) -> dict[str, Any]:
    return {
        "keys": _node_property_keys(properties),
        "values_redacted": True,
        "fingerprint": _node_plan_fingerprint(properties),
    }


def _node_property_key_is_sensitive(key: str) -> bool:
    return re.search(
        r"password|passwd|secret|token|credential|community|private|environment|config|script|options?",
        key,
        re.IGNORECASE,
    ) is not None


def _node_properties_contain_sensitive_key(value: Any) -> bool:
    if isinstance(value, dict):
        return any(
            _node_property_key_is_sensitive(str(key))
            or _node_properties_contain_sensitive_key(item)
            for key, item in value.items()
        )
    if isinstance(value, list):
        return any(_node_properties_contain_sensitive_key(item) for item in value)
    return False


def _node_property_string_values(value: Any) -> list[str]:
    if isinstance(value, dict):
        return [
            found
            for item in value.values()
            for found in _node_property_string_values(item)
        ]
    if isinstance(value, list):
        return [found for item in value for found in _node_property_string_values(item)]
    return [value] if isinstance(value, str) else []


def _node_property_error_detail(error: Exception, properties: dict[str, Any]) -> str:
    if _node_properties_contain_sensitive_key(properties):
        return "GNS3 rejected the node property update; response details were redacted."
    details = _http_error_detail(error)
    for value in sorted(set(_node_property_string_values(properties)), key=len, reverse=True):
        if len(value) >= 3:
            details = details.replace(value, "[redacted]")
    return details


def _redact_unapplied_node_properties(
    unapplied: dict[str, dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    redacted = {}
    for key, details in unapplied.items():
        redacted[key] = {
            "values_redacted": True,
            "requested_fingerprint": _node_plan_fingerprint(details.get("requested")),
            "actual_fingerprint": _node_plan_fingerprint(details.get("actual")),
        }
        if details.get("reason"):
            redacted[key]["reason"] = details["reason"]
    return redacted


# v0.40.0: Wildcard and bulk operations support


class BatchOperationResult:
    """Track results of batch operations with per-item success/failure/skip tracking.

    Used for bulk node operations to provide detailed feedback on each item.
    """

    def __init__(self, operation_name: str):
        self.operation_name = operation_name
        self.succeeded: List[Dict[str, Any]] = []
        self.failed: List[Dict[str, Any]] = []
        self.skipped: List[Dict[str, Any]] = []
        self.warnings: List[str] = []
        self.start_time = time.time()

    def add_success(self, item: str, details: Dict | None = None):
        """Record successful operation on item."""
        self.succeeded.append({"item": item, "details": details or {}})

    def add_failure(self, item: str, error: str, suggestion: str | None = None):
        """Record failed operation on item."""
        self.failed.append(
            {
                "item": item,
                "error": error,
                "suggestion": suggestion or "Check item configuration and try again",
            }
        )

    def add_skip(self, item: str, reason: str):
        """Record skipped item."""
        self.skipped.append({"item": item, "reason": reason})

    def add_warning(self, warning: str):
        """Add warning message."""
        self.warnings.append(warning)

    def to_json(self) -> str:
        """Convert to JSON string with summary and details."""
        elapsed = time.time() - self.start_time
        total = len(self.succeeded) + len(self.failed) + len(self.skipped)

        # Determine overall status
        if not self.failed and not self.skipped:
            status = "success"
        elif self.succeeded and self.failed:
            status = "partial_success"
        elif not self.succeeded and self.failed:
            status = "failure"
        else:
            status = "success"  # Only skipped items

        return json.dumps(
            {
                "operation": self.operation_name,
                "status": status,
                "summary": {
                    "total_items": total,
                    "succeeded": len(self.succeeded),
                    "failed": len(self.failed),
                    "skipped": len(self.skipped),
                    "elapsed_seconds": round(elapsed, 2),
                },
                "succeeded_items": self.succeeded,
                "failed_items": self.failed,
                "skipped_items": self.skipped,
                "warnings": self.warnings,
            },
            indent=2,
        )


def match_node_pattern(pattern: str, node_name: str) -> bool:
    """Check if node name matches wildcard pattern.

    Supports:
    - Exact match: "Router1"
    - Wildcard all: "*"
    - Prefix match: "Router*" (matches Router1, Router2, RouterCore)
    - Suffix match: "*-Core" (matches Router-Core, Switch-Core)
    - Contains match: "*Router*" (matches MyRouter1, TestRouter)
    - Character class: "R[123]" (matches R1, R2, R3)

    Args:
        pattern: Wildcard pattern
        node_name: Node name to test

    Returns:
        True if node name matches pattern
    """
    # Wildcard all
    if pattern == "*":
        return True

    # Convert shell-style wildcard to regex
    # Escape special regex characters except * and []
    regex_pattern = re.escape(pattern)
    # Replace escaped \* with .*
    regex_pattern = regex_pattern.replace(r"\*", ".*")
    # Unescape [] for character classes
    regex_pattern = regex_pattern.replace(r"\[", "[").replace(r"\]", "]")

    # Match full string
    regex_pattern = f"^{regex_pattern}$"

    return bool(re.match(regex_pattern, node_name, re.IGNORECASE))


def resolve_node_names(node_spec: str, all_nodes: List[Dict[str, Any]]) -> List[str]:
    """Resolve node specification to list of node names.

    Supports:
    - Single node: "Router1"
    - Wildcard all: "*"
    - Pattern match: "Router*", "*-Core", "R[123]"
    - JSON array: '["Router1", "Router2", "Switch1"]'

    Args:
        node_spec: Node specification (name, pattern, or JSON array)
        all_nodes: List of all nodes in project

    Returns:
        List of matching node names (empty if no matches)
    """
    # Try parsing as JSON array
    try:
        parsed = json.loads(node_spec)
        if isinstance(parsed, list):
            # Return only nodes that exist
            all_node_names = {n["name"] for n in all_nodes}
            return [name for name in parsed if name in all_node_names]
    except (json.JSONDecodeError, TypeError):
        pass

    # Wildcard or pattern matching
    if "*" in node_spec or "[" in node_spec:
        matching_nodes = [n["name"] for n in all_nodes if match_node_pattern(node_spec, n["name"])]
        return matching_nodes

    # Single node name (exact match, case-sensitive)
    if any(n["name"] == node_spec for n in all_nodes):
        return [node_spec]

    # No matches
    return []


async def list_nodes_impl(app: "IAppContext") -> str:
    """List all nodes in the current project with basic info (lightweight)

    Returns only essential node information to avoid large outputs.
    Use get_node_details() to retrieve full information for specific nodes.

    Returns:
        JSON array of NodeSummary objects
    """
    try:
        # Get nodes directly from API
        nodes = await app.gns3.get_nodes(app.current_project_id)

        # Convert to NodeSummary models (lightweight)
        node_summaries = []
        for n in nodes:
            node_summaries.append(
                NodeSummary(
                    node_id=n["node_id"],
                    name=n["name"],
                    node_type=n["node_type"],
                    status=n["status"],
                    console_type=n["console_type"],
                    console=n.get("console"),
                )
            )

        return json.dumps([n.model_dump() for n in node_summaries], indent=2)

    except Exception as e:
        return create_error_response(
            error="Failed to list nodes",
            error_code=ErrorCode.GNS3_API_ERROR.value,
            details=redacted_exception_summary(e, label="GNS3 node inventory"),
            suggested_action="Check that GNS3 server is running and a project is currently open",
            context={
                "project_id": app.current_project_id,
                "exception": redacted_exception_summary(e, label="GNS3 node inventory"),
            },
        )


async def get_node_details_impl(app: "IAppContext", node_name: str) -> str:
    """Get detailed information about a specific node

    Args:
        node_name: Name of the node

    Returns:
        JSON with NodeInfo object
    """
    try:
        # Get nodes directly from API
        nodes = await app.gns3.get_nodes(app.current_project_id)

        node = next((n for n in nodes if n["name"] == node_name), None)

        if not node:
            available_nodes = [n["name"] for n in nodes]
            return node_not_found_error(
                node_name=node_name,
                project_id=app.current_project_id,
                available_nodes=available_nodes,
            )

        # Extract hardware properties from nested 'properties' object
        props = node.get("properties", {})

        # Convert to NodeInfo model
        node_info = NodeInfo(
            node_id=node["node_id"],
            name=node["name"],
            node_type=node["node_type"],
            status=node.get("status"),
            console_type=node["console_type"],
            console=node.get("console"),
            console_host=node.get("console_host"),
            compute_id=node.get("compute_id", "local"),
            x=node.get("x", 0),
            y=node.get("y", 0),
            z=node.get("z", 0),
            locked=node.get("locked", False),
            ports=node.get("ports"),
            label=node.get("label"),
            symbol=node.get("symbol"),
            tags=node.get("tags"),
            # Hardware properties
            ram=props.get("ram"),
            cpus=props.get("cpus"),
            adapters=props.get("adapters"),
            hdd_disk_image=props.get("hdd_disk_image"),
            hda_disk_image=props.get("hda_disk_image"),
            hdb_disk_image=props.get("hdb_disk_image"),
            cdrom_image=props.get("cdrom_image"),
            options=props.get("options"),
        )

        return json.dumps(node_info.model_dump(), indent=2)

    except Exception as e:
        return create_error_response(
            error=f"Failed to get details for node '{node_name}'",
            error_code=ErrorCode.GNS3_API_ERROR.value,
            details=redacted_exception_summary(e, label="GNS3 node detail"),
            suggested_action="Verify the node exists and GNS3 server is accessible",
            context={
                "node_name": node_name,
                "project_id": app.current_project_id,
                "exception": redacted_exception_summary(e, label="GNS3 node detail"),
            },
        )


# Top-level fields of the GNS3 v3 NodeUpdate schema. Anything else is a node-type
# specific property that must go nested under "properties" (GM-86).
NODE_UPDATE_TOP_LEVEL_FIELDS = frozenset(
    {
        "aux",
        "aux_type",
        "console",
        "console_auto_start",
        "console_type",
        "custom_adapters",
        "default_password",
        "default_username",
        "first_port_name",
        "label",
        "locked",
        "name",
        "netmiko_device_type",
        "port_name_format",
        "port_segment_size",
        "symbol",
        "tags",
        "x",
        "y",
        "z",
    }
)


def _split_node_properties(
    props: Dict[str, Any],
) -> tuple[Dict[str, Any], Dict[str, Any]]:
    """Split raw node properties into (top-level NodeUpdate fields, nested properties)"""
    top = {k: v for k, v in props.items() if k in NODE_UPDATE_TOP_LEVEL_FIELDS}
    nested = {k: v for k, v in props.items() if k not in NODE_UPDATE_TOP_LEVEL_FIELDS}
    return top, nested


def _find_unapplied_properties(
    requested_top: Dict[str, Any], requested_nested: Dict[str, Any], node: Dict[str, Any]
) -> Dict[str, Dict[str, Any]]:
    """Compare requested values with the node returned by PUT /nodes/{id}.

    GNS3 silently drops keys a node type does not know (and the template endpoint drops
    all overrides), so reading the result back is the only way to notice a value that
    did not stick.
    """
    unapplied: Dict[str, Dict[str, Any]] = {}
    actual_props = node.get("properties") or {}
    for key, wanted in requested_nested.items():
        if key not in actual_props:
            unapplied[key] = {
                "requested": wanted,
                "actual": None,
                "reason": f"not a property of {node.get('node_type', 'this')} nodes",
            }
        elif actual_props[key] != wanted:
            unapplied[key] = {"requested": wanted, "actual": actual_props[key]}
    for key, wanted in requested_top.items():
        if node.get(key) != wanted:
            unapplied[key] = {"requested": wanted, "actual": node.get(key)}
    return unapplied


def _http_error_detail(e: Exception) -> str:
    """Return status/type metadata without echoing upstream response content."""
    return redacted_exception_summary(e, label="GNS3 node request")


def _prepare_node_update_payload(
    node: Dict[str, Any],
    *,
    x: int | None = None,
    y: int | None = None,
    z: int | None = None,
    locked: bool | None = None,
    ports: int | None = None,
    name: str | None = None,
    ram: int | None = None,
    cpus: int | None = None,
    hdd_disk_image: str | None = None,
    adapters: int | None = None,
    console_type: str | None = None,
    properties: Dict[str, Any] | None = None,
) -> tuple[
    Dict[str, Any],
    Dict[str, Any],
    Dict[str, Any],
    Dict[str, Any],
    List[str],
    List[Dict[str, Any]] | None,
]:
    """Build the same typed NodeUpdate payload used by the legacy set helper."""
    node_type = node.get("node_type", "")
    raw_top, raw_nested = _split_node_properties(properties or {})
    update_payload: Dict[str, Any] = dict(raw_top)
    hardware_props: Dict[str, Any] = {}
    warnings: List[str] = []

    for key, value in (("x", x), ("y", y), ("z", z), ("locked", locked), ("name", name)):
        if value is not None:
            update_payload[key] = value

    nested_types = {"qemu", "iou", "docker", "dynamips"}
    if ram is not None:
        hardware_props["ram"] = ram
    if cpus is not None:
        hardware_props["cpus"] = cpus
    if hdd_disk_image is not None:
        hardware_props["hdd_disk_image"] = hdd_disk_image
    if adapters is not None:
        hardware_props["ethernet_adapters" if node_type == "iou" else "adapters"] = adapters
    if console_type is not None:
        update_payload["console_type"] = console_type

    ports_mapping = None
    if ports is not None:
        if node_type == "ethernet_switch":
            current_ports = (node.get("properties") or {}).get("ports_mapping") or []
            current = {port["port_number"]: port for port in current_ports}
            ports_mapping = [
                current.get(
                    index,
                    {"name": f"Ethernet{index}", "port_number": index, "type": "access", "vlan": 1},
                )
                for index in range(ports)
            ]
        else:
            warnings.append("Port configuration only supported for ethernet switches")

    nested_props = dict(raw_nested)
    if hardware_props and node_type in nested_types:
        nested_props.update(hardware_props)
    elif hardware_props:
        update_payload.update(hardware_props)
    if ports_mapping is not None:
        nested_props["ports_mapping"] = ports_mapping
    if nested_props:
        update_payload["properties"] = nested_props

    return update_payload, raw_top, raw_nested, hardware_props, warnings, ports_mapping


async def _set_single_node_impl(
    gns3: "IGns3Client",
    current_project_id: str,
    node: Dict[str, Any],
    action: str | None = None,
    x: int | None = None,
    y: int | None = None,
    z: int | None = None,
    locked: bool | None = None,
    ports: int | None = None,
    name: str | None = None,
    ram: int | None = None,
    cpus: int | None = None,
    hdd_disk_image: str | None = None,
    adapters: int | None = None,
    console_type: str | None = None,
    ctx: Context | None = None,
    properties: Dict[str, Any] | None = None,
    if_match: str | None = None,
) -> List[str]:
    """Perform set_node operation on a single node.

    Internal helper function extracted from set_node_impl to support bulk operations.

    Args:
        properties: Raw GNS3 node properties (e.g. hda_disk_image, cdrom_image, options).
            NodeUpdate top-level fields are sent top-level, the rest nested under
            "properties". Explicit params win on conflict. Values are read back and
            any that did not stick are reported as a warning.

    Returns:
        List of result messages (not JSON)

    Raises:
        Exception on failures (caught by caller)
    """
    node_name = node["name"]
    node_id = node["node_id"]
    node_status = node.get("status", "unknown")
    node_type = node.get("node_type", "")
    results = []

    # Stateless built-in devices that can be renamed without stopping
    STATELESS_DEVICES = {
        "ethernet_switch",
        "ethernet_hub",
        "atm_switch",
        "frame_relay_switch",
        "cloud",
        "nat",
    }

    # Validate the state action before any configuration can be written.
    if action is not None and action.lower() not in {"start", "stop", "suspend", "reload", "restart"}:
        raise ValueError(
            f"Invalid action '{action}'. Valid: start, stop, suspend, reload, restart"
        )

    # Validate stopped state for properties that require it
    requires_stopped = []
    if name is not None:
        # Stateless devices don't need to be stopped for renaming
        if node_type not in STATELESS_DEVICES:
            requires_stopped.append("name")

    if requires_stopped and node_status != "stopped":
        raise ValueError(f"Node must be stopped to change: {', '.join(requires_stopped)}")

    update_payload, raw_top, _, hardware_props, preparation_warnings, ports_mapping = (
        _prepare_node_update_payload(
            node,
            x=x,
            y=y,
            z=z,
            locked=locked,
            ports=ports,
            name=name,
            ram=ram,
            cpus=cpus,
            hdd_disk_image=hdd_disk_image,
            adapters=adapters,
            console_type=console_type,
            properties=properties,
        )
    )
    results.extend(f"Warning: {warning}" for warning in preparation_warnings)

    if update_payload:
        updated_node = await gns3.update_node(
            current_project_id, node_id, update_payload, if_match=if_match
        )

        # Read back every field in the actual payload. NodeUpdate top-level fields
        # and nested properties are both represented in the returned node record.
        updated_node = updated_node if isinstance(updated_node, dict) else {}
        verify_top = {key: value for key, value in update_payload.items() if key != "properties"}
        verify_nested = dict(update_payload.get("properties") or {})
        verify_nested.pop("ports_mapping", None)
        unapplied = _find_unapplied_properties(
            verify_top,
            verify_nested,
            updated_node,
        )
        if ports_mapping is not None:
            # GNS3 may add defaults (e.g. ethertype) to entries, so compare the count only
            actual = (updated_node.get("properties") or {}).get("ports_mapping") or []
            if len(actual) != ports:
                unapplied["ports"] = {"requested": ports, "actual": len(actual)}

        # Build change summary
        changes = []
        if name is not None:
            changes.append(f"name={name}")
        if x is not None or y is not None or z is not None:
            pos_parts = []
            if x is not None:
                pos_parts.append(f"x={x}")
            if y is not None:
                pos_parts.append(f"y={y}")
            if z is not None:
                pos_parts.append(f"z={z}")
            changes.append(", ".join(pos_parts))
        if locked is not None:
            changes.append(f"locked={locked}")
        if console_type is not None:
            changes.append(f"console_type={console_type}")
        for k, v in {**raw_top, **raw_nested, **hardware_props}.items():
            if k != "ports_mapping":
                changes.append(f"{k}={v}")
        if ports_mapping is not None:
            changes.append(f"ports={ports}")

        results.append(f"Updated: {', '.join(changes)}")
        if unapplied:
            results.append(f"Warning: not applied by GNS3: {json.dumps(unapplied, default=str)}")

    # Handle action
    if action:
        action_lower = action.lower()

        if action_lower == "start":
            await gns3.start_node(current_project_id, node_id)
            wait = await _wait_for_node_state(
                gns3,
                current_project_id,
                node_id,
                "started",
                ctx=ctx,
                progress_label=node_name,
            )
            if wait.status == "reached":
                results.append(
                    f"Started (state observed after {wait.elapsed_seconds:g}s)"
                )
            else:
                results.append(_node_wait_warning("Start request", wait))

        elif action_lower == "stop":
            await gns3.stop_node(current_project_id, node_id)
            wait = await _wait_for_node_state(
                gns3, current_project_id, node_id, "stopped"
            )
            if wait.status == "reached":
                results.append(
                    f"Stopped (state observed after {wait.elapsed_seconds:g}s)"
                )
            else:
                results.append(_node_wait_warning("Stop request", wait))

        elif action_lower == "suspend":
            await gns3.suspend_node(current_project_id, node_id)
            wait = await _wait_for_node_state(
                gns3, current_project_id, node_id, "suspended"
            )
            if wait.status == "reached":
                results.append(
                    f"Suspended (state observed after {wait.elapsed_seconds:g}s)"
                )
            else:
                results.append(_node_wait_warning("Suspend request", wait))

        elif action_lower == "reload":
            await gns3.reload_node(current_project_id, node_id)
            wait = await _wait_for_node_state(
                gns3, current_project_id, node_id, "started"
            )
            if wait.status == "reached":
                results.append(
                    f"Reloaded (started state observed after {wait.elapsed_seconds:g}s)"
                )
            else:
                results.append(_node_wait_warning("Reload request", wait))

        elif action_lower == "restart":
            await gns3.stop_node(current_project_id, node_id)
            stop_wait = await _wait_for_node_state(
                gns3, current_project_id, node_id, "stopped"
            )
            if stop_wait.status != "reached":
                raise RuntimeError(
                    "Restart stopped before start because the exact node was not observed stopped"
                )
            await gns3.start_node(current_project_id, node_id)
            start_wait = await _wait_for_node_state(
                gns3, current_project_id, node_id, "started"
            )
            if start_wait.status == "reached":
                results.append(
                    f"Restarted (started state observed after {start_wait.elapsed_seconds:g}s)"
                )
            else:
                results.append(_node_wait_warning("Restart start request", start_wait))

        else:
            raise ValueError(
                f"Invalid action '{action}'. Valid: start, stop, suspend, reload, restart"
            )

    return results


async def set_node_impl(
    gns3: "IGns3Client",
    current_project_id: str,
    node_name: str,
    action: str | None = None,
    x: int | None = None,
    y: int | None = None,
    z: int | None = None,
    locked: bool | None = None,
    ports: int | None = None,
    name: str | None = None,
    ram: int | None = None,
    cpus: int | None = None,
    hdd_disk_image: str | None = None,
    adapters: int | None = None,
    console_type: str | None = None,
    ctx: Context | None = None,
    parallel: bool = True,
    properties: Dict[str, Any] | None = None,
) -> str:
    """Configure node properties and/or control node state.

    v0.40.0: Enhanced with wildcard and bulk operation support.

    Wildcard Patterns:
    - Single node: "Router1"
    - All nodes: "*"
    - Prefix match: "Router*" (matches Router1, Router2, RouterCore)
    - Suffix match: "*-Core" (matches Router-Core, Switch-Core)
    - Character class: "R[123]" (matches R1, R2, R3)
    - JSON array: '["Router1", "Router2", "Switch1"]'

    Validation Rules:
    - name parameter requires node to be stopped (except for stateless devices)
    - Stateless devices can be renamed while running: ethernet_switch, ethernet_hub,
      atm_switch, frame_relay_switch, cloud, nat
    - Hardware properties (ram, cpus, hdd_disk_image, adapters) apply to QEMU/IOU/Docker/Dynamips nodes
    - Other properties (hda/hdb disk, cdrom_image, options, ...) go through `properties`
    - For IOU nodes, 'adapters' maps to 'ethernet_adapters' automatically
    - ports parameter applies to ethernet_switch nodes only
    - action values: start, stop, suspend, reload, restart
    - restart action: stops node (with retry logic), waits for confirmed stop, then starts

    Args:
        node_name: Node name, wildcard pattern, or JSON array of names
        action: Action to perform (start/stop/suspend/reload/restart)
        x: X coordinate (top-left corner of node icon)
        y: Y coordinate (top-left corner of node icon)
        z: Z-order (layer) for overlapping nodes
        locked: Lock node position (prevents accidental moves in GUI)
        ports: Number of ports (ethernet_switch nodes only)
        name: New name for the node (requires stop for QEMU/Docker)
        ram: RAM in MB (QEMU/IOU nodes)
        cpus: Number of CPUs (QEMU nodes)
        hdd_disk_image: FOURTH disk image, QEMU 'hdd' slot (boot disk is hda_disk_image)
        adapters: Network adapters count (QEMU: adapters, IOU: ethernet_adapters)
        console_type: Console type - telnet, vnc, spice, etc.
        parallel: Execute operations concurrently (default: True for start/stop actions)
        properties: Raw GNS3 node properties (v0.55.0), e.g. hda_disk_image, cdrom_image,
            options, adapter_type, mac_address. Unapplied keys are reported as a warning.

    Returns:
        For single node: Status message (backward compatible)
        For multiple nodes: BatchOperationResult JSON with per-node results
    """
    if not current_project_id:
        return project_not_found_error()

    # Get all nodes
    nodes = await gns3.get_nodes(current_project_id)

    # Resolve node names
    resolved_names = resolve_node_names(node_name, nodes)

    # Handle no matches
    if not resolved_names:
        available_nodes = [n["name"] for n in nodes]
        return node_not_found_error(
            node_name=node_name, project_id=current_project_id, available_nodes=available_nodes
        )

    # Single node - backward compatible response
    if len(resolved_names) == 1 and not ("*" in node_name or "[" in node_name):
        node = next((n for n in nodes if n["name"] == resolved_names[0]), None)
        if not node:
            return node_not_found_error(
                node_name=resolved_names[0],
                project_id=current_project_id,
                available_nodes=[n["name"] for n in nodes],
            )

        try:
            results = await _set_single_node_impl(
                gns3,
                current_project_id,
                node,
                action,
                x,
                y,
                z,
                locked,
                ports,
                name,
                ram,
                cpus,
                hdd_disk_image,
                adapters,
                console_type,
                ctx,
                properties=properties,
            )

            if not results:
                return json.dumps({"message": f"No changes made to {resolved_names[0]}"}, indent=2)

            return json.dumps(
                {"message": "Node updated successfully", "changes": results}, indent=2
            )

        except ValueError:
            return validation_error(message="Invalid node state request", parameter="node_state")
        except Exception as e:
            return create_error_response(
                error=f"Failed to update node '{resolved_names[0]}'",
                error_code=ErrorCode.OPERATION_FAILED.value,
                details=_http_error_detail(e),
                suggested_action="Check node state and GNS3 server logs",
                context={
                    "node_name": resolved_names[0],
                    "exception": redacted_exception_summary(e, label="GNS3 node update"),
                },
            )

    # Multiple nodes - bulk operation with BatchOperationResult
    result = BatchOperationResult(f"set_node_properties ({action or 'update'})")

    # Filter nodes to process
    nodes_to_process = [n for n in nodes if n["name"] in resolved_names]

    # Determine if parallel execution makes sense
    use_parallel = parallel and action and action.lower() in ["start", "stop", "suspend"]

    if use_parallel:
        # Parallel execution
        tasks = []
        for node in nodes_to_process:
            tasks.append(
                _set_single_node_impl(
                    gns3,
                    current_project_id,
                    node,
                    action,
                    x,
                    y,
                    z,
                    locked,
                    ports,
                    name,
                    ram,
                    cpus,
                    hdd_disk_image,
                    adapters,
                    console_type,
                    None,  # No ctx for parallel
                    properties=properties,
                )
            )

        results_list = await asyncio.gather(*tasks, return_exceptions=True)

        for node, res in zip(nodes_to_process, results_list, strict=True):
            if isinstance(res, Exception):
                result.add_failure(
                    node["name"],
                    _http_error_detail(res),
                    suggestion="Check node state and permissions",
                )
            else:
                result.add_success(node["name"], {"changes": res})
    else:
        # Sequential execution
        for node in nodes_to_process:
            try:
                node_results = await _set_single_node_impl(
                    gns3,
                    current_project_id,
                    node,
                    action,
                    x,
                    y,
                    z,
                    locked,
                    ports,
                    name,
                    ram,
                    cpus,
                    hdd_disk_image,
                    adapters,
                    console_type,
                    ctx,
                    properties=properties,
                )
                result.add_success(node["name"], {"changes": node_results})
            except ValueError:
                result.add_failure(
                    node["name"],
                    "Node update settings are invalid or outside the supported limits.",
                    suggestion="Check validation requirements",
                )
            except Exception as e:
                result.add_failure(
                    node["name"], _http_error_detail(e), suggestion="Check GNS3 server logs"
                )

    return result.to_json()


class _NodeSetInputError(ValueError):
    """The set request is malformed or unsupported for the selected nodes."""


class _NodeSetProjectNotFound(LookupError):
    """The selected project is no longer visible to the current GNS3 user."""


class _NodeSetNodesNotFound(LookupError):
    def __init__(self, node_spec: str, available_names: list[str]):
        super().__init__(f"No nodes match {node_spec!r}")
        self.node_spec = node_spec
        self.available_names = available_names


_NODE_CONTROLLER_ONLY_UPDATE_FIELDS = {
    "x",
    "y",
    "z",
    "locked",
    "symbol",
    "label",
    "console_host",
    "port_name_format",
    "first_port_name",
    "port_segment_size",
    "ports",
    "console_auto_start",
    "netmiko_device_type",
    "default_username",
    "default_password",
}


def _node_set_payload_fields(payload: Dict[str, Any]) -> list[str]:
    fields = set(payload) - {"properties"}
    properties = payload.get("properties") or {}
    fields.update(properties)
    if "ports_mapping" in fields:
        fields.remove("ports_mapping")
        fields.add("ports")
    return sorted(fields)


def _node_set_attached_link_ids(raw_links: Any, node_ids: set[str]) -> dict[str, list[str]]:
    """Return link IDs per selected node, failing closed on an incomplete link list."""
    if not isinstance(raw_links, list) or any(
        not isinstance(link, dict)
        or not isinstance(link.get("link_id"), str)
        or not isinstance(link.get("nodes"), list)
        or len(link["nodes"]) != 2
        or any(
            not isinstance(endpoint, dict)
            or not isinstance(endpoint.get("node_id"), str)
            for endpoint in link["nodes"]
        )
        for link in raw_links
    ):
        raise ValueError("GNS3 link inventory is incomplete")
    link_ids = [link["link_id"] for link in raw_links]
    if len(set(link_ids)) != len(link_ids):
        raise ValueError("GNS3 link inventory contains duplicate IDs")

    attached = {node_id: [] for node_id in node_ids}
    for link in raw_links:
        endpoint_ids = [endpoint["node_id"] for endpoint in link["nodes"]]
        if len(set(endpoint_ids)) != len(endpoint_ids):
            raise ValueError("GNS3 link inventory contains duplicate endpoints")
        for node_id in set(endpoint_ids) & node_ids:
            attached[node_id].append(link["link_id"])
    return {node_id: sorted(ids) for node_id, ids in attached.items()}


def _node_set_request_summary(plan: Dict[str, Any]) -> Dict[str, Any]:
    request = plan["request"]
    safe_value_fields = (
        "x",
        "y",
        "z",
        "locked",
        "ports",
        "ram",
        "cpus",
        "adapters",
        "console_type",
        "name",
    )
    safe_values = {
        "new_name" if key == "name" else key: request[key]
        for key in safe_value_fields
        if request.get(key) is not None
    }
    fields = plan["configuration_fields"]
    return {
        "execution_order": "configuration first, then state transition",
        "configuration": {
            "requested": bool(fields),
            "fields": fields,
            "safe_values": safe_values,
            "arbitrary_property_keys": sorted((request.get("properties") or {}).keys()),
            "other_values_redacted": True,
        },
        "state_transition": request.get("action"),
        "batch_execution": plan["execution_mode"],
        "parallel_requested": request["parallel"],
    }


async def _build_node_set_plan(
    gns3: "IGns3Client",
    project_id: str,
    node_spec: str,
    *,
    action: str | None,
    x: int | None,
    y: int | None,
    z: int | None,
    locked: bool | None,
    ports: int | None,
    name: str | None,
    ram: int | None,
    cpus: int | None,
    hdd_disk_image: str | None,
    adapters: int | None,
    console_type: str | None,
    parallel: bool,
    properties: Dict[str, Any] | None,
) -> tuple[Dict[str, Any], list[str]]:
    try:
        project_uuid = str(UUID(project_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise _NodeSetInputError("The selected project ID is not a valid UUID") from exc
    if not isinstance(node_spec, str) or not node_spec:
        raise _NodeSetInputError("node_name must be a non-empty node name, pattern, or JSON array")
    if properties is not None and not isinstance(properties, dict):
        raise _NodeSetInputError("properties must be an object")
    if action is not None:
        if not isinstance(action, str) or action.lower() not in {
            "start",
            "stop",
            "suspend",
            "reload",
            "restart",
        }:
            raise _NodeSetInputError("state_action must be start, stop, suspend, reload, or restart")
        action = action.lower()

    request = {
        "action": action,
        "x": x,
        "y": y,
        "z": z,
        "locked": locked,
        "ports": ports,
        "name": name,
        "ram": ram,
        "cpus": cpus,
        "hdd_disk_image": hdd_disk_image,
        "adapters": adapters,
        "console_type": console_type,
        "parallel": bool(parallel),
        "properties": dict(properties) if properties else None,
    }
    if request["name"] is None and request["properties"] and "name" in request["properties"]:
        request["name"] = request["properties"]["name"]
    if request["name"] is not None and (
        not isinstance(request["name"], str) or not request["name"].strip()
    ):
        raise _NodeSetInputError("name must be a non-empty string")
    if request["properties"] and "name" in request["properties"] and request["name"] is None:
        raise _NodeSetInputError("name must be a non-empty string")
    if not any(value is not None for key, value in request.items() if key != "parallel"):
        raise _NodeSetInputError("No configuration change or state_action was requested")

    projects = await gns3.get_projects()
    if not isinstance(projects, list) or any(
        not isinstance(project, dict)
        or not isinstance(project.get("project_id"), str)
        or not isinstance(project.get("name"), str)
        or not isinstance(project.get("status"), str)
        for project in projects
    ):
        raise ValueError("GNS3 project inventory is incomplete")
    try:
        matches = [project for project in projects if str(UUID(project["project_id"])) == project_uuid]
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("GNS3 project inventory contains an invalid project ID") from exc
    if not matches:
        raise _NodeSetProjectNotFound(project_uuid)
    if len(matches) != 1:
        raise ValueError("GNS3 project inventory contains duplicate project IDs")
    project = {
        key: matches[0].get(key)
        for key in ("project_id", "name", "path", "status", "locked")
        if key in matches[0]
    }

    raw_nodes = await gns3.get_nodes(project_uuid)
    if not isinstance(raw_nodes, list) or any(
        not isinstance(node, dict)
        or not isinstance(node.get("node_id"), str)
        or not isinstance(node.get("name"), str)
        or not isinstance(node.get("node_type"), str)
        or not isinstance(node.get("status"), str)
        for node in raw_nodes
    ):
        raise ValueError("GNS3 node inventory is incomplete")
    if len({node["node_id"] for node in raw_nodes}) != len(raw_nodes) or len(
        {node["name"] for node in raw_nodes}
    ) != len(raw_nodes):
        raise ValueError("GNS3 node inventory has duplicate IDs or names")

    requested_names = _json_name_list(node_spec)
    if requested_names is not None:
        if any(not isinstance(item, str) or not item for item in requested_names):
            raise _NodeSetInputError("A JSON node-name list may contain only non-empty strings")
        requested_names = list(dict.fromkeys(requested_names))
        resolved_names = [
            item for item in requested_names if any(node["name"] == item for node in raw_nodes)
        ]
        missing_names = [item for item in requested_names if item not in resolved_names]
        selector_kind = "explicit_name_list"
    else:
        try:
            resolved_names = resolve_node_names(node_spec, raw_nodes)
        except re.error as exc:
            raise _NodeSetInputError("The node pattern is not valid") from exc
        missing_names = []
        selector_kind = "pattern" if _is_node_pattern(node_spec) else "exact_name"
        if selector_kind == "pattern":
            resolved_names.sort(key=lambda item: (item.casefold(), item))
    if not resolved_names:
        raise _NodeSetNodesNotFound(node_spec, [node["name"] for node in raw_nodes])

    nodes_by_name = {node["name"]: node for node in raw_nodes}
    selected_ids = {nodes_by_name[item]["node_id"] for item in resolved_names}
    ports_mapping_requested = ports is not None or bool(
        request["properties"] and "ports_mapping" in request["properties"]
    )
    switch_ids = {
        nodes_by_name[item]["node_id"]
        for item in resolved_names
        if ports_mapping_requested and nodes_by_name[item]["node_type"] == "ethernet_switch"
    }
    attached_links: dict[str, list[str]] = {node_id: [] for node_id in switch_ids}
    if switch_ids:
        attached_links = _node_set_attached_link_ids(
            await gns3.get_links(project_uuid), switch_ids
        )
    configuration_inputs = any(
        request[key] is not None
        for key in (
            "x",
            "y",
            "z",
            "locked",
            "ports",
            "name",
            "ram",
            "cpus",
            "hdd_disk_image",
            "adapters",
            "console_type",
            "properties",
        )
    )
    blockers: list[str] = []
    if project.get("status") != "opened":
        blockers.append("The project is not open; GNS3 node updates require an open project.")
    if project.get("locked") is True:
        blockers.append("The project is locked/frozen and GNS3 will reject mutations.")

    selected: list[Dict[str, Any]] = []
    all_fields: set[str] = set()
    requested_name = request["name"]
    if requested_name is not None and len(resolved_names) > 1:
        blockers.append("One new name cannot be applied to multiple selected nodes without collisions.")
    for selected_name in resolved_names:
        listed = nodes_by_name[selected_name]
        current, etag = await gns3.get_node_with_etag(project_uuid, listed["node_id"])
        if (
            not isinstance(current, dict)
            or current.get("node_id") != listed["node_id"]
            or current.get("name") != selected_name
            or not isinstance(current.get("node_type"), str)
            or not isinstance(current.get("status"), str)
        ):
            raise ValueError("A selected node changed while its plan was being read")

        update_payload, _, _, _, prep_warnings, generated_ports_mapping = _prepare_node_update_payload(
            current,
            x=x,
            y=y,
            z=z,
            locked=locked,
            ports=ports,
            name=name,
            ram=ram,
            cpus=cpus,
            hdd_disk_image=hdd_disk_image,
            adapters=adapters,
            console_type=console_type,
            properties=request["properties"],
        )
        fields = _node_set_payload_fields(update_payload)
        all_fields.update(fields)
        if prep_warnings:
            blockers.extend(prep_warnings)
        node_attached_links = attached_links.get(current["node_id"], [])
        node_ports_change_requested = "ports_mapping" in (update_payload.get("properties") or {})
        if node_ports_change_requested and current["node_type"] == "ethernet_switch" and node_attached_links:
            blockers.append(
                f"Node '{selected_name}' has attached links; switch ports cannot be changed while links are connected."
            )
        if configuration_inputs and update_payload and not etag:
            blockers.append(
                f"Node '{selected_name}' has no ETag; conditional configuration cannot be guaranteed."
            )
        if name is not None:
            if current.get("node_type") not in _STATELESS_NODE_TYPES and current.get("status") != "stopped":
                blockers.append(
                    f"Node '{selected_name}' must be stopped before its name can be changed."
                )
            name_owner = next(
                (
                    node
                    for node in raw_nodes
                    if node["name"] == name and node["node_id"] != current["node_id"]
                ),
                None,
            )
            if name_owner is not None:
                blockers.append(f"Requested node name conflicts with existing node '{name}'.")

        compute_update_fields = set(update_payload) - {"properties"} - _NODE_CONTROLLER_ONLY_UPDATE_FIELDS
        compute_update_fields.update((update_payload.get("properties") or {}).keys())
        if current.get("node_type") in _STATELESS_NODE_TYPES:
            compute_update_fields.discard("name")
        elif "name" in update_payload:
            compute_update_fields.add("name")
        if compute_update_fields and current.get("status") != "stopped":
            blockers.append(
                f"Node '{selected_name}' must be stopped before compute-backed properties can be changed."
            )

        node_type = current["node_type"]
        for key, allowed_types in (
            ("ram", {"qemu", "iou"}),
            ("cpus", {"qemu"}),
            ("hdd_disk_image", {"qemu"}),
            ("adapters", {"qemu", "iou"}),
            ("ports", {"ethernet_switch"}),
        ):
            if request[key] is not None and node_type not in allowed_types:
                blockers.append(f"Parameter '{key}' is not supported for node '{selected_name}' of type '{node_type}'.")

        selected.append(
            {
                "record": current,
                "record_fingerprint": _node_plan_fingerprint(current),
                "etag": etag,
                "summary": {
                    key: current.get(key)
                    for key in ("node_id", "name", "node_type", "status", "compute_id", "template_id", "locked")
                },
                "ports_change_requested": (
                    node_ports_change_requested and current["node_type"] == "ethernet_switch"
                ),
                "attached_link_ids": node_attached_links,
                "update_payload": update_payload,
                "generated_ports_mapping": generated_ports_mapping is not None,
            }
        )

    effective_parallel = bool(
        parallel and len(selected) > 1 and action in {"start", "stop", "suspend"}
    )
    plan = {
        "operation": "node.set",
        "server": getattr(gns3, "base_url", None),
        "project": project,
        "selector": node_spec,
        "selector_kind": selector_kind,
        "missing_requested_names": missing_names,
        "nodes": selected,
        "request": request,
        "configuration_fields": sorted(all_fields),
        "execution_mode": "parallel per node" if effective_parallel else "sequential per node",
        "inventory_count": len(raw_nodes),
    }
    return plan, list(dict.fromkeys(blockers))


def _node_set_preview(
    plan: Dict[str, Any],
    plan_sha256: str,
    *,
    status: str = "preview",
    message: str | None = None,
    blockers: list[str] | None = None,
) -> str:
    project = plan["project"]
    response = {
        "operation": "node.set",
        "status": status,
        "dry_run": True,
        "target": {
            "server": plan["server"],
            "project_id": project["project_id"],
            "project_name": project.get("name"),
            "project_path": project.get("path"),
            "project_status": project.get("status"),
            "selector": plan["selector"],
            "selector_kind": plan["selector_kind"],
        },
        "nodes": [
            {
                **item["summary"],
                **(
                    {"attached_link_ids": item["attached_link_ids"]}
                    if item["ports_change_requested"]
                    else {}
                ),
            }
            for item in plan["nodes"]
        ],
        "changes": _node_set_request_summary(plan),
        "missing_requested_names": plan["missing_requested_names"],
        "caveats": [
            "Node properties and credentials are included in a process-local HMAC fingerprint but their values are redacted from this preview and execution result.",
            "Configuration changes use GET ETags and conditional If-Match on PUT; a 412 means the node changed and no configuration update was applied.",
            "Switch port changes require no attached links; link inventory and node updates are separate requests, so concurrent link changes can still race.",
            "State lifecycle endpoints have no If-Match precondition; another client can change a node between the final read and the state request.",
            "Configuration is applied before the requested state transition for each node. The sequence is not transactional and has no rollback.",
            "Project, node-list, and per-node reads are separate requests and do not form an atomic snapshot.",
            "The HMAC confirmation is process-local and is invalidated by a server restart.",
        ],
        "plan_sha256": plan_sha256,
        "message": message or "No node changes have been applied.",
        "next_action": "Review the exact targets and requested changes, then repeat with confirm=True and this expected_plan_sha256.",
    }
    if blockers:
        response["blockers"] = blockers
    if plan["missing_requested_names"]:
        response["warnings"] = [
            "Some explicitly requested node names are missing and will be reported as skipped."
        ]
    return json.dumps(response, indent=2, ensure_ascii=False)


def _node_set_unapplied_fields(
    payload: Dict[str, Any], actual_node: Dict[str, Any], *, generated_ports_mapping: bool
) -> list[str]:
    expected_top = {key: value for key, value in payload.items() if key != "properties"}
    expected_nested = dict(payload.get("properties") or {})
    expected_ports = expected_nested.pop("ports_mapping", None) if generated_ports_mapping else None
    unapplied = _find_unapplied_properties(expected_top, expected_nested, actual_node)
    fields = set(unapplied)
    if expected_ports is not None:
        actual_ports = (actual_node.get("properties") or {}).get("ports_mapping") or []
        if len(actual_ports) != len(expected_ports):
            fields.add("ports")
    return sorted(fields)


async def _apply_node_set_target(
    gns3: "IGns3Client",
    project_id: str,
    target: Dict[str, Any],
    request: Dict[str, Any],
    *,
    ctx: Context | None,
) -> Dict[str, Any]:
    summary = target["summary"]
    node_id = summary["node_id"]
    name = summary["name"]
    config_requested = bool(target["update_payload"])
    action = request["action"]
    try:
        current, current_etag = await gns3.get_node_with_etag(project_id, node_id)
    except Exception as exc:
        return {
            "node_id": node_id,
            "name": name,
            "status": "unknown_before_attempt",
            "verification_error": type(exc).__name__,
            "message": "Node state could not be reread; no update or state action was sent.",
        }
    if (
        not isinstance(current, dict)
        or current.get("node_id") != node_id
        or current.get("name") != name
        or _node_plan_fingerprint(current) != target["record_fingerprint"]
        or current_etag != target["etag"]
    ):
        return {
            "node_id": node_id,
            "name": name,
            "status": "plan_changed_before_attempt",
            "message": "Node representation changed after confirmation; no update or state action was sent.",
        }
    if config_requested and not current_etag:
        return {
            "node_id": node_id,
            "name": name,
            "status": "blocked",
            "message": "Conditional configuration update is unavailable because the node GET returned no ETag.",
        }

    if target["ports_change_requested"]:
        try:
            current_attached_links = _node_set_attached_link_ids(
                await gns3.get_links(project_id), {node_id}
            )[node_id]
        except Exception as exc:
            return {
                "node_id": node_id,
                "name": name,
                "status": "unknown_before_attempt",
                "verification_error": type(exc).__name__,
                "message": "Attached links could not be verified; no configuration or state action was sent.",
            }
        if current_attached_links != target["attached_link_ids"] or current_attached_links:
            return {
                "node_id": node_id,
                "name": name,
                "status": "plan_changed_before_attempt",
                "message": "Attached switch links changed or remain present; no configuration or state action was sent.",
            }

    configuration_error: Exception | None = None
    state_error: Exception | None = None
    helper_warnings: list[str] = []
    current_for_state = current
    state_attempted = False

    if config_requested:
        try:
            config_results = await _set_single_node_impl(
                gns3,
                project_id,
                current,
                x=request["x"],
                y=request["y"],
                z=request["z"],
                locked=request["locked"],
                ports=request["ports"],
                name=request["name"],
                ram=request["ram"],
                cpus=request["cpus"],
                hdd_disk_image=request["hdd_disk_image"],
                adapters=request["adapters"],
                console_type=request["console_type"],
                properties=request["properties"],
                if_match=current_etag,
            )
            helper_warnings.extend(message for message in config_results if message.startswith("Warning:"))
        except Exception as exc:
            configuration_error = exc

        try:
            current_for_state, _ = await gns3.get_node_with_etag(project_id, node_id)
        except Exception as exc:
            return {
                "node_id": node_id,
                "name": name,
                "status": "unknown",
                "configuration": {"status": "unknown"},
                "state_transition": {
                    "action": action,
                    "status": "not_attempted_after_configuration_error" if action else "not_requested",
                },
                "configuration_error_type": type(configuration_error).__name__ if configuration_error else None,
                "verification_error": type(exc).__name__,
                "message": "The configuration request may have taken effect, but node state could not be reconciled.",
            }
        if not isinstance(current_for_state, dict) or current_for_state.get("node_id") != node_id:
            return {
                "node_id": node_id,
                "name": name,
                "status": "unknown",
                "configuration": {"status": "unknown"},
                "state_transition": {"action": action, "status": "not_attempted_after_configuration_error" if action else "not_requested"},
                "configuration_error_type": type(configuration_error).__name__ if configuration_error else None,
                "message": "GNS3 returned an incomplete node representation after configuration.",
            }
        config_mismatches = _node_set_unapplied_fields(
            target["update_payload"],
            current_for_state,
            generated_ports_mapping=target["generated_ports_mapping"],
        )
        if action is not None and configuration_error is None and not config_mismatches:
            state_attempted = True
    else:
        config_mismatches = []

    if action is not None and (not config_requested or state_attempted):
        try:
            state_results = await _set_single_node_impl(
                gns3,
                project_id,
                current_for_state,
                action=action,
                ctx=ctx,
            )
            helper_warnings.extend(message for message in state_results if message.startswith("Warning:"))
            state_attempted = True
        except Exception as exc:
            state_error = exc
            state_attempted = True

    receipt = active_operation_receipt()
    if receipt is not None and receipt.scope == "node_mutation":
        receipt.set_phase("readback")
    try:
        after, _ = await gns3.get_node_with_etag(project_id, node_id)
    except Exception as exc:
        return {
            "node_id": node_id,
            "name": name,
            "status": "unknown",
            "configuration": {"status": "unknown" if config_requested else "not_requested"},
            "state_transition": {
                "action": action,
                "status": "unknown" if state_attempted else (
                    "not_attempted_after_configuration_error" if action else "not_requested"
                ),
            },
            "configuration_error_type": type(configuration_error).__name__ if configuration_error else None,
            "state_error_type": type(state_error).__name__ if state_error else None,
            "verification_error": type(exc).__name__,
            "message": "The requested operation may have taken effect, but node state could not be reconciled.",
        }

    if not isinstance(after, dict) or after.get("node_id") != node_id:
        return {
            "node_id": node_id,
            "name": name,
            "status": "unknown",
            "configuration_error_type": type(configuration_error).__name__ if configuration_error else None,
            "state_error_type": type(state_error).__name__ if state_error else None,
            "message": "GNS3 returned an incomplete node representation after the operation.",
        }

    unapplied_fields = (
        _node_set_unapplied_fields(
            target["update_payload"],
            after,
            generated_ports_mapping=target["generated_ports_mapping"],
        )
        if config_requested
        else []
    )
    config_ok = not unapplied_fields
    if not config_requested:
        config_status = "not_requested"
    elif config_ok and configuration_error is None:
        config_status = "applied"
    elif config_ok:
        config_status = "observed_after_error"
    elif configuration_error is not None:
        config_status = "not_applied_or_partial"
    else:
        config_status = "not_applied"

    expected_status = {
        "start": "started",
        "stop": "stopped",
        "suspend": "suspended",
        "reload": "started",
        "restart": "started",
    }.get(action)
    observed_status = after.get("status")
    state_ok = action is None or (state_attempted and observed_status == expected_status)
    if receipt is not None and receipt.scope == "node_mutation":
        receipt.mark_readback(config_ok and state_ok)
    if action is None:
        state_status = "not_requested"
    elif not state_attempted:
        state_status = "not_attempted_after_configuration_failure"
    elif state_ok and state_error is None:
        state_status = "completed_and_observed"
    elif state_ok:
        state_status = "target_state_observed_after_error"
    elif state_error is not None:
        state_status = "failed_or_uncertain"
    else:
        state_status = "pending_or_not_observed"

    has_error = configuration_error is not None or state_error is not None
    if config_ok and state_ok:
        status = "success_with_warning" if has_error or helper_warnings else "success"
    elif config_requested and config_ok or (action is not None and state_ok):
        status = "partial_success"
    elif has_error:
        status = "failure"
    elif not config_ok or not state_ok:
        status = "failure"
    else:
        status = "unknown"

    result = {
        "node_id": node_id,
        "name": name,
        "status": status,
        "configuration": {
            "status": config_status,
            "requested_fields": _node_set_payload_fields(target["update_payload"]),
            "unapplied_fields": unapplied_fields,
            "values_redacted": True,
        },
        "state_transition": {
            "action": action,
            "status": state_status,
            "observed_status": observed_status,
        },
    }
    for label, error in (("configuration_error", configuration_error), ("state_error", state_error)):
        if error is not None:
            response = getattr(error, "response", None)
            error_info = {"type": type(error).__name__}
            if isinstance(getattr(response, "status_code", None), int):
                error_info["http_status"] = response.status_code
            result[label] = error_info
    if helper_warnings:
        result["warnings"] = ["GNS3 returned a configuration or lifecycle warning; inspect the observed state."]
    return result


async def _apply_node_set_target_with_receipt(
    gns3: "IGns3Client",
    project_id: str,
    target: Dict[str, Any],
    request: Dict[str, Any],
    *,
    ctx: Context | None,
    target_index: int,
) -> Dict[str, Any]:
    """Run one set target with task-local receipt state for parallel batches."""
    node_id = target["summary"]["node_id"]
    with node_mutation_target_context(
        "set",
        target_id=node_id,
        target_index=target_index,
    ) as receipt:
        outcome = await _apply_node_set_target(
            gns3,
            project_id,
            target,
            request,
            ctx=ctx,
        )
    if receipt is not None:
        status = outcome.get("status")
        if status in {"success", "success_with_warning"}:
            receipt.finish("completed")
        elif status == "partial_success":
            receipt.finish("partial")
        elif receipt.current_dispatched:
            receipt.finish("uncertain")
        else:
            receipt.finish("not_attempted")
    return outcome


async def set_node_plan_impl(
    gns3: "IGns3Client",
    current_project_id: str,
    node_spec: str,
    action: str | None = None,
    x: int | None = None,
    y: int | None = None,
    z: int | None = None,
    locked: bool | None = None,
    ports: int | None = None,
    name: str | None = None,
    ram: int | None = None,
    cpus: int | None = None,
    hdd_disk_image: str | None = None,
    adapters: int | None = None,
    console_type: str | None = None,
    ctx: Context | None = None,
    parallel: bool = True,
    properties: Dict[str, Any] | None = None,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview and conditionally apply node configuration/state changes."""
    try:
        plan, blockers = await _build_node_set_plan(
            gns3,
            current_project_id,
            node_spec,
            action=action,
            x=x,
            y=y,
            z=z,
            locked=locked,
            ports=ports,
            name=name,
            ram=ram,
            cpus=cpus,
            hdd_disk_image=hdd_disk_image,
            adapters=adapters,
            console_type=console_type,
            parallel=parallel,
            properties=properties,
        )
    except _NodeSetProjectNotFound:
        return project_not_found_error(current_project_id)
    except _NodeSetNodesNotFound as exc:
        return node_not_found_error(
            node_name=exc.node_spec,
            project_id=current_project_id,
            available_nodes=exc.available_names,
        )
    except _NodeSetInputError as exc:
        return create_error_response(
            error="Invalid node set request",
            error_code=ErrorCode.INVALID_PARAMETER.value,
            details="The node set request is invalid or contains unsupported fields.",
            context={"project_id": current_project_id},
        )
    except Exception as exc:
        return create_error_response(
            error="Failed to prepare node set plan",
            error_code=ErrorCode.OPERATION_FAILED.value,
            details=f"Required project/node state could not be read ({type(exc).__name__}).",
            suggested_action="Refresh the project and node inventories, then request a new preview.",
            context={"project_id": current_project_id},
        )

    plan_sha256 = _node_plan_fingerprint(plan)
    if blockers:
        return _node_set_preview(
            plan,
            plan_sha256,
            status="blocked",
            message="No node changes have been applied. " + " ".join(blockers),
            blockers=blockers,
        )
    if not confirm:
        return _node_set_preview(plan, plan_sha256)
    if expected_plan_sha256 is None:
        return _node_set_preview(
            plan,
            plan_sha256,
            status="confirmation_required",
            message="Node configuration/state changes require the exact fingerprint from the latest preview.",
        )
    if not isinstance(expected_plan_sha256, str) or re.fullmatch(
        r"[a-fA-F0-9]{64}", expected_plan_sha256
    ) is None:
        return create_error_response(
            error="expected_plan_sha256 must be a 64-character SHA-256 hex value",
            error_code=ErrorCode.INVALID_PARAMETER.value,
            context={"project_id": current_project_id},
        )
    if not hmac.compare_digest(expected_plan_sha256.casefold(), plan_sha256):
        return _node_set_preview(
            plan,
            plan_sha256,
            status="plan_changed",
            message="Project, selected node state, or requested parameters changed; no operation was applied.",
        )

    parallel_mode = plan["execution_mode"] == "parallel per node"
    receipt = active_operation_receipt()
    if receipt is not None and receipt.scope == "node_mutation":
        receipt.later_steps_status = "unknown" if parallel_mode else "not_attempted"
        receipt.expected_node_target_count = (
            len(plan["nodes"]) if parallel_mode else None
        )
    outcomes: list[Dict[str, Any]] = []
    if parallel_mode:
        outcomes = list(
            await asyncio.gather(
                *(
                    _apply_node_set_target_with_receipt(
                        gns3,
                        current_project_id,
                        target,
                        plan["request"],
                        ctx=None,
                        target_index=index,
                    )
                    for index, target in enumerate(plan["nodes"], start=1)
                )
            )
        )
        if receipt is not None and receipt.scope == "node_mutation":
            receipt.later_steps_status = "not_attempted"
    else:
        for index, target in enumerate(plan["nodes"]):
            outcome = await _apply_node_set_target_with_receipt(
                gns3,
                current_project_id,
                target,
                plan["request"],
                ctx=ctx if len(plan["nodes"]) == 1 else None,
                target_index=index + 1,
            )
            outcomes.append(outcome)
            if outcome["status"] in {"plan_changed_before_attempt", "unknown_before_attempt"}:
                for remaining in plan["nodes"][index + 1 :]:
                    outcomes.append(
                        {
                            "node_id": remaining["summary"]["node_id"],
                            "name": remaining["summary"]["name"],
                            "status": "not_attempted",
                            "reason": "A previous target changed or could not be verified.",
                        }
                    )
                break

    for missing_name in plan["missing_requested_names"]:
        outcomes.append(
            {"name": missing_name, "status": "skipped", "reason": "not found in the confirmed inventory"}
        )

    unexpected_matches: list[Dict[str, Any]] = []
    final_inventory_error: str | None = None
    try:
        final_nodes = await gns3.get_nodes(current_project_id)
        planned_ids = {item["summary"]["node_id"] for item in plan["nodes"]}
        if requested_names := _json_name_list(plan["selector"]):
            remaining_matches = [node for node in final_nodes if node.get("name") in requested_names]
        elif _is_node_pattern(plan["selector"]):
            remaining_matches = [
                node
                for node in final_nodes
                if match_node_pattern(plan["selector"], node.get("name", ""))
            ]
        else:
            remaining_matches = [node for node in final_nodes if node.get("name") == plan["selector"]]
        unexpected_matches = [
            {
                key: node.get(key)
                for key in ("node_id", "name", "node_type", "status", "compute_id", "template_id", "locked")
            }
            for node in remaining_matches
            if node.get("node_id") not in planned_ids
        ]
        if unexpected_matches:
            outcomes.append(
                {
                    "status": "new_matching_nodes_remain",
                    "nodes": unexpected_matches,
                    "message": "Additional nodes now match the selector but were not included in the confirmed plan.",
                }
            )
    except Exception as exc:
        final_inventory_error = type(exc).__name__

    statuses = {item["status"] for item in outcomes}
    success_statuses = {"success", "success_with_warning"}
    failed_statuses = {
        "failure",
        "partial_success",
        "unknown",
        "unknown_before_attempt",
        "plan_changed_before_attempt",
        "blocked",
        "new_matching_nodes_remain",
    }
    if statuses & failed_statuses:
        if statuses & success_statuses or "partial_success" in statuses:
            overall_status = "partial_success"
        elif "unknown" in statuses or "unknown_before_attempt" in statuses:
            overall_status = "unknown"
        else:
            overall_status = "failure"
    elif "skipped" in statuses or "success_with_warning" in statuses or final_inventory_error:
        overall_status = "success_with_warning"
    else:
        overall_status = "success"

    return json.dumps(
        {
            "operation": "node.set",
            "status": overall_status,
            "target": {
                "server": plan["server"],
                "project_id": plan["project"]["project_id"],
                "project_name": plan["project"].get("name"),
            },
            "selector": plan["selector"],
            "plan_sha256": plan_sha256,
            "summary": {
                "selected": len(plan["nodes"]),
                "succeeded": sum(item["status"] in success_statuses for item in outcomes),
                "partial_or_failed": sum(item["status"] in failed_statuses for item in outcomes),
                "not_attempted": sum(item["status"] == "not_attempted" for item in outcomes),
                "skipped": sum(item["status"] == "skipped" for item in outcomes),
            },
            "results": outcomes,
            "final_inventory_error": final_inventory_error,
            "warnings": [
                "Configuration PUTs are conditional on node ETags, but separate state actions are not conditional.",
                "Batch operations are sequential or parallel per the confirmed plan; they are not transactional and have no rollback.",
            ],
        },
        indent=2,
        ensure_ascii=False,
    )


# GM-98: the first time a template is used GNS3 reads (and checksums) its disk images; with
# multi-GB images the create request takes minutes and blocks the server meanwhile.
DEFAULT_NODE_CREATE_TIMEOUT = 180.0  # env GNS3_NODE_CREATE_TIMEOUT
DEFAULT_NODE_CREATE_RECOVERY_WAIT = 60.0  # env GNS3_NODE_CREATE_RECOVERY_WAIT
_LATE_NODE_POLL_INTERVAL = 5.0

# Renaming these needs no stop/start
_STATELESS_NODE_TYPES = {
    "ethernet_switch",
    "ethernet_hub",
    "atm_switch",
    "frame_relay_switch",
    "cloud",
    "nat",
}


def _env_seconds(name: str, default: float) -> float:
    try:
        value = float(os.getenv(name, ""))
    except ValueError:
        return default
    return value if value > 0 else default


def _create_may_still_finish(e: Exception) -> bool:
    """True if we gave up on the create request but GNS3 may still complete it"""
    if isinstance(e, httpx.ConnectTimeout | httpx.PoolTimeout):
        return False  # never sent
    if isinstance(e, httpx.TimeoutException):
        return True
    # A gateway in front of GNS3 gave up first; GNS3 itself keeps going
    response = getattr(e, "response", None)
    return (
        isinstance(e, httpx.HTTPStatusError)
        and response is not None
        and response.status_code in (502, 504)
    )


async def _find_late_nodes(
    gns3: "IGns3Client",
    project_id: str,
    template_id: str,
    known_ids: set[str],
    wait: float,
    *,
    compute_id: str,
) -> tuple[List[Dict[str, Any]], bool]:
    """Poll a bounded inventory for new nodes matching the requested template target."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + wait
    inventory_complete = False
    while True:
        remaining = max(0.01, deadline - loop.time())
        try:
            nodes = await asyncio.wait_for(
                gns3.get_nodes(
                    project_id,
                    max_response_bytes=_NODE_CREATE_INVENTORY_MAX_BYTES,
                ),
                timeout=min(_NODE_CREATE_INVENTORY_TIMEOUT_SECONDS, remaining),
            )
            if (
                not isinstance(nodes, list)
                or len(nodes) > _NODE_CREATE_INVENTORY_MAX_RECORDS
                or any(not isinstance(node, dict) for node in nodes)
            ):
                raise ValueError("GNS3 node inventory is incomplete")
        except Exception as e:  # server still busy - keep waiting
            inventory_complete = False
            logger.debug(f"Waiting for late node, node list failed: {_http_error_detail(e)}")
        else:
            inventory_complete = True
            new: List[Dict[str, Any]] = []
            for node in nodes:
                raw_node_id = node.get("node_id")
                try:
                    node_id = str(UUID(raw_node_id)) if isinstance(raw_node_id, str) else None
                except ValueError:
                    node_id = None
                if node_id is not None and node_id in known_ids:
                    continue
                if node.get("template_id") not in (template_id, None):
                    continue
                if "compute_id" in node and node.get("compute_id") != compute_id:
                    continue
                new.append(node)
            if new:
                return new, inventory_complete
        remaining = deadline - loop.time()
        if remaining <= 0:
            return [], inventory_complete
        await asyncio.sleep(min(_LATE_NODE_POLL_INTERVAL, remaining))


def _validate_created_node(result: Any) -> Dict[str, Any]:
    """Enforce the identity and fields needed by the local node-create continuation."""
    if not isinstance(result, dict):
        raise GNS3NodeCreateResponseError("response_schema_mismatch", None)
    raw_node_id = result.get("node_id")
    if not isinstance(raw_node_id, str):
        raise GNS3NodeCreateResponseError("resource_identity_invalid", None)
    try:
        result["node_id"] = str(UUID(raw_node_id))
    except ValueError as exc:
        raise GNS3NodeCreateResponseError("resource_identity_invalid", None) from exc
    name = result.get("name")
    node_type = result.get("node_type")
    status = result.get("status")
    console_type = result.get("console_type")
    console = result.get("console")
    if (
        not isinstance(name, str)
        or not 1 <= len(name) <= 512
        or not isinstance(node_type, str)
        or not 1 <= len(node_type) <= 128
        or (
            status is not None
            and (
                not isinstance(status, str)
                or status not in _NODE_LIFECYCLE_STATES
            )
        )
        or (console_type is not None and (not isinstance(console_type, str) or len(console_type) > 64))
        or (console is not None and type(console) is not int)
    ):
        raise GNS3NodeCreateResponseError("response_schema_mismatch", None)
    return result


def _validate_node_update_response(result: Any, expected_node_id: str) -> Dict[str, Any]:
    """Require a follow-up update response to identify the exact created node."""
    if not isinstance(result, dict):
        raise GNS3NodeUpdateResponseError("response_schema_mismatch", None)
    raw_node_id = result.get("node_id")
    if not isinstance(raw_node_id, str):
        raise GNS3NodeUpdateResponseError("resource_identity_invalid", None)
    try:
        response_node_id = str(UUID(raw_node_id))
    except ValueError as exc:
        raise GNS3NodeUpdateResponseError("resource_identity_invalid", None) from exc
    if response_node_id != expected_node_id:
        raise GNS3NodeUpdateResponseError("response_identity_mismatch", None)
    return {**result, "node_id": response_node_id}


def _node_update_failure_metadata(error: Exception) -> tuple[str, int | None]:
    if isinstance(error, GNS3NodeUpdateResponseError):
        return error.failure_category, error.status_code
    response = getattr(error, "response", None)
    status_code = getattr(response, "status_code", None)
    if type(status_code) is not int or not 100 <= status_code <= 599:
        status_code = None
    if status_code == 412:
        return "stale_precondition", status_code
    return "http_request_error", status_code


def _node_stop_failure_metadata(error: Exception) -> tuple[str, int | None]:
    if isinstance(error, MutationPolicyError):
        return "stop_request_blocked", None
    if isinstance(error, GNS3NodeLifecycleResponseError):
        return "stop_response_invalid", error.status_code
    response = getattr(error, "response", None)
    status_code = getattr(response, "status_code", None)
    if type(status_code) is not int or not 100 <= status_code <= 599:
        status_code = None
    return "stop_request_error", status_code


def _is_strong_node_etag(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 34
        and value.startswith('"')
        and value.endswith('"')
        and all(char in "0123456789abcdef" for char in value[1:-1])
    )


async def _read_node_update_precondition(
    gns3: "IGns3Client", project_id: str, node_id: str
) -> tuple[Dict[str, Any] | None, str | None, str | None, int | None]:
    """Read an exact node and its strong ETag before a create follow-up PUT."""
    receipt = active_operation_receipt()
    if receipt is not None and receipt.scope == "node_mutation":
        receipt.set_phase("readback")
    try:
        response = await asyncio.wait_for(
            gns3.get_node_with_etag(
                project_id,
                node_id,
                expected_node_id=node_id,
                max_response_bytes=_NODE_CREATE_UPDATE_RESPONSE_MAX_BYTES,
                timeout=_NODE_CREATE_UPDATE_READBACK_TIMEOUT_SECONDS,
            ),
            timeout=_NODE_CREATE_UPDATE_READBACK_TIMEOUT_SECONDS,
        )
        if not isinstance(response, tuple) or len(response) != 2:
            raise ValueError("node ETag read returned an invalid result")
        raw_node, etag = response
        observed_node = _validate_node_update_response(raw_node, node_id)
    except Exception as exc:
        if receipt is not None and receipt.scope == "node_mutation":
            receipt.mark_readback(None)
        _category, http_status = _node_update_failure_metadata(exc)
        return None, None, "precondition_read_error", http_status
    if receipt is not None and receipt.scope == "node_mutation":
        receipt.mark_readback(True)
    if not _is_strong_node_etag(etag):
        return observed_node, None, "etag_unavailable", None
    return observed_node, etag, None, None


async def _readback_node_update(
    gns3: "IGns3Client",
    project_id: str,
    node_id: str,
    requested_top: Dict[str, Any],
    requested_nested: Dict[str, Any],
) -> tuple[Dict[str, Any] | None, Dict[str, Dict[str, Any]] | None]:
    receipt = active_operation_receipt()
    if receipt is not None and receipt.scope == "node_mutation":
        receipt.set_phase("readback")
    try:
        raw_node = await asyncio.wait_for(
            gns3.get_node(
                project_id,
                node_id,
                max_response_bytes=_NODE_CREATE_UPDATE_RESPONSE_MAX_BYTES,
                timeout=_NODE_CREATE_UPDATE_READBACK_TIMEOUT_SECONDS,
            ),
            timeout=_NODE_CREATE_UPDATE_READBACK_TIMEOUT_SECONDS,
        )
        observed_node = _validate_node_update_response(raw_node, node_id)
    except Exception:
        if receipt is not None and receipt.scope == "node_mutation":
            receipt.mark_readback(None)
        return None, None
    unapplied = _find_unapplied_properties(requested_top, requested_nested, observed_node)
    if receipt is not None and receipt.scope == "node_mutation":
        receipt.mark_readback(True)
    return observed_node, unapplied


def _node_create_followup_failure(
    *,
    node_id: str,
    stage: str,
    verification_source: str,
    unapplied_fields: List[str],
    failure_category: str | None,
    http_status: int | None,
    restart_status: str | None = None,
    observed_lifecycle_state: str | None = None,
) -> str:
    partial = verification_source != "unavailable"
    payload = {
        "status": "partial" if partial else "uncertain",
        "created": True,
        "node_id": node_id,
        "stage": stage,
        "verification_source": verification_source,
        "requested_state_status": "not_observed" if partial else "unknown",
        "unapplied_fields": sorted(set(unapplied_fields)) if partial else [],
        "observed_lifecycle_state": observed_lifecycle_state,
        "message": (
            "Node was created, but the follow-up update was incomplete; inspect it before retrying."
            if partial
            else "Node was created, but the follow-up outcome is uncertain; inspect it before retrying."
        ),
    }
    if failure_category is not None:
        payload["failure_category"] = failure_category
    if http_status is not None:
        payload["http_status"] = http_status
    if restart_status is not None:
        payload["restart_status"] = restart_status
    return json.dumps(payload, ensure_ascii=False)


def _node_create_lifecycle_failure(
    *,
    node_id: str,
    verification_source: str,
    restart_status: str,
    failure_category: str,
    observed_lifecycle_state: str | None,
) -> str:
    not_started = restart_status == "not_started"
    return json.dumps(
        {
            "status": "partial" if not_started else "uncertain",
            "created": True,
            "node_id": node_id,
            "stage": "name_position",
            "verification_source": verification_source,
            "requested_state_status": "observed",
            "unapplied_fields": [],
            "failure_category": failure_category,
            "restart_status": restart_status,
            "observed_lifecycle_state": observed_lifecycle_state,
            "message": (
                "Node was created and the requested name/position fields were observed, "
                "but its original started state was not restored; inspect it before retrying."
                if not_started
                else "Node was created and the requested name/position fields were observed, "
                "but its original started state is uncertain; inspect it before retrying."
            ),
        },
        ensure_ascii=False,
    )


def _node_create_uncertain_response(
    project_id: str,
    template_id: str,
    template_name: str,
    failure_category: str,
    http_status: int | None,
    candidates: List[Dict[str, Any]],
    inventory_complete: bool,
) -> str:
    """Return a redacted outcome when a successful create cannot be attributed safely."""
    project_id = str(UUID(project_id))
    candidate_ids: List[str] = []
    candidate_id_set: set[str] = set()
    for candidate in candidates:
        try:
            node_id = str(UUID(candidate.get("node_id")))
        except (AttributeError, TypeError, ValueError):
            continue
        if node_id not in candidate_id_set:
            candidate_id_set.add(node_id)
            candidate_ids.append(node_id)
    if not inventory_complete:
        reconciliation_status = "inventory_unavailable"
    elif not candidates:
        reconciliation_status = "not_found"
    elif len(candidates) > 1:
        reconciliation_status = "ambiguous"
    elif not candidate_ids:
        reconciliation_status = "identity_unavailable"
    else:
        reconciliation_status = "candidate_unusable"
    visible_ids = candidate_ids[:64]
    response: Dict[str, Any] = {
        "status": "uncertain",
        "created": "unknown",
        "project_id": project_id,
        "template_id": template_id,
        "template_name": template_name,
        "failure_category": failure_category,
        "reconciliation_status": reconciliation_status,
        "candidate_count": len(candidates),
        "candidate_node_ids": visible_ids,
        "omitted_candidate_ids": max(0, len(candidate_ids) - len(visible_ids)),
        "message": (
            "Node creation may have completed; inspect the project before retrying."
        ),
    }
    if http_status is not None:
        response["http_status"] = http_status
    return json.dumps(response, indent=2)


def _late_create_error(
    e: Exception,
    template_name: str,
    node_name: str | None,
    x: int,
    y: int,
    late: List[Dict[str, Any]],
    waited: float,
) -> str:
    """Create timed out and no single new node turned up"""
    set_args = f"name='{node_name}', x={x}, y={y}" if node_name else f"x={x}, y={y}"
    if late:
        error = (
            f"Creating a node from '{template_name}' timed out and {len(late)} new nodes "
            "from that template appeared; cannot tell which one belongs to this request"
        )
        action = (
            "Check node(action='list'), delete extra nodes, then name and place the one you keep "
            f"with node(action='set', node_name='<node>', {set_args})"
        )
    else:
        error = f"GNS3 has not finished creating the node from '{template_name}'"
        action = (
            "Do not call create again: GNS3 is most likely still working (reading large disk "
            "images on first use) and a second create adds a second node. Wait a few minutes, "
            "check node(action='list'), then name and place the new node with "
            f"node(action='set', node_name='<new node>', {set_args})"
        )
    return create_error_response(
        error=error,
        error_code=ErrorCode.TIMEOUT.value,
        details=_http_error_detail(e),
        suggested_action=action,
        context={
            "template_name": template_name,
            "node_name": node_name,
            "x": x,
            "y": y,
            "waited_after_timeout_seconds": waited,
            "new_nodes": [n.get("name") for n in late],
        },
    )


async def _apply_name_and_position(
    gns3: "IGns3Client", project_id: str, node: Dict[str, Any], fix: Dict[str, Any]
) -> tuple[Dict[str, Any], List[str], str | None]:
    """PUT name/x/y the template endpoint did not apply; renaming needs a stopped node"""
    node_id = node["node_id"]
    status = node.get("status")
    original_status = status
    needs_stop = (
        "name" in fix
        and node.get("node_type", "") not in _STATELESS_NODE_TYPES
        and status != "stopped"
    )
    warnings: List[str] = []
    failure_result: str | None = None
    should_restart = False
    requested_state_source: str | None = None
    if needs_stop:
        if original_status != "started":
            failure_result = _node_create_followup_failure(
                node_id=node_id,
                stage="name_position",
                verification_source="create_response",
                unapplied_fields=list(fix),
                failure_category="initial_lifecycle_state_unsupported",
                http_status=None,
                observed_lifecycle_state=original_status,
            )
            return node, warnings, failure_result
        try:
            await asyncio.wait_for(
                gns3.stop_node(
                    project_id,
                    node_id,
                    expected_node_id=node_id,
                    max_response_bytes=_NODE_CREATE_LIFECYCLE_RESPONSE_MAX_BYTES,
                    timeout=_NODE_CREATE_LIFECYCLE_TIMEOUT_SECONDS,
                ),
                timeout=_NODE_CREATE_LIFECYCLE_TIMEOUT_SECONDS,
            )
        except MutationPolicyError:
            failure_result = _node_create_followup_failure(
                node_id=node_id,
                stage="name_position",
                verification_source="create_response",
                unapplied_fields=list(fix),
                failure_category="stop_request_blocked",
                http_status=None,
            )
            return node, warnings, failure_result
        except Exception as stop_error:
            stop_failure_category, stop_http_status = _node_stop_failure_metadata(
                stop_error
            )
        else:
            stop_failure_category = None
            stop_http_status = None

        stop_wait, stopped_node = await _wait_for_exact_node_state(
            gns3,
            project_id,
            node_id,
            "stopped",
            _NODE_CREATE_LIFECYCLE_WAIT_SECONDS,
        )
        if stop_wait.status != "reached" and (
            stopped_node is None or stopped_node.get("status") != "stopped"
        ):
            if stopped_node is not None:
                node = {**node, **stopped_node}
                status = stopped_node["status"]
                unapplied = _find_unapplied_properties(fix, {}, stopped_node)
                if not unapplied:
                    if status != "started":
                        return node, warnings, _node_create_lifecycle_failure(
                            node_id=node_id,
                            verification_source="readback",
                            restart_status=(
                                "not_started" if status == "suspended" else "uncertain"
                            ),
                            failure_category="restart_state_not_stopped",
                            observed_lifecycle_state=status,
                        )
                    warnings.append(
                        "The requested name and position were observed on the exact node, "
                        "so no rename update was sent. Causality is not established."
                    )
                    return node, warnings, None
                failure_result = _node_create_followup_failure(
                    node_id=node_id,
                    stage="name_position",
                    verification_source="readback",
                    unapplied_fields=list(unapplied),
                    failure_category=(
                        stop_failure_category or "stop_not_observed"
                    ),
                    http_status=stop_http_status,
                    restart_status=(
                        "started"
                        if status == "started"
                        else "not_started"
                        if status == "suspended"
                        else "uncertain"
                    ),
                    observed_lifecycle_state=status,
                )
            else:
                failure_result = _node_create_followup_failure(
                    node_id=node_id,
                    stage="name_position",
                    verification_source="unavailable",
                    unapplied_fields=[],
                    failure_category=(
                        "stop_readback_error"
                        if stop_wait.status in {"read_error", "not_found", "unknown"}
                        else stop_failure_category or "stop_not_observed"
                    ),
                    http_status=stop_http_status,
                )
            return node, warnings, failure_result
        if stop_wait.status != "reached":
            warnings.append(
                "The stop wait did not report completion, but the exact node was observed "
                "stopped; rename will proceed without another stop request."
            )
        should_restart = True
        if stop_failure_category is not None:
            warnings.append(
                "The stop request returned an unusable outcome, but the exact node was "
                "observed stopped; rename will proceed without retrying the stop."
            )

    current_node, etag, precondition_error, precondition_status = (
        await _read_node_update_precondition(gns3, project_id, node_id)
    )
    if current_node is None:
        failure_result = _node_create_followup_failure(
            node_id=node_id,
            stage="name_position",
            verification_source="unavailable",
            unapplied_fields=[],
            failure_category=precondition_error,
            http_status=precondition_status,
        )
    else:
        node = {**node, **current_node}
        current_status = current_node.get("status")
        if current_status not in _NODE_LIFECYCLE_STATES:
            failure_result = _node_create_followup_failure(
                node_id=node_id,
                stage="name_position",
                verification_source="unavailable",
                unapplied_fields=[],
                failure_category="node_lifecycle_state_unavailable",
                http_status=None,
            )
        else:
            status = current_status
            if needs_stop:
                should_restart = original_status == "started" and status == "stopped"
            precondition_unapplied = _find_unapplied_properties(fix, {}, current_node)
            if not precondition_unapplied:
                requested_state_source = "readback"
                warnings.append(
                    "The requested name and position were already observed on the exact node; "
                    "no conditional update was sent. Causality is not established."
                )
            elif needs_stop and current_status != "stopped":
                failure_result = _node_create_followup_failure(
                    node_id=node_id,
                    stage="name_position",
                    verification_source="readback",
                    unapplied_fields=list(precondition_unapplied),
                    failure_category="node_not_stopped_before_update",
                    http_status=None,
                    restart_status=(
                        "started"
                        if current_status == "started"
                        else "not_started"
                        if current_status == "suspended"
                        else "uncertain"
                    ),
                    observed_lifecycle_state=current_status,
                )
            elif etag is None:
                failure_result = _node_create_followup_failure(
                    node_id=node_id,
                    stage="name_position",
                    verification_source="readback",
                    unapplied_fields=list(precondition_unapplied),
                    failure_category=precondition_error,
                    http_status=precondition_status,
                    observed_lifecycle_state=current_status,
                )
            else:
                try:
                    raw_response = await asyncio.wait_for(
                        gns3.update_node(
                            project_id,
                            node_id,
                            fix,
                            if_match=etag,
                            expected_node_id=node_id,
                            max_response_bytes=_NODE_CREATE_UPDATE_RESPONSE_MAX_BYTES,
                            timeout=_NODE_CREATE_UPDATE_TIMEOUT_SECONDS,
                        ),
                        timeout=_NODE_CREATE_UPDATE_TIMEOUT_SECONDS,
                    )
                    update_response = _validate_node_update_response(raw_response, node_id)
                    unapplied = _find_unapplied_properties(fix, {}, update_response)
                    node = {**node, **update_response}
                    if unapplied:
                        failure_result = _node_create_followup_failure(
                            node_id=node_id,
                            stage="name_position",
                            verification_source="put_response",
                            unapplied_fields=list(unapplied),
                            failure_category="requested_state_not_observed",
                            http_status=200,
                            observed_lifecycle_state=update_response.get("status"),
                        )
                    else:
                        requested_state_source = "put_response"
                except Exception as exc:
                    readback, unapplied = await _readback_node_update(
                        gns3, project_id, node_id, fix, {}
                    )
                    category, http_status = _node_update_failure_metadata(exc)
                    if readback is not None:
                        node = {**node, **readback}
                    if readback is not None and not unapplied:
                        requested_state_source = "readback"
                        warnings.append(
                            "GNS3 returned an unusable update response; the requested name and position "
                            "were observed on the exact node. Causality is not proven."
                        )
                    else:
                        failure_result = _node_create_followup_failure(
                            node_id=node_id,
                            stage="name_position",
                            verification_source="readback" if readback is not None else "unavailable",
                            unapplied_fields=list(unapplied or {}),
                            failure_category=category,
                            http_status=http_status,
                            observed_lifecycle_state=(
                                readback.get("status") if readback is not None else None
                            ),
                        )

    lifecycle_warning = None
    restart_status = None
    restart_failure_category = None
    if needs_stop and not should_restart and status not in {"started", "stopped"}:
        restart_status = "not_started" if status == "suspended" else "uncertain"
        restart_failure_category = "restart_state_not_stopped"
        lifecycle_warning = (
            "No restart request was sent because the observed lifecycle state was "
            f"'{status or 'unknown'}', not `stopped`."
        )
    if should_restart:
        before_start, before_start_node = await _wait_for_exact_node_state(
            gns3, project_id, node_id, "started", timeout_seconds=0
        )
        before_start_status = (
            before_start_node.get("status") if before_start_node is not None else None
        )
        if before_start.status == "reached" and before_start_node is not None:
            status = "started"
            node = {**node, **before_start_node}
            restart_status = "started"
        elif before_start_status != "stopped":
            status = (
                before_start_status
                if before_start_status in _NODE_LIFECYCLE_STATES
                else node.get("status", original_status)
            )
            if before_start_node is not None:
                node = {**node, **before_start_node}
            restart_status = (
                "not_started" if before_start_status == "suspended" else "uncertain"
            )
            restart_failure_category = (
                "restart_state_not_stopped"
                if before_start_status is not None
                else "restart_state_unknown"
            )
            lifecycle_warning = (
                "No restart request was sent because the exact current state was not "
                "verified as stopped; observed state is "
                f"'{before_start_status or 'unknown'}'."
            )
        else:
            try:
                await asyncio.wait_for(
                    gns3.start_node(
                        project_id,
                        node_id,
                        expected_node_id=node_id,
                        max_response_bytes=_NODE_CREATE_LIFECYCLE_RESPONSE_MAX_BYTES,
                        timeout=_NODE_CREATE_LIFECYCLE_TIMEOUT_SECONDS,
                    ),
                    timeout=_NODE_CREATE_LIFECYCLE_TIMEOUT_SECONDS,
                )
            except Exception as exc:
                start_wait, started_node = await _wait_for_exact_node_state(
                    gns3, project_id, node_id, "started", timeout_seconds=0
                )
                observed_status = start_wait.observed_state
                if observed_status in _NODE_LIFECYCLE_STATES:
                    status = observed_status
                if started_node is not None:
                    node = {**node, **started_node}
                restart_status = (
                    "started"
                    if start_wait.status == "reached"
                    else "not_started"
                    if observed_status in {"stopped", "suspended"}
                    else "uncertain"
                )
                lifecycle_warning = (
                    "The restart response was unusable, but the exact node was observed "
                    "started; no second start was sent."
                    if restart_status == "started"
                    else "The restart request outcome is "
                    f"uncertain ({type(exc).__name__}); final observed state is "
                    f"'{observed_status or 'unknown'}'."
                )
                if restart_status != "started":
                    restart_failure_category = (
                        "restart_request_error"
                        if observed_status in _NODE_LIFECYCLE_STATES - {"started"}
                        else "restart_state_unknown"
                    )
            else:
                start_wait, started_node = await _wait_for_exact_node_state(
                    gns3,
                    project_id,
                    node_id,
                    "started",
                    _NODE_CREATE_LIFECYCLE_WAIT_SECONDS,
                )
                observed_status = start_wait.observed_state
                if observed_status in _NODE_LIFECYCLE_STATES:
                    status = observed_status
                if started_node is not None:
                    node = {**node, **started_node}
                if start_wait.status != "reached":
                    lifecycle_warning = _node_wait_warning("Restart request", start_wait)
                restart_status = "started" if start_wait.status == "reached" else (
                    "not_started"
                    if observed_status in {"stopped", "suspended"}
                    else "uncertain"
                )
                if restart_status != "started":
                    restart_failure_category = (
                        "restart_not_observed"
                        if observed_status in _NODE_LIFECYCLE_STATES - {"started"}
                        else "restart_state_unknown"
                    )

    if (
        failure_result is None
        and requested_state_source is not None
        and restart_status in {"not_started", "uncertain"}
    ):
        failure_result = _node_create_lifecycle_failure(
            node_id=node_id,
            verification_source=requested_state_source,
            restart_status=restart_status,
            failure_category=restart_failure_category or "restart_state_unknown",
            observed_lifecycle_state=status,
        )

    node = {**node, **fix, "status": status}
    if lifecycle_warning:
        warnings.append(lifecycle_warning)
    if "name" in fix and isinstance(node.get("label"), dict):
        node["label"] = {**node["label"], "text": fix["name"]}
    if failure_result is not None and needs_stop:
        failure_payload = json.loads(failure_result)
        if restart_status is not None:
            failure_payload["restart_status"] = restart_status
        failure_payload["observed_lifecycle_state"] = (
            status if status in _NODE_LIFECYCLE_STATES else None
        )
        failure_result = json.dumps(failure_payload, ensure_ascii=False)
    return node, warnings, failure_result


def _node_create_preview(
    plan: dict[str, Any],
    plan_sha256: str,
    *,
    status: str = "preview",
    message: str | None = None,
) -> str:
    project = plan["project"]
    template = plan["template"]
    compute = plan["compute"]
    request = plan["request"]
    properties = plan["properties"]
    warnings = []
    preflight = plan["prerequisite_preflight"]
    if compute["connected"] is None:
        warnings.append(
            "Compute connection state is unknown; the controller may still reject node placement."
        )
    if preflight["status"] == "unknown":
        warnings.append(
            "One or more prerequisite checks are unknown. Review prerequisite_preflight.checks; "
            "the exact confirmation permits proceeding without proving those requirements."
        )
    response = {
        "status": status,
        "dry_run": True,
        "target": {
            "server": plan["server"],
            "project_id": project["project_id"],
            "project_name": project["name"],
            "project_status": project["status"],
            "template_id": template["template_id"],
            "template_name": template["name"],
            "template_type": template["template_type"],
            "compute_id": compute["compute_id"],
            "compute_name": compute["name"],
            "compute_connected": compute["connected"],
        },
        "requested_node": {
            "name": request["name"],
            "name_assignment": "requested" if request["name"] else "assigned by GNS3",
            "x": request["x"],
            "y": request["y"],
            "existing_node_count": plan["existing_node_count"],
        },
        "requested_properties": {
            "keys": properties["keys"],
            "count": len(properties["keys"]),
            "values_redacted": True,
            "values_fingerprint": properties["fingerprint"],
        },
        "prerequisite_preflight": preflight,
        "effects": [
            "Create one node from the selected template on the selected compute",
            "Apply a requested node name/position or property overrides with follow-up update calls when needed",
        ],
        "warnings": warnings,
        "caveats": [
            "GNS3 does not reserve a node name between preview and create; another client can change the project after the final read.",
            "Node creation and follow-up name/position/property updates are separate requests, not a transaction. A failed follow-up can leave the node created; inspect its node_id before retrying.",
            "Property values are omitted from this preview. Review the values in the original request; the fingerprint binds them without exposing them in the response.",
            "GNS3 node state and prerequisite inventory do not prove guest boot or service readiness.",
            "The fingerprint is authenticated with a process-local key. If the MCP process restarts, request a fresh preview.",
        ],
        "plan_sha256": plan_sha256,
        "message": message or "No node was created.",
        "next_action": (
            "Review the target and requested settings, then repeat with confirm=True and "
            "expected_plan_sha256 set to this plan_sha256."
        ),
    }
    return json.dumps(response, indent=2, ensure_ascii=False)


async def _build_node_create_plan(
    gns3: "IGns3Client",
    project_id: str,
    template_name: str | None,
    template_id: str | None,
    x: int,
    y: int,
    node_name: str | None,
    compute_id: str,
    properties: Dict[str, Any] | None,
    preflight_override: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any], list[str]]:
    projects = await gns3.get_projects()
    if not isinstance(projects, list):
        raise ValueError("GNS3 project inventory is not an array")
    project = next(
        (
            item
            for item in projects
            if isinstance(item, dict) and item.get("project_id") == project_id
        ),
        None,
    )
    if project is None:
        raise ValueError("The selected project is no longer visible to this GNS3 user")

    templates = await gns3.get_templates()
    if not isinstance(templates, list) or any(not isinstance(item, dict) for item in templates):
        raise ValueError("GNS3 template inventory is not an array of objects")
    if template_id:
        matches = [item for item in templates if item.get("template_id") == template_id]
    elif template_name:
        matches = [item for item in templates if item.get("name") == template_name]
    else:
        raise ValueError("template_id or template_name is required for node creation")
    if not matches:
        raise ValueError("The selected template is no longer present in the GNS3 inventory")
    if len(matches) != 1:
        raise ValueError("The template name is ambiguous; pass its exact template_id")
    template = matches[0]
    if template_name and template.get("name") != template_name:
        raise ValueError("template_id and template_name identify different templates")
    if not isinstance(template.get("template_id"), str) or not isinstance(
        template.get("name"), str
    ):
        raise ValueError("The selected template has no valid ID or name")

    raw_compute = await gns3.get_compute(compute_id)
    if not isinstance(raw_compute, dict) or raw_compute.get("compute_id") != compute_id:
        raise ValueError("The selected compute is not present in the controller inventory")
    connected = raw_compute.get("connected")
    if connected not in (True, False, None):
        raise ValueError("GNS3 returned an invalid compute connection state")

    if preflight_override is None:
        preflight_raw = await lab_preflight_for_client_impl(
            gns3,
            [
                {
                    "node_name": "node-create-candidate",
                    "template_id": template["template_id"],
                    "compute_id": compute_id,
                    "properties": preflight_property_overrides(properties),
                }
            ],
        )
        try:
            preflight_response = json.loads(preflight_raw)
        except (TypeError, json.JSONDecodeError) as exc:
            raise ValueError("The exact template/compute preflight returned invalid JSON") from exc
        preflight_candidates = (
            preflight_response.get("candidates")
            if isinstance(preflight_response, dict)
            else None
        )
        matching_preflight = [
            candidate
            for candidate in preflight_candidates
            if isinstance(candidate, dict)
            and candidate.get("template_id") == template["template_id"]
            and candidate.get("compute_id") == compute_id
        ] if isinstance(preflight_candidates, list) else []
        if len(matching_preflight) != 1:
            raise ValueError("The exact template/compute preflight did not return one matching candidate")
        candidate_preflight = matching_preflight[0]
    else:
        if (
            preflight_override.get("template_id") != template["template_id"]
            or preflight_override.get("compute_id") != compute_id
        ):
            raise ValueError("The reused preflight does not match the selected template and compute")
        candidate_preflight = preflight_override
    preflight_status = candidate_preflight.get("status")
    preflight_checks = candidate_preflight.get("checks")
    if preflight_status not in {"blocked", "unknown", "prerequisites_observed"}:
        raise ValueError("The exact template/compute preflight returned an invalid readiness status")
    if not isinstance(preflight_checks, list) or any(
        not isinstance(check, dict)
        or check.get("status") not in {"pass", "blocked", "unknown", "not_applicable"}
        for check in preflight_checks
    ):
        raise ValueError("The exact template/compute preflight returned invalid checks")
    stable_preflight_checks = [
        {
            key: value
            for key, value in check.items()
            if key != "compute_memory_usage_percent"
        }
        for check in preflight_checks
    ]
    prerequisite_preflight = {
        "status": preflight_status,
        "runtime_readiness": candidate_preflight.get("runtime_readiness", "not_proven"),
        "checks": stable_preflight_checks,
    }

    nodes = await gns3.get_nodes(project_id)
    if not isinstance(nodes, list) or any(
        not isinstance(item, dict)
        or not isinstance(item.get("node_id"), str)
        or not isinstance(item.get("name"), str)
        for item in nodes
    ):
        raise ValueError("GNS3 node inventory is incomplete; safe name checks are unavailable")

    requested_name = (
        node_name.strip() if isinstance(node_name, str) and node_name.strip() else None
    )
    name_collisions = []
    if requested_name:
        name_collisions = [
            item
            for item in nodes
            if item["name"].casefold() == requested_name.casefold()
        ]
    normalized_properties = dict(properties or {})
    properties_fingerprint = _node_plan_fingerprint(normalized_properties)
    node_inventory = sorted(
        (
            {
                "node_id": item["node_id"],
                "name": item["name"],
                "template_id": item.get("template_id"),
                "compute_id": item.get("compute_id"),
                "status": item.get("status"),
            }
            for item in nodes
        ),
        key=lambda item: (item["node_id"], item["name"]),
    )
    server = getattr(gns3, "base_url", None)
    if not isinstance(server, str):
        server = None

    plan = {
        "operation": "node.create",
        "server": server,
        "project": {
            "project_id": project_id,
            "name": project.get("name"),
            "status": project.get("status"),
            "record_fingerprint": _node_plan_fingerprint(_node_project_state(project)),
        },
        "template": {
            "template_id": template["template_id"],
            "name": template["name"],
            "template_type": template.get("template_type"),
            "version": template.get("version"),
            "record_fingerprint": _node_plan_fingerprint(template),
        },
        "compute": {
            "compute_id": compute_id,
            "name": raw_compute.get("name"),
            "connected": connected,
            "record_fingerprint": _node_plan_fingerprint(_node_compute_state(raw_compute)),
        },
        "prerequisite_preflight": prerequisite_preflight,
        "request": {"name": requested_name, "x": x, "y": y},
        "properties": {
            "keys": sorted(normalized_properties),
            "fingerprint": properties_fingerprint,
            "values": normalized_properties,
        },
        "node_inventory_fingerprint": _node_plan_fingerprint(node_inventory),
        "existing_node_count": len(nodes),
    }
    blockers = []
    if requested_name and gns3.api_version == 2:
        try:
            await gns3.require_controller_release_feature("template_usage_node_name_v2")
        except GNS3ControllerReleaseFeatureUnsupportedError:
            blockers.append(
                "A custom node name is unavailable on this unverified or older v2 release. "
                "Omit node_name to let GNS3 generate the name."
            )
    if str(project.get("status", "")).casefold() not in {
        "opened",
        "open",
    }:
        blockers.append("The selected project is not confirmed open.")
    if connected is False:
        blockers.append("The selected compute is disconnected.")
    blocked_preflight_checks = [
        check["check"]
        for check in preflight_checks
        if check.get("status") == "blocked" and isinstance(check.get("check"), str)
    ]
    if preflight_status == "blocked":
        if blocked_preflight_checks:
            blockers.append(
                "Prerequisite preflight found observed blockers: "
                + ", ".join(sorted(set(blocked_preflight_checks)))
                + "."
            )
        else:
            blockers.append("Prerequisite preflight reports a blocker without a valid check detail.")
    if name_collisions:
        blockers.append(
            "The requested node name already exists: "
            + ", ".join(sorted(item["name"] for item in name_collisions))
        )
    return plan, template, blockers


async def node_create_plan_impl(
    gns3: "IGns3Client",
    project_id: str,
    template_name: str | None,
    x: int,
    y: int,
    node_name: str | None = None,
    compute_id: str = "local",
    properties: Dict[str, Any] | None = None,
    *,
    template_id: str | None = None,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
    preflight_override: dict[str, Any] | None = None,
) -> str:
    """Preview or apply one node create after a fresh read and exact confirmation."""
    try:
        plan, template, blockers = await _build_node_create_plan(
            gns3,
            project_id,
            template_name,
            template_id,
            x,
            y,
            node_name,
            compute_id,
            properties,
            preflight_override,
        )
        plan_sha256 = _node_plan_fingerprint(plan)
    except Exception as exc:
        return create_error_response(
            error="Failed to prepare node creation plan",
            error_code=ErrorCode.OPERATION_FAILED.value,
            details=f"Required project, template, compute, or node state could not be read ({type(exc).__name__}).",
            suggested_action="Refresh lab_inventory and lab_preflight, resolve exact template/compute IDs, then request a new node preview.",
            context={"project_id": project_id, "compute_id": compute_id},
        )

    if blockers:
        return _node_create_preview(
            plan,
            plan_sha256,
            status="blocked",
            message="No node was created. " + " ".join(blockers),
        )
    if not confirm:
        return _node_create_preview(plan, plan_sha256)
    if expected_plan_sha256 is None:
        return _node_create_preview(
            plan,
            plan_sha256,
            status="confirmation_required",
            message="Node creation requires the exact fingerprint from the latest preview.",
        )
    if re.fullmatch(r"[a-fA-F0-9]{64}", expected_plan_sha256) is None:
        return create_error_response(
            error="expected_plan_sha256 must be a 64-character SHA-256 hex value",
            error_code=ErrorCode.INVALID_PARAMETER.value,
            context={"project_id": project_id, "template_id": template["template_id"]},
        )
    if not hmac.compare_digest(expected_plan_sha256.casefold(), plan_sha256):
        return _node_create_preview(
            plan,
            plan_sha256,
            status="plan_changed",
            message="Project, template, compute, node inventory, or requested properties changed since preview; nothing was created.",
        )

    _begin_node_mutation_receipt("create", target_index=1)
    return await create_node_impl(
        gns3,
        project_id,
        template["name"],
        x,
        y,
        node_name,
        compute_id,
        properties,
        template_id=template["template_id"],
        expected_template_fingerprint=plan["template"]["record_fingerprint"],
        expected_project_fingerprint=plan["project"]["record_fingerprint"],
        expected_compute_fingerprint=plan["compute"]["record_fingerprint"],
    )


async def create_node_impl(
    gns3: "IGns3Client",
    current_project_id: str,
    template_name: str,
    x: int,
    y: int,
    node_name: str | None = None,
    compute_id: str = "local",
    properties: Dict[str, Any] | None = None,
    *,
    template_id: str | None = None,
    expected_template_fingerprint: str | None = None,
    expected_project_fingerprint: str | None = None,
    expected_compute_fingerprint: str | None = None,
) -> str:
    """Create a new node from a template

    Args:
        template_name: Name of the template to use
        x: X coordinate position (top-left corner of node icon)
        y: Y coordinate position (top-left corner of node icon)
        node_name: Optional custom name for the node
        compute_id: Compute ID (default: "local")
        properties: Optional dict to override template properties. The template
            endpoint ignores overrides, so they are applied with a follow-up
            PUT /nodes/{id} and read back; keys that did not stick are listed in
            'unapplied_properties' (GM-86).

    Note: Coordinates represent the top-left corner of the node icon.
    Icon sizes are PNG: 78×78, SVG/internal: 58×58.

    Returns:
        JSON with created NodeInfo
    """
    try:
        templates = await gns3.get_templates()
        if template_id:
            template = next((t for t in templates if t.get("template_id") == template_id), None)
            if template is not None and template.get("name") != template_name:
                return create_error_response(
                    error="Template ID and name identify different templates",
                    error_code=ErrorCode.INVALID_PARAMETER.value,
                    context={"template_id": template_id},
                )
        else:
            matches = [t for t in templates if t.get("name") == template_name]
            template = matches[0] if len(matches) == 1 else None
            if len(matches) > 1:
                return create_error_response(
                    error=f"Template name '{template_name}' is ambiguous",
                    error_code=ErrorCode.INVALID_PARAMETER.value,
                    details="Pass the exact template_id to select one template version.",
                    context={"template_name": template_name},
                )

        if not template:
            available_templates = [t["name"] for t in templates]
            return template_not_found_error(
                template_name=template_name, available_templates=available_templates
            )
        if expected_template_fingerprint and not hmac.compare_digest(
            expected_template_fingerprint,
            _node_plan_fingerprint(template),
        ):
            return create_error_response(
                error="Template changed after the confirmed node plan was read",
                error_code=ErrorCode.OPERATION_FAILED.value,
                suggested_action="Request a new node(action='create') preview before retrying.",
                context={"template_id": template["template_id"]},
            )

        if expected_project_fingerprint:
            projects = await gns3.get_projects()
            project = next(
                (
                    item
                    for item in projects
                    if isinstance(item, dict)
                    and item.get("project_id") == current_project_id
                ),
                None,
            )
            if project is None or not hmac.compare_digest(
                expected_project_fingerprint,
                _node_plan_fingerprint(_node_project_state(project)),
            ):
                return create_error_response(
                    error="Project changed after the confirmed node plan was read",
                    error_code=ErrorCode.OPERATION_FAILED.value,
                    suggested_action="Request a new node(action='create') preview before retrying.",
                    context={"project_id": current_project_id},
                )

        if expected_compute_fingerprint:
            compute = await gns3.get_compute(compute_id)
            if not isinstance(compute, dict) or not hmac.compare_digest(
                expected_compute_fingerprint,
                _node_plan_fingerprint(_node_compute_state(compute)),
            ):
                return create_error_response(
                    error="Compute changed after the confirmed node plan was read",
                    error_code=ErrorCode.OPERATION_FAILED.value,
                    suggested_action="Request a new node(action='create') preview before retrying.",
                    context={"compute_id": compute_id},
                )

        # TemplateUsage accepts only x/y/name/compute_id - overrides are applied below
        requested_name = node_name.strip() if node_name else None
        payload: Dict[str, Any] = {"x": x, "y": y, "compute_id": compute_id}
        if requested_name:
            payload["name"] = requested_name

        # Nodes that exist now: a node of this template that appears after a timed-out
        # create is the one we asked for (GM-98)
        current_nodes = await asyncio.wait_for(
            gns3.get_nodes(
                current_project_id,
                max_response_bytes=_NODE_CREATE_INVENTORY_MAX_BYTES,
            ),
            timeout=_NODE_CREATE_INVENTORY_TIMEOUT_SECONDS,
        )
        if (
            not isinstance(current_nodes, list)
            or len(current_nodes) > _NODE_CREATE_INVENTORY_MAX_RECORDS
            or any(not isinstance(n, dict) for n in current_nodes)
        ):
            raise ValueError("GNS3 node inventory is incomplete before create")
        if requested_name and any(
            isinstance(node.get("name"), str)
            and node["name"].casefold() == requested_name.casefold()
            for node in current_nodes
        ):
            return create_error_response(
                error=f"Node name '{requested_name}' already exists in the selected project",
                error_code=ErrorCode.INVALID_PARAMETER.value,
                suggested_action="Choose another node_name and request a fresh create preview.",
                context={"project_id": current_project_id},
            )
        known_ids: set[str] = set()
        for node in current_nodes:
            raw_node_id = node.get("node_id")
            try:
                node_id = str(UUID(raw_node_id)) if isinstance(raw_node_id, str) else None
            except ValueError:
                node_id = None
            if node_id is None or node_id in known_ids:
                raise ValueError("GNS3 node inventory has an invalid or duplicate node_id")
            known_ids.add(node_id)
        create_timeout = _env_seconds("GNS3_NODE_CREATE_TIMEOUT", DEFAULT_NODE_CREATE_TIMEOUT)
        warnings: List[str] = []
        receipt = active_operation_receipt()
        response_error: GNS3NodeCreateResponseError | None = None
        timeout_error: Exception | None = None
        try:
            raw_result = await gns3.create_node_from_template(
                current_project_id, template["template_id"], payload, timeout=create_timeout
            )
            try:
                result = _validate_created_node(raw_result)
            except GNS3NodeCreateResponseError as exc:
                response_error = exc
            else:
                if result["node_id"] in known_ids:
                    response_error = GNS3NodeCreateResponseError(
                        "response_identity_mismatch", None
                    )
                elif receipt is not None and receipt.scope == "node_mutation":
                    receipt.set_node_target_id(result["node_id"])
        except Exception as e:
            if isinstance(e, GNS3ControllerReleaseFeatureUnsupportedError):
                return create_error_response(
                    error=(
                        "No node was created: custom node name is unavailable on this GNS3 v2 release"
                    ),
                    error_code=e.error_code,
                    details=(
                        "Controller release check failed: "
                        f"{e.details.get('reason', 'release_unavailable')}."
                    ),
                    suggested_action=(
                        "Omit node_name to let GNS3 generate the name, or use an audited "
                        "v2.2.40–v2.2.62 release."
                    ),
                    context={
                        "project_id": current_project_id,
                        "template_id": template["template_id"],
                        "controller_version": e.details.get("controller_version"),
                    },
                )
            if isinstance(e, GNS3NodeCreateResponseError):
                response_error = e
            elif _create_may_still_finish(e):
                timeout_error = e
            else:
                raise
        if response_error is not None or timeout_error is not None:
            if receipt is not None and receipt.scope == "node_mutation":
                receipt.set_phase("readback")
            wait = min(
                _env_seconds("GNS3_NODE_CREATE_RECOVERY_WAIT", DEFAULT_NODE_CREATE_RECOVERY_WAIT),
                DEFAULT_NODE_CREATE_RECOVERY_WAIT,
            )
            if timeout_error is not None:
                logger.warning(
                    f"Create from '{template_name}' got no answer within {create_timeout:g}s, "
                    f"waiting up to {wait:g}s for the node to appear"
                )
            late, inventory_complete = await _find_late_nodes(
                gns3,
                current_project_id,
                template["template_id"],
                known_ids,
                wait,
                compute_id=compute_id,
            )
            unique_candidate: Dict[str, Any] | None = None
            if len(late) == 1:
                try:
                    unique_candidate = _validate_created_node(late[0])
                except GNS3NodeCreateResponseError:
                    unique_candidate = None
                if unique_candidate is not None and unique_candidate["node_id"] in known_ids:
                    unique_candidate = None
            if response_error is not None:
                observed = (
                    True
                    if unique_candidate is not None
                    else False
                    if inventory_complete and not late
                    else None
                )
                if receipt is not None and receipt.scope == "node_mutation":
                    receipt.mark_readback(observed)
                if unique_candidate is None:
                    return _node_create_uncertain_response(
                        current_project_id,
                        template["template_id"],
                        template_name,
                        response_error.failure_category,
                        response_error.status_code,
                        late,
                        inventory_complete,
                    )
                result = unique_candidate
                if receipt is not None and receipt.scope == "node_mutation":
                    receipt.set_node_target_id(result["node_id"])
                warnings.append(
                    "GNS3 returned an unusable create response; one new node matching the "
                    "selected template, compute, and position was found and will be used. "
                    "Inspect the project before retrying."
                )
            else:
                observed = (
                    True
                    if unique_candidate is not None
                    else False
                    if inventory_complete and not late
                    else None
                )
                if receipt is not None and receipt.scope == "node_mutation":
                    receipt.mark_readback(observed)
                if unique_candidate is None:
                    return _late_create_error(
                        timeout_error,
                        template_name,
                        node_name,
                        x,
                        y,
                        late,
                        wait,
                    )
                result = unique_candidate
                if receipt is not None and receipt.scope == "node_mutation":
                    receipt.set_node_target_id(result["node_id"])
                warnings.append(
                    f"GNS3 took longer than {create_timeout:g}s to create the node (busy, e.g. "
                    "reading large disk images on first use of the template); the node appeared "
                    "afterwards and was named and placed as requested"
                )

        # The template endpoint ignores 'name' (and x/y may be missing on a late node)
        fix: Dict[str, Any] = {}
        if requested_name and result.get("name") != requested_name:
            fix["name"] = requested_name
        if "x" in result and (result.get("x"), result.get("y")) != (x, y):
            fix.update(x=x, y=y)
        if fix:
            try:
                result, followup_warnings, followup_error = await _apply_name_and_position(
                    gns3, current_project_id, result, fix
                )
            except Exception as e:
                return create_error_response(
                    error=(
                        f"Node '{result.get('name')}' created, but name/position were not applied"
                    ),
                    error_code=ErrorCode.OPERATION_FAILED.value,
                    details=_http_error_detail(e),
                    suggested_action=(
                        f"Retry with node(action='set', node_name='{result.get('name')}', ...)"
                    ),
                    context={
                        "node_id": result.get("node_id"),
                        "node_name": result.get("name"),
                        "not_applied": fix,
                        "warnings": warnings,
                    },
                )
            warnings.extend(followup_warnings)
            if followup_error is not None:
                return followup_error

        unapplied: Dict[str, Dict[str, Any]] = {}
        if properties:
            props = dict(properties)
            # IOU has no generic 'adapters' property
            if result.get("node_type") == "iou" and "adapters" in props:
                props["ethernet_adapters"] = props.pop("adapters")
            top, nested = _split_node_properties(props)
            update_payload: Dict[str, Any] = dict(top)
            if nested:
                update_payload["properties"] = nested
            current_node, etag, precondition_error, precondition_status = (
                await _read_node_update_precondition(
                    gns3, current_project_id, result["node_id"]
                )
            )
            if current_node is None:
                return _node_create_followup_failure(
                    node_id=result["node_id"],
                    stage="properties",
                    verification_source="unavailable",
                    unapplied_fields=[],
                    failure_category=precondition_error,
                    http_status=precondition_status,
                )

            result = {**result, **current_node}
            prior_stage_unapplied = _find_unapplied_properties(fix, {}, current_node)
            if prior_stage_unapplied:
                return _node_create_followup_failure(
                    node_id=result["node_id"],
                    stage="properties",
                    verification_source="readback",
                    unapplied_fields=list(prior_stage_unapplied),
                    failure_category="prior_stage_state_changed",
                    http_status=None,
                )

            unapplied = _find_unapplied_properties(top, nested, current_node)
            if not unapplied:
                warnings.append(
                    "The requested properties were already observed on the exact node; "
                    "no conditional update was sent. Causality is not established."
                )
            elif etag is None:
                return _node_create_followup_failure(
                    node_id=result["node_id"],
                    stage="properties",
                    verification_source="readback",
                    unapplied_fields=list(unapplied),
                    failure_category=precondition_error,
                    http_status=precondition_status,
                )
            else:
                try:
                    raw_updated_node = await asyncio.wait_for(
                        gns3.update_node(
                            current_project_id,
                            result["node_id"],
                            update_payload,
                            if_match=etag,
                            expected_node_id=result["node_id"],
                            max_response_bytes=_NODE_CREATE_UPDATE_RESPONSE_MAX_BYTES,
                            timeout=_NODE_CREATE_UPDATE_TIMEOUT_SECONDS,
                        ),
                        timeout=_NODE_CREATE_UPDATE_TIMEOUT_SECONDS,
                    )
                except Exception as e:
                    update_response_error = e
                    updated_node = None
                else:
                    try:
                        updated_node = _validate_node_update_response(
                            raw_updated_node, result["node_id"]
                        )
                    except GNS3NodeUpdateResponseError as exc:
                        update_response_error = exc
                        updated_node = None

                if updated_node is None:
                    readback, readback_unapplied = await _readback_node_update(
                        gns3, current_project_id, result["node_id"], top, nested
                    )
                    category, http_status = _node_update_failure_metadata(
                        update_response_error
                    )
                    prior_stage_unapplied = (
                        _find_unapplied_properties(fix, {}, readback)
                        if readback is not None
                        else {}
                    )
                    if readback is not None:
                        result = {**result, **readback}
                    if readback is not None and not readback_unapplied and not prior_stage_unapplied:
                        warnings.append(
                            "GNS3 returned an unusable properties-update response; the requested "
                            "state was observed on the exact node. Causality is not proven."
                        )
                    else:
                        unapplied_fields = set(readback_unapplied or {})
                        unapplied_fields.update(prior_stage_unapplied)
                        return _node_create_followup_failure(
                            node_id=result["node_id"],
                            stage="properties",
                            verification_source=(
                                "readback" if readback is not None else "unavailable"
                            ),
                            unapplied_fields=sorted(unapplied_fields),
                            failure_category=(
                                "prior_stage_state_changed"
                                if prior_stage_unapplied
                                else category
                            ),
                            http_status=http_status,
                        )
                else:
                    result = {**result, **updated_node}
                    prior_stage_unapplied = _find_unapplied_properties(
                        fix, {}, updated_node
                    )
                    if prior_stage_unapplied:
                        return _node_create_followup_failure(
                            node_id=result["node_id"],
                            stage="properties",
                            verification_source="put_response",
                            unapplied_fields=list(prior_stage_unapplied),
                            failure_category="prior_stage_state_changed",
                            http_status=200,
                        )
                unapplied = _find_unapplied_properties(top, nested, result)

        # Convert to NodeSummary for clean output
        node_summary = NodeSummary(
            project_id=current_project_id,
            node_id=result["node_id"],
            name=result["name"],
            node_type=result["node_type"],
            status=result.get("status"),
            console_type=result.get("console_type"),
            console=result.get("console"),
        )

        response: Dict[str, Any] = {
            "message": "Node created successfully",
            "node": node_summary.model_dump(),
        }
        if properties:
            response["applied_properties"] = [k for k in properties if k not in unapplied]
        if warnings:
            response["warnings"] = warnings
        if unapplied:
            response["message"] = "Node created, but some properties were not applied"
            response["unapplied_properties"] = _redact_unapplied_node_properties(unapplied)
            response["warning"] = (
                "GNS3 ignored or changed these values; check names against the node type "
                "(query_resource nodes://{project_id}/{node_id})"
            )
        return json.dumps(response, indent=2, default=str)

    except Exception as e:
        return create_error_response(
            error=f"Failed to create node from template '{template_name}'",
            error_code=ErrorCode.OPERATION_FAILED.value,
            details=_http_error_detail(e),
            suggested_action="Verify template exists, GNS3 server is accessible, and position coordinates are valid",
            context={
                "template_name": template_name,
                "x": x,
                "y": y,
                "node_name": node_name,
                "exception": type(e).__name__,
            },
        )


@serialize_ssh_proxy_node
async def _cleanup_ssh_sessions_for_node(
    ssh_proxy_mapping: Dict[tuple[str, str], str], project_id: str, node_name: str
) -> None:
    """Clean up the SSH session only on the proxy currently mapped to the node.

    Args:
        ssh_proxy_mapping: SSH proxy node mapping
        node_name: Name of the deleted node

    Note:
        Errors are logged but not raised - session cleanup should not block node deletion.
    """
    mapping_key = ssh_mapping_key(project_id, node_name)
    if mapping_key is None:
        return
    proxy_url, owner_state = await recover_ssh_proxy_mapping(
        ssh_proxy_mapping, project_id, node_name
    )
    if proxy_url is None:
        if owner_state != "not_found":
            logger.debug("SSH node cleanup owner unresolved (%s); no proxy contacted", owner_state)
        return
    async with create_ssh_proxy_client(timeout=10.0) as client:
        try:
            removed, result_status = await disconnect_ssh_proxy_session(
                client,
                proxy_url,
                node_name,
                project_id=project_id,
            )
            if removed:
                ssh_proxy_mapping.pop(mapping_key, None)
                logger.debug(
                    "Cleaned up SSH session for deleted node on its mapped proxy (%s)",
                    result_status,
                )
            else:
                logger.debug(
                    "SSH session cleanup was not confirmed for deleted node (%s); mapping preserved",
                    result_status,
                )
        except Exception as e:
            # Cleanup is best-effort; retain the mapping so a later configure can reconcile it.
            logger.debug("SSH node cleanup failed (%s); mapping preserved", type(e).__name__)


def _json_name_list(node_spec: str) -> List[Any] | None:
    """Names from a JSON array spec ('["R1","R2"]'), or None if the spec is not one"""
    try:
        parsed = json.loads(node_spec)
    except (json.JSONDecodeError, TypeError):
        return None
    return parsed if isinstance(parsed, list) else None


def _is_node_pattern(node_spec: str) -> bool:
    """True for a wildcard / character-class spec ('*', 'R*', 'R[123]'), not a JSON array"""
    return _json_name_list(node_spec) is None and ("*" in node_spec or "[" in node_spec)


async def delete_node_impl(
    gns3: "IGns3Client",
    current_project_id: str,
    ssh_proxy_mapping: Dict[tuple[str, str], str],
    node_name: str,
    confirm: bool = False,
) -> str:
    """Legacy direct deletion helper retained for internal compatibility.

    The registered MCP tool uses delete_node_plan_impl, which requires a fingerprinted
    preview for every delete. This helper preserves the historical call contract for
    existing internal callers and tests; keep it out of MCP registration.

    node_name is resolved like in set_node_impl: exact name, wildcard pattern or JSON array.
    A pattern can match more than the caller expects (GM-100), so pattern deletes only list
    the matches unless confirm=True. Exact names and JSON arrays name every node explicitly
    and delete at once. Also cleans up SSH sessions on all registered proxies.

    Returns:
        Exact name: direct operation result
        Pattern without confirm: JSON preview with matched_nodes, nothing deleted
        Pattern with confirm / JSON array: BatchOperationResult JSON
    """
    try:
        nodes = await gns3.get_nodes(current_project_id)
    except Exception as e:
        return create_error_response(
            error=f"Failed to delete node '{node_name}'",
            error_code=ErrorCode.OPERATION_FAILED.value,
            details=_http_error_detail(e),
            suggested_action="Check GNS3 server is accessible",
            context={"node_name": node_name, "project_id": current_project_id},
        )

    requested = _json_name_list(node_name)
    is_pattern = _is_node_pattern(node_name)
    # dict.fromkeys: drop duplicates ('["R1","R1"]' would fail on the second delete)
    resolved = list(dict.fromkeys(resolve_node_names(node_name, nodes)))

    if not resolved:
        return node_not_found_error(
            node_name=node_name,
            project_id=current_project_id,
            available_nodes=[n["name"] for n in nodes],
        )

    if requested is None and not is_pattern:
        return await _delete_single_node(
            gns3, current_project_id, ssh_proxy_mapping, nodes, node_name
        )

    if is_pattern and not confirm:
        return json.dumps(
            {
                "dry_run": True,
                "pattern": node_name,
                "matched_nodes": resolved,
                "message": (
                    f"Pattern '{node_name}' matches {len(resolved)} node(s); nothing deleted. "
                    "Repeat with confirm=True to delete them all, or pass the names to delete "
                    "as a JSON array."
                ),
            },
            indent=2,
        )

    result = BatchOperationResult("delete_node")
    by_name = {n["name"]: n for n in nodes}

    if requested is not None:
        for name in dict.fromkeys(str(r) for r in requested):
            if name not in by_name:
                result.add_skip(name, "not found in project")

    for name in resolved:
        try:
            await gns3.delete_node(current_project_id, by_name[name]["node_id"])
        except Exception as e:
            result.add_failure(name, _http_error_detail(e), suggestion="Check GNS3 server logs")
            continue
        await _cleanup_ssh_sessions_for_node(ssh_proxy_mapping, current_project_id, name)
        result.add_success(name)

    return result.to_json()


async def _delete_single_node(
    gns3: "IGns3Client",
    current_project_id: str,
    ssh_proxy_mapping: Dict[tuple[str, str], str],
    nodes: List[Dict[str, Any]],
    node_name: str,
) -> str:
    node = next(n for n in nodes if n["name"] == node_name)
    try:
        await gns3.delete_node(current_project_id, node["node_id"])
    except Exception as e:
        return create_error_response(
            error=f"Failed to delete node '{node_name}'",
            error_code=ErrorCode.OPERATION_FAILED.value,
            details=_http_error_detail(e),
            suggested_action="Check the node state and GNS3 server logs",
            context={"node_name": node_name, "project_id": current_project_id},
        )

    # Clean up SSH sessions on all registered proxies (v0.34.0)
    await _cleanup_ssh_sessions_for_node(ssh_proxy_mapping, current_project_id, node_name)

    return json.dumps({"message": f"Node '{node_name}' deleted successfully"}, indent=2)


class _NodeDeleteInputError(ValueError):
    """The node deletion request is malformed or ambiguous."""


class _NodeDeleteProjectNotFound(LookupError):
    """The selected project is no longer visible to the current GNS3 user."""


class _NodeDeleteNodesNotFound(LookupError):
    def __init__(self, node_spec: str, available_names: list[str]):
        super().__init__(f"No nodes match {node_spec!r}")
        self.node_spec = node_spec
        self.available_names = available_names


def _validate_node_delete_records(
    raw_nodes: Any, raw_links: Any
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    if not isinstance(raw_nodes, list) or any(
        not isinstance(node, dict)
        or not isinstance(node.get("node_id"), str)
        or not isinstance(node.get("name"), str)
        or not isinstance(node.get("node_type"), str)
        or not isinstance(node.get("status"), str)
        for node in raw_nodes
    ):
        raise ValueError("GNS3 node inventory is incomplete")
    node_ids = [node["node_id"] for node in raw_nodes]
    node_names = [node["name"] for node in raw_nodes]
    if len(set(node_ids)) != len(node_ids) or len(set(node_names)) != len(node_names):
        raise ValueError("GNS3 node inventory has duplicate IDs or names")

    if not isinstance(raw_links, list) or any(
        not isinstance(link, dict)
        or not isinstance(link.get("link_id"), str)
        or not isinstance(link.get("nodes"), list)
        or any(
            not isinstance(endpoint, dict)
            or not isinstance(endpoint.get("node_id"), str)
            for endpoint in link["nodes"]
        )
        for link in raw_links
    ):
        raise ValueError("GNS3 link inventory is incomplete")
    link_ids = [link["link_id"] for link in raw_links]
    if len(set(link_ids)) != len(link_ids):
        raise ValueError("GNS3 link inventory has duplicate IDs")
    return raw_nodes, raw_links


async def _read_node_delete_snapshot(
    gns3: "IGns3Client", project_id: str
) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
    try:
        project_uuid = str(UUID(project_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise _NodeDeleteInputError("The selected project ID is not a valid UUID") from exc

    projects = await gns3.get_projects()
    if not isinstance(projects, list) or any(
        not isinstance(project, dict)
        or not isinstance(project.get("project_id"), str)
        or not isinstance(project.get("name"), str)
        or not isinstance(project.get("status"), str)
        for project in projects
    ):
        raise ValueError("GNS3 project inventory is incomplete")
    try:
        project_matches = [
            project
            for project in projects
            if str(UUID(project["project_id"])) == project_uuid
        ]
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("GNS3 project inventory contains an invalid project ID") from exc
    if not project_matches:
        raise _NodeDeleteProjectNotFound("The selected project is no longer visible")
    if len(project_matches) != 1:
        raise ValueError("GNS3 project inventory contains duplicate project IDs")
    project = project_matches[0]
    project_state = {
        key: project.get(key)
        for key in ("project_id", "name", "path", "status", "locked")
        if key in project
    }

    raw_nodes, raw_links = _validate_node_delete_records(
        await gns3.get_nodes(project_uuid), await gns3.get_links(project_uuid)
    )
    return project_state, raw_nodes, raw_links


def _node_delete_safe_node(node: dict[str, Any]) -> dict[str, Any]:
    return {
        "node_id": node["node_id"],
        "name": node["name"],
        "node_type": node["node_type"],
        "status": node["status"],
        "compute_id": node.get("compute_id"),
        "template_id": node.get("template_id"),
        "locked": node.get("locked"),
    }


def _node_delete_safe_link(link: dict[str, Any]) -> dict[str, Any]:
    endpoints = [
        {
            "node_id": endpoint["node_id"],
            "adapter_number": endpoint.get("adapter_number"),
            "port_number": endpoint.get("port_number"),
        }
        for endpoint in link["nodes"]
    ]
    endpoints.sort(
        key=lambda endpoint: (
            endpoint["node_id"],
            endpoint["adapter_number"] if isinstance(endpoint["adapter_number"], int) else -1,
            endpoint["port_number"] if isinstance(endpoint["port_number"], int) else -1,
        )
    )
    return {"link_id": link["link_id"], "endpoints": endpoints}


def _node_delete_link_fingerprint(link: dict[str, Any]) -> str:
    canonical = dict(link)
    canonical["nodes"] = sorted(
        link["nodes"],
        key=lambda endpoint: (
            endpoint["node_id"],
            endpoint.get("adapter_number")
            if isinstance(endpoint.get("adapter_number"), int)
            else -1,
            endpoint.get("port_number")
            if isinstance(endpoint.get("port_number"), int)
            else -1,
        ),
    )
    return _node_plan_fingerprint(canonical)


async def _build_node_delete_plan(
    gns3: "IGns3Client", project_id: str, node_spec: str
) -> tuple[dict[str, Any], list[str]]:
    project, raw_nodes, raw_links = await _read_node_delete_snapshot(gns3, project_id)
    blockers: list[str] = []
    if project.get("status") != "opened":
        blockers.append("The project is not open; GNS3 only permits node deletion in an open project.")

    requested_names = _json_name_list(node_spec)
    if requested_names is not None:
        if any(not isinstance(name, str) or not name for name in requested_names):
            raise _NodeDeleteInputError("A JSON node-name list may contain only non-empty strings")
        requested_names = list(dict.fromkeys(requested_names))
        resolved_names = [
            name for name in requested_names if any(node["name"] == name for node in raw_nodes)
        ]
        missing_requested_names = [
            name for name in requested_names if name not in resolved_names
        ]
        selector_kind = "explicit_name_list"
    else:
        try:
            resolved_names = resolve_node_names(node_spec, raw_nodes)
        except re.error as exc:
            raise _NodeDeleteInputError("The node pattern is not a valid pattern") from exc
        missing_requested_names = []
        selector_kind = "pattern" if _is_node_pattern(node_spec) else "exact_name"
        if selector_kind == "pattern":
            resolved_names.sort(key=lambda name: (name.casefold(), name))

    if not resolved_names:
        raise _NodeDeleteNodesNotFound(node_spec, [node["name"] for node in raw_nodes])

    nodes_by_name = {node["name"]: node for node in raw_nodes}
    selected_records = [nodes_by_name[name] for name in resolved_names]
    selected_ids = {node["node_id"] for node in selected_records}
    selected_nodes: list[dict[str, Any]] = []
    for node in selected_records:
        if node.get("locked") is True:
            blockers.append(f"Node '{node['name']}' is locked and cannot be deleted by GNS3.")
        elif not isinstance(node.get("locked"), bool):
            blockers.append(
                f"Node '{node['name']}' lock state is unknown; deletion is blocked until it can be verified."
            )
        selected_nodes.append(
            {
                "record": node,
                "record_fingerprint": _node_plan_fingerprint(node),
                "summary": _node_delete_safe_node(node),
            }
        )

    affected_links = [
        link
        for link in raw_links
        if any(endpoint["node_id"] in selected_ids for endpoint in link["nodes"])
    ]
    affected_links.sort(key=lambda link: link["link_id"])
    plan = {
        "operation": "node.delete",
        "server": getattr(gns3, "base_url", None),
        "project": project,
        "selector": node_spec,
        "selector_kind": selector_kind,
        "missing_requested_names": missing_requested_names,
        "nodes": selected_nodes,
        "links": [
            {
                "record": link,
                "record_fingerprint": _node_delete_link_fingerprint(link),
                "summary": _node_delete_safe_link(link),
            }
            for link in affected_links
        ],
        "inventory_counts": {
            "nodes": len(raw_nodes),
            "links": len(raw_links),
        },
    }
    return plan, blockers


def _node_delete_preview(
    plan: dict[str, Any],
    plan_sha256: str,
    *,
    status: str = "preview",
    message: str | None = None,
    blockers: list[str] | None = None,
) -> str:
    project = plan["project"]
    nodes = [item["summary"] for item in plan["nodes"]]
    links = [item["summary"] for item in plan["links"]]
    response = {
        "status": status,
        "dry_run": True,
        "target": {
            "server": plan["server"],
            "project_id": project["project_id"],
            "project_name": project.get("name"),
            "project_path": project.get("path"),
            "project_status": project.get("status"),
            "selector": plan["selector"],
            "selector_kind": plan["selector_kind"],
        },
        "impact": {
            "node_count": len(nodes),
            "nodes": nodes,
            "link_count": len(links),
            "links": links,
            "missing_requested_names": plan["missing_requested_names"],
        },
        "effects": [
            "Delete the selected node IDs from this exact project",
            "Delete every GNS3 link attached to a selected node",
            "Attempt SSH session cleanup for each node verified absent after deletion",
        ],
        "caveats": [
            "GNS3 refuses to delete locked nodes and may reject mutations while a project is frozen.",
            "Project, node, and link inventories are separate GET requests, not an atomic snapshot.",
            "The controller deletes attached links before destroying each node; a failure can leave links removed while the node remains.",
            "Batch deletion is sequential and has no rollback; later items are not attempted after an uncertain result.",
            "GNS3 provides no conditional DELETE tied to this fingerprint, so concurrent changes can race after the final read.",
            "A timeout followed by an absent node proves only the current inventory; inspect or reopen the project before relying on persistence.",
        ],
        "plan_sha256": plan_sha256,
        "message": message or "No node was deleted.",
        "next_action": (
            "Review the selected nodes and attached links, then repeat with confirm=True and "
            "expected_plan_sha256 set to this plan_sha256."
        ),
    }
    if blockers:
        response["blockers"] = blockers
    if plan["missing_requested_names"]:
        response["warnings"] = [
            "Some explicitly requested node names are absent and will be reported as skipped."
        ]
    return json.dumps(response, indent=2, ensure_ascii=False)


def _node_delete_links_for(node_id: str, raw_links: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        link
        for link in raw_links
        if any(endpoint["node_id"] == node_id for endpoint in link["nodes"])
    ]


async def delete_node_plan_impl(
    gns3: "IGns3Client",
    current_project_id: str,
    ssh_proxy_mapping: Dict[tuple[str, str], str],
    node_spec: str,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview, confirm, delete, and reconcile exact node IDs and attached links."""
    try:
        plan, blockers = await _build_node_delete_plan(gns3, current_project_id, node_spec)
    except _NodeDeleteNodesNotFound as exc:
        return node_not_found_error(
            node_name=exc.node_spec,
            project_id=current_project_id,
            available_nodes=exc.available_names,
        )
    except _NodeDeleteProjectNotFound:
        return project_not_found_error(current_project_id)
    except _NodeDeleteInputError as exc:
        return create_error_response(
            error="Invalid node deletion request",
            error_code=ErrorCode.INVALID_PARAMETER.value,
            details="The node deletion request is invalid or contains unsupported fields.",
            context={"project_id": current_project_id},
        )
    except Exception as exc:
        return create_error_response(
            error="Failed to prepare node deletion plan",
            error_code=ErrorCode.OPERATION_FAILED.value,
            details=f"Required project/node/link state could not be read ({type(exc).__name__}).",
            suggested_action="Refresh the project and node inventories, then request a new preview.",
            context={"project_id": current_project_id},
        )

    plan_sha256 = _node_plan_fingerprint(plan)
    if blockers:
        return _node_delete_preview(
            plan,
            plan_sha256,
            status="blocked",
            message="No node was deleted. " + " ".join(blockers),
            blockers=blockers,
        )
    if not confirm:
        return _node_delete_preview(plan, plan_sha256)
    if expected_plan_sha256 is None:
        return _node_delete_preview(
            plan,
            plan_sha256,
            status="confirmation_required",
            message="Node deletion requires the exact fingerprint from the latest preview.",
        )
    if not isinstance(expected_plan_sha256, str) or re.fullmatch(
        r"[a-fA-F0-9]{64}", expected_plan_sha256
    ) is None:
        return create_error_response(
            error="expected_plan_sha256 must be a 64-character SHA-256 hex value",
            error_code=ErrorCode.INVALID_PARAMETER.value,
            context={"project_id": current_project_id},
        )
    if not hmac.compare_digest(expected_plan_sha256.casefold(), plan_sha256):
        return _node_delete_preview(
            plan,
            plan_sha256,
            status="plan_changed",
            message="Project, selected nodes, or attached links changed; nothing was deleted.",
        )

    # The plan already contains the fresh, complete snapshot used for the confirmation check.
    planned_node_ids = {item["summary"]["node_id"] for item in plan["nodes"]}
    planned_links_by_id = {item["summary"]["link_id"]: item for item in plan["links"]}
    deleted_node_ids: set[str] = set()
    results: list[dict[str, Any]] = []
    stopped = False
    final_nodes: list[dict[str, Any]] | None = None
    final_links: list[dict[str, Any]] | None = None
    attributed_removed_link_ids: set[str] = set()
    receipt = active_operation_receipt()

    def finish_delete_receipt_target() -> None:
        if (
            receipt is None
            or receipt.scope != "node_mutation"
            or receipt.current_operation != "node_mutation"
            or receipt.current_action != "delete"
            or receipt.current_target_id is None
        ):
            return
        if not receipt.current_dispatched:
            receipt.finish("not_attempted")
            return
        target_id = receipt.current_target_id
        outcome = next(
            (
                item
                for item in reversed(results)
                if item.get("node_id") == target_id
            ),
            None,
        )
        status = outcome.get("status") if isinstance(outcome, dict) else None
        if status == "deleted":
            receipt.finish("completed")
        elif status in {
            "absent_before_attempt",
            "plan_changed_before_attempt",
            "unknown_before_attempt",
            "not_attempted",
        }:
            receipt.finish("not_attempted")
        elif status is not None:
            receipt.finish("uncertain")
        else:
            receipt.finish("uncertain")

    for index, target in enumerate(plan["nodes"]):
        finish_delete_receipt_target()
        node = target["record"]
        node_id = node["node_id"]
        name = node["name"]
        if receipt is not None and receipt.scope == "node_mutation":
            receipt.begin_node_target(
                "delete",
                target_id=node_id,
                target_index=index + 1,
            )

        # After the first deletion, verify each remaining target and its expected links
        # against the approved snapshot before touching it.
        if index > 0:
            try:
                project_now, nodes_now, links_now = await _read_node_delete_snapshot(
                    gns3, current_project_id
                )
                final_nodes, final_links = nodes_now, links_now
                node_now = next((item for item in nodes_now if item["node_id"] == node_id), None)
                if node_now is None:
                    results.append(
                        {
                            "node_id": node_id,
                            "name": name,
                            "status": "absent_before_attempt",
                            "verification": "node_absent_from_current_inventory",
                            "message": "The target disappeared before this request; no DELETE was sent.",
                        }
                    )
                    stopped = True
                else:
                    expected_links = {
                        link_id
                        for link_id, link_plan in planned_links_by_id.items()
                        if any(ep["node_id"] == node_id for ep in link_plan["record"]["nodes"])
                        and not any(
                            ep["node_id"] in deleted_node_ids
                            for ep in link_plan["record"]["nodes"]
                        )
                    }
                    current_links_for_target = _node_delete_links_for(node_id, links_now)
                    current_link_ids_for_target = {
                        link["link_id"] for link in current_links_for_target
                    }
                    expected_project = plan["project"]
                    project_unchanged = all(
                        project_now.get(key) == value
                        for key, value in expected_project.items()
                    )
                    node_unchanged = _node_plan_fingerprint(node_now) == target["record_fingerprint"]
                    links_unchanged = current_link_ids_for_target == expected_links and all(
                        _node_delete_link_fingerprint(link)
                        == planned_links_by_id[link["link_id"]]["record_fingerprint"]
                        for link in current_links_for_target
                    )
                    if not project_unchanged or not node_unchanged or not links_unchanged:
                        results.append(
                            {
                                "node_id": node_id,
                                "name": name,
                                "status": "plan_changed_before_attempt",
                                "message": "Project, node, or attached-link state changed during the batch; no DELETE was sent for this or later nodes.",
                            }
                        )
                        stopped = True
                    else:
                        final_nodes, final_links = nodes_now, links_now
            except Exception as exc:
                results.append(
                    {
                        "node_id": node_id,
                        "name": name,
                        "status": "unknown_before_attempt",
                        "verification_error": type(exc).__name__,
                        "message": "Pre-delete state could not be verified; no DELETE was sent for this or later nodes.",
                    }
                )
                stopped = True

        if stopped:
            for remaining in plan["nodes"][index + 1 :]:
                results.append(
                    {
                        "node_id": remaining["summary"]["node_id"],
                        "name": remaining["summary"]["name"],
                        "status": "not_attempted",
                        "reason": "A previous node deletion or preflight could not be reconciled safely.",
                    }
                )
            break

        delete_error: Exception | None = None
        try:
            await gns3.delete_node(current_project_id, node_id)
        except Exception as exc:
            delete_error = exc

        if receipt is not None and receipt.scope == "node_mutation":
            receipt.set_phase("readback")
        try:
            _project_after, nodes_after, links_after = await _read_node_delete_snapshot(
                gns3, current_project_id
            )
        except Exception as exc:
            results.append(
                {
                    "node_id": node_id,
                    "name": name,
                    "status": "unknown",
                    "delete_error": type(delete_error).__name__ if delete_error else None,
                    "verification_error": type(exc).__name__,
                    "message": "The request may have changed the project, but node/link inventory could not verify the outcome. Inspect GNS3 before retrying.",
                }
            )
            stopped = True
            for remaining in plan["nodes"][index + 1 :]:
                results.append(
                    {
                        "node_id": remaining["summary"]["node_id"],
                        "name": remaining["summary"]["name"],
                        "status": "not_attempted",
                        "reason": "A previous node deletion could not be reconciled.",
                    }
                )
            break

        final_nodes, final_links = nodes_after, links_after
        node_still_present = any(item["node_id"] == node_id for item in nodes_after)
        remaining_links = _node_delete_links_for(node_id, links_after)
        if receipt is not None and receipt.scope == "node_mutation":
            receipt.mark_readback(not node_still_present and not remaining_links)
        planned_target_link_ids = {
            link_id
            for link_id, link_plan in planned_links_by_id.items()
            if any(ep["node_id"] == node_id for ep in link_plan["record"]["nodes"])
        }
        link_ids_after = {link["link_id"] for link in links_after}
        removed_link_ids = sorted(
            (planned_target_link_ids - link_ids_after) - attributed_removed_link_ids
        )
        attributed_removed_link_ids.update(removed_link_ids)
        if not node_still_present and not remaining_links:
            deleted_node_ids.add(node_id)
            await _cleanup_ssh_sessions_for_node(ssh_proxy_mapping, current_project_id, name)
            if delete_error is None:
                results.append(
                    {
                        "node_id": node_id,
                        "name": name,
                        "status": "deleted",
                        "verification": "node_and_incident_links_absent_from_current_inventory",
                        "removed_link_ids": removed_link_ids,
                    }
                )
            else:
                results.append(
                    {
                        "node_id": node_id,
                        "name": name,
                        "status": "absent_after_error",
                        "delete_error": type(delete_error).__name__,
                        "verification": "node_and_incident_links_absent_from_current_inventory",
                        "removed_link_ids": removed_link_ids,
                        "message": "The target is absent from the current inventory, but the failed request does not prove persistence; inspect or reopen the project before relying on the result.",
                    }
                )
                stopped = True
                for remaining in plan["nodes"][index + 1 :]:
                    results.append(
                        {
                            "node_id": remaining["summary"]["node_id"],
                            "name": remaining["summary"]["name"],
                            "status": "not_attempted",
                            "reason": "A delete response was uncertain even though the target is absent from the current inventory.",
                        }
                    )
                break
        else:
            details = _http_error_detail(delete_error) if delete_error is not None else None
            results.append(
                {
                    "node_id": node_id,
                    "name": name,
                    "status": "failed_or_partial" if delete_error is not None else "unverified",
                    "delete_error": type(delete_error).__name__ if delete_error else None,
                    "error_details": details,
                    "node_still_present": node_still_present,
                    "remaining_incident_link_ids": sorted(link["link_id"] for link in remaining_links),
                    "removed_link_ids": removed_link_ids,
                    "message": "The node or one of its attached links remains visible; inspect GNS3 and server logs before retrying.",
                }
            )
            stopped = True
            for remaining in plan["nodes"][index + 1 :]:
                results.append(
                    {
                        "node_id": remaining["summary"]["node_id"],
                        "name": remaining["summary"]["name"],
                        "status": "not_attempted",
                        "reason": "A previous node deletion remained uncertain or partial.",
                    }
                )
            break

    finish_delete_receipt_target()

    for missing_name in plan["missing_requested_names"]:
        results.append(
            {
                "name": missing_name,
                "status": "skipped",
                "reason": "not found in the confirmed project inventory",
            }
        )

    unexpected_matches: list[dict[str, Any]] = []
    if final_nodes is not None and final_links is not None:
        requested_names = _json_name_list(plan["selector"])
        if requested_names is not None:
            final_matches = [
                node
                for node in final_nodes
                if node["name"] in requested_names
            ]
        elif _is_node_pattern(plan["selector"]):
            final_matches = [
                node
                for node in final_nodes
                if match_node_pattern(plan["selector"], node["name"])
            ]
        else:
            final_matches = [
                node for node in final_nodes if node["name"] == plan["selector"]
            ]
        unexpected_matches = [
            _node_delete_safe_node(node)
            for node in final_matches
            if node["node_id"] not in planned_node_ids
        ]
        if unexpected_matches:
            results.append(
                {
                    "status": "new_matching_nodes_remain",
                    "nodes": unexpected_matches,
                    "message": "Additional nodes now match the selector but were not in the confirmed plan; review and request a new preview if they should be removed.",
                }
            )

    outcome_statuses = {item["status"] for item in results}
    if outcome_statuses <= {"deleted"}:
        overall_status = "success"
    elif outcome_statuses <= {"deleted", "absent_after_error", "skipped"}:
        overall_status = "success_with_warning"
    elif deleted_node_ids:
        overall_status = "partial_success"
    elif "unknown" in outcome_statuses or "unknown_before_attempt" in outcome_statuses:
        overall_status = "unknown"
    else:
        overall_status = "failure"

    return json.dumps(
        {
            "operation": "delete_node",
            "status": overall_status,
            "target": {
                "server": plan["server"],
                "project_id": current_project_id,
                "project_name": plan["project"].get("name"),
                "project_path": plan["project"].get("path"),
            },
            "selector": plan["selector"],
            "plan_sha256": plan_sha256,
            "summary": {
                "selected": len(planned_node_ids),
                "deleted_or_observed_absent": len(deleted_node_ids),
                "failed_or_uncertain": sum(
                    item["status"]
                    in {
                        "absent_before_attempt",
                        "plan_changed_before_attempt",
                        "unknown_before_attempt",
                        "unknown",
                        "absent_after_error",
                        "failed_or_partial",
                        "unverified",
                        "new_matching_nodes_remain",
                    }
                    for item in results
                ),
                "not_attempted": sum(item["status"] == "not_attempted" for item in results),
                "missing_requested_names": plan["missing_requested_names"],
            },
            "results": results,
            "warnings": [
                "Node and link changes are sequential, not transactional; verify the final project topology after partial outcomes."
            ],
        },
        indent=2,
        ensure_ascii=False,
    )


async def get_node_file_impl(
    gns3: "IGns3Client", current_project_id: str, node_name: str, file_path: str
) -> str:
    """Read file from Docker node filesystem

    Args:
        gns3: GNS3 API client
        current_project_id: Current project ID
        node_name: Name of the node
        file_path: Path relative to container root (e.g., 'etc/network/interfaces')

    Returns:
        JSON with file contents
    """
    if not current_project_id:
        return project_not_found_error()

    try:
        nodes = await gns3.get_nodes(
            current_project_id, max_response_bytes=MAX_NODE_FILE_NODE_LIST_BYTES
        )
        node = next((n for n in nodes if n["name"] == node_name), None)

        if not node:
            available_nodes = [n["name"] for n in nodes]
            return node_not_found_error(
                node_name=node_name,
                project_id=current_project_id,
                available_nodes=available_nodes,
            )

        # Validate node type
        if node["node_type"] not in ("docker", "vpcs"):
            return create_error_response(
                error="File operations only supported for Docker and VPCS nodes",
                error_code=ErrorCode.OPERATION_FAILED.value,
                details=f"Node '{node_name}' is type '{node['node_type']}', expected 'docker' or 'vpcs'",
                suggested_action="Only Docker and VPCS nodes support file read/write operations",
                context={
                    "node_name": node_name,
                    "node_type": node["node_type"],
                    "supported_types": ["docker", "vpcs"],
                },
            )

        content = await gns3.get_node_file(
            current_project_id,
            node["node_id"],
            file_path,
            max_response_bytes=MAX_NODE_FILE_CONTENT_BYTES,
        )

        return json.dumps(
            {"node_name": node_name, "file_path": file_path, "content": content}, indent=2
        )

    except GNS3NodeFileLimitError:
        return _node_file_limit_error(node_name, "read_response_bytes")
    except Exception as e:
        return create_error_response(
            error=f"Failed to read a file from node '{node_name}'",
            error_code=ErrorCode.OPERATION_FAILED.value,
            details=redacted_exception_summary(e, label="GNS3 node file read"),
            suggested_action="Check that the file path is valid and the node is a Docker container",
            context={"node_name": node_name},
        )


async def write_node_file_impl(
    gns3: "IGns3Client",
    current_project_id: str,
    node_name: str,
    file_path: str,
    content: str,
) -> str:
    """Write file to Docker node filesystem

    Note: File changes do NOT automatically restart the node or apply configuration.
    For network configuration, use configure_node_network() which handles the full workflow.

    Args:
        node_name: Name of the node
        file_path: Path relative to container root (e.g., 'etc/network/interfaces')
        content: File contents to write

    Returns:
        JSON confirmation message
    """
    if not current_project_id:
        return project_not_found_error()

    try:
        content_size = len(content.encode("utf-8", errors="strict"))
    except (AttributeError, UnicodeEncodeError):
        return validation_error(
            message="File content must be valid UTF-8 text",
            parameter="content",
        )
    if content_size > MAX_NODE_FILE_CONTENT_BYTES:
        return _node_file_limit_error(node_name, "write_content_bytes")

    try:
        nodes = await gns3.get_nodes(
            current_project_id, max_response_bytes=MAX_NODE_FILE_NODE_LIST_BYTES
        )
        node = next((n for n in nodes if n["name"] == node_name), None)

        if not node:
            available_nodes = [n["name"] for n in nodes]
            return node_not_found_error(
                node_name=node_name,
                project_id=current_project_id,
                available_nodes=available_nodes,
            )

        # Validate node type
        if node["node_type"] not in ("docker", "vpcs"):
            return create_error_response(
                error="File operations only supported for Docker and VPCS nodes",
                error_code=ErrorCode.OPERATION_FAILED.value,
                details=f"Node '{node_name}' is type '{node['node_type']}', expected 'docker' or 'vpcs'",
                suggested_action="Only Docker and VPCS nodes support file read/write operations",
                context={
                    "node_name": node_name,
                    "node_type": node["node_type"],
                    "supported_types": ["docker", "vpcs"],
                },
            )

        await gns3.write_node_file(
            current_project_id,
            node["node_id"],
            file_path,
            content,
            max_content_bytes=MAX_NODE_FILE_CONTENT_BYTES,
        )

        return json.dumps(
            {
                "message": f"File '{file_path}' written successfully to node '{node_name}'",
                "node_name": node_name,
                "file_path": file_path,
                "note": "Node restart may be required for changes to take effect",
            },
            indent=2,
        )

    except GNS3NodeFileLimitError:
        return _node_file_limit_error(node_name, "write_content_bytes")
    except Exception as e:
        return create_error_response(
            error=f"Failed to write a file to node '{node_name}'",
            error_code=ErrorCode.OPERATION_FAILED.value,
            details=redacted_exception_summary(e, label="GNS3 node file write"),
            suggested_action="Check that the file path is valid and the node is a Docker container",
            context={"node_name": node_name},
        )


async def configure_node_network_impl(
    gns3: "IGns3Client",
    current_project_id: str,
    node_name: str,
    interfaces: list[Dict[str, Any]],
) -> str:
    """Configure network interfaces on Docker node

    Generates /etc/network/interfaces file and restarts the node to apply configuration.
    Supports both static IP and DHCP configuration for multiple interfaces.

    Args:
        node_name: Name of the node
        interfaces: List of interface configurations, each with:
            - name: Interface name (eth0, eth1, etc.)
            - mode: "static" or "dhcp"
            - address: IP address (static mode only)
            - netmask: Network mask (static mode only)
            - gateway: Default gateway (static mode, optional)
            - dns: DNS server IP (optional, default: 8.8.8.8)

    Returns:
        JSON confirmation with configured interfaces
    """
    if not current_project_id:
        return project_not_found_error()

    try:
        from models import NetworkConfig, NetworkInterfaceDHCP, NetworkInterfaceStatic

        # Validate and parse interfaces
        parsed_interfaces = []
        for iface_dict in interfaces:
            if iface_dict.get("mode") == "static":
                parsed_interfaces.append(NetworkInterfaceStatic(**iface_dict))
            elif iface_dict.get("mode") == "dhcp":
                parsed_interfaces.append(NetworkInterfaceDHCP(**iface_dict))
            else:
                return validation_error(
                    message="Invalid interface mode; use 'static' or 'dhcp'",
                    parameter="interfaces[].mode",
                    valid_values=["static", "dhcp"],
                )

        config = NetworkConfig(interfaces=parsed_interfaces)

        # Generate interfaces file content
        interfaces_content = config.to_debian_interfaces()

        # Get node
        nodes = await gns3.get_nodes(
            current_project_id, max_response_bytes=MAX_NODE_FILE_NODE_LIST_BYTES
        )
        node = next((n for n in nodes if n["name"] == node_name), None)

        if not node:
            available_nodes = [n["name"] for n in nodes]
            return node_not_found_error(
                node_name=node_name,
                project_id=current_project_id,
                available_nodes=available_nodes,
            )

        # Validate node type
        if node["node_type"] not in ("docker", "vpcs"):
            return create_error_response(
                error=f"Network configuration only supported for Docker and VPCS nodes (not {node['node_type']})",
                error_code=ErrorCode.OPERATION_FAILED.value,
                details=f"Node '{node_name}' is type '{node['node_type']}', expected 'docker' or 'vpcs'. QEMU nodes don't support this tool - configure manually via console/SSH.",
                suggested_action="Use console tools or SSH to manually configure network on QEMU/other node types",
                context={
                    "node_name": node_name,
                    "node_type": node["node_type"],
                    "supported_types": ["docker", "vpcs"],
                },
            )

        # Write interfaces file
        await gns3.write_node_file(
            current_project_id,
            node["node_id"],
            "etc/network/interfaces",
            interfaces_content,
            max_content_bytes=MAX_NODE_FILE_CONTENT_BYTES,
        )

        # Restart node to apply configuration
        stop_request_error_type = None
        try:
            await gns3.stop_node(current_project_id, node["node_id"])
        except Exception as exc:
            stop_request_error_type = type(exc).__name__
        stop_wait = await _wait_for_node_state(
            gns3, current_project_id, node["node_id"], "stopped"
        )
        if stop_wait.status != "reached":
            return json.dumps(
                {
                    "message": "Network configuration was written, but restart was not attempted because the node was not observed stopped.",
                    "node_name": node_name,
                    "interfaces": [iface.model_dump() for iface in config.interfaces],
                    "status": "configuration_written_restart_not_attempted",
                    "stop_wait": stop_wait.as_dict(),
                    "stop_request_error_type": stop_request_error_type,
                    "next_action": "Inspect the node state and retry the lifecycle operation only after its state is known.",
                },
                indent=2,
            )

        start_request_error_type = None
        try:
            await gns3.start_node(current_project_id, node["node_id"])
        except Exception as exc:
            start_request_error_type = type(exc).__name__
            start_wait = await _wait_for_node_state(
                gns3,
                current_project_id,
                node["node_id"],
                "started",
                timeout_seconds=0,
            )
        else:
            start_wait = await _wait_for_node_state(
                gns3, current_project_id, node["node_id"], "started"
            )

        return json.dumps(
            {
                "message": f"Network configuration file written for node '{node_name}'",
                "node_name": node_name,
                "interfaces": [iface.model_dump() for iface in config.interfaces],
                "configuration_file_written": True,
                "status": (
                    "restarted_and_observed"
                    if start_wait.status == "reached"
                    else "restart_pending_or_unobserved"
                ),
                "stop_wait": stop_wait.as_dict(),
                "start_wait": start_wait.as_dict(),
                "start_request_error_type": start_request_error_type,
                "note": "The GNS3 node state was read back; this does not verify guest network configuration.",
            },
            indent=2,
        )

    except GNS3NodeFileLimitError:
        return _node_file_limit_error(node_name, "write_content_bytes")
    except Exception as e:
        return create_error_response(
            error=f"Failed to configure network on node '{node_name}'",
            error_code=ErrorCode.OPERATION_FAILED.value,
            details=redacted_exception_summary(e, label="GNS3 node network configuration"),
            suggested_action="Check interface configuration parameters and verify node is accessible",
            context={"node_name": node_name, "interface_count": len(interfaces)},
        )


_NODE_CONSOLE_RESET_INVENTORY_CAP = 8 * 1024 * 1024


def _node_console_reset_uuid(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{field} must be a UUID")
    try:
        return str(UUID(value))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError(f"{field} must be a UUID") from exc


async def _build_node_console_reset_plan(
    app: "IAppContext", node_name: str, project_id: str | None
) -> tuple[Dict[str, Any], list[str]]:
    selected_project_id = project_id or app.current_project_id
    if not selected_project_id:
        raise LookupError("No project is selected")
    if not app.current_project_id:
        raise LookupError("No project is selected")
    target_project_id = _node_console_reset_uuid(selected_project_id, "project_id")
    current_project_id = _node_console_reset_uuid(app.current_project_id, "current_project_id")
    if target_project_id != current_project_id:
        raise PermissionError("project_id must match the currently selected project")

    raw_projects = await app.gns3.get_projects(
        max_response_bytes=_NODE_CONSOLE_RESET_INVENTORY_CAP
    )
    if not isinstance(raw_projects, list):
        raise ValueError("Project inventory is incomplete")
    projects_by_id: dict[str, dict[str, Any]] = {}
    for record in raw_projects:
        if not isinstance(record, dict):
            raise ValueError("Project inventory contains an invalid record")
        record_id = _node_console_reset_uuid(record.get("project_id"), "inventory project_id")
        if record_id in projects_by_id:
            raise ValueError("Project inventory contains duplicate IDs")
        if not isinstance(record.get("name"), str) or not isinstance(record.get("status"), str):
            raise ValueError("Project inventory is incomplete")
        projects_by_id[record_id] = record
    project = projects_by_id.get(target_project_id)
    if project is None:
        raise FileNotFoundError("Selected project is not present in the controller inventory")

    raw_nodes = await app.gns3.get_nodes(
        target_project_id, max_response_bytes=_NODE_CONSOLE_RESET_INVENTORY_CAP
    )
    if not isinstance(raw_nodes, list):
        raise ValueError("Node inventory is incomplete")
    node_ids: set[str] = set()
    exact_name_matches: list[dict[str, Any]] = []
    available_names: list[str] = []
    for record in raw_nodes:
        if not isinstance(record, dict):
            raise ValueError("Node inventory contains an invalid record")
        record_id = _node_console_reset_uuid(record.get("node_id"), "inventory node_id")
        if record_id in node_ids:
            raise ValueError("Node inventory contains duplicate IDs")
        node_ids.add(record_id)
        if not isinstance(record.get("name"), str) or not isinstance(record.get("node_type"), str):
            raise ValueError("Node inventory is incomplete")
        available_names.append(record["name"])
        if record["name"] == node_name:
            exact_name_matches.append(record)
    if not exact_name_matches:
        raise KeyError(json.dumps(sorted(set(available_names)), ensure_ascii=False))
    if len(exact_name_matches) != 1:
        raise ValueError("Exact node name is ambiguous in the project inventory")

    node = exact_name_matches[0]
    node_id = _node_console_reset_uuid(node.get("node_id"), "node_id")
    console_type = node.get("console_type")
    console = node.get("console")
    blockers: list[str] = []
    project_status = project.get("status")
    if project_status.casefold() not in {"opened", "open"}:
        blockers.append("The selected project is not confirmed open.")
    if (
        not isinstance(console_type, str)
        or console_type not in {"telnet", "ssh"}
        or isinstance(console, bool)
        or not isinstance(console, int)
        or not 1 <= console <= 65535
    ):
        blockers.append("The node does not expose a resettable telnet or SSH console.")

    session_id = app.console.get_session_id(node_name)
    project_summary = {
        "project_id": target_project_id,
        "name": project["name"],
        "status": project_status,
    }
    node_summary = {
        "node_id": node_id,
        "name": node_name,
        "node_type": node["node_type"],
        "status": node.get("status") if isinstance(node.get("status"), str) else "unknown",
        "console": console if isinstance(console, int) and not isinstance(console, bool) else None,
        "console_type": console_type if isinstance(console_type, str) else "unknown",
    }
    plan = {
        "operation": "node.console_reset",
        "server": getattr(app.gns3, "base_url", None),
        "selected_project_id": current_project_id,
        "project": project_summary,
        "node": node_summary,
        "node_record_fingerprint": _node_plan_fingerprint(node),
        "console_session_id": session_id,
        "request": {
            "method": "POST",
            "path": f"/v3/projects/{target_project_id}/nodes/{node_id}/console/reset",
        },
    }
    return plan, blockers


def _node_console_reset_preview(
    plan: Dict[str, Any], plan_sha256: str, *, status: str, message: str,
    blockers: list[str] | None = None,
) -> str:
    return json.dumps(
        {
            "operation": "node.console_reset",
            "status": status,
            "message": message,
            "plan_sha256": plan_sha256,
            "confirmation_required": status in {"preview", "confirmation_required"},
            "project": plan["project"],
            "node": plan["node"],
            "mcp_console_session_present": plan["console_session_id"] is not None,
            "effects": [
                "GNS3 may close and recreate the compute console endpoint.",
                "The captured MCP console session is disconnected after a successful or uncertain dispatch.",
                "GNS3 does not expose a read-back flag proving that the console reset completed.",
            ],
            "blockers": blockers or [],
        },
        ensure_ascii=False,
        indent=2,
    )


async def _disconnect_captured_console_session(
    app: "IAppContext", session_id: str | None
) -> tuple[bool | None, str | None]:
    if session_id is None:
        return False, None
    try:
        return await app.console.disconnect(session_id), None
    except Exception as exc:
        return None, type(exc).__name__


async def _disconnect_captured_console_session_shielded(
    app: "IAppContext", session_id: str | None
) -> None:
    if session_id is None:
        return
    task = asyncio.create_task(app.console.disconnect(session_id))
    try:
        await asyncio.shield(task)
    except BaseException:
        # The reset request may have reached GNS3. Keep session cleanup running
        # even when the MCP operation itself is cancelled.
        return


def _node_console_reset_result(
    *, status: str, message: str, plan: Dict[str, Any],
    controller_acknowledged: bool, session_disconnected: bool | None,
    session_cleanup_error_type: str | None = None, readback: str | None = None,
    error_type: str | None = None, http_status: int | None = None,
) -> str:
    return json.dumps(
        {
            "operation": "node.console_reset",
            "status": status,
            "message": message,
            "controller_acknowledged": controller_acknowledged,
            "project": plan["project"],
            "node": plan["node"],
            "session_disconnected": session_disconnected,
            "session_cleanup_error_type": session_cleanup_error_type,
            "post_readback": readback,
            "error_type": error_type,
            "http_status": http_status,
        },
        ensure_ascii=False,
        indent=2,
    )


@serialized_console_operation
async def reset_node_console_plan_impl(
    app: "IAppContext",
    node_name: str,
    *,
    project_id: str | None = None,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview/confirm a single node console reset without retrying uncertain POSTs."""
    if not isinstance(node_name, str) or not node_name or node_name != node_name.strip():
        return create_error_response(
            error="node_name must be an exact, non-empty node name",
            error_code=ErrorCode.INVALID_PARAMETER.value,
            context={"project_id": project_id},
        )
    if not project_id and not app.current_project_id:
        return project_not_found_error()
    try:
        plan, blockers = await _build_node_console_reset_plan(app, node_name, project_id)
        plan_sha256 = _node_plan_fingerprint(plan)
    except PermissionError as exc:
        return create_error_response(
            error="Console reset must target the currently selected project",
            error_code=ErrorCode.INVALID_PARAMETER.value,
            details="project_id must match the currently selected project.",
            suggested_action="Select the target project, then request a fresh console-reset preview.",
            context={"project_id": project_id or app.current_project_id},
        )
    except FileNotFoundError:
        return create_error_response(
            error="Selected project was not found",
            error_code=ErrorCode.PROJECT_NOT_FOUND.value,
            context={"project_id": project_id or app.current_project_id},
        )
    except KeyError as exc:
        try:
            available_names = json.loads(str(exc).strip("'"))
        except (json.JSONDecodeError, TypeError):
            available_names = []
        return node_not_found_error(
            node_name=node_name,
            project_id=project_id or app.current_project_id or "",
            available_nodes=(available_names[:100] if isinstance(available_names, list) else []),
        )
    except LookupError:
        return project_not_found_error()
    except ValueError as exc:
        if "project_id must be a UUID" in str(exc):
            return create_error_response(
                error="project_id must be a valid UUID",
                error_code=ErrorCode.INVALID_PARAMETER.value,
                context={"project_id": project_id},
            )
        return create_error_response(
            error="Failed to prepare node console-reset plan",
            error_code=ErrorCode.OPERATION_FAILED.value,
            details=f"Required project/node state is invalid or incomplete ({type(exc).__name__}).",
            suggested_action="Refresh project and node inventories, then request a new preview.",
            context={"project_id": project_id or app.current_project_id},
        )
    except Exception as exc:
        return create_error_response(
            error="Failed to prepare node console-reset plan",
            error_code=ErrorCode.OPERATION_FAILED.value,
            details=f"Required project/node inventories could not be read ({type(exc).__name__}).",
            suggested_action="Check the controller connection and request a fresh preview.",
            context={"project_id": project_id or app.current_project_id},
        )

    if blockers:
        return _node_console_reset_preview(
            plan,
            plan_sha256,
            status="blocked",
            message="No console reset was requested. Resolve the listed blocker first.",
            blockers=blockers,
        )
    if not confirm:
        return _node_console_reset_preview(
            plan,
            plan_sha256,
            status="preview",
            message="Review the exact project, node and console, then confirm with this plan hash.",
        )
    if expected_plan_sha256 is None:
        return _node_console_reset_preview(
            plan,
            plan_sha256,
            status="confirmation_required",
            message="Console reset requires the exact fingerprint from the latest preview.",
        )
    if re.fullmatch(r"[a-fA-F0-9]{64}", expected_plan_sha256) is None:
        return create_error_response(
            error="expected_plan_sha256 must be a 64-character SHA-256 hex value",
            error_code=ErrorCode.INVALID_PARAMETER.value,
            context={"project_id": plan["project"]["project_id"], "node_id": plan["node"]["node_id"]},
        )
    if not hmac.compare_digest(expected_plan_sha256.casefold(), plan_sha256):
        return _node_console_reset_preview(
            plan,
            plan_sha256,
            status="plan_changed",
            message="Project, node, console or MCP session state changed; no reset was requested.",
        )

    try:
        fresh_plan, fresh_blockers = await _build_node_console_reset_plan(
            app, node_name, plan["project"]["project_id"]
        )
        fresh_sha256 = _node_plan_fingerprint(fresh_plan)
    except Exception as exc:
        return create_error_response(
            error="Could not recheck node console-reset target",
            error_code=ErrorCode.OPERATION_FAILED.value,
            details=f"No reset request was sent because preflight failed ({type(exc).__name__}).",
            suggested_action="Refresh the project and node inventories, then request a new preview.",
            context={"project_id": plan["project"]["project_id"], "node_id": plan["node"]["node_id"]},
        )
    if fresh_blockers:
        return _node_console_reset_preview(
            fresh_plan,
            fresh_sha256,
            status="blocked",
            message="No console reset was requested because the target is no longer eligible.",
            blockers=fresh_blockers,
        )
    if not hmac.compare_digest(fresh_sha256, expected_plan_sha256.casefold()):
        return _node_console_reset_preview(
            fresh_plan,
            fresh_sha256,
            status="plan_changed",
            message="Project, node, console or MCP session state changed during recheck; no reset was requested.",
        )

    _begin_node_mutation_receipt(
        "reset_console",
        target_id=fresh_plan["node"]["node_id"],
        target_index=1,
    )
    session_id = fresh_plan["console_session_id"]
    try:
        await app.gns3.reset_node_console(
            fresh_plan["project"]["project_id"], fresh_plan["node"]["node_id"]
        )
    except MutationPolicyError:
        return _node_console_reset_result(
            status="blocked",
            message="The server mutation policy blocked the console reset before dispatch.",
            plan=fresh_plan,
            controller_acknowledged=False,
            session_disconnected=False,
        )
    except asyncio.CancelledError:
        await _disconnect_captured_console_session_shielded(app, session_id)
        raise
    except httpx.HTTPStatusError as exc:
        response_status = exc.response.status_code
        if response_status < 500:
            return _node_console_reset_result(
                status="failed",
                message="GNS3 rejected the console reset request; no automatic retry was made.",
                plan=fresh_plan,
                controller_acknowledged=False,
                session_disconnected=False,
                error_type=type(exc).__name__,
                http_status=response_status,
            )
        session_disconnected, cleanup_error = await _disconnect_captured_console_session(
            app, session_id
        )
        return _node_console_reset_result(
            status="uncertain",
            message="GNS3 returned a server error after dispatch may have begun. Do not retry blindly; inspect and reopen the console.",
            plan=fresh_plan,
            controller_acknowledged=False,
            session_disconnected=session_disconnected,
            session_cleanup_error_type=cleanup_error,
            error_type=type(exc).__name__,
            http_status=response_status,
        )
    except Exception as exc:
        session_disconnected, cleanup_error = await _disconnect_captured_console_session(
            app, session_id
        )
        return _node_console_reset_result(
            status="uncertain",
            message="The console-reset request may have reached GNS3. Do not retry blindly; inspect and reopen the console.",
            plan=fresh_plan,
            controller_acknowledged=False,
            session_disconnected=session_disconnected,
            session_cleanup_error_type=cleanup_error,
            error_type=type(exc).__name__,
        )

    session_disconnected, cleanup_error = await _disconnect_captured_console_session(
        app, session_id
    )
    try:
        post_plan, post_blockers = await _build_node_console_reset_plan(
            app, node_name, fresh_plan["project"]["project_id"]
        )
        readback = (
            "target_present"
            if post_plan["node"]["node_id"] == fresh_plan["node"]["node_id"]
            and not post_blockers
            else "target_or_project_changed"
        )
    except Exception:
        readback = "unavailable"
    result_status = "partial" if cleanup_error is not None else "completed"
    result_message = (
        "GNS3 acknowledged the reset with HTTP 204. The node was reread, but GNS3 exposes no field that independently proves the console restart."
    )
    if cleanup_error is not None:
        result_message += " The captured MCP session could not be confirmed closed."
    return _node_console_reset_result(
        status=result_status,
        message=result_message,
        plan=fresh_plan,
        controller_acknowledged=True,
        session_disconnected=session_disconnected,
        session_cleanup_error_type=cleanup_error,
        readback=readback,
    )


_NODE_DUPLICATE_INVENTORY_CAP = 8 * 1024 * 1024
_NODE_DUPLICATE_SUPPORTED_TYPES = frozenset(
    {
        "qemu",
        "dynamips",
        "iou",
        "docker",
        "vpcs",
        "ethernet_switch",
        "ethernet_hub",
        "frame_relay_switch",
        "atm_switch",
    }
)


def _node_duplicate_uuid(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{field} must be a UUID")
    try:
        return str(UUID(value))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError(f"{field} must be a UUID") from exc


def _node_duplicate_coordinate(value: Any, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field} must be an integer")
    return value


async def _build_node_duplicate_plan(
    app: "IAppContext",
    node_name: str,
    project_id: str | None,
    x: int | None,
    y: int | None,
    z: int | None,
) -> tuple[Dict[str, Any], list[str]]:
    selected_project_id = project_id or app.current_project_id
    if not selected_project_id or not app.current_project_id:
        raise LookupError("No project is selected")
    target_project_id = _node_duplicate_uuid(selected_project_id, "project_id")
    current_project_id = _node_duplicate_uuid(app.current_project_id, "current_project_id")
    if target_project_id != current_project_id:
        raise PermissionError("project_id must match the currently selected project")

    raw_projects = await app.gns3.get_projects(
        max_response_bytes=_NODE_DUPLICATE_INVENTORY_CAP
    )
    if not isinstance(raw_projects, list):
        raise ValueError("Project inventory is incomplete")
    projects_by_id: dict[str, dict[str, Any]] = {}
    for record in raw_projects:
        if not isinstance(record, dict):
            raise ValueError("Project inventory contains an invalid record")
        record_id = _node_duplicate_uuid(record.get("project_id"), "inventory project_id")
        if record_id in projects_by_id:
            raise ValueError("Project inventory contains duplicate IDs")
        if not isinstance(record.get("name"), str) or not isinstance(record.get("status"), str):
            raise ValueError("Project inventory is incomplete")
        projects_by_id[record_id] = record
    project = projects_by_id.get(target_project_id)
    if project is None:
        raise FileNotFoundError("Selected project is not present in the controller inventory")
    project_open = project["status"].casefold() in {"opened", "open"}
    project_locked: bool | None = None
    if project_open:
        project_locked = await app.gns3.get_project_locked(
            target_project_id, max_response_bytes=4 * 1024
        )
        if type(project_locked) is not bool:
            raise ValueError("Project lock state is incomplete")

    raw_nodes = await app.gns3.get_nodes(
        target_project_id, max_response_bytes=_NODE_DUPLICATE_INVENTORY_CAP
    )
    if not isinstance(raw_nodes, list):
        raise ValueError("Node inventory is incomplete")
    node_ids: set[str] = set()
    exact_name_matches: list[dict[str, Any]] = []
    available_names: list[str] = []
    normalized_nodes: list[tuple[str, dict[str, Any]]] = []
    for record in raw_nodes:
        if not isinstance(record, dict):
            raise ValueError("Node inventory contains an invalid record")
        record_id = _node_duplicate_uuid(record.get("node_id"), "inventory node_id")
        if record_id in node_ids:
            raise ValueError("Node inventory contains duplicate IDs")
        node_ids.add(record_id)
        if (
            not isinstance(record.get("name"), str)
            or not isinstance(record.get("node_type"), str)
            or not isinstance(record.get("status"), str)
            or not isinstance(record.get("compute_id"), str)
        ):
            raise ValueError("Node inventory is incomplete")
        available_names.append(record["name"])
        normalized_nodes.append((record_id, record))
        if record["name"] == node_name:
            exact_name_matches.append(record)
    if not exact_name_matches:
        raise KeyError(json.dumps(sorted(set(available_names)), ensure_ascii=False))
    if len(exact_name_matches) != 1:
        raise ValueError("Exact source node name is ambiguous in the project inventory")

    source = exact_name_matches[0]
    source_id = _node_duplicate_uuid(source.get("node_id"), "node_id")
    source_type = source["node_type"]
    source_compute_id = source["compute_id"]
    source_x = _node_duplicate_coordinate(source.get("x"), "source x")
    source_y = _node_duplicate_coordinate(source.get("y"), "source y")
    source_z = _node_duplicate_coordinate(source.get("z"), "source z")
    target_x = source_x + 100 if x is None else _node_duplicate_coordinate(x, "x")
    target_y = source_y if y is None else _node_duplicate_coordinate(y, "y")
    target_z = source_z + 1 if z is None else _node_duplicate_coordinate(z, "z")

    compute = await app.gns3.get_compute(
        source_compute_id, max_response_bytes=64 * 1024
    )
    if not isinstance(compute, dict):
        raise ValueError("Source compute record is incomplete")
    if compute.get("compute_id") != source_compute_id:
        raise ValueError("Source compute identity changed or is incomplete")

    blockers: list[str] = []
    if not project_open:
        blockers.append("The selected project is not confirmed open.")
    elif project_locked is True:
        blockers.append("The project is locked; unlock it before duplicating a node.")
    if source.get("locked") is True:
        blockers.append("The source node is locked; unlock it before duplicating the node.")
    elif source.get("locked") is not False:
        blockers.append("The source node lock state is unknown; duplication is blocked until it can be verified.")
    if source.get("status") != "stopped":
        blockers.append("The source node must be confirmed stopped before duplication.")
    if source_type not in _NODE_DUPLICATE_SUPPORTED_TYPES:
        blockers.append(
            f"Node type '{source_type}' has no verified duplicate route in GNS3 v3.1.0a7."
        )
    if compute.get("connected") is not True:
        blockers.append("The source compute is disconnected or its connection state is unknown.")
    if source.get("missing_image") is not False:
        if source.get("missing_image") is True:
            blockers.append("The source node reports a missing image and cannot be duplicated safely.")
        else:
            blockers.append("The source image availability is unknown; duplication is blocked until it is verified.")

    properties = source.get("properties")
    if properties is not None and not isinstance(properties, dict):
        raise ValueError("Source node properties are incomplete")
    property_keys = _node_property_keys(properties)
    project_summary = {
        "project_id": target_project_id,
        "name": project["name"],
        "status": project["status"],
        "locked": project_locked if project_locked is not None else "unknown",
    }
    source_summary = {
        "node_id": source_id,
        "name": source["name"],
        "node_type": source_type,
        "status": source["status"],
        "coordinates": {"x": source_x, "y": source_y, "z": source_z},
        "locked": source.get("locked") if isinstance(source.get("locked"), bool) else "unknown",
        "compute_id": source_compute_id,
        "compute_name": compute.get("name") if isinstance(compute.get("name"), str) else "unknown",
        "property_key_count": len(property_keys),
        "property_key_sample": property_keys[:40],
    }
    plan = {
        "operation": "node.duplicate",
        "server": getattr(app.gns3, "base_url", None),
        "selected_project_id": current_project_id,
        "project": project_summary,
        "project_record_fingerprint": _node_plan_fingerprint(_node_project_state(project)),
        "source": source_summary,
        "source_record_fingerprint": _node_plan_fingerprint(source),
        "node_inventory_fingerprint": _node_plan_fingerprint(
            [record for _, record in sorted(normalized_nodes, key=lambda item: item[0])]
        ),
        "existing_node_ids": sorted(node_ids),
        "compute": {
            "compute_id": source_compute_id,
            "name": source_summary["compute_name"],
            "connected": compute.get("connected"),
            "record_fingerprint": _node_plan_fingerprint(_node_compute_state(compute)),
        },
        "request": {"x": target_x, "y": target_y, "z": target_z},
        "name_assignment": "GNS3 assigns the first available name derived from the source name.",
        "links_copied": False,
    }
    return plan, blockers


def _node_duplicate_preview(
    plan: Dict[str, Any],
    plan_sha256: str,
    *,
    status: str,
    message: str,
    blockers: list[str] | None = None,
) -> str:
    return json.dumps(
        {
            "operation": "node.duplicate",
            "status": status,
            "message": message,
            "plan_sha256": plan_sha256,
            "confirmation_required": status in {"preview", "confirmation_required"},
            "project": plan["project"],
            "source": plan["source"],
            "project_lock_state": plan["project"].get("locked", "unknown"),
            "compute": {
                key: plan["compute"][key]
                for key in ("compute_id", "name", "connected")
            },
            "request": plan["request"],
            "copy": {
                "node_settings": "The source controller topology record and emulator properties are copied; property values are not returned.",
                "property_keys_only": True,
                "new_identifiers": [
                    "node UUID",
                    "unique node name",
                    "MAC/application/Dynamips identifiers where applicable",
                ],
                "locked": False,
                "links_copied": False,
                "compute_files": "The compute may copy the stopped source working directory or emulator-specific configuration.",
                "name_assignment": plan["name_assignment"],
            },
            "blockers": blockers or [],
        },
        ensure_ascii=False,
        indent=2,
    )


def _node_duplicate_summary(record: dict[str, Any]) -> dict[str, Any]:
    return {
        "node_id": record.get("node_id"),
        "name": record.get("name") if isinstance(record.get("name"), str) else "unknown",
        "node_type": record.get("node_type") if isinstance(record.get("node_type"), str) else "unknown",
        "status": record.get("status") if isinstance(record.get("status"), str) else "unknown",
        "coordinates": {
            key: record.get(key)
            for key in ("x", "y", "z")
            if isinstance(record.get(key), int) and not isinstance(record.get(key), bool)
        },
        "compute_id": record.get("compute_id") if isinstance(record.get("compute_id"), str) else "unknown",
        "locked": record.get("locked") if isinstance(record.get("locked"), bool) else "unknown",
    }


async def _read_node_duplicate_candidates(
    app: "IAppContext",
    plan: Dict[str, Any],
    response_node_id: str | None,
) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    nodes = await asyncio.wait_for(
        app.gns3.get_nodes(
            plan["project"]["project_id"],
            max_response_bytes=_NODE_DUPLICATE_INVENTORY_CAP,
        ),
        timeout=20.0,
    )
    if not isinstance(nodes, list):
        raise ValueError("Node inventory is incomplete during duplicate reconciliation")
    known_ids = set(plan["existing_node_ids"])
    if response_node_id is not None and response_node_id in known_ids:
        raise ValueError("Returned node ID already existed before duplication")
    seen_ids: set[str] = set()
    exact_matches: list[dict[str, Any]] = []
    candidates: list[dict[str, Any]] = []
    request = plan["request"]
    source = plan["source"]
    for record in nodes:
        if not isinstance(record, dict):
            raise ValueError("Node inventory contains an invalid record during reconciliation")
        node_id = _node_duplicate_uuid(record.get("node_id"), "read-back node_id")
        if node_id in seen_ids:
            raise ValueError("Node inventory contains duplicate IDs during reconciliation")
        seen_ids.add(node_id)
        if response_node_id is not None and node_id == response_node_id:
            exact_matches.append(record)
        if node_id in known_ids:
            continue
        if (
            record.get("node_type") == source["node_type"]
            and record.get("compute_id") == source["compute_id"]
            and record.get("x") == request["x"]
            and record.get("y") == request["y"]
            and record.get("z") == request["z"]
            and record.get("status") == "stopped"
            and record.get("locked") is False
            and isinstance(record.get("name"), str)
        ):
            candidates.append(record)
    if len(exact_matches) > 1:
        raise ValueError("Returned node ID is ambiguous during reconciliation")
    exact = exact_matches[0] if exact_matches else None
    return exact, candidates


def _node_duplicate_result(
    *,
    status: str,
    message: str,
    plan: Dict[str, Any],
    controller_acknowledged: bool,
    duplicated_node: dict[str, Any] | None = None,
    candidate_nodes: list[dict[str, Any]] | None = None,
    error_type: str | None = None,
    http_status: int | None = None,
    readback_error_type: str | None = None,
) -> str:
    candidates = candidate_nodes or []
    return json.dumps(
        {
            "operation": "node.duplicate",
            "status": status,
            "message": message,
            "controller_acknowledged": controller_acknowledged,
            "project": plan["project"],
            "source": plan["source"],
            "request": plan["request"],
            "duplicated_node": duplicated_node,
            "candidate_nodes": candidates[:20],
            "candidate_count": len(candidates),
            "error_type": error_type,
            "http_status": http_status,
            "readback_error_type": readback_error_type,
            "retry_safe": False,
        },
        ensure_ascii=False,
        indent=2,
    )


async def duplicate_node_plan_impl(
    app: "IAppContext",
    node_name: str,
    *,
    project_id: str | None = None,
    x: int | None = None,
    y: int | None = None,
    z: int | None = None,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview/confirm a native single-node duplication and reconcile uncertain outcomes."""
    if not isinstance(node_name, str) or not node_name or node_name != node_name.strip():
        return create_error_response(
            error="node_name must be an exact, non-empty source node name",
            error_code=ErrorCode.INVALID_PARAMETER.value,
            context={"project_id": project_id},
        )
    for field, coordinate in (("x", x), ("y", y), ("z", z)):
        if coordinate is not None:
            try:
                _node_duplicate_coordinate(coordinate, field)
            except ValueError as exc:
                return create_error_response(
                    error="Invalid node duplicate coordinates",
                    error_code=ErrorCode.INVALID_PARAMETER.value,
                    details="Coordinates must be integers within the supported range.",
                    context={"project_id": project_id},
                )
    if not project_id and not app.current_project_id:
        return project_not_found_error()
    try:
        plan, blockers = await _build_node_duplicate_plan(
            app, node_name, project_id, x, y, z
        )
        plan_sha256 = _node_plan_fingerprint(plan)
    except PermissionError as exc:
        return create_error_response(
            error="Node duplication must target the currently selected project",
            error_code=ErrorCode.INVALID_PARAMETER.value,
            details="project_id must match the currently selected project.",
            suggested_action="Select the target project and request a fresh duplicate preview.",
            context={"project_id": project_id or app.current_project_id},
        )
    except FileNotFoundError:
        return create_error_response(
            error="Selected project was not found",
            error_code=ErrorCode.PROJECT_NOT_FOUND.value,
            context={"project_id": project_id or app.current_project_id},
        )
    except KeyError as exc:
        try:
            available_names = json.loads(str(exc).strip("'"))
        except (json.JSONDecodeError, TypeError):
            available_names = []
        return node_not_found_error(
            node_name=node_name,
            project_id=project_id or app.current_project_id or "",
            available_nodes=(available_names[:100] if isinstance(available_names, list) else []),
        )
    except LookupError:
        return project_not_found_error()
    except ValueError as exc:
        if "project_id must be a UUID" in str(exc):
            return create_error_response(
                error="project_id must be a valid UUID",
                error_code=ErrorCode.INVALID_PARAMETER.value,
                context={"project_id": project_id},
            )
        return create_error_response(
            error="Failed to prepare node duplicate plan",
            error_code=ErrorCode.OPERATION_FAILED.value,
            details=f"Required project, node, or compute state is invalid or incomplete ({type(exc).__name__}).",
            suggested_action="Refresh project/node/compute inventories, then request a new preview.",
            context={"project_id": project_id or app.current_project_id},
        )
    except Exception as exc:
        return create_error_response(
            error="Failed to prepare node duplicate plan",
            error_code=ErrorCode.OPERATION_FAILED.value,
            details=f"Required project, node, or compute inventories could not be read ({type(exc).__name__}).",
            suggested_action="Check the controller connection and request a fresh preview.",
            context={"project_id": project_id or app.current_project_id},
        )

    if blockers:
        return _node_duplicate_preview(
            plan,
            plan_sha256,
            status="blocked",
            message="No duplicate was requested. Resolve the listed blocker first.",
            blockers=blockers,
        )
    if not confirm:
        return _node_duplicate_preview(
            plan,
            plan_sha256,
            status="preview",
            message="Review the source, compute, copied settings and destination position, then confirm with this plan hash.",
        )
    if expected_plan_sha256 is None:
        return _node_duplicate_preview(
            plan,
            plan_sha256,
            status="confirmation_required",
            message="Node duplication requires the exact fingerprint from the latest preview.",
        )
    if re.fullmatch(r"[a-fA-F0-9]{64}", expected_plan_sha256) is None:
        return create_error_response(
            error="expected_plan_sha256 must be a 64-character SHA-256 hex value",
            error_code=ErrorCode.INVALID_PARAMETER.value,
            context={"project_id": plan["project"]["project_id"], "node_id": plan["source"]["node_id"]},
        )
    if not hmac.compare_digest(expected_plan_sha256.casefold(), plan_sha256):
        return _node_duplicate_preview(
            plan,
            plan_sha256,
            status="plan_changed",
            message="Project, source node, compute, inventory or destination coordinates changed; no duplicate was requested.",
        )

    try:
        fresh_plan, fresh_blockers = await _build_node_duplicate_plan(
            app, node_name, plan["project"]["project_id"], x, y, z
        )
        fresh_sha256 = _node_plan_fingerprint(fresh_plan)
    except Exception as exc:
        return create_error_response(
            error="Could not recheck node duplicate source",
            error_code=ErrorCode.OPERATION_FAILED.value,
            details=f"No duplicate request was sent because preflight failed ({type(exc).__name__}).",
            suggested_action="Refresh the project/node/compute inventories, then request a new preview.",
            context={"project_id": plan["project"]["project_id"], "node_id": plan["source"]["node_id"]},
        )
    if fresh_blockers:
        return _node_duplicate_preview(
            fresh_plan,
            fresh_sha256,
            status="blocked",
            message="No duplicate was requested because the source is no longer eligible.",
            blockers=fresh_blockers,
        )
    if not hmac.compare_digest(fresh_sha256, expected_plan_sha256.casefold()):
        return _node_duplicate_preview(
            fresh_plan,
            fresh_sha256,
            status="plan_changed",
            message="Project, source node, compute, inventory or destination coordinates changed during recheck; no duplicate was requested.",
        )

    from mutation_policy import ensure_mutations_allowed

    try:
        ensure_mutations_allowed("node duplicate")
    except MutationPolicyError:
        return _node_duplicate_result(
            status="blocked",
            message="The server mutation policy blocked node duplication before dispatch.",
            plan=fresh_plan,
            controller_acknowledged=False,
        )
    except ValueError:
        return _node_duplicate_result(
            status="blocked",
            message="The configured mutation policy is invalid; node duplication was blocked before dispatch.",
            plan=fresh_plan,
            controller_acknowledged=False,
            error_type="InvalidMutationPolicy",
        )

    _begin_node_mutation_receipt(
        "duplicate",
        target_id=fresh_plan["source"]["node_id"],
        target_index=1,
    )
    request_error_type: str | None = None
    response_status: int | None = None
    response_node_id: str | None = None
    controller_acknowledged = False
    request_cancelled: asyncio.CancelledError | None = None
    try:
        result = await asyncio.wait_for(
            app.gns3.duplicate_node(
                fresh_plan["project"]["project_id"],
                fresh_plan["source"]["node_id"],
                x=fresh_plan["request"]["x"],
                y=fresh_plan["request"]["y"],
                z=fresh_plan["request"]["z"],
            ),
            timeout=305.0,
        )
        controller_acknowledged = True
        if isinstance(result, dict):
            try:
                raw_response_id = result.get("node_id")
                if isinstance(raw_response_id, str):
                    response_node_id = _node_duplicate_uuid(raw_response_id, "response node_id")
            except ValueError:
                request_error_type = "InvalidNodeIdentityInResponse"
        else:
            request_error_type = "InvalidDuplicateResponse"
    except MutationPolicyError:
        return _node_duplicate_result(
            status="blocked",
            message="The server mutation policy blocked node duplication before dispatch.",
            plan=fresh_plan,
            controller_acknowledged=False,
        )
    except asyncio.CancelledError as exc:
        # The POST may have reached the controller. Reconcile once before
        # propagating cancellation; never repeat the mutation.
        request_error_type = type(exc).__name__
        request_cancelled = exc
    except httpx.HTTPStatusError as exc:
        request_error_type = type(exc).__name__
        response_status = exc.response.status_code
    except Exception as exc:
        request_error_type = type(exc).__name__

    receipt = active_operation_receipt()
    if receipt is not None and receipt.scope == "node_mutation":
        receipt.set_phase("readback")
    readback_task = asyncio.create_task(
        _read_node_duplicate_candidates(app, fresh_plan, response_node_id)
    )
    try:
        exact_record, candidates = await asyncio.wait_for(
            asyncio.shield(readback_task), timeout=25.0
        )
    except asyncio.CancelledError as exc:
        # Preserve a read-back already in progress if the caller cancels while
        # reconciliation is running. A second cancellation still propagates.
        try:
            exact_record, candidates = await asyncio.wait_for(
                asyncio.shield(readback_task), timeout=25.0
            )
            if receipt is not None and receipt.scope == "node_mutation":
                receipt.mark_readback(exact_record is not None)
        except asyncio.CancelledError:
            raise
        except Exception:
            if receipt is not None and receipt.scope == "node_mutation":
                receipt.mark_readback(None)
        raise request_cancelled or exc
    except Exception as exc:
        if receipt is not None and receipt.scope == "node_mutation":
            receipt.mark_readback(None)
        if request_cancelled is not None:
            raise request_cancelled
        return _node_duplicate_result(
            status="partial_or_uncertain",
            message="The duplicate request may have created a node, but the bounded read-back failed. Inspect the project before retrying.",
            plan=fresh_plan,
            controller_acknowledged=controller_acknowledged,
            duplicated_node=(
                {"node_id": response_node_id, "verification": "unavailable"}
                if response_node_id is not None
                else None
            ),
            error_type=request_error_type,
            http_status=response_status,
            readback_error_type=type(exc).__name__,
        )

    if receipt is not None and receipt.scope == "node_mutation":
        receipt.mark_readback(exact_record is not None)
    if request_cancelled is not None:
        raise request_cancelled

    if controller_acknowledged and response_node_id is not None:
        if exact_record is None:
            return _node_duplicate_result(
                status="partial_or_uncertain",
                message="GNS3 returned a duplicate node ID, but the node was not present in the bounded read-back. Inspect the project before retrying.",
                plan=fresh_plan,
                controller_acknowledged=True,
                duplicated_node={"node_id": response_node_id, "verification": "not_found"},
                error_type=request_error_type,
            )
        summary = _node_duplicate_summary(exact_record)
        matches_request = (
            exact_record.get("node_type") == fresh_plan["source"]["node_type"]
            and exact_record.get("compute_id") == fresh_plan["source"]["compute_id"]
            and exact_record.get("status") == "stopped"
            and exact_record.get("x") == fresh_plan["request"]["x"]
            and exact_record.get("y") == fresh_plan["request"]["y"]
            and exact_record.get("z") == fresh_plan["request"]["z"]
            and exact_record.get("locked") is False
        )
        return _node_duplicate_result(
            status="completed" if matches_request else "partial_or_uncertain",
            message=(
                "GNS3 acknowledged the duplicate and the new node ID, type, compute, coordinates and unlocked state were verified. No links were copied."
                if matches_request
                else "GNS3 acknowledged a duplicate node, but its read-back differs from the requested target. Inspect it before making further changes."
            ),
            plan=fresh_plan,
            controller_acknowledged=True,
            duplicated_node=summary,
            error_type=request_error_type,
        )

    if candidates:
        return _node_duplicate_result(
            status="partial_or_uncertain",
            message="The request did not return a verifiable node ID, but new nodes matching the requested type, compute and position appeared. Their causal link to this request cannot be proven; inspect them before retrying.",
            plan=fresh_plan,
            controller_acknowledged=controller_acknowledged,
            candidate_nodes=[_node_duplicate_summary(record) for record in candidates],
            error_type=request_error_type,
            http_status=response_status,
        )
    if response_status is not None and 400 <= response_status < 500:
        return _node_duplicate_result(
            status="failed",
            message="GNS3 rejected the duplicate request and no matching new node was visible in the read-back. Inspect compute storage if the server reported an internal copy error.",
            plan=fresh_plan,
            controller_acknowledged=False,
            error_type=request_error_type,
            http_status=response_status,
        )
    return _node_duplicate_result(
        status="partial_or_uncertain",
        message="The duplicate request may have reached GNS3, but no matching new node was verified. Inspect the project before retrying.",
        plan=fresh_plan,
        controller_acknowledged=controller_acknowledged,
        error_type=request_error_type,
        http_status=response_status,
    )
