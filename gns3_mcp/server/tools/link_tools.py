"""Link management tools for GNS3 MCP Server

Provides tools for viewing and managing network links (connections) between nodes.
"""

import asyncio
import json
import logging
from typing import TYPE_CHECKING, Any, Dict, List
from uuid import UUID

from error_utils import create_error_response, redacted_exception_summary
from exceptions import (
    GNS3ApiVersionUnsupportedError,
    GNS3ControllerReleaseFeatureUnsupportedError,
    GNS3LinkIfaceFallbackPrivilegeError,
)
from link_validator import LinkValidator
from models import (
    CompletedOperation,
    ConnectOperation,
    ErrorCode,
    FailedOperation,
    LinkEndpoint,
    LinkAvailableFilter,
    LinkDetailSnapshot,
    LinkInfo,
    OperationResult,
    validate_connection_operations,
)
from link_iface_output_models import LinkIfaceRecovered, LinkIfaceSuccess

if TYPE_CHECKING:
    from interfaces import IGns3Client

logger = logging.getLogger(__name__)

_LINK_DETAIL_MAX_BYTES = 512 * 1024
_LINK_FILTERS_MAX_BYTES = 256 * 1024
_LINK_IFACE_MAX_BYTES = 16 * 1024
_LINK_OUTPUT_MAX_BYTES = 768 * 1024
_LINK_IFACE_OUTPUT_MAX_BYTES = 8 * 1024
_LINK_DETAIL_CONTROLLER_FIELDS = frozenset(
    {
        "link_id",
        "project_id",
        "link_type",
        "kernel_datapath",
        "capturing",
        "capture_file_name",
        "capture_file_path",
        "capture_compute_id",
        "wireshark",
        "nodes",
        "suspend",
        "link_style",
        "filters",
        "markers",
        "show_filters_icon",
    }
)
_LINK_DETAIL_OUTPUT_FIELDS = (
    "link_id",
    "project_id",
    "link_type",
    "kernel_datapath",
    "capturing",
    "capture_file_name",
    "capture_compute_id",
    "wireshark",
    "nodes",
    "suspend",
    "link_style",
    "filters",
    "show_filters_icon",
)
_LINK_FILTER_TYPES = frozenset(
    {
        "frequency_drop",
        "packet_loss",
        "delay",
        "corrupt",
        "bpf",
        "rate",
        "reorder",
        "gemodel",
        "duplicate",
        "seed",
        "limit",
        "quota",
        "window_drop",
    }
)


def _canonical_link_target(value: str, field: str) -> str:
    try:
        normalized = str(UUID(value))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError(f"{field} must be a canonical UUID") from exc
    if normalized != value:
        raise ValueError(f"{field} must be a canonical UUID")
    return normalized


def _link_read_error(status: str, category: str) -> str:
    return json.dumps(
        {"status": status, "failure_category": category},
        separators=(",", ":"),
        ensure_ascii=False,
    )


async def get_link_detail_impl(
    gns3: "IGns3Client", project_id: str, link_id: str
) -> str:
    """Read one exact link, validating a bounded safe projection and hiding capture paths."""
    project_uuid = _canonical_link_target(project_id, "project_id")
    link_uuid = _canonical_link_target(link_id, "link_id")
    try:
        raw, etag = await asyncio.wait_for(
            gns3.get_link_with_etag(
                project_uuid,
                link_uuid,
                max_response_bytes=_LINK_DETAIL_MAX_BYTES,
            ),
            timeout=20,
        )
        if not isinstance(raw, dict) or set(raw).difference(_LINK_DETAIL_CONTROLLER_FIELDS):
            return _link_read_error("invalid_response", "link_detail_schema_mismatch")
        returned_id = raw.get("link_id")
        if not isinstance(returned_id, str) or _canonical_link_target(returned_id, "link_id") != link_uuid:
            return _link_read_error("invalid_response", "link_id_mismatch")
        returned_project = raw.get("project_id")
        if returned_project is not None and (
            not isinstance(returned_project, str)
            or _canonical_link_target(returned_project, "project_id") != project_uuid
        ):
            return _link_read_error("invalid_response", "project_id_mismatch")
        markers = raw.get("markers", {})
        if markers is not None and (not isinstance(markers, dict) or len(markers) > 64):
            return _link_read_error("invalid_response", "link_markers_shape_invalid")

        safe_payload = {
            field: raw[field]
            for field in _LINK_DETAIL_OUTPUT_FIELDS
            if field in raw
        }
        detail = LinkDetailSnapshot.model_validate(safe_payload)
        if detail.project_id is not None:
            _canonical_link_target(detail.project_id, "project_id")
        if detail.nodes is not None:
            for endpoint in detail.nodes:
                _canonical_link_target(endpoint.node_id, "node_id")
        result = {
            "status": "ok",
            "target": {"project_id": project_uuid, "link_id": link_uuid},
            "detail": detail.model_dump(exclude_none=True),
            "etag_available": isinstance(etag, str) and bool(etag),
            "markers_present": bool(markers),
            "omitted_fields": [
                "capture_file_path",
                "unsafe_capture_file_name",
                "marker_details",
            ],
        }
        encoded = json.dumps(result, separators=(",", ":"), ensure_ascii=False)
        if len(encoded.encode("utf-8")) > _LINK_OUTPUT_MAX_BYTES:
            return _link_read_error("invalid_response", "link_detail_output_over_limit")
        return encoded
    except asyncio.TimeoutError:
        return _link_read_error("timed_out", "link_detail_timeout")
    except (TypeError, ValueError) as exc:
        category = (
            "link_detail_exceeded_response_limit"
            if type(exc).__name__ == "GNS3ResponseTooLargeError"
            else "link_detail_schema_mismatch"
        )
        return _link_read_error("invalid_response", category)
    except Exception as exc:
        status_code = getattr(getattr(exc, "response", None), "status_code", None)
        if status_code == 404:
            return _link_read_error("not_found", "link_not_found")
        if status_code == 403:
            return _link_read_error("forbidden", "link_audit_privilege_required")
        if type(exc).__name__ == "GNS3ResponseTooLargeError":
            return _link_read_error("invalid_response", "link_detail_exceeded_response_limit")
        return _link_read_error("read_error", type(exc).__name__)


async def get_link_available_filters_impl(
    gns3: "IGns3Client", project_id: str, link_id: str
) -> str:
    """Read and strictly validate the bounded filter capabilities for one link."""
    project_uuid = _canonical_link_target(project_id, "project_id")
    link_uuid = _canonical_link_target(link_id, "link_id")
    try:
        raw_filters = await asyncio.wait_for(
            gns3.get_link_available_filters(
                project_uuid,
                link_uuid,
                max_response_bytes=_LINK_FILTERS_MAX_BYTES,
            ),
            timeout=20,
        )
        if not isinstance(raw_filters, list) or len(raw_filters) > 64:
            return _link_read_error("invalid_response", "link_filters_schema_mismatch")
        filters = [LinkAvailableFilter.model_validate(item) for item in raw_filters]
        names = [item.type for item in filters]
        if (
            len(set(names)) != len(names)
            or any(name not in _LINK_FILTER_TYPES for name in names)
            or any(
                len({parameter.name for parameter in item.parameters})
                != len(item.parameters)
                for item in filters
            )
        ):
            return _link_read_error("invalid_response", "link_filters_schema_mismatch")
        result = {
            "status": "ok",
            "target": {"project_id": project_uuid, "link_id": link_uuid},
            "filter_count": len(filters),
            "filters": [item.model_dump() for item in filters],
        }
        encoded = json.dumps(result, separators=(",", ":"), ensure_ascii=False)
        if len(encoded.encode("utf-8")) > _LINK_OUTPUT_MAX_BYTES:
            return _link_read_error("invalid_response", "link_filters_output_over_limit")
        return encoded
    except asyncio.TimeoutError:
        return _link_read_error("timed_out", "link_filters_timeout")
    except (TypeError, ValueError) as exc:
        category = (
            "link_filters_exceeded_response_limit"
            if type(exc).__name__ == "GNS3ResponseTooLargeError"
            else "link_filters_schema_mismatch"
        )
        return _link_read_error("invalid_response", category)
    except Exception as exc:
        status_code = getattr(getattr(exc, "response", None), "status_code", None)
        if status_code == 404:
            return _link_read_error("not_found", "link_not_found")
        if status_code == 403:
            return _link_read_error("forbidden", "link_audit_privilege_required")
        if type(exc).__name__ == "GNS3ResponseTooLargeError":
            return _link_read_error("invalid_response", "link_filters_exceeded_response_limit")
        return _link_read_error("read_error", type(exc).__name__)


def _link_iface_error(status: str, category: str) -> str:
    return json.dumps(
        {"status": status, "failure_category": category},
        separators=(",", ":"),
    )


def _normalize_link_iface(
    raw: Any, project_id: str, link_id: str, source: str
) -> str:
    if not isinstance(raw, dict):
        return _link_iface_error("invalid_response", "link_iface_schema_mismatch")
    common_fields = {"node_id", "type"}
    has_kind = "kind" in raw
    kind = raw.get("kind")
    if has_kind:
        if kind == "udp":
            expected_fields = common_fields | {"kind", "lport", "rhost", "rport"}
        elif kind == "ethernet":
            expected_fields = common_fields | {"kind", "interface"}
        else:
            return _link_iface_error("invalid_response", "link_iface_schema_mismatch")
    elif set(raw) == common_fields | {"lport", "rhost", "rport"}:
        kind = "udp"
        expected_fields = common_fields | {"lport", "rhost", "rport"}
    elif set(raw) == common_fields | {"interface"}:
        kind = "ethernet"
        expected_fields = common_fields | {"interface"}
    else:
        return _link_iface_error("invalid_response", "link_iface_schema_mismatch")
    if set(raw) != expected_fields:
        return _link_iface_error("invalid_response", "link_iface_schema_mismatch")

    try:
        node_id = _canonical_link_target(raw.get("node_id"), "node_id")
    except (TypeError, ValueError):
        return _link_iface_error("invalid_response", "link_iface_schema_mismatch")
    port_type = raw.get("type")
    if not isinstance(port_type, str) or len(port_type) > 256:
        return _link_iface_error("invalid_response", "link_iface_schema_mismatch")

    iface: dict[str, Any] = {"kind": kind, "node_id": node_id, "type": port_type}
    if kind == "udp":
        local_port = raw.get("lport")
        remote_port = raw.get("rport")
        remote_host = raw.get("rhost")
        if (
            type(local_port) is not int
            or not 0 <= local_port <= 65_535
            or type(remote_port) is not int
            or not 0 <= remote_port <= 65_535
            or not isinstance(remote_host, str)
            or len(remote_host) > 256
        ):
            return _link_iface_error("invalid_response", "link_iface_schema_mismatch")
        iface.update(lport=local_port, rhost=remote_host, rport=remote_port)
    else:
        interface = raw.get("interface")
        if not isinstance(interface, str) or len(interface) > 256:
            return _link_iface_error("invalid_response", "link_iface_schema_mismatch")
        iface["interface"] = interface

    target = {"project_id": project_id, "link_id": link_id}
    if source == "controller_link_iface":
        model = LinkIfaceSuccess.model_validate(
            {
                "status": "ok",
                "source": source,
                "target": target,
                "iface": iface,
            },
            strict=True,
        )
    elif source == "node_detail_fallback":
        model = LinkIfaceRecovered.model_validate(
            {
                "status": "partial",
                "source": source,
                "freshness": "compute_refresh_or_controller_cache",
                "target": target,
                "iface": iface,
            },
            strict=True,
        )
    else:
        return _link_iface_error("invalid_response", "link_iface_schema_mismatch")
    try:
        encoded = json.dumps(
            model.model_dump(mode="json"), separators=(",", ":"), ensure_ascii=True
        )
    except (TypeError, ValueError):
        return _link_iface_error("invalid_response", "link_iface_schema_mismatch")
    if len(encoded.encode("utf-8")) > _LINK_IFACE_OUTPUT_MAX_BYTES:
        return _link_iface_error("invalid_response", "link_iface_schema_mismatch")
    return encoded


async def get_link_iface_impl(
    gns3: "IGns3Client", project_id: str, link_id: str
) -> str:
    """Read the effective Cloud/NAT interface mapping for one exact link."""
    project_uuid = _canonical_link_target(project_id, "project_id")
    link_uuid = _canonical_link_target(link_id, "link_id")
    try:
        raw, source = await asyncio.wait_for(
            gns3.get_link_iface(
                project_uuid,
                link_uuid,
                max_response_bytes=_LINK_IFACE_MAX_BYTES,
            ),
            timeout=45,
        )
        return _normalize_link_iface(raw, project_uuid, link_uuid, source)
    except asyncio.TimeoutError:
        return _link_iface_error("timed_out", "link_iface_timeout")
    except GNS3ControllerReleaseFeatureUnsupportedError:
        return _link_iface_error(
            "unsupported_controller_release", "unsupported_controller_release_feature"
        )
    except GNS3ApiVersionUnsupportedError:
        return _link_iface_error("unsupported_api_version", "unsupported_api_version")
    except GNS3LinkIfaceFallbackPrivilegeError:
        return _link_iface_error(
            "forbidden", "link_iface_fallback_requires_node_audit"
        )
    except (TypeError, ValueError) as exc:
        category = (
            "link_iface_exceeded_response_limit"
            if type(exc).__name__ == "GNS3ResponseTooLargeError"
            else "link_iface_schema_mismatch"
        )
        return _link_iface_error("invalid_response", category)
    except Exception as exc:
        status_code = getattr(getattr(exc, "response", None), "status_code", None)
        if status_code == 404:
            return _link_iface_error("not_found", "link_not_found")
        if status_code == 409:
            return _link_iface_error("unavailable", "link_iface_mapping_unavailable")
        if status_code == 403:
            return _link_iface_error("forbidden", "link_audit_privilege_required")
        if type(exc).__name__ == "GNS3ResponseTooLargeError":
            return _link_iface_error("invalid_response", "link_iface_exceeded_response_limit")
        return _link_iface_error("read_error", "link_iface_read_error")


async def get_links_impl(gns3: "IGns3Client", project_id: str) -> str:
    """List all network links in the current project

    Args:
        gns3: GNS3 API client
        project_id: Current project ID

    Returns:
        JSON array of LinkInfo objects
    """
    try:
        # Get links and nodes directly from API
        links = await gns3.get_links(project_id)
        nodes = await gns3.get_nodes(project_id)

        # Create node ID to name mapping
        node_map = {n["node_id"]: n["name"] for n in nodes}

        # Convert to LinkInfo models
        link_models = []
        warnings = []

        for link in links:
            link_id = link["link_id"]
            link_type = link.get("link_type", "ethernet")
            link_nodes = link.get("nodes", [])

            # Check for corrupted links
            if len(link_nodes) < 2:
                warnings.append(
                    f"Warning: Link {link_id} has only {len(link_nodes)} endpoint(s) - "
                    f"possibly corrupted. Consider deleting it with link(action='batch') disconnect"
                )
                continue

            if len(link_nodes) > 2:
                warnings.append(
                    f"Warning: Link {link_id} has {len(link_nodes)} endpoints - "
                    f"unexpected topology (multi-point link?)"
                )

            # Build LinkInfo
            node_a = link_nodes[0]
            node_b = link_nodes[1]

            link_info = LinkInfo(
                link_id=link_id,
                link_type=link_type,
                node_a=LinkEndpoint(
                    node_id=node_a["node_id"],
                    node_name=node_map.get(node_a["node_id"], "Unknown"),
                    adapter_number=node_a.get("adapter_number", 0),
                    port_number=node_a.get("port_number", 0),
                    adapter_type=node_a.get("adapter_type"),
                    port_name=node_a.get("name"),
                ),
                node_b=LinkEndpoint(
                    node_id=node_b["node_id"],
                    node_name=node_map.get(node_b["node_id"], "Unknown"),
                    adapter_number=node_b.get("adapter_number", 0),
                    port_number=node_b.get("port_number", 0),
                    adapter_type=node_b.get("adapter_type"),
                    port_name=node_b.get("name"),
                ),
                capturing=link.get("capturing", False),
                capture_file_name=link.get("capture_file_name"),
                capture_compute_id=link.get("capture_compute_id"),
                suspend=link.get("suspend", False),
            )

            link_models.append(link_info)

        # Build response
        response = {
            "links": [link.model_dump() for link in link_models],
            "warnings": warnings if warnings else None,
        }

        return json.dumps(response, indent=2)

    except Exception as e:
        return create_error_response(
            error="Failed to get links",
            error_code=ErrorCode.GNS3_API_ERROR.value,
            details=redacted_exception_summary(e, label="GNS3 link inventory"),
            suggested_action="Check that GNS3 server is running and a project is currently open",
            context={
                "project_id": project_id,
                "exception": redacted_exception_summary(e, label="GNS3 link inventory"),
            },
        )


async def set_connection_impl(
    gns3: "IGns3Client", current_project_id: str, connections: List[Dict[str, Any]]
) -> str:
    """Manage network connections (links) in batch with prevalidation.

    The batch validates every operation against one initial topology snapshot, then
    applies operations sequentially. GNS3 does not provide a transaction or rollback;
    failure after one or more successful calls leaves those changes in place, and
    operations after the first execution failure are not attempted.

    Workflow:
        1. Call link(action="list") to see current topology
        2. Identify link IDs to disconnect (if needed)
        3. Call link(action="batch") with disconnect + connect operations

    Args:
        connections: List of connection operations:
            Connect: {
                "action": "connect",
                "node_a": "Router1",
                "node_b": "Router2",
                "port_a": 0,
                "port_b": 1,
                "adapter_a": "eth0",  # Port name OR adapter number (int)
                "adapter_b": "GigabitEthernet0/0"  # Port name OR adapter number
            }
            Disconnect: {
                "action": "disconnect",
                "link_id": "abc123"
            }

    Returns:
        JSON with OperationResult (completed and failed operations)
        Includes both port names and adapter/port numbers in confirmation
    """
    try:
        # Validate operation structure with Pydantic
        parsed_ops, validation_error = validate_connection_operations(connections)
        if validation_error:
            return create_error_response(
                error="Invalid operation structure",
                error_code=ErrorCode.INVALID_PARAMETER.value,
                details=validation_error,
                suggested_action="Check operation format: connect operations need node_a, node_b, port_a, port_b, adapter_a, adapter_b; disconnect operations need link_id",
                context={"validation_error": validation_error, "operations": connections},
            )

        # Fetch topology data ONCE (not in loop - fixes N+1 issue)
        nodes = await gns3.get_nodes(current_project_id)
        links = await gns3.get_links(current_project_id)

        # PHASE 1: VALIDATE ALL operations (no state changes)
        validator = LinkValidator(nodes, links)

        # Resolve adapter names to numbers and validate
        resolved_ops = []
        for idx, op in enumerate(parsed_ops):
            if isinstance(op, ConnectOperation):
                # Resolve adapter_a (a port name like "Ethernet2" overrides port_a)
                adapter_a_num, port_a_num, port_a_name, error = (
                    validator.resolve_adapter_identifier(op.node_a, op.adapter_a, op.port_a)
                )
                if error:
                    return create_error_response(
                        error=f"Failed to resolve adapter for {op.node_a}",
                        error_code=ErrorCode.INVALID_ADAPTER.value,
                        details=error,
                        suggested_action="Use valid adapter name (e.g., 'eth0', 'GigabitEthernet0/0') or adapter number (0, 1, 2, ...)",
                        context={
                            "node_name": op.node_a,
                            "adapter": op.adapter_a,
                            "operation_index": idx,
                        },
                    )

                # Resolve adapter_b
                adapter_b_num, port_b_num, port_b_name, error = (
                    validator.resolve_adapter_identifier(op.node_b, op.adapter_b, op.port_b)
                )
                if error:
                    return create_error_response(
                        error=f"Failed to resolve adapter for {op.node_b}",
                        error_code=ErrorCode.INVALID_ADAPTER.value,
                        details=error,
                        suggested_action="Use valid adapter name (e.g., 'eth0', 'GigabitEthernet0/0') or adapter number (0, 1, 2, ...)",
                        context={
                            "node_name": op.node_b,
                            "adapter": op.adapter_b,
                            "operation_index": idx,
                        },
                    )

                # Store resolved values
                resolved_ops.append(
                    {
                        "op": op,
                        "adapter_a_num": adapter_a_num,
                        "port_a_num": port_a_num,
                        "port_a_name": port_a_name,
                        "adapter_b_num": adapter_b_num,
                        "port_b_num": port_b_num,
                        "port_b_name": port_b_name,
                    }
                )

                # Validate with resolved numbers
                validation_error = validator.validate_connect(
                    op.node_a, op.node_b, port_a_num, port_b_num, adapter_a_num, adapter_b_num
                )
            else:  # DisconnectOperation
                resolved_ops.append({"op": op})
                validation_error = validator.validate_disconnect(op.link_id)

            if validation_error:
                # Determine error code based on validation message
                if "already connected" in validation_error or "in use" in validation_error:
                    error_code = ErrorCode.PORT_IN_USE.value
                elif "not found" in validation_error:
                    if "Node" in validation_error:
                        error_code = ErrorCode.NODE_NOT_FOUND.value
                    elif "Link" in validation_error:
                        error_code = ErrorCode.LINK_NOT_FOUND.value
                    else:
                        error_code = ErrorCode.INVALID_PARAMETER.value
                else:
                    error_code = ErrorCode.INVALID_PARAMETER.value

                return create_error_response(
                    error=f"Validation failed at operation {idx}",
                    error_code=error_code,
                    details=validation_error,
                    suggested_action='Check link(action="list") for the current topology and verify node names, ports, and adapters',
                    context={"operation_index": idx, "operation": op.model_dump()},
                )

        logger.info(f"All {len(parsed_ops)} operations validated successfully")

        # PHASE 2: EXECUTE ALL operations (all validated - safe to proceed)
        completed = []
        failed = None
        node_map = {n["name"]: n for n in nodes}

        for idx, resolved in enumerate(resolved_ops):
            op = resolved["op"]
            try:
                if isinstance(op, ConnectOperation):
                    # Build link spec with resolved adapter numbers
                    node_a = node_map[op.node_a]
                    node_b = node_map[op.node_b]

                    link_spec = {
                        "nodes": [
                            {
                                "node_id": node_a["node_id"],
                                "adapter_number": resolved["adapter_a_num"],
                                "port_number": resolved["port_a_num"],
                            },
                            {
                                "node_id": node_b["node_id"],
                                "adapter_number": resolved["adapter_b_num"],
                                "port_number": resolved["port_b_num"],
                            },
                        ]
                    }

                    result = await gns3.create_link(current_project_id, link_spec)

                    completed.append(
                        CompletedOperation(
                            index=idx,
                            action="connect",
                            link_id=result.get("link_id"),
                            node_a=op.node_a,
                            node_b=op.node_b,
                            port_a=resolved["port_a_num"],
                            port_b=resolved["port_b_num"],
                            adapter_a=resolved["adapter_a_num"],
                            adapter_b=resolved["adapter_b_num"],
                            port_a_name=resolved["port_a_name"],
                            port_b_name=resolved["port_b_name"],
                        )
                    )

                    logger.info(
                        f"Connected {op.node_a} {resolved['port_a_name']} (adapter {resolved['adapter_a_num']}) <-> "
                        f"{op.node_b} {resolved['port_b_name']} (adapter {resolved['adapter_b_num']})"
                    )

                else:  # Disconnect
                    await gns3.delete_link(current_project_id, op.link_id)

                    completed.append(
                        CompletedOperation(index=idx, action="disconnect", link_id=op.link_id)
                    )

                    logger.info(f"Disconnected link {op.link_id}")

            except Exception as e:
                # Execution failed (should be rare after validation)
                failed = FailedOperation(
                    index=idx,
                    action=op.action,
                    operation=op.model_dump(),
                    reason=redacted_exception_summary(e, label="GNS3 link operation"),
                )
                logger.error("Link operation %s failed (%s)", idx, type(e).__name__)
                break

        # Build result
        result = OperationResult(completed=completed, failed=failed)
        return json.dumps(result.model_dump(), indent=2)

    except Exception as e:
        return create_error_response(
            error="Failed to manage connections",
            error_code=ErrorCode.OPERATION_FAILED.value,
            details=redacted_exception_summary(e, label="GNS3 link operation"),
            suggested_action="Check GNS3 server is accessible, verify operation format, and review GNS3 server logs",
            context={
                "operation_count": len(connections),
                "exception": redacted_exception_summary(e, label="GNS3 link operation"),
            },
        )
