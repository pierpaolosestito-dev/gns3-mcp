"""Bounded read-only inventory of node working-directory files."""

from __future__ import annotations

import asyncio
import json
from typing import TYPE_CHECKING, Any
from uuid import UUID

from error_utils import redacted_exception_summary
from exceptions import GNS3ControllerReleaseFeatureUnsupportedError
from models import NodeFileInfo

if TYPE_CHECKING:
    from interfaces import IGns3Client

_NODE_FILE_SUPPORTED_TYPES = frozenset(
    {"docker", "vpcs", "qemu", "dynamips", "iou", "virtualbox", "vmware"}
)
_NODE_LIST_RESPONSE_MAX_BYTES = 2 * 1024 * 1024
_NODE_FILE_RESPONSE_MAX_BYTES = 512 * 1024
_NODE_FILE_MAX_RECORDS = 1_000
_NODE_FILE_OUTPUT_MAX_BYTES = 256 * 1024
_NODE_FILE_DEADLINE_SECONDS = 30.0


def _canonical_uuid(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or len(value) != 36:
        raise ValueError(f"{field_name} must be a UUID")
    try:
        parsed = UUID(value)
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError(f"{field_name} must be a UUID") from exc
    return str(parsed)


def _error(status: str, message: str, *, project_id: str, node_id: str) -> str:
    return json.dumps(
        {
            "status": status,
            "error": message,
            "project_id": project_id,
            "node_id": node_id,
        },
        indent=2,
        ensure_ascii=False,
    )


def _node_file_output(file_info: NodeFileInfo) -> dict[str, Any]:
    """Keep the source controller's `extension` or `file_type` field unchanged."""
    payload = file_info.model_dump(mode="json", exclude_none=False)
    if file_info.extension is None:
        payload.pop("extension", None)
    if file_info.file_type is None:
        payload.pop("file_type", None)
    return payload


async def node_file_inventory_impl(
    gns3: "IGns3Client", project_id: Any, node_id: Any
) -> str:
    """List one node's top-level working-directory entries without reading file contents."""
    try:
        exact_project_id = _canonical_uuid(project_id, "project_id")
        exact_node_id = _canonical_uuid(node_id, "node_id")

        async def fetch() -> tuple[dict[str, Any], list[dict[str, Any]]]:
            nodes = await gns3.get_nodes(
                exact_project_id, max_response_bytes=_NODE_LIST_RESPONSE_MAX_BYTES
            )
            if not isinstance(nodes, list) or any(not isinstance(item, dict) for item in nodes):
                raise ValueError("GNS3 node inventory must be a JSON array of objects")
            matches = [item for item in nodes if item.get("node_id") == exact_node_id]
            if len(matches) != 1:
                raise ValueError("node_id must identify exactly one node in the selected project")
            node = matches[0]
            node_type = node.get("node_type")
            if node_type not in _NODE_FILE_SUPPORTED_TYPES:
                raise ValueError(
                    "node type is not supported by the node-file route path mapping; "
                    "supported types: docker, vpcs, qemu, dynamips, iou, virtualbox, vmware"
                )

            raw_files = await gns3.get_node_files(
                exact_project_id,
                exact_node_id,
                recursive=False,
                max_response_bytes=_NODE_FILE_RESPONSE_MAX_BYTES,
                max_entries=_NODE_FILE_MAX_RECORDS,
            )
            return node, raw_files

        node, raw_files = await asyncio.wait_for(fetch(), timeout=_NODE_FILE_DEADLINE_SECONDS)
        files = [NodeFileInfo.model_validate(item) for item in raw_files]
        paths = [item.path for item in files]
        if len(paths) != len(set(paths)):
            raise ValueError("GNS3 returned duplicate paths in the node file inventory")

        payload = {
            "status": "complete",
            "project_id": exact_project_id,
            "node_id": exact_node_id,
            "node_type": node_type,
            "scope": "GNS3 node working directory; top-level entries only",
            "recursive": False,
            "snapshot_atomic": False,
            "files": [_node_file_output(item) for item in files],
            "limits": {
                "node_list_response_bytes": _NODE_LIST_RESPONSE_MAX_BYTES,
                "file_inventory_response_bytes": _NODE_FILE_RESPONSE_MAX_BYTES,
                "file_records": _NODE_FILE_MAX_RECORDS,
                "output_bytes": _NODE_FILE_OUTPUT_MAX_BYTES,
                "deadline_seconds": _NODE_FILE_DEADLINE_SECONDS,
            },
            "limitations": [
                "GNS3 builds the file list before returning it; local byte and record caps do not bound controller-side scanning.",
                "The controller has no pagination or snapshot ETag for this inventory.",
                "This is not a guest filesystem mount and does not inspect or modify virtual disks.",
            ],
        }
        output = json.dumps(payload, indent=2, ensure_ascii=False)
        if len(output.encode("utf-8")) > _NODE_FILE_OUTPUT_MAX_BYTES:
            return _error(
                "limit_exceeded",
                "Complete node file inventory exceeds the MCP output limit; no partial list was returned",
                project_id=exact_project_id,
                node_id=exact_node_id,
            )
        return output
    except TimeoutError:
        project_text = str(project_id)[:64]
        node_text = str(node_id)[:64]
        return _error(
            "timeout",
            "Node file inventory exceeded its 30 second deadline",
            project_id=project_text,
            node_id=node_text,
        )
    except GNS3ControllerReleaseFeatureUnsupportedError:
        project_text = str(project_id)[:64]
        node_text = str(node_id)[:64]
        return _error(
            "blocked",
            "Node file inventory requires a verified GNS3 v3.1.0a2 or later "
            "controller release; the route was not sent.",
            project_id=project_text,
            node_id=node_text,
        )
    except Exception as exc:
        project_text = str(project_id)[:64]
        node_text = str(node_id)[:64]
        return _error(
            "error",
            redacted_exception_summary(exc, label="Node file inventory"),
            project_id=project_text,
            node_id=node_text,
        )
