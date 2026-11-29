"""Build a bounded, redacted operational report from the project manifest."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any
from unicodedata import category
from uuid import UUID

from tools.project_manifest_tools import project_manifest_impl

if TYPE_CHECKING:
    from interfaces import IAppContext


_MAX_REPORT_OUTPUT_BYTES = 1024 * 1024
_MAX_REPORT_NODES = 500
_MAX_REPORT_LINKS = 2000
_MAX_REPORT_SNAPSHOTS = 100
_MAX_SOURCE_SUMMARIES = 64
_SAFE_NODE_STATUSES = {
    "started",
    "stopped",
    "suspended",
    "started on compute",
    "stopped on compute",
}


def _safe_text(value: Any, maximum: int = 255) -> str | None:
    if not isinstance(value, str) or not value or len(value) > maximum:
        return None
    if any(category(char) in {"Cc", "Cf", "Cs"} for char in value):
        return None
    return value


def _source_summary(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        return {"status": "unknown", "evidence": "unknown"}
    result: dict[str, Any] = {}
    status = raw.get("status")
    result["status"] = status if status in {
        "observed", "partial", "error", "not_checked", "not_requested",
        "not_found", "ambiguous", "unsupported", "not_read", "delegated_to_C3",
    } else "unknown"
    evidence = raw.get("evidence")
    result["evidence"] = evidence if evidence in {"observed", "unknown"} else "unknown"
    observed_at = _safe_text(raw.get("observed_at"), 64)
    if observed_at is not None:
        result["observed_at"] = observed_at
    for key in ("count", "returned_count"):
        value = raw.get(key)
        if type(value) is int and 0 <= value <= 10_000_000:
            result[key] = value
    if type(raw.get("truncated")) is bool:
        result["truncated"] = raw["truncated"]
    error_type = _safe_text(raw.get("error_type"), 80)
    if error_type is not None:
        result["failure_category"] = error_type
    return result


def _node_record(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    node_id = _safe_text(raw.get("node_id"))
    if node_id is None:
        return None
    node: dict[str, Any] = {"node_id": node_id}
    for key, limit in (("name", 128), ("node_type", 64), ("template_id", 255), ("compute_id", 255)):
        value = _safe_text(raw.get(key), limit)
        if value is not None:
            node[key] = value
    status = raw.get("status")
    node["status"] = status if status in _SAFE_NODE_STATUSES else "unknown"
    template_resolution = raw.get("template_resolution")
    node["template_resolution"] = (
        template_resolution
        if template_resolution in {
            "observed_unique", "observed_match_inventory_partial", "template_id_not_observed",
            "unknown_inventory_unavailable", "unknown_inventory_partial", "missing", "ambiguous",
        }
        else "unknown"
    )
    checks: list[dict[str, Any]] = []
    assets = raw.get("asset_references")
    if isinstance(assets, list):
        for asset in assets[:16]:
            if not isinstance(asset, dict):
                continue
            check: dict[str, Any] = {}
            for key in ("kind", "slot", "image_type", "configuration_source"):
                value = _safe_text(asset.get(key), 64)
                if value is not None:
                    check[key] = value
            for source_key, target_key in (
                ("catalog_status", "catalog_status"),
                ("catalog_evidence", "evidence"),
                ("compute_file_presence", "compute_file_presence"),
            ):
                value = _safe_text(asset.get(source_key), 80)
                if value is not None:
                    check[target_key] = value
            if check:
                checks.append(check)
    compute_assets = raw.get("compute_asset_references")
    if isinstance(compute_assets, list):
        for asset in compute_assets[:16]:
            if not isinstance(asset, dict):
                continue
            check = {}
            for key in ("kind", "configuration_source", "presence_status", "inventory_status"):
                value = _safe_text(asset.get(key), 80)
                if value is not None:
                    check[key] = value
            if check:
                checks.append(check)
    if checks:
        node["dependency_checks"] = checks
    assets_truncated = isinstance(assets, list) and len(assets) > 16
    compute_assets_truncated = isinstance(compute_assets, list) and len(compute_assets) > 16
    if assets_truncated or compute_assets_truncated:
        node["dependency_checks_truncated"] = True
    requirement = _safe_text(raw.get("asset_requirement"), 96)
    if requirement is not None:
        node["asset_requirement"] = requirement
    license_status = _safe_text(raw.get("iou_license_status"), 96)
    if license_status is not None:
        node["license_status"] = license_status
    cloud = raw.get("cloud_mapping")
    if isinstance(cloud, dict):
        cloud_summary: dict[str, Any] = {}
        for key in ("status", "evidence", "udp_peer_reachability"):
            value = _safe_text(cloud.get(key), 80)
            if value is not None:
                cloud_summary[key] = value
        for key in ("ports_mapping_count", "verified_interface_count", "udp_port_count", "warning_count"):
            value = cloud.get(key)
            if type(value) is int and 0 <= value <= 1_000_000:
                cloud_summary[key] = value
        if type(cloud.get("ports_mapping_truncated")) is bool:
            cloud_summary["ports_mapping_truncated"] = cloud["ports_mapping_truncated"]
        if cloud_summary:
            node["cloud_prerequisite"] = cloud_summary
    return node


def _link_record(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    link_id = _safe_text(raw.get("link_id"))
    if link_id is None:
        return None
    result: dict[str, Any] = {"link_id": link_id}
    link_type = _safe_text(raw.get("link_type"), 64)
    if link_type is not None:
        result["link_type"] = link_type
    endpoints = raw.get("nodes")
    safe_endpoints: list[dict[str, Any]] = []
    if isinstance(endpoints, list):
        for endpoint in endpoints[:2]:
            if not isinstance(endpoint, dict):
                continue
            safe: dict[str, Any] = {}
            node_id = _safe_text(endpoint.get("node_id"))
            if node_id is not None:
                safe["node_id"] = node_id
            for key in ("adapter_number", "port_number"):
                value = endpoint.get(key)
                if type(value) is int and 0 <= value <= 1_000_000:
                    safe[key] = value
            if safe:
                safe_endpoints.append(safe)
    result["endpoints"] = safe_endpoints
    return result


def _snapshot_record(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    snapshot_id = _safe_text(raw.get("snapshot_id"))
    timestamp = raw.get("created_at")
    if snapshot_id is None or type(timestamp) is not int or not 0 <= timestamp <= 32_503_680_000:
        return None
    return {"snapshot_id": snapshot_id, "created_at_unix": timestamp}


def _source_summaries(manifest: dict[str, Any]) -> dict[str, Any]:
    raw_sources = manifest.get("sources")
    if not isinstance(raw_sources, dict):
        return {}
    output: dict[str, Any] = {}
    for key in sorted(raw_sources)[:_MAX_SOURCE_SUMMARIES]:
        value = raw_sources[key]
        if key == "images" and isinstance(value, dict):
            output[key] = {
                _safe_text(image_type, 64) or "unknown": _source_summary(source)
                for image_type, source in sorted(value.items())[:16]
            }
        elif key == "compute_inventories" and isinstance(value, dict):
            computes: dict[str, Any] = {}
            for compute_id, data in sorted(value.items())[:32]:
                safe_id = _safe_text(compute_id)
                if safe_id is None or not isinstance(data, dict):
                    continue
                assets = data.get("assets")
                computes[safe_id] = {
                    "compute": _source_summary(data.get("compute")),
                    "assets": {
                        _safe_text(kind, 64) or "unknown": _source_summary(source)
                        for kind, source in sorted(assets.items())[:8]
                    }
                    if isinstance(assets, dict)
                    else {},
                }
            output[key] = computes
        else:
            output[key] = _source_summary(value)
    return output


def _serialize_report(report: dict[str, Any]) -> str:
    encoded = json.dumps(report, indent=2, ensure_ascii=True, allow_nan=False)
    if len(encoded.encode("utf-8")) <= _MAX_REPORT_OUTPUT_BYTES:
        return encoded
    topology = report.get("topology")
    topology = topology if isinstance(topology, dict) else {}
    omitted = {
        key: len(value)
        for key, value in topology.items()
        if key in {"nodes", "links", "snapshots"} and isinstance(value, list)
    }
    summary = {
        "status": "partial",
        "read_only": True,
        "report_type": "gns3_lab_operational_report",
        "generated_at": report.get("generated_at"),
        "project": report.get("project"),
        "summary": report.get("summary"),
        "sources": report.get("sources"),
        "coverage": report.get("coverage"),
        "detail_output_omitted": omitted,
        "interpretation_limits": report.get("interpretation_limits"),
    }
    compact = json.dumps(summary, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    if len(compact.encode("utf-8")) <= _MAX_REPORT_OUTPUT_BYTES:
        return compact
    return json.dumps(
        {
            "status": "partial",
            "read_only": True,
            "report_type": "gns3_lab_operational_report",
            "project_id": report.get("project", {}).get("project_id"),
            "detail_output_omitted": omitted,
            "reason": "report_output_limit",
        },
        separators=(",", ":"),
    )


async def _build_lab_report(app: "IAppContext", project_id: str) -> dict[str, Any]:
    try:
        manifest_text = await project_manifest_impl(app, project_id=project_id)
        if not isinstance(manifest_text, str) or len(manifest_text.encode("utf-8")) > 4 * 1024 * 1024:
            return {
                "status": "unavailable",
                "read_only": True,
                "report_type": "gns3_lab_operational_report",
                "project": {"project_id": project_id},
                "failure_category": "manifest_output_invalid_or_oversized",
            }
        manifest = json.loads(manifest_text)
        if not isinstance(manifest, dict) or manifest.get("status") != "partial":
            return {
                "status": "unavailable",
                "read_only": True,
                "report_type": "gns3_lab_operational_report",
                "project": {"project_id": project_id},
                "failure_category": "manifest_unavailable",
            }
    except Exception as exc:
        return {
            "status": "unavailable",
            "read_only": True,
            "report_type": "gns3_lab_operational_report",
            "project": {"project_id": project_id},
            "failure_category": type(exc).__name__[:80],
        }

    project = manifest.get("project")
    project = project if isinstance(project, dict) else {}
    safe_project: dict[str, Any] = {"project_id": project_id}
    for key, limit in (("name", 128), ("status", 32)):
        value = _safe_text(project.get(key), limit)
        if value is not None:
            safe_project[key] = value
    if type(project.get("locked")) is bool:
        safe_project["locked"] = project["locked"]

    topology = manifest.get("topology")
    topology = topology if isinstance(topology, dict) else {}
    raw_nodes = topology.get("nodes") if isinstance(topology.get("nodes"), list) else []
    raw_links = topology.get("links") if isinstance(topology.get("links"), list) else []
    raw_snapshots = topology.get("snapshots") if isinstance(topology.get("snapshots"), list) else []
    nodes = [record for raw in raw_nodes[:_MAX_REPORT_NODES] if (record := _node_record(raw)) is not None]
    links = [record for raw in raw_links[:_MAX_REPORT_LINKS] if (record := _link_record(raw)) is not None]
    snapshots = [
        record
        for raw in raw_snapshots[:_MAX_REPORT_SNAPSHOTS]
        if (record := _snapshot_record(raw)) is not None
    ]

    status_counts: dict[str, int] = {}
    type_counts: dict[str, int] = {}
    for node in nodes:
        status_counts[node["status"]] = status_counts.get(node["status"], 0) + 1
        node_type = node.get("node_type", "unknown")
        type_counts[node_type] = type_counts.get(node_type, 0) + 1

    coverage_raw = manifest.get("coverage")
    coverage_raw = coverage_raw if isinstance(coverage_raw, dict) else {}
    partial_sources = coverage_raw.get("partial_sources")
    if isinstance(partial_sources, list):
        partial_sources = [
            safe for item in partial_sources[:64] if (safe := _safe_text(item, 128)) is not None
        ]
    else:
        partial_sources = []
    coverage = {
        "status": "partial",
        "partial_sources": partial_sources,
        "project_topology_truncated": coverage_raw.get("project_topology_truncated") is True,
        "project_files": "not_enumerable",
        "project_readme": "not_read",
        "archive_members": "delegated_to_project_archive",
    }
    for key in ("compute_count", "compute_query_limit", "compute_asset_inventory_requests_planned", "compute_asset_inventory_query_limit", "max_collection_seconds", "unresolved_dependency_checks"):
        value = coverage_raw.get(key)
        if type(value) in {int, float} and 0 <= value <= 1_000_000:
            coverage[key] = value

    version = manifest.get("controller_version")
    safe_version = {
        key: value
        for key, value in version.items()
        if key in {"version", "local", "revision", "build", "code", "major", "minor", "patch"}
        and (isinstance(value, str) and _safe_text(value, 128) is not None or type(value) is int and 0 <= value <= 1_000_000)
    } if isinstance(version, dict) else None

    summary = {
        "nodes_reported": len(nodes),
        "nodes_in_manifest": len(raw_nodes),
        "nodes_truncated": len(raw_nodes) > len(nodes) or len(raw_nodes) > _MAX_REPORT_NODES,
        "links_reported": len(links),
        "links_in_manifest": len(raw_links),
        "links_truncated": len(raw_links) > len(links) or len(raw_links) > _MAX_REPORT_LINKS,
        "snapshots_reported": len(snapshots),
        "snapshots_in_manifest": len(raw_snapshots),
        "snapshots_truncated": len(raw_snapshots) > len(snapshots) or len(raw_snapshots) > _MAX_REPORT_SNAPSHOTS,
        "node_status_counts_reported": status_counts,
        "node_type_counts_reported": type_counts,
        "unresolved_dependency_checks_reported_by_manifest": coverage.get("unresolved_dependency_checks"),
    }
    return {
        "status": "partial",
        "read_only": True,
        "report_type": "gns3_lab_operational_report",
        "report_version": 1,
        "generated_at": _safe_text(manifest.get("collected_at"), 64),
        "project": safe_project,
        "controller_version": safe_version,
        "summary": summary,
        "topology": {"nodes": nodes, "links": links, "snapshots": snapshots},
        "sources": _source_summaries(manifest),
        "coverage": coverage,
        "interpretation_limits": [
            "The report derives from separately collected controller and compute API reads; it is not an atomic snapshot or reservation.",
            "GNS3 does not expose a complete live project-file inventory through this collection; README and arbitrary project files are omitted.",
            "Template and asset checks are observations at collection time; they do not prove guest boot, service readiness, license validity, or resource reservation.",
            "Asset names and paths, host interfaces, drawing content, guest configuration, credentials, README text, and raw API errors are excluded.",
            "Node/link/snapshot detail is capped; use the source manifest coverage and reported counts to identify omissions.",
        ],
    }


async def lab_report_impl(app: "IAppContext", *, project_id: str) -> str:
    """Create a redacted, bounded operational report for an exact project UUID."""
    if not isinstance(project_id, str):
        return json.dumps({"status": "invalid_target", "failure_category": "project_id_must_be_canonical_uuid"})
    try:
        normalized = str(UUID(project_id))
    except (ValueError, TypeError, AttributeError):
        return json.dumps({"status": "invalid_target", "failure_category": "project_id_must_be_canonical_uuid"})
    if normalized != project_id:
        return json.dumps({"status": "invalid_target", "failure_category": "project_id_must_be_canonical_uuid"})
    report = await _build_lab_report(app, normalized)
    return _serialize_report(report)
