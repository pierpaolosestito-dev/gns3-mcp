"""Shared bounded projection for projects currently registered by a controller."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID


PROJECT_INVENTORY_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_CONTROLLER_PROJECTS = 512
_PROJECT_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)


class ProjectInventoryError(ValueError):
    """The loaded-project response does not meet the safe preview contract."""


class ProjectInventoryLimitError(ProjectInventoryError):
    """The controller reports more projects than the bounded plan allows."""


def normalize_loaded_project_rows(raw: Any) -> list[dict[str, Any]]:
    """Validate and redact a GNS3 project inventory to the shared safe fields."""
    if not isinstance(raw, list):
        raise ProjectInventoryError("The project inventory is not a list")
    if len(raw) > MAX_CONTROLLER_PROJECTS:
        raise ProjectInventoryLimitError("The loaded-project inventory exceeds its cap")
    rows: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for item in raw:
        if not isinstance(item, dict):
            raise ProjectInventoryError("A project inventory entry is not an object")
        project_id = item.get("project_id")
        if (
            type(project_id) is not str
            or _PROJECT_UUID_RE.fullmatch(project_id) is None
            or str(UUID(project_id)) != project_id
            or project_id in seen_ids
        ):
            raise ProjectInventoryError("A project inventory ID is missing, invalid, or duplicated")
        name = item.get("name")
        if type(name) is not str or not name or len(name) > 128:
            raise ProjectInventoryError("A project inventory name is missing or invalid")
        if any(ord(char) < 32 or ord(char) == 127 for char in name):
            raise ProjectInventoryError("A project inventory name contains a control character")
        try:
            name_bytes = name.encode("utf-8", errors="strict")
        except UnicodeError as exc:
            raise ProjectInventoryError("A project inventory name is not valid UTF-8") from exc
        if len(name_bytes) > 512:
            raise ProjectInventoryError("A project inventory name exceeds its byte cap")
        status = item.get("status")
        auto_open = item.get("auto_open")
        auto_start = item.get("auto_start")
        if type(status) is not str or status not in {"opened", "closed"}:
            raise ProjectInventoryError("A project inventory status is missing or unsupported")
        if type(auto_open) is not bool or type(auto_start) is not bool:
            raise ProjectInventoryError("Project auto_open/auto_start flags are missing or invalid")
        rows.append(
            {
                "project_id": project_id,
                "name": name,
                "status": status,
                "auto_open": auto_open,
                "auto_start": auto_start,
            }
        )
        seen_ids.add(project_id)
    rows.sort(key=lambda row: row["project_id"])
    return rows


def safe_controller_label(gns3: Any) -> str:
    """Return configured controller origin without credentials or URL path data."""
    raw_url = getattr(gns3, "base_url", None)
    if not isinstance(raw_url, str):
        return "configured_controller"
    try:
        parsed = urlsplit(raw_url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return "configured_controller"
        hostname = parsed.hostname
        if ":" in hostname and not hostname.startswith("["):
            hostname = f"[{hostname}]"
        port = f":{parsed.port}" if parsed.port is not None else ""
        return f"{parsed.scheme}://{hostname}{port}"
    except (TypeError, ValueError):
        return "configured_controller"


def canonical_plan_hash(payload: dict[str, Any]) -> str:
    """Hash a canonical JSON plan containing only safe projected values."""
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
