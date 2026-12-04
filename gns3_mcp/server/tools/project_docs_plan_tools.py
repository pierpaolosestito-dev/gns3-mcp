"""Confirmed project README updates with secret-safe previews and reconciliation."""

import asyncio
import hashlib
import hmac
import json
import re
import secrets
from typing import Any
from uuid import UUID

from operation_receipts import mark_controller_resource_mutation_readback

_README_PLAN_KEY = secrets.token_bytes(32)
_MAX_README_BYTES = 1024 * 1024
_PROJECTS_RESPONSE_BYTES = 8 * 1024 * 1024
_PROJECTS_MAX_RECORDS = 20_000
_SNAPSHOT_READ_DEADLINE_SECONDS = 30.0
_PROJECT_DOCS_READ_DEADLINE_SECONDS = 20.0


def _canonical_json(value: Any) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def _fingerprint(value: Any) -> str:
    return hmac.new(
        _README_PLAN_KEY,
        _canonical_json(value).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _content_info(content: str) -> dict[str, Any]:
    encoded = content.encode("utf-8")
    return {
        "hmac_sha256": hmac.new(_README_PLAN_KEY, encoded, hashlib.sha256).hexdigest(),
        "bytes": len(encoded),
        "characters": len(content),
    }


def _normalize_newlines(value: str) -> str:
    return value.replace("\r\n", "\n").replace("\r", "\n")


def _contains_markdown_block(existing_content: str, fragment: str) -> bool:
    existing = _normalize_newlines(existing_content)
    block = _normalize_newlines(fragment).strip("\n")
    if not block:
        return False

    offset = 0
    while True:
        index = existing.find(block, offset)
        if index < 0:
            return False
        before = existing[:index]
        after = existing[index + len(block) :]
        left_boundary = not before.strip() or re.search(r"\n[ \t]*\n[ \t]*$", before) is not None
        right_boundary = not after.strip() or re.match(r"^\n[ \t]*\n", after) is not None
        if left_boundary and right_boundary:
            return True
        offset = index + 1


def _append_markdown_block(existing_content: str, fragment: str) -> str | None:
    normalized_fragment = _normalize_newlines(fragment).strip("\n")
    if not normalized_fragment.strip():
        raise ValueError("Append content must contain a non-empty Markdown block")
    if _contains_markdown_block(existing_content, normalized_fragment):
        return None

    newline = (
        "\r\n"
        if "\r\n" in existing_content
        and existing_content.count("\r\n") * 2 >= existing_content.count("\n")
        else "\n"
    )
    normalized_existing = _normalize_newlines(existing_content)
    trailing_newlines = len(normalized_existing) - len(normalized_existing.rstrip("\n"))
    if not existing_content:
        separator = ""
    elif trailing_newlines >= 2:
        separator = ""
    elif trailing_newlines == 1:
        separator = newline
    else:
        separator = newline * 2
    return existing_content + separator + normalized_fragment.replace("\n", newline)


async def _read_snapshot(gns3: Any, project_id: str) -> dict[str, Any]:
    deadline = asyncio.get_running_loop().time() + _SNAPSHOT_READ_DEADLINE_SECONDS
    remaining = deadline - asyncio.get_running_loop().time()
    if remaining <= 0:
        raise asyncio.TimeoutError
    projects = await asyncio.wait_for(
        gns3.get_projects(max_response_bytes=_PROJECTS_RESPONSE_BYTES),
        timeout=remaining,
    )
    if (
        not isinstance(projects, list)
        or len(projects) > _PROJECTS_MAX_RECORDS
        or any(not isinstance(item, dict) for item in projects)
    ):
        raise ValueError("Project inventory is incomplete")

    normalized_id = str(UUID(project_id))
    matches: list[dict[str, Any]] = []
    for project in projects:
        if not isinstance(project, dict) or not isinstance(project.get("project_id"), str):
            raise ValueError("Project inventory contains an invalid record")
        try:
            candidate_id = str(UUID(project["project_id"]))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("Project inventory contains an invalid project ID") from exc
        if candidate_id == normalized_id:
            matches.append(project)
    if len(matches) != 1:
        raise ValueError("Target project is missing or ambiguous in GNS3 inventory")

    project = matches[0]
    if not isinstance(project.get("name"), str) or not isinstance(project.get("status"), str):
        raise ValueError("Target project state is incomplete")
    path = project.get("path")
    if path is not None and not isinstance(path, str):
        raise ValueError("Target project path is invalid")

    remaining = deadline - asyncio.get_running_loop().time()
    if remaining <= 0:
        raise asyncio.TimeoutError
    exists, content = await asyncio.wait_for(
        gns3.get_project_readme_state(normalized_id, max_bytes=_MAX_README_BYTES),
        timeout=remaining,
    )
    if not isinstance(exists, bool) or not isinstance(content, str):
        raise ValueError("README state is incomplete")
    info = _content_info(content)
    if info["bytes"] > _MAX_README_BYTES:
        raise ValueError(f"Current README exceeds the {_MAX_README_BYTES}-byte planning limit")
    if not exists and content:
        raise ValueError("Missing README state cannot contain content")

    return {
        "server": getattr(gns3, "base_url", None),
        "project": {
            "project_id": normalized_id,
            "name": project["name"],
            "path": path,
            "status": project["status"],
        },
        "readme": {"exists": exists, "content": content},
    }


def _build_plan(
    snapshot: dict[str, Any], proposed_content: str, action: str = "update"
) -> dict[str, Any]:
    proposed_info = _content_info(proposed_content)
    if proposed_info["bytes"] > _MAX_README_BYTES:
        raise ValueError(f"New README exceeds the {_MAX_README_BYTES}-byte limit")
    previous_content = snapshot["readme"]["content"]
    return {
        "operation": f"project_docs.{action}",
        "server": snapshot["server"],
        "project": snapshot["project"],
        "previous": {
            "exists": snapshot["readme"]["exists"],
            "content": previous_content,
            **_content_info(previous_content),
        },
        "proposed": {"exists": True, "content": proposed_content, **proposed_info},
    }


def _build_action_plan(
    snapshot: dict[str, Any], content: str, action: str
) -> dict[str, Any] | None:
    if action == "append":
        proposed_content = _append_markdown_block(snapshot["readme"]["content"], content)
        if proposed_content is None:
            return None
    else:
        proposed_content = content
    return _build_plan(snapshot, proposed_content, action)


def _public_project_target(project: dict[str, Any]) -> dict[str, Any]:
    """Return project identity and state without exposing controller filesystem paths."""
    return {
        "project_id": project["project_id"],
        "name": project["name"],
        "status": project["status"],
    }

def _already_satisfied(snapshot: dict[str, Any], fragment: str) -> str:
    return json.dumps(
        {
            "status": "already_satisfied",
            "dry_run": True,
            "operation": "project_docs.append",
            "message": "The exact Markdown block is already present; no README write was sent.",
            "target": _public_project_target(snapshot["project"]),
            "readme": {
                "exists": snapshot["readme"]["exists"],
                **_content_info(snapshot["readme"]["content"]),
            },
            "fragment": _content_info(fragment),
            "verified": True,
        },
        indent=2,
    )


def _plan_sha256(plan: dict[str, Any]) -> str:
    return _fingerprint(plan)


def _preview(plan: dict[str, Any], plan_sha256: str, status: str = "preview") -> str:
    return json.dumps(
        {
            "status": status,
            "dry_run": True,
            "operation": plan["operation"],
            "target": _public_project_target(plan["project"]),
            "readme_before": {
                "exists": plan["previous"]["exists"],
                "hmac_sha256": plan["previous"]["hmac_sha256"],
                "bytes": plan["previous"]["bytes"],
                "characters": plan["previous"]["characters"],
            },
            "readme_after": {
                "exists": True,
                "hmac_sha256": plan["proposed"]["hmac_sha256"],
                "bytes": plan["proposed"]["bytes"],
                "characters": plan["proposed"]["characters"],
            },
            "plan_sha256": plan_sha256,
            "limits": {"max_readme_bytes": _MAX_README_BYTES},
            "concurrency": {
                "conditional_write": False,
                "note": "GNS3 exposes no If-Match precondition for project-file POST; a GET/POST race remains.",
            },
            "next_action": "Review the keyed content fingerprints and target, then repeat with confirm=True and this exact expected_plan_sha256.",
        },
        indent=2,
    )


async def project_docs_plan_impl(
    gns3: Any,
    project_id: str,
    content: str | None,
    *,
    action: str = "update",
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview, confirm, write, and verify a project README without returning its text."""
    if not isinstance(action, str) or action not in {"update", "append"}:
        return json.dumps(
            {"status": "invalid_request", "message": "action must be 'update' or 'append'."},
            indent=2,
        )
    try:
        normalized_id = str(UUID(project_id))
    except (ValueError, TypeError, AttributeError):
        return json.dumps(
            {"status": "invalid_request", "message": "project_id must be a valid GNS3 project UUID."},
            indent=2,
        )
    if content is None:
        return json.dumps(
            {"status": "invalid_request", "message": f"content is required for the {action} action."},
            indent=2,
        )
    if not isinstance(content, str):
        return json.dumps(
            {"status": "invalid_request", "message": "content must be a string."}, indent=2
        )
    if action == "append" and not _normalize_newlines(content).strip("\n").strip():
        return json.dumps(
            {"status": "invalid_request", "message": "append content must be a non-empty Markdown block."},
            indent=2,
        )
    try:
        input_info = _content_info(content)
    except UnicodeEncodeError:
        return json.dumps(
            {"status": "invalid_request", "message": "content must be valid UTF-8 text."}, indent=2
        )
    if input_info["bytes"] > _MAX_README_BYTES:
        return json.dumps(
            {
                "status": "invalid_request",
                "message": f"content exceeds the {_MAX_README_BYTES}-byte limit.",
                "content_bytes": input_info["bytes"],
            },
            indent=2,
        )

    try:
        snapshot = await _read_snapshot(gns3, normalized_id)
    except Exception as exc:
        return json.dumps(
            {
                "status": "read_failed",
                "dry_run": True,
                "message": "No README write was sent; project or README state could not be read completely.",
                "error_type": type(exc).__name__,
                "target": {"project_id": normalized_id},
            },
            indent=2,
        )
    try:
        plan = _build_action_plan(snapshot, content, action)
    except ValueError as exc:
        if str(exc).startswith("New README exceeds"):
            return json.dumps(
                {
                    "status": "invalid_request",
                    "dry_run": True,
                    "message": "The new README content exceeds the configured size limit.",
                    "target": _public_project_target(snapshot["project"]),
                },
                indent=2,
            )
        return json.dumps(
            {
                "status": "read_failed",
                "dry_run": True,
                "message": "No README write was sent; a safe update plan could not be constructed.",
                "error_type": type(exc).__name__,
                "target": _public_project_target(snapshot["project"]),
            },
            indent=2,
        )
    except Exception as exc:
        return json.dumps(
            {
                "status": "read_failed",
                "dry_run": True,
                "message": "No README write was sent; a safe update plan could not be constructed.",
                "error_type": type(exc).__name__,
                "target": _public_project_target(snapshot["project"]),
            },
            indent=2,
        )

    if plan is None:
        return _already_satisfied(snapshot, content)

    plan_sha256 = _plan_sha256(plan)
    if not confirm:
        return _preview(plan, plan_sha256)
    if not isinstance(expected_plan_sha256, str) or re.fullmatch(
        r"[a-fA-F0-9]{64}", expected_plan_sha256
    ) is None:
        return _preview(plan, plan_sha256, status="confirmation_required")
    if not hmac.compare_digest(expected_plan_sha256.casefold(), plan_sha256):
        return _preview(plan, plan_sha256, status="plan_changed")

    try:
        before = await _read_snapshot(gns3, normalized_id)
    except Exception as exc:
        return json.dumps(
            {
                "status": "read_failed_before_write",
                "dry_run": True,
                "message": "No README write was sent because the confirmation state could not be re-read.",
                "error_type": type(exc).__name__,
                "target": {"project_id": normalized_id},
            },
            indent=2,
        )
    try:
        current_plan = _build_action_plan(before, content, action)
    except ValueError as exc:
        if str(exc).startswith("New README exceeds"):
            return json.dumps(
                {
                    "status": "plan_changed",
                    "dry_run": True,
                    "message": "The current README changed and the combined document exceeds the size limit; review a new smaller append plan.",
                    "target": _public_project_target(before["project"]),
                    "limits": {"max_readme_bytes": _MAX_README_BYTES},
                },
                indent=2,
            )
        return json.dumps(
            {
                "status": "read_failed_before_write",
                "dry_run": True,
                "message": "No README write was sent because a safe confirmed plan could not be reconstructed.",
                "error_type": type(exc).__name__,
                "target": _public_project_target(before["project"]),
            },
            indent=2,
        )
    except Exception as exc:
        return json.dumps(
            {
                "status": "read_failed_before_write",
                "dry_run": True,
                "message": "No README write was sent because a safe confirmed plan could not be reconstructed.",
                "error_type": type(exc).__name__,
                "target": {"project_id": normalized_id},
            },
            indent=2,
        )
    if current_plan is None:
        return _already_satisfied(before, content)
    current_plan_sha256 = _plan_sha256(current_plan)
    if not hmac.compare_digest(current_plan_sha256, plan_sha256):
        return _preview(current_plan, current_plan_sha256, status="plan_changed")

    proposed_content = current_plan["proposed"]["content"]
    proposed_info = _content_info(proposed_content)

    write_reported_success = False
    write_error_type: str | None = None
    try:
        write_reported_success = await gns3.update_project_readme(normalized_id, proposed_content) is True
    except Exception as exc:
        write_error_type = type(exc).__name__

    mark_controller_resource_mutation_readback(f"project_docs_{action}")
    try:
        after = await _read_snapshot(gns3, normalized_id)
    except Exception as exc:
        return json.dumps(
            {
                "status": "uncertain",
                "dry_run": False,
                "message": "The README write was attempted but could not be verified; inspect it before retrying.",
                "target": {"project_id": normalized_id},
                "write_reported_success": write_reported_success,
                "write_error_type": write_error_type,
                "readback_error_type": type(exc).__name__,
                "readme_expected": {
                    "hmac_sha256": proposed_info["hmac_sha256"],
                    "bytes": proposed_info["bytes"],
                },
            },
            indent=2,
        )

    observed_info = _content_info(after["readme"]["content"])
    observed_matches = after["readme"]["exists"] and hmac.compare_digest(
        observed_info["hmac_sha256"], proposed_info["hmac_sha256"]
    ) and after["readme"]["content"] == proposed_content
    previous_info = _content_info(before["readme"]["content"])
    previous_unchanged = (
        after["readme"]["exists"] == before["readme"]["exists"]
        and hmac.compare_digest(observed_info["hmac_sha256"], previous_info["hmac_sha256"])
        and after["readme"]["content"] == before["readme"]["content"]
    )

    if observed_matches:
        status = "success" if write_reported_success and write_error_type is None else "effect_observed_after_write_error"
        message = "README write was verified by exact readback." if status == "success" else "The expected README is present, although the write call reported failure."
    elif previous_unchanged:
        status = "failed_no_change"
        message = "The expected README was not stored and the previous state remains; do not retry without reviewing the plan."
    else:
        status = "uncertain"
        message = "Readback differs from both the expected and previous README; inspect the project before retrying."

    return json.dumps(
        {
            "status": status,
            "dry_run": False,
            "message": message,
            "target": _public_project_target(after["project"]),
            "write_reported_success": write_reported_success,
            "write_error_type": write_error_type,
            "readme_before": {
                "exists": before["readme"]["exists"],
                **previous_info,
            },
            "readme_expected": proposed_info,
            "readme_observed": {"exists": after["readme"]["exists"], **observed_info},
            "verified": observed_matches,
            "concurrency": {
                "conditional_write": False,
                "note": "GNS3 exposes no If-Match precondition for project-file POST; a GET/POST race remains.",
            },
        },
        indent=2,
    )
