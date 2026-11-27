"""Versioned declarative lab-plan schema and redacted validation preview."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import re
from typing import TYPE_CHECKING, Annotated, Any, Awaitable, Callable, Literal
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictInt,
    ValidationError,
    model_validator,
)

from error_utils import create_error_response
from export_tools import create_text_svg
from link_validator import LinkValidator
from models import ErrorCode
from tools.drawing_plan_tools import drawing_plan_impl
from tools.lab_link_preflight_tools import lab_link_preflight_impl
from tools.lab_preflight_tools import lab_preflight_impl
from tools.link_plan_tools import link_batch_plan_impl
from tools.node_tools import node_create_plan_impl, set_node_plan_impl
from tools.project_docs_plan_tools import project_docs_plan_impl
from tools.project_tools import create_project_impl, open_project_impl

if TYPE_CHECKING:
    from interfaces import IAppContext


_MAX_PLAN_BYTES = 1_048_576
_SAFE_KEY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_PLAN_FINGERPRINT_KEY = os.urandom(32)


class _StrictPlanModel(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)


class ExistingProjectTarget(_StrictPlanModel):
    mode: Literal["existing"]
    project_id: UUID


class CreateProjectTarget(_StrictPlanModel):
    mode: Literal["create"]
    name: str = Field(min_length=1, max_length=128)
    path: str | None = Field(default=None, max_length=512)


ProjectTarget = Annotated[
    ExistingProjectTarget | CreateProjectTarget,
    Field(discriminator="mode"),
]


class LabPortSelector(_StrictPlanModel):
    """Exactly one explicit port name or numeric adapter/port pair."""

    port_name: str | None = Field(default=None, min_length=1, max_length=128)
    adapter_number: StrictInt | None = Field(default=None, ge=0, le=255)
    port_number: StrictInt | None = Field(default=None, ge=0, le=4095)

    @model_validator(mode="after")
    def validate_selector(self) -> LabPortSelector:
        has_numeric = self.adapter_number is not None or self.port_number is not None
        if has_numeric and (self.adapter_number is None or self.port_number is None):
            raise ValueError("adapter_number and port_number must be supplied together")
        if has_numeric == (self.port_name is not None):
            raise ValueError("supply either port_name or both numeric port fields")
        return self


class LabNodeEndpoint(_StrictPlanModel):
    node_key: str = Field(min_length=1, max_length=64, pattern=_SAFE_KEY.pattern)
    port: LabPortSelector


class LabNodeSpec(_StrictPlanModel):
    key: str = Field(min_length=1, max_length=64, pattern=_SAFE_KEY.pattern)
    name: str = Field(min_length=1, max_length=128)
    template_id: UUID
    compute_id: str = Field(min_length=1, max_length=255)
    x: StrictInt = Field(ge=-100_000, le=100_000)
    y: StrictInt = Field(ge=-100_000, le=100_000)
    properties: dict[str, Any] = Field(default_factory=dict)


class LabLinkSpec(_StrictPlanModel):
    key: str = Field(min_length=1, max_length=64, pattern=_SAFE_KEY.pattern)
    endpoint_a: LabNodeEndpoint
    endpoint_b: LabNodeEndpoint

    @model_validator(mode="after")
    def validate_endpoints(self) -> LabLinkSpec:
        if self.endpoint_a == self.endpoint_b:
            raise ValueError("a link must use two different node/port endpoints")
        return self


class LabNoteSpec(_StrictPlanModel):
    """A text drawing with a stable key local to this declarative plan."""

    key: str = Field(min_length=1, max_length=64, pattern=_SAFE_KEY.pattern)
    text: str = Field(min_length=1, max_length=16_384)
    x: StrictInt = Field(ge=-100_000, le=100_000)
    y: StrictInt = Field(ge=-100_000, le=100_000)
    z: StrictInt = Field(default=1, ge=-1_000_000, le=1_000_000)
    font_size: StrictInt = Field(default=12, ge=6, le=96)
    color: str = Field(default="#000000", pattern=r"^#[0-9A-Fa-f]{6}$")


class LabConfigurationIntent(_StrictPlanModel):
    key: str = Field(min_length=1, max_length=64, pattern=_SAFE_KEY.pattern)
    node_key: str = Field(min_length=1, max_length=64, pattern=_SAFE_KEY.pattern)
    workflow_id: str = Field(min_length=1, max_length=128)
    parameters: dict[str, Any] = Field(default_factory=dict)


class LabVerificationIntent(_StrictPlanModel):
    key: str = Field(min_length=1, max_length=64, pattern=_SAFE_KEY.pattern)
    node_key: str = Field(min_length=1, max_length=64, pattern=_SAFE_KEY.pattern)
    workflow_id: str = Field(min_length=1, max_length=128)
    parameters: dict[str, Any] = Field(default_factory=dict)


class LabPlanV1(_StrictPlanModel):
    """Version 1 desired state. Logical keys are plan-local, not GNS3 fields."""

    schema_version: Literal["1.0"]
    lab_id: str = Field(min_length=1, max_length=64, pattern=_SAFE_KEY.pattern)
    description: str | None = Field(default=None, max_length=1_000)
    project: ProjectTarget
    nodes: list[LabNodeSpec] = Field(default_factory=list, max_length=128)
    links: list[LabLinkSpec] = Field(default_factory=list, max_length=256)
    notes: list[LabNoteSpec] = Field(default_factory=list, max_length=128)
    project_readme: str | None = Field(default=None, max_length=1_048_576)
    configurations: list[LabConfigurationIntent] = Field(default_factory=list, max_length=128)
    verifications: list[LabVerificationIntent] = Field(default_factory=list, max_length=128)

    @model_validator(mode="after")
    def validate_identity_and_references(self) -> LabPlanV1:
        node_keys = [node.key for node in self.nodes]
        node_names = [node.name.casefold() for node in self.nodes]
        if len(node_keys) != len(set(node_keys)):
            raise ValueError("node keys must be unique")
        if len(node_names) != len(set(node_names)):
            raise ValueError("node names must be unique case-insensitively")

        all_identifiers = [self.lab_id]
        if isinstance(self.project, CreateProjectTarget):
            all_identifiers.append(self.project.name)
            if self.project.path is not None:
                all_identifiers.append(self.project.path)
        all_identifiers.extend(node.name for node in self.nodes)
        all_identifiers.extend(node.compute_id for node in self.nodes)
        all_identifiers.extend(
            intent.workflow_id for intent in (*self.configurations, *self.verifications)
        )
        if any(value != value.strip() for value in all_identifiers):
            raise ValueError("identifiers and target paths must not have surrounding whitespace")
        if any(
            any(ord(character) < 32 or ord(character) == 127 for character in value)
            for value in all_identifiers
        ):
            raise ValueError("identifiers and target paths must not contain control characters")
        if any(not value.strip() for value in all_identifiers):
            raise ValueError("identifiers and target paths must not be blank")
        if any(
            endpoint.port.port_name is not None
            and (
                endpoint.port.port_name != endpoint.port.port_name.strip()
                or any(
                    ord(character) < 32 or ord(character) == 127
                    for character in endpoint.port.port_name
                )
            )
            for link in self.links
            for endpoint in (link.endpoint_a, link.endpoint_b)
        ):
            raise ValueError("port names must not have surrounding whitespace or control characters")
        note_texts = [note.text for note in self.notes]
        if any(
            any(
                (ord(character) < 32 and character not in "\r\n\t") or ord(character) == 127
                for character in value
            )
            for value in note_texts
        ):
            raise ValueError("note text contains unsupported control characters")
        if self.project_readme is not None and any(
            (ord(character) < 32 and character not in "\r\n\t") or ord(character) == 127
            for character in self.project_readme
        ):
            raise ValueError("project README contains unsupported control characters")

        node_key_set = set(node_keys)
        link_keys = [link.key for link in self.links]
        if len(link_keys) != len(set(link_keys)):
            raise ValueError("link keys must be unique")
        for link in self.links:
            for endpoint in (link.endpoint_a, link.endpoint_b):
                if endpoint.node_key not in node_key_set:
                    raise ValueError("each link endpoint must reference a declared node key")
        endpoint_pairs = {
            tuple(sorted((self._endpoint_identity(link.endpoint_a), self._endpoint_identity(link.endpoint_b))))
            for link in self.links
        }
        if len(endpoint_pairs) != len(self.links):
            raise ValueError("duplicate link endpoint pairs are not allowed")

        for group_name, group in (
            ("note", self.notes),
            ("configuration", self.configurations),
            ("verification", self.verifications),
        ):
            keys = [item.key for item in group]
            if len(keys) != len(set(keys)):
                raise ValueError(f"{group_name} keys must be unique within their section")
        for intent in [*self.configurations, *self.verifications]:
            if intent.node_key not in node_key_set:
                raise ValueError("configuration and verification intents must reference a declared node key")
        note_identities = [
            (note.text, note.x, note.y, note.z, note.font_size, note.color.casefold())
            for note in self.notes
        ]
        if len(note_identities) != len(set(note_identities)):
            raise ValueError("identical notes at the same coordinates are ambiguous and must be unique")
        return self

    @staticmethod
    def _endpoint_identity(endpoint: LabNodeEndpoint) -> tuple[str, str, int | None, int | None]:
        port = endpoint.port
        return (
            endpoint.node_key,
            port.port_name or "",
            port.adapter_number,
            port.port_number,
        )


def _canonical_plan(plan: LabPlanV1) -> tuple[str, str]:
    canonical = json.dumps(
        plan.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    encoded_size = len(canonical.encode("utf-8"))
    if encoded_size > _MAX_PLAN_BYTES:
        raise ValueError(f"canonical plan exceeds the {_MAX_PLAN_BYTES}-byte limit")
    digest = hmac.new(
        _PLAN_FINGERPRINT_KEY,
        b"gns3-mcp-lab-plan-v1\0" + canonical.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return canonical, digest


def _digest_json(value: Any) -> str:
    encoded = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return hmac.new(
        _PLAN_FINGERPRINT_KEY,
        b"gns3-mcp-lab-plan-field-v1\0" + encoded,
        hashlib.sha256,
    ).hexdigest()


def _redacted_summary(plan: LabPlanV1) -> dict[str, Any]:
    return {
        "lab_id": plan.lab_id,
        "schema_version": plan.schema_version,
        "description_characters": len(plan.description) if plan.description else 0,
        "description_fingerprint": _digest_json(plan.description) if plan.description else None,
        "project": plan.project.model_dump(mode="json"),
        "nodes": [
            {
                "key": node.key,
                "name": node.name,
                "template_id": str(node.template_id),
                "compute_id": node.compute_id,
                "coordinates": {"x": node.x, "y": node.y},
                "property_keys": sorted(node.properties),
                "properties_sha256": _digest_json(node.properties),
            }
            for node in plan.nodes
        ],
        "links": [link.model_dump(mode="json") for link in plan.links],
        "notes": [
            {
                "key": note.key,
                "coordinates": {"x": note.x, "y": note.y, "z": note.z},
                "characters": len(note.text),
                "text_fingerprint": _digest_json(note.text),
                "font_size": note.font_size,
                "color": note.color,
            }
            for note in plan.notes
        ],
        "project_readme": {
            "characters": len(plan.project_readme),
            "content_fingerprint": _digest_json(plan.project_readme),
        }
        if plan.project_readme is not None
        else None,
        "configurations": [
            {
                "key": item.key,
                "node_key": item.node_key,
                "workflow_id": item.workflow_id,
                "parameter_keys": sorted(item.parameters),
                "parameters_sha256": _digest_json(item.parameters),
            }
            for item in plan.configurations
        ],
        "verifications": [
            {
                "key": item.key,
                "node_key": item.node_key,
                "workflow_id": item.workflow_id,
                "parameter_keys": sorted(item.parameters),
                "parameters_sha256": _digest_json(item.parameters),
            }
            for item in plan.verifications
        ],
    }


def _safe_node_snapshot(node: dict[str, Any]) -> dict[str, Any]:
    properties = node.get("properties")
    try:
        properties_fingerprint = _digest_json(properties) if isinstance(properties, dict) else None
    except (TypeError, ValueError, OverflowError):
        properties_fingerprint = None
    safe_fields: dict[str, Any] = {}
    for key in ("node_id", "template_id"):
        safe_fields[key] = _canonical_uuid(node.get(key))
    for key in ("name", "compute_id", "status"):
        value = node.get(key)
        safe_fields[key] = value if value is None or isinstance(value, str) else None
    for key in ("x", "y"):
        value = node.get(key)
        safe_fields[key] = value if type(value) is int else None
    return safe_fields | {
        "properties_fingerprint": properties_fingerprint,
        "properties_valid": isinstance(properties, dict),
    }


def _project_is_open(value: Any) -> bool:
    return isinstance(value, str) and value.casefold() in {"opened", "open"}


def _canonical_uuid(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        return str(UUID(value))
    except (ValueError, AttributeError):
        return None


def _link_pair_from_record(link: Any) -> tuple[tuple[str, int, int], tuple[str, int, int]] | None:
    if not isinstance(link, dict) or not isinstance(link.get("nodes"), list) or len(link["nodes"]) != 2:
        return None
    endpoints: list[tuple[str, int, int]] = []
    for endpoint in link["nodes"]:
        if not isinstance(endpoint, dict):
            return None
        node_id = endpoint.get("node_id")
        adapter = endpoint.get("adapter_number", 0)
        port = endpoint.get("port_number")
        canonical_node_id = _canonical_uuid(node_id)
        if (
            canonical_node_id is None
            or type(adapter) is not int
            or type(port) is not int
            or adapter < 0
            or port < 0
        ):
            return None
        endpoints.append((canonical_node_id, adapter, port))
    return tuple(sorted(endpoints))  # type: ignore[return-value]


def _desired_endpoint(
    endpoint: LabNodeEndpoint,
    node: dict[str, Any],
    validator: LinkValidator,
) -> tuple[str, int, int] | None:
    node_id = node.get("node_id")
    if not isinstance(node_id, str):
        return None
    if endpoint.port.port_name is not None:
        adapter, port, _, error = validator.resolve_adapter_identifier(
            node.get("name", ""), endpoint.port.port_name, 0
        )
        if error:
            return None
    else:
        adapter = endpoint.port.adapter_number
        port = endpoint.port.port_number
    if type(adapter) is not int or type(port) is not int:
        return None
    return node_id, adapter, port


def _node_property_comparison(
    desired: dict[str, Any], actual: Any
) -> tuple[str, list[str], str | None]:
    if not desired:
        return "same", [], None
    if not isinstance(actual, dict):
        return "unknown", [], None
    changed: list[str] = []
    for key, value in desired.items():
        if key not in actual:
            changed.append(key)
            continue
        try:
            left = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
            right = json.dumps(actual[key], sort_keys=True, separators=(",", ":"), allow_nan=False)
        except (TypeError, ValueError, OverflowError):
            return "unknown", [], None
        if left != right:
            changed.append(key)
    try:
        actual_fingerprint = _digest_json({key: actual.get(key) for key in desired})
    except (TypeError, ValueError, OverflowError):
        actual_fingerprint = None
    return ("changed" if changed else "same"), sorted(changed), actual_fingerprint


async def _preflight_missing_nodes(
    app: "IAppContext", nodes: list[LabNodeSpec]
) -> dict[str, dict[str, Any]]:
    results: dict[str, dict[str, Any]] = {}
    for start in range(0, len(nodes), 32):
        batch = nodes[start : start + 32]
        try:
            payload = json.loads(
                await lab_preflight_impl(
                    app,
                    [
                        {
                            "node_name": node.name,
                            "template_id": str(node.template_id),
                            "compute_id": node.compute_id,
                        }
                        for node in batch
                    ],
                )
            )
        except Exception as exc:
            for node in batch:
                results[node.key] = {
                    "status": "unknown",
                    "error_type": type(exc).__name__,
                    "checks": [],
                }
            continue
        candidates = payload.get("candidates") if isinstance(payload, dict) else None
        by_name = {
            item.get("node_name"): item
            for item in candidates
            if isinstance(item, dict) and isinstance(item.get("node_name"), str)
        } if isinstance(candidates, list) else {}
        for node in batch:
            candidate = by_name.get(node.name)
            if candidate is None:
                results[node.key] = {
                    "status": "unknown",
                    "checks": [],
                    "preflight_status": payload.get("status") if isinstance(payload, dict) else None,
                }
                continue
            candidate_status = candidate.get("status")
            candidate_checks = candidate.get("checks")
            results[node.key] = {
                "status": candidate_status if isinstance(candidate_status, str) and candidate_status in {"blocked", "unknown", "prerequisites_observed"} else "unknown",
                "checks": [
                    {
                        key: check.get(key)
                        for key in ("check", "status", "evidence", "message")
                        if key in check
                    }
                    for check in candidate_checks
                    if isinstance(check, dict)
                ] if isinstance(candidate_checks, list) else [],
            }
    return results


async def lab_plan_diff_impl(app: "IAppContext", value: LabPlanV1 | dict[str, Any]) -> str:
    """Build a redacted read-only diff and bind its fingerprint to observed GNS3 state."""
    try:
        plan = value if isinstance(value, LabPlanV1) else LabPlanV1.model_validate(value)
        _, desired_plan_sha256 = _canonical_plan(plan)
        summary = _redacted_summary(plan)
    except ValidationError as exc:
        issues = [
            {key: issue[key] for key in ("loc", "msg", "type") if key in issue}
            for issue in exc.errors(include_input=False)
        ]
        return create_error_response(
            error="Invalid declarative lab plan",
            error_code=ErrorCode.INVALID_PARAMETER.value,
            details=json.dumps(issues, ensure_ascii=False),
            suggested_action="Correct the versioned plan schema; no GNS3 state was changed.",
        )
    except (TypeError, ValueError, OverflowError):
        return create_error_response(
            error="Invalid declarative lab plan",
            error_code=ErrorCode.INVALID_PARAMETER.value,
            details="The plan is not canonical JSON or exceeds the supported size limit.",
            suggested_action="Reduce or correct the plan and request a new diff; no GNS3 state was changed.",
        )

    gns3 = app.gns3
    raw_server = getattr(gns3, "base_url", None)
    server = raw_server if isinstance(raw_server, str) else None
    try:
        project_records = await gns3.get_projects()
        if not isinstance(project_records, list) or any(not isinstance(item, dict) for item in project_records):
            raise ValueError("project_inventory_shape")
    except Exception as exc:
        return json.dumps(
            {
                "status": "unknown",
                "read_only": True,
                "desired_plan_sha256": desired_plan_sha256,
                "summary": summary,
                "target": {"server": server, "project": {"status": "unknown"}},
                "message": "The visible project inventory could not be read; no state can be safely resolved.",
                "error_type": type(exc).__name__,
                "apply_available": False,
            },
            indent=2,
            ensure_ascii=False,
        )

    project_target = plan.project
    target_project: dict[str, Any] | None = None
    project_state = "unknown"
    project_message = "The project target could not be resolved from visible controller state."
    if isinstance(project_target, ExistingProjectTarget):
        matches = [
            item
            for item in project_records
            if str(item.get("project_id", "")).casefold() == str(project_target.project_id).casefold()
        ]
        if len(matches) == 1:
            target_project = matches[0]
            project_state = "already_satisfied" if _project_is_open(target_project.get("status")) and app.current_project_id == str(project_target.project_id) else "open_candidate"
            project_message = "Exact project is visible; opening/selecting it may be needed before applying changes."
        elif len(matches) > 1:
            project_state = "conflict"
            project_message = "The exact project ID is ambiguous in the visible inventory."
        else:
            project_state = "unknown"
            project_message = "The project ID is not visible; controller permissions may hide it or the ID may be stale."
    else:
        exact = [
            item for item in project_records if item.get("name") == project_target.name
        ]
        case_variants = [
            item
            for item in project_records
            if isinstance(item.get("name"), str)
            and item.get("name", "").casefold() == project_target.name.casefold()
        ]
        if len(exact) == 1:
            candidate = exact[0]
            observed_path = candidate.get("path")
            if project_target.path is not None and not isinstance(observed_path, str):
                project_state = "unknown"
                project_message = "The existing project path is not reported in a usable form, so target identity is incomplete."
            elif project_target.path is not None and observed_path != project_target.path:
                project_state = "conflict"
                project_message = "A project with this name exists at a different path."
            else:
                target_project = candidate
                project_state = "already_satisfied" if _project_is_open(candidate.get("status")) and app.current_project_id == candidate.get("project_id") else "open_candidate"
                project_message = "The named project already exists and matches the declared target; it will not be duplicated."
        elif len(exact) > 1 or case_variants:
            project_state = "conflict"
            project_message = "A same-name or case-ambiguous project already exists; choose an exact existing project target."
        else:
            project_state = "create"
            project_message = "No visible project with this exact name exists; creation remains a separate confirmed action."

    project_id = None
    lock_state: bool | None = None
    if target_project is not None:
        raw_project_id = target_project.get("project_id")
        if isinstance(raw_project_id, str):
            try:
                project_id = str(UUID(raw_project_id))
            except ValueError:
                project_state = "unknown"
                project_message = "The visible project record has no valid UUID."
        if project_id is not None:
            try:
                lock_state = await gns3.get_project_locked(project_id)
                if type(lock_state) is not bool:
                    lock_state = None
            except Exception:
                lock_state = None

    project_diff = {
        "status": project_state,
        "project_id": project_id or (str(project_target.project_id) if isinstance(project_target, ExistingProjectTarget) else None),
        "name": (
            target_project.get("name")
            if target_project and isinstance(target_project.get("name"), str)
            else getattr(project_target, "name", None)
        ),
        "controller_status": (
            target_project.get("status")
            if target_project and isinstance(target_project.get("status"), str)
            else None
        ),
        "current_context_selected": bool(project_id and app.current_project_id == project_id),
        "locked": lock_state,
        "message": project_message,
    }

    nodes_raw: Any = None
    links_raw: Any = None
    drawings_raw: Any = None
    readme_state: tuple[bool, str] | None = None
    topology_read_errors: list[str] = []
    if project_id:
        reads = await asyncio.gather(
            gns3.get_nodes(project_id),
            gns3.get_links(project_id),
            gns3.get_drawings(project_id),
            gns3.get_project_readme_state(project_id),
            return_exceptions=True,
        )
        nodes_raw, links_raw, drawings_raw, readme_state = reads
        for index, result in enumerate(reads):
            if isinstance(result, BaseException):
                topology_read_errors.append(("nodes", "links", "drawings", "project_readme")[index])
        if isinstance(nodes_raw, BaseException):
            nodes_raw = None
        if isinstance(links_raw, BaseException):
            links_raw = None
        if isinstance(drawings_raw, BaseException):
            drawings_raw = None
        if isinstance(readme_state, BaseException):
            readme_state = None

    nodes_complete = isinstance(nodes_raw, list) and all(
        isinstance(item, dict)
        and _canonical_uuid(item.get("node_id")) is not None
        and isinstance(item.get("name"), str)
        and bool(item.get("name"))
        for item in nodes_raw
    )
    if nodes_complete:
        canonical_node_ids = [_canonical_uuid(item["node_id"]) for item in nodes_raw]
        nodes_complete = len(canonical_node_ids) == len(set(canonical_node_ids))
    links_complete = isinstance(links_raw, list) and all(isinstance(item, dict) for item in links_raw)
    drawings_complete = isinstance(drawings_raw, list) and all(isinstance(item, dict) for item in drawings_raw)
    if drawings_complete:
        try:
            _digest_json(drawings_raw)
        except (TypeError, ValueError, OverflowError):
            drawings_complete = False
    readme_state_valid = (
        isinstance(readme_state, tuple)
        and len(readme_state) == 2
        and isinstance(readme_state[0], bool)
        and isinstance(readme_state[1], str)
    )
    raw_nodes = nodes_raw if nodes_complete else []
    raw_links = links_raw if links_complete else []
    raw_drawings = drawings_raw if drawings_complete else []
    if not readme_state_valid:
        readme_state = None
    name_index: dict[str, list[dict[str, Any]]] = {}
    for node in raw_nodes:
        if isinstance(node.get("name"), str):
            name_index.setdefault(node["name"].casefold(), []).append(node)

    node_diffs: list[dict[str, Any]] = []
    missing_nodes: list[LabNodeSpec] = []
    resolved_nodes: dict[str, dict[str, Any]] = {}
    node_snapshot: list[dict[str, Any]] = []
    for raw_node in raw_nodes:
        node_snapshot.append(_safe_node_snapshot(raw_node))
    if project_state == "create":
        missing_nodes = list(plan.nodes)
        node_diffs = [
            {
                "key": desired.key,
                "name": desired.name,
                "status": "create_pending_preflight",
                "template_id": str(desired.template_id),
                "compute_id": desired.compute_id,
                "coordinates": {"x": desired.x, "y": desired.y},
                "property_keys": sorted(desired.properties),
                "properties_fingerprint": _digest_json(desired.properties),
                "depends_on_project_creation": True,
            }
            for desired in plan.nodes
        ]
    elif project_id and nodes_complete:
        for desired in plan.nodes:
            matches = name_index.get(desired.name.casefold(), [])
            if len(matches) > 1:
                node_diffs.append({"key": desired.key, "name": desired.name, "status": "conflict", "reason": "The case-insensitive node name is ambiguous in the project."})
                continue
            if not matches:
                missing_nodes.append(desired)
                node_diffs.append({"key": desired.key, "name": desired.name, "status": "create_pending_preflight", "template_id": str(desired.template_id), "compute_id": desired.compute_id, "coordinates": {"x": desired.x, "y": desired.y}, "property_keys": sorted(desired.properties), "properties_fingerprint": _digest_json(desired.properties)})
                continue
            actual = matches[0]
            if actual.get("name") != desired.name:
                node_diffs.append({"key": desired.key, "name": desired.name, "status": "conflict", "existing_name": actual.get("name"), "reason": "A case-insensitive name collision has different exact spelling."})
                continue
            actual_id = _canonical_uuid(actual.get("node_id"))
            if actual_id is None:
                node_diffs.append({"key": desired.key, "name": desired.name, "status": "unknown", "reason": "The existing node has no usable node ID."})
                continue
            actual_template_id = _canonical_uuid(actual.get("template_id"))
            if actual_template_id is None or not isinstance(actual.get("compute_id"), str):
                node_diffs.append({"key": desired.key, "name": desired.name, "status": "unknown", "reason": "The existing node does not expose a complete template/compute identity."})
                continue
            if actual_template_id != str(desired.template_id) or actual.get("compute_id") != desired.compute_id:
                node_diffs.append({"key": desired.key, "name": desired.name, "status": "conflict", "node_id": actual_id, "existing_template_id": actual_template_id, "existing_compute_id": actual.get("compute_id"), "reason": "An existing node with this name uses a different template or compute; automatic replacement is disabled."})
                continue
            properties_state, changed_keys, actual_properties_hash = _node_property_comparison(desired.properties, actual.get("properties"))
            if properties_state == "unknown":
                node_diffs.append({"key": desired.key, "name": desired.name, "status": "unknown", "node_id": actual_id, "reason": "The current node properties cannot be safely compared."})
                continue
            missing_coordinates = type(actual.get("x")) is not int or type(actual.get("y")) is not int
            changed_coordinates = not missing_coordinates and (actual.get("x"), actual.get("y")) != (desired.x, desired.y)
            if missing_coordinates:
                node_diffs.append({"key": desired.key, "name": desired.name, "status": "unknown", "node_id": actual_id, "reason": "The existing node coordinates are incomplete."})
            elif changed_keys or changed_coordinates:
                node_diffs.append({"key": desired.key, "name": desired.name, "status": "update_candidate", "node_id": actual_id, "changed_property_keys": changed_keys, "desired_properties_fingerprint": _digest_json(desired.properties), "observed_properties_fingerprint": actual_properties_hash, "coordinates_changed": changed_coordinates, "reason": "The exact node exists, but declared settings differ; no update is applied by diff."})
            else:
                node_diffs.append({"key": desired.key, "name": desired.name, "status": "already_satisfied", "node_id": actual_id})
                resolved_nodes[desired.key] = actual | {"node_id": actual_id}
    elif plan.nodes:
        node_diffs = [
            {"key": desired.key, "name": desired.name, "status": "unknown", "reason": "Project topology is unavailable or the target project is not yet created."}
            for desired in plan.nodes
        ]

    node_preflights: dict[str, dict[str, Any]] = {}
    if missing_nodes:
        node_preflights = await _preflight_missing_nodes(app, missing_nodes)
    for item in node_diffs:
        if item.get("status") != "create_pending_preflight":
            continue
        preflight = node_preflights.get(item["key"], {"status": "unknown", "checks": []})
        item["preflight"] = preflight
        if project_state in {"conflict", "blocked"}:
            item["status"] = "blocked"
        elif preflight.get("status") == "blocked":
            item["status"] = "blocked"
        elif preflight.get("status") == "unknown":
            item["status"] = "unknown"
        else:
            item["status"] = "create"
        if lock_state is True:
            item["status"] = "blocked"
            item["reason"] = "The project is locked; node creation is not safe."
        elif project_id and lock_state is None:
            item["status"] = "unknown"
            item["reason"] = "Project lock state could not be verified."

    node_for_key = dict(resolved_nodes)

    validator = None
    if nodes_complete and links_complete:
        try:
            validator = LinkValidator(raw_nodes, raw_links)
        except Exception:
            # A malformed nested ports/link shape must make link identity unknown,
            # not abort the whole read-only diff or authorize a create.
            validator = None
    existing_link_pairs: dict[tuple[tuple[str, int, int], tuple[str, int, int]], list[str | None]] = {}
    for raw_link in raw_links:
        pair = _link_pair_from_record(raw_link)
        if pair is not None:
            existing_link_pairs.setdefault(pair, []).append(raw_link.get("link_id") if isinstance(raw_link.get("link_id"), str) else None)

    link_diffs: list[dict[str, Any]] = []
    link_preflight_inputs: list[tuple[int, LabLinkSpec, dict[str, Any]]] = []
    used_requested_endpoints: dict[tuple[str, int, int], list[str]] = {}
    for index, desired in enumerate(plan.links):
        left_node = node_for_key.get(desired.endpoint_a.node_key)
        right_node = node_for_key.get(desired.endpoint_b.node_key)
        if left_node is None or right_node is None:
            link_diffs.append({"key": desired.key, "status": "dependency_pending", "reason": "Both referenced nodes must exist before endpoint ports can be resolved."})
            continue
        if validator is None:
            link_diffs.append({"key": desired.key, "status": "unknown", "reason": "Complete node and link inventories are required to resolve link identity."})
            continue
        endpoint_a = _desired_endpoint(desired.endpoint_a, left_node, validator)
        endpoint_b = _desired_endpoint(desired.endpoint_b, right_node, validator)
        if endpoint_a is not None and endpoint_b is not None:
            pair = tuple(sorted((endpoint_a, endpoint_b)))
            existing_ids = existing_link_pairs.get(pair)
            if existing_ids:
                if len(existing_ids) == 1:
                    link_diffs.append({"key": desired.key, "status": "already_satisfied", "link_ids": existing_ids})
                else:
                    link_diffs.append({"key": desired.key, "status": "conflict", "link_ids": existing_ids, "reason": "Multiple existing links have the same endpoint identity."})
                continue
            if endpoint_a == endpoint_b:
                link_diffs.append({"key": desired.key, "status": "conflict", "reason": "A link cannot connect an endpoint to itself."})
                continue
            used_requested_endpoints.setdefault(endpoint_a, []).append(desired.key)
            used_requested_endpoints.setdefault(endpoint_b, []).append(desired.key)
        operation = {
            "endpoint_a": {"node_id": str(left_node.get("node_id")), **desired.endpoint_a.port.model_dump(exclude_none=True)},
            "endpoint_b": {"node_id": str(right_node.get("node_id")), **desired.endpoint_b.port.model_dump(exclude_none=True)},
        }
        link_diffs.append({"key": desired.key, "status": "create_pending_preflight"})
        link_preflight_inputs.append((len(link_diffs) - 1, desired, operation))

    reused_endpoint_keys = {
        key for key, owners in used_requested_endpoints.items() if len(owners) > 1
    }
    preflight_queue: list[tuple[int, LabLinkSpec, dict[str, Any]]] = []
    for diff_index, desired, operation in link_preflight_inputs:
        left_identity = _desired_endpoint(desired.endpoint_a, node_for_key[desired.endpoint_a.node_key], validator) if validator else None
        right_identity = _desired_endpoint(desired.endpoint_b, node_for_key[desired.endpoint_b.node_key], validator) if validator else None
        if left_identity in reused_endpoint_keys or right_identity in reused_endpoint_keys:
            link_diffs[diff_index] = {"key": desired.key, "status": "conflict", "reason": "The plan assigns one physical port to multiple desired links."}
        elif lock_state is True:
            link_diffs[diff_index] = {"key": desired.key, "status": "blocked", "reason": "The project is locked; link changes are not safe."}
        elif lock_state is None:
            link_diffs[diff_index] = {"key": desired.key, "status": "unknown", "reason": "Project lock state could not be verified."}
        else:
            preflight_queue.append((diff_index, desired, operation))

    for start in range(0, len(preflight_queue), 64):
        batch = preflight_queue[start : start + 64]
        try:
            response = json.loads(
                await lab_link_preflight_impl(
                    app,
                    project_id,
                    [item[2] for item in batch],
                )
            )
        except Exception as exc:
            response = {"links": [], "error_type": type(exc).__name__}
        checked = response.get("links", []) if isinstance(response, dict) else []
        for offset, (diff_index, desired, _) in enumerate(batch):
            candidate = checked[offset] if isinstance(checked, list) and offset < len(checked) and isinstance(checked[offset], dict) else {}
            checks = candidate.get("checks", [])
            safe_checks = [
                {key: check.get(key) for key in ("check", "status", "evidence", "message") if key in check}
                for check in checks
                if isinstance(check, dict)
            ] if isinstance(checks, list) else []
            candidate_status = candidate.get("status")
            if candidate_status == "blocked":
                status = "blocked"
            elif candidate_status == "preconditions_observed":
                status = "create"
            else:
                status = "unknown"
            link_diffs[diff_index] = {
                "key": desired.key,
                "status": status,
                "preflight_checks": safe_checks,
            }

    note_diffs: list[dict[str, Any]] = []
    for note in plan.notes:
        if not project_id and project_state == "create":
            note_diffs.append({"key": note.key, "status": "dependency_pending", "reason": "The project must be created before its drawing inventory can be compared."})
            continue
        if not project_id or not drawings_complete:
            note_diffs.append({"key": note.key, "status": "unknown", "reason": "Drawing inventory is unavailable or the target project is not yet created."})
            continue
        svg = create_text_svg(note.text, note.font_size, "normal", "Arial", note.color)
        matches = [
            item
            for item in raw_drawings
            if item.get("x") == note.x
            and item.get("y") == note.y
            and item.get("z", 1) == note.z
            and item.get("svg") == svg
        ]
        if len(matches) == 1:
            note_diffs.append({"key": note.key, "status": "already_satisfied", "drawing_id": matches[0].get("drawing_id")})
        elif len(matches) > 1:
            note_diffs.append({"key": note.key, "status": "conflict", "reason": "Multiple identical drawings match this note identity."})
        elif lock_state is True:
            note_diffs.append({"key": note.key, "status": "blocked", "reason": "The project is locked; note creation is not safe."})
        elif lock_state is None:
            note_diffs.append({"key": note.key, "status": "unknown", "reason": "Project lock state could not be verified."})
        else:
            note_diffs.append({"key": note.key, "status": "create", "coordinates": {"x": note.x, "y": note.y, "z": note.z}, "characters": len(note.text), "text_fingerprint": _digest_json(note.text)})

    readme_diff: dict[str, Any] | None = None
    if plan.project_readme is not None:
        if not project_id and project_state == "create":
            readme_diff = {"status": "dependency_pending", "reason": "The project must be created before its README can be compared."}
        elif not project_id or readme_state is None:
            readme_diff = {"status": "unknown", "reason": "README state is unavailable or target project is not yet created."}
        else:
            exists, actual_content = readme_state
            if not isinstance(exists, bool) or not isinstance(actual_content, str):
                readme_diff = {"status": "unknown", "reason": "README state response is malformed."}
            elif exists and actual_content == plan.project_readme:
                readme_diff = {"status": "already_satisfied", "characters": len(actual_content), "content_fingerprint": _digest_json(actual_content)}
            elif lock_state is True:
                readme_diff = {"status": "blocked", "reason": "The project is locked; README update is not safe."}
            elif lock_state is None:
                readme_diff = {"status": "unknown", "reason": "Project lock state could not be verified."}
            else:
                readme_diff = {"status": "create" if not exists else "update_candidate", "characters": len(plan.project_readme), "content_fingerprint": _digest_json(plan.project_readme), "previously_existed": exists}

    config_diffs = [
        {"key": item.key, "node_key": item.node_key, "workflow_id": item.workflow_id, "status": "not_executable", "parameters_fingerprint": _digest_json(item.parameters)}
        for item in plan.configurations
    ]
    verification_diffs = [
        {"key": item.key, "node_key": item.node_key, "workflow_id": item.workflow_id, "status": "not_executable", "parameters_fingerprint": _digest_json(item.parameters)}
        for item in plan.verifications
    ]

    all_item_diffs = [*node_diffs, *link_diffs, *note_diffs, *config_diffs, *verification_diffs]
    if readme_diff is not None:
        all_item_diffs.append(readme_diff)
    statuses = [project_state, *(item.get("status", "unknown") for item in all_item_diffs)]
    if any(status in {"blocked", "conflict"} for status in statuses):
        overall_status = "blocked"
    elif any(status in {"unknown", "dependency_pending", "update_candidate", "not_executable"} for status in statuses):
        overall_status = "partial"
    else:
        overall_status = "ready"

    snapshot = {
        "server": server,
        "visible_projects": sorted(
            [
                (
                    item.get("project_id") if isinstance(item.get("project_id"), str) else None,
                    item.get("name") if isinstance(item.get("name"), str) else None,
                    item.get("path") if isinstance(item.get("path"), str) else None,
                    item.get("status") if isinstance(item.get("status"), str) else None,
                )
                for item in project_records
            ],
            key=lambda item: tuple("" if value is None else str(value) for value in item),
        ),
        "target_project": project_diff,
        "lock_state": lock_state,
        "nodes": sorted(node_snapshot, key=lambda item: (str(item.get("node_id")), str(item.get("name")))) if nodes_complete else None,
        "links": sorted(
            (
                {
                    "link_id": item.get("link_id") if isinstance(item.get("link_id"), str) else None,
                    "endpoints": _link_pair_from_record(item),
                }
                for item in raw_links
            ),
            key=lambda item: str(item.get("link_id")),
        ) if links_complete else None,
        "drawings_fingerprint": _digest_json(raw_drawings) if drawings_complete else None,
        "readme_fingerprint": _digest_json(readme_state) if readme_state_valid else None,
        "topology_read_errors": topology_read_errors,
        "node_preflights": node_preflights,
        "link_outcomes": [
            {"key": item.get("key"), "status": item.get("status"), "preflight_checks": item.get("preflight_checks")}
            for item in link_diffs
        ],
    }
    diff_sha256 = _digest_json({"desired_plan_sha256": desired_plan_sha256, "snapshot": snapshot})

    return json.dumps(
        {
            "status": overall_status,
            "read_only": True,
            "target": {"server": server, "project": project_diff},
            "schema_version": plan.schema_version,
            "desired_plan_sha256": desired_plan_sha256,
            "diff_sha256": diff_sha256,
            "summary": summary,
            "diff": {
                "nodes": node_diffs,
                "links": link_diffs,
                "notes": note_diffs,
                "project_readme": readme_diff,
                "configurations": config_diffs,
                "verifications": verification_diffs,
            },
            "sources": {
                "project_inventory": "GET /v3/projects",
                "topology": "GET /v3/projects/{project_id}/nodes and /links",
                "drawings": "GET /v3/projects/{project_id}/drawings",
                "project_readme": "GET /v3/projects/{project_id}/files/README.txt",
                "node_preflight": "lab_preflight (A2b)",
                "link_preflight": "lab_link_preflight (A2c)",
            },
            "interpretation_limits": [
                "Project, node, link, drawing, and README reads are separate and not an atomic snapshot.",
                "A diff is not a reservation; another controller client can change state before apply.",
                "Node keys are plan-local and resolve by unique exact name; GNS3 does not persist arbitrary logical keys.",
                "Links resolve by endpoint node IDs and port coordinates; malformed/incomplete inventory remains unknown.",
                "Configuration and verification intents require the E1/E2 runners and are not executable yet.",
                "No project, node, link, note, or README was created or changed.",
            ],
            "apply_available": not any(
                status in {"blocked", "conflict", "unknown"} for status in statuses
            ),
        },
        indent=2,
        ensure_ascii=False,
    )


def _json_record(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, str):
        return value if isinstance(value, dict) else None
    try:
        parsed = json.loads(value)
    except (TypeError, ValueError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _diff_hash(value: dict[str, Any] | None) -> str | None:
    fingerprint = value.get("diff_sha256") if isinstance(value, dict) else None
    if not isinstance(fingerprint, str) or re.fullmatch(r"[a-fA-F0-9]{64}", fingerprint) is None:
        return None
    return fingerprint.casefold()


def _diff_record(value: dict[str, Any] | None, section: str, key: str | None = None) -> dict[str, Any] | None:
    if not isinstance(value, dict):
        return None
    diff = value.get("diff")
    if not isinstance(diff, dict):
        return None
    if section == "project":
        target = value.get("target")
        project = target.get("project") if isinstance(target, dict) else None
        return project if isinstance(project, dict) else None
    if section == "project_readme":
        item = diff.get("project_readme")
        return item if isinstance(item, dict) else None
    records = diff.get(section)
    if not isinstance(records, list):
        return None
    matches = [item for item in records if isinstance(item, dict) and item.get("key") == key]
    return matches[0] if len(matches) == 1 else None


def _diff_has_blockers(value: dict[str, Any]) -> bool:
    project = _diff_record(value, "project")
    if project is None or project.get("status") in {"blocked", "conflict", "unknown"}:
        return True
    diff = value.get("diff")
    if not isinstance(diff, dict):
        return True
    for section in ("nodes", "links", "notes", "configurations", "verifications"):
        items = diff.get(section)
        if not isinstance(items, list):
            return True
        if any(
            not isinstance(item, dict)
            or item.get("status") in {"blocked", "conflict", "unknown"}
            for item in items
        ):
            return True
    readme = diff.get("project_readme")
    return isinstance(readme, dict) and readme.get("status") in {"blocked", "conflict", "unknown"}


def _diff_item_map(value: dict[str, Any], section: str) -> dict[str, dict[str, Any]] | None:
    diff = value.get("diff")
    records = diff.get(section) if isinstance(diff, dict) else None
    if not isinstance(records, list):
        return None
    result: dict[str, dict[str, Any]] = {}
    for item in records:
        if not isinstance(item, dict) or not isinstance(item.get("key"), str) or item["key"] in result:
            return None
        result[item["key"]] = item
    return result


def _unexpected_diff_delta(
    before: dict[str, Any],
    after: dict[str, Any],
    *,
    kind: str,
    key: str | None = None,
    dependent_link_keys: set[str] | None = None,
) -> bool:
    """Return True when read-back changed declarative items outside this step's scope."""
    if kind == "project_create":
        # Creation makes the target project inventory observable; all previously
        # observable candidate nodes and links should otherwise remain unchanged.
        for section in ("nodes", "links", "configurations", "verifications"):
            before_map = _diff_item_map(before, section)
            after_map = _diff_item_map(after, section)
            if before_map is None or after_map is None or set(before_map) != set(after_map):
                return True
            for item_key in before_map:
                before_item = dict(before_map[item_key])
                after_item = dict(after_map[item_key])
                if section == "nodes":
                    before_item.pop("depends_on_project_creation", None)
                if before_item != after_item:
                    return True
        before_notes = _diff_item_map(before, "notes")
        after_notes = _diff_item_map(after, "notes")
        if before_notes is None or after_notes is None or set(before_notes) != set(after_notes):
            return True
        for note_key, before_note in before_notes.items():
            after_note = after_notes[note_key]
            if before_note.get("status") == "dependency_pending" and after_note.get("status") == "create":
                continue
            elif before_note != after_note:
                return True
        before_readme = _diff_record(before, "project_readme")
        after_readme = _diff_record(after, "project_readme")
        if before_readme and before_readme.get("status") == "dependency_pending":
            return not isinstance(after_readme, dict) or after_readme.get("status") != "create"
        return before_readme != after_readme

    if kind not in {"project_create", "project_open"}:
        before_project = _diff_record(before, "project")
        after_project = _diff_record(after, "project")
        if before_project != after_project:
            return True

    allowed: dict[str, set[str]] = {
        "nodes": {key} if kind == "node" and key else set(),
        "links": set(dependent_link_keys or ()) if kind == "node" else ({key} if kind == "link" and key else set()),
        "notes": {key} if kind == "note" and key else set(),
        "configurations": set(),
        "verifications": set(),
    }
    for section, allowed_keys in allowed.items():
        before_map = _diff_item_map(before, section)
        after_map = _diff_item_map(after, section)
        if before_map is None or after_map is None:
            return True
        all_keys = set(before_map) | set(after_map)
        if any(
            before_map.get(item_key) != after_map.get(item_key)
            for item_key in all_keys - allowed_keys
        ):
            return True

    before_readme = _diff_record(before, "project_readme")
    after_readme = _diff_record(after, "project_readme")
    if kind == "readme":
        return False
    return before_readme != after_readme


def _planner_status(value: dict[str, Any] | None) -> str:
    if not isinstance(value, dict):
        return "unrecognized_response"
    status = value.get("status")
    known_statuses = {
        "preview",
        "confirmation_required",
        "plan_changed",
        "blocked",
        "success",
        "success_with_warning",
        "partial_success",
        "partial_or_uncertain",
        "completed",
        "uncertain",
        "failed_no_change",
        "effect_observed_after_write_error",
        "read_failed",
        "read_failed_before_write",
        "invalid_request",
    }
    if isinstance(status, str) and status in known_statuses:
        return status
    if value.get("error"):
        return "error_response"
    if isinstance(value.get("node_id"), str):
        return "resource_response"
    return "unrecognized_response"


async def _read_plan_diff(app: "IAppContext", plan: LabPlanV1) -> dict[str, Any] | None:
    try:
        return _json_record(await lab_plan_diff_impl(app, plan))
    except Exception:
        return None


async def _apply_planned_step(
    app: "IAppContext",
    plan: LabPlanV1,
    baseline: dict[str, Any],
    *,
    kind: str,
    key: str,
    section: str,
    preview_call: Callable[[], Awaitable[Any]],
    confirm_call: Callable[[str], Awaitable[Any]],
    accepted_statuses: set[str],
    dependent_link_keys: set[str] | None = None,
) -> tuple[str, dict[str, Any] | None, dict[str, Any]]:
    """Run one existing preview/confirm planner under the current whole-lab diff."""
    try:
        preview_raw = await preview_call()
        if isinstance(preview_raw, tuple) and preview_raw:
            preview_raw = preview_raw[0]
        preview = _json_record(preview_raw)
    except Exception as exc:
        return "failed", None, {"planner_status": type(exc).__name__}

    local_hash = preview.get("plan_sha256") if isinstance(preview, dict) else None
    if (
        not isinstance(local_hash, str)
        or re.fullmatch(r"[a-fA-F0-9]{64}", local_hash) is None
        or _planner_status(preview) != "preview"
    ):
        return "failed", None, {"planner_status": _planner_status(preview)}

    fresh = await _read_plan_diff(app, plan)
    fresh_hash = _diff_hash(fresh)
    baseline_hash = _diff_hash(baseline)
    if fresh is None or fresh_hash is None:
        return "uncertain", fresh, {"planner_status": "global_diff_unavailable_before_confirm"}
    if baseline_hash is None or not hmac.compare_digest(fresh_hash, baseline_hash):
        return "not_attempted", fresh, {"planner_status": "global_diff_changed_before_confirm"}

    try:
        applied_raw = await confirm_call(local_hash.casefold())
        if isinstance(applied_raw, tuple) and applied_raw:
            applied_raw = applied_raw[0]
        applied = _json_record(applied_raw)
    except Exception as exc:
        applied = {"status": type(exc).__name__}

    after = await _read_plan_diff(app, plan)
    after_hash = _diff_hash(after)
    if after is None or after_hash is None:
        return "uncertain", after, {"planner_status": _planner_status(applied), "readback": "unavailable"}
    if _unexpected_diff_delta(
        baseline,
        after,
        kind=kind,
        key=key,
        dependent_link_keys=dependent_link_keys,
    ):
        return "uncertain", after, {"planner_status": _planner_status(applied), "readback": "unexpected_unrelated_change"}

    target = _diff_record(after, section, key)
    if target is None:
        return "uncertain", after, {"planner_status": _planner_status(applied), "readback": "target_missing_from_diff"}
    if target.get("status") in accepted_statuses:
        baseline.clear()
        baseline.update(after)
        return "completed", after, {
            "planner_status": _planner_status(applied),
            "target_status": target.get("status"),
            "target": target,
        }
    if target.get("status") in {"blocked", "conflict", "unknown"}:
        return "uncertain", after, {
            "planner_status": _planner_status(applied),
            "target_status": target.get("status"),
        }
    return "failed", after, {
        "planner_status": _planner_status(applied),
        "target_status": target.get("status"),
    }


def _operation_result(kind: str, key: str, status: str, **details: Any) -> dict[str, Any]:
    result: dict[str, Any] = {"kind": kind, "key": key, "status": status}
    for name in ("node_id", "link_id", "drawing_id"):
        canonical_id = _canonical_uuid(details.get(name))
        if canonical_id is not None:
            result[name] = canonical_id
    for name in ("planner_status", "reason", "stages"):
        if name in details and details[name] is not None:
            result[name] = details[name]
    return result


async def lab_plan_apply_impl(
    app: "IAppContext",
    value: LabPlanV1 | dict[str, Any],
    *,
    confirm: bool,
    expected_diff_sha256: str | None,
    select_current_project: Callable[..., Awaitable[Any]],
) -> str:
    """Apply the structural portion of a lab plan through existing guarded planners."""
    try:
        plan = value if isinstance(value, LabPlanV1) else LabPlanV1.model_validate(value)
        _canonical_plan(plan)
    except ValidationError as exc:
        issues = [
            {key: issue[key] for key in ("loc", "msg", "type") if key in issue}
            for issue in exc.errors(include_input=False)
        ]
        return json.dumps(
            {"status": "invalid_plan", "issues": issues, "read_only": True},
            ensure_ascii=False,
            indent=2,
        )
    except (TypeError, ValueError, OverflowError):
        return json.dumps(
            {"status": "invalid_plan", "message": "The plan is not canonical JSON or exceeds the supported size limit.", "read_only": True},
            ensure_ascii=False,
            indent=2,
        )

    current = await _read_plan_diff(app, plan)
    current_hash = _diff_hash(current)
    if current is None or current_hash is None:
        return json.dumps(
            {
                "status": "uncertain",
                "read_only": True,
                "message": "A complete current lab diff could not be read; no mutation was attempted.",
            },
            ensure_ascii=False,
            indent=2,
        )
    response_base = {
        "read_only": not confirm,
        "target": current.get("target"),
        "diff_sha256": current_hash,
        "diff": current.get("diff"),
        "deferred_intents": {
            "configurations": len(plan.configurations),
            "verifications": len(plan.verifications),
            "status": "not_executable_until_E1_E2",
        },
        "warnings": [
            "GNS3 changes are sequential and do not form a transaction; completed changes are not rolled back.",
            "Controller reads are separate requests and the final read can still race with another controller client.",
            "A process restart invalidates the process-local global and planner fingerprints.",
            "Configuration and verification intents are reported as deferred until E1/E2 are implemented.",
        ],
    }
    if _diff_has_blockers(current):
        return json.dumps(
            response_base
            | {
                "status": "blocked",
                "read_only": True,
                "message": "A blocker, conflict, or unknown state exists in the initial diff; no writes were attempted.",
            },
            ensure_ascii=False,
            indent=2,
        )
    if not confirm:
        return json.dumps(
            response_base
            | {
                "status": "confirmation_required",
                "message": "Review the full diff, then repeat action='apply' with confirm=True and this exact diff_sha256.",
                "confirmation": {"required": True, "scope": "entire current lab diff"},
            },
            ensure_ascii=False,
            indent=2,
        )
    if not isinstance(expected_diff_sha256, str) or re.fullmatch(
        r"[a-fA-F0-9]{64}", expected_diff_sha256
    ) is None:
        return json.dumps(
            response_base
            | {
                "status": "confirmation_required",
                "message": "A 64-character expected_diff_sha256 from the latest diff is required.",
            },
            ensure_ascii=False,
            indent=2,
        )
    if not hmac.compare_digest(expected_diff_sha256.casefold(), current_hash):
        return json.dumps(
            response_base
            | {
                "status": "plan_changed",
                "message": "The supplied global fingerprint is stale; review the latest diff and confirm it again.",
            },
            ensure_ascii=False,
            indent=2,
        )

    baseline = dict(current)
    outcomes: list[dict[str, Any]] = []
    steps: list[tuple[str, str]] = []
    if isinstance(plan.project, CreateProjectTarget):
        steps.append(("project.create", "project"))
    steps.append(("project.open_select", "project"))
    steps.extend(("node", item.key) for item in plan.nodes)
    steps.extend(("link", item.key) for item in plan.links)
    steps.extend(("note", item.key) for item in plan.notes)
    if plan.project_readme is not None:
        steps.append(("project_readme", "project_readme"))

    async def stop(
        index: int,
        kind: str,
        key: str,
        status: str,
        reason: str,
        planner_status: str | None = None,
        latest: dict[str, Any] | None = None,
    ) -> str:
        outcomes.append(_operation_result(kind, key, status, reason=reason, planner_status=planner_status))
        outcomes.extend(
            _operation_result(
                remaining_kind,
                remaining_key,
                "not_attempted",
                reason="A preceding operation failed, became uncertain, or observed a changed global diff.",
            )
            for remaining_kind, remaining_key in steps[index + 1 :]
        )
        response = response_base | {
            "status": "partial" if any(item["status"] == "completed" for item in outcomes) else status,
            "read_only": False,
            "message": reason,
            "operations": outcomes,
            "last_verified_diff_sha256": _diff_hash(latest) or _diff_hash(baseline),
            "resume": "Run action='diff' again and confirm the newly returned diff_sha256 before resuming.",
        }
        if latest is not None:
            response["target"] = latest.get("target")
            response["diff_sha256"] = _diff_hash(latest)
            response["diff"] = latest.get("diff")
        return json.dumps(response, ensure_ascii=False, indent=2)

    project_step_index = 0
    if isinstance(plan.project, CreateProjectTarget):
        project = _diff_record(baseline, "project") or {}
        if project.get("status") == "create":
            target = plan.project
            step_index = project_step_index
            status, latest, detail = await _apply_planned_step(
                app,
                plan,
                baseline,
                kind="project_create",
                key="project",
                section="project",
                preview_call=lambda: create_project_impl(
                    app.gns3,
                    target.name,
                    target.path,
                    confirm=False,
                    current_project_id=app.current_project_id,
                ),
                confirm_call=lambda local_hash: create_project_impl(
                    app.gns3,
                    target.name,
                    target.path,
                    confirm=True,
                    expected_plan_sha256=local_hash,
                    current_project_id=app.current_project_id,
                ),
                accepted_statuses={"open_candidate", "already_satisfied"},
            )
            created_project = _diff_record(latest, "project") if latest else None
            if status != "completed" or not created_project or not _canonical_uuid(created_project.get("project_id")):
                return await stop(
                    step_index,
                    "project.create",
                    "project",
                    status,
                    "Project creation was not verified; inspect the project inventory before retrying.",
                    detail.get("planner_status"),
                    latest,
                )
            outcomes.append(
                _operation_result(
                    "project.create",
                    "project",
                    "completed",
                    planner_status=detail.get("planner_status"),
                )
            )
        else:
            outcomes.append(_operation_result("project.create", "project", "already_satisfied"))
        project_step_index += 1

    project = _diff_record(baseline, "project") or {}
    project_id = _canonical_uuid(project.get("project_id"))
    if not project_id:
        return await stop(
            project_step_index,
            "project.open_select",
            "project",
            "uncertain",
            "The current diff has no usable project ID; no topology operation was attempted.",
            latest=baseline,
        )
    if project.get("status") == "already_satisfied":
        outcomes.append(_operation_result("project.open_select", "project", "already_satisfied"))
    elif project.get("status") == "open_candidate":
        controller_status = project.get("controller_status")
        if controller_status == "opened":
            fresh = await _read_plan_diff(app, plan)
            if _diff_hash(fresh) != _diff_hash(baseline):
                return await stop(
                    project_step_index,
                    "project.open_select",
                    "project",
                    "not_attempted",
                    "The global diff changed before the project context could be selected.",
                    "global_diff_changed_before_select",
                    fresh,
                )
            try:
                await select_current_project(app, project_id)
            except Exception as exc:
                return await stop(
                    project_step_index,
                    "project.open_select",
                    "project",
                    "failed",
                    "The project is open, but this MCP process could not select it.",
                    type(exc).__name__,
                    baseline,
                )
            latest = await _read_plan_diff(app, plan)
            latest_project = _diff_record(latest, "project")
            if (
                latest_project
                and latest_project.get("status") == "already_satisfied"
                and not _unexpected_diff_delta(fresh, latest, kind="project_open")
            ):
                baseline.clear()
                baseline.update(latest)
                outcomes.append(_operation_result("project.open_select", "project", "completed"))
            else:
                return await stop(
                    project_step_index,
                    "project.open_select",
                    "project",
                    "uncertain",
                    "Project selection could not be verified by a fresh global diff.",
                    "selection_readback_failed",
                    latest,
                )
        elif controller_status == "closed":
            fresh = await _read_plan_diff(app, plan)
            if _diff_hash(fresh) != _diff_hash(baseline):
                return await stop(
                    project_step_index,
                    "project.open_select",
                    "project",
                    "not_attempted",
                    "The global diff changed before opening the project.",
                    "global_diff_changed_before_open",
                    fresh,
                )
            try:
                _, opened_id = await open_project_impl(app.gns3, project_id=project_id)
            except Exception as exc:
                opened_id = ""
                open_error = type(exc).__name__
            else:
                open_error = None
            latest = await _read_plan_diff(app, plan)
            opened_project = _diff_record(latest, "project") if latest else None
            if (
                not opened_project
                or opened_project.get("controller_status") != "opened"
                or _canonical_uuid(opened_project.get("project_id")) != project_id
                or (opened_id and _canonical_uuid(opened_id) != project_id)
                or _unexpected_diff_delta(baseline, latest, kind="project_open")
            ):
                return await stop(
                    project_step_index,
                    "project.open_select",
                    "project",
                    "uncertain" if opened_project and opened_project.get("controller_status") == "opened" else "failed",
                    "The project open request could not be reconciled with the intended project.",
                    open_error or ("open_project_id_mismatch" if opened_id and _canonical_uuid(opened_id) != project_id else "open_readback_failed"),
                    latest,
                )
            try:
                await select_current_project(app, project_id)
            except Exception as exc:
                return await stop(
                    project_step_index,
                    "project.open_select",
                    "project",
                    "failed",
                    "GNS3 opened the project, but this MCP process could not select it.",
                    type(exc).__name__,
                    latest,
                )
            selected = await _read_plan_diff(app, plan)
            selected_project = _diff_record(selected, "project") if selected else None
            if (
                not selected_project
                or selected_project.get("status") != "already_satisfied"
                or _unexpected_diff_delta(latest, selected, kind="project_open")
            ):
                return await stop(
                    project_step_index,
                    "project.open_select",
                    "project",
                    "uncertain",
                    "Project selection could not be verified by a fresh global diff.",
                    "selection_readback_failed",
                    selected,
                )
            baseline.clear()
            baseline.update(selected)
            outcomes.append(_operation_result("project.open_select", "project", "completed"))
        else:
            return await stop(
                project_step_index,
                "project.open_select",
                "project",
                "uncertain",
                "Project controller state is not known to be open or closed.",
                "unknown_project_lifecycle_state",
                baseline,
            )
    else:
        return await stop(
            project_step_index,
            "project.open_select",
            "project",
            "uncertain",
            "Project state is not ready for topology changes.",
            "unexpected_project_diff_state",
            baseline,
        )
    project_step_index += 1

    node_specs = {item.key: item for item in plan.nodes}
    link_specs = {item.key: item for item in plan.links}
    for index, node in enumerate(plan.nodes, start=project_step_index):
        item = _diff_record(baseline, "nodes", node.key)
        state = item.get("status") if item else "unknown"
        stages: list[dict[str, Any]] = []
        if state == "already_satisfied":
            outcomes.append(_operation_result("node", node.key, "already_satisfied", node_id=item.get("node_id")))
            continue
        if state == "create":
            async def preview_create(node: LabNodeSpec = node) -> Any:
                return await node_create_plan_impl(
                    app.gns3, project_id, None, node.x, node.y, node.name, node.compute_id,
                    node.properties or None, template_id=str(node.template_id), confirm=False,
                )

            async def apply_create(local_hash: str, node: LabNodeSpec = node) -> Any:
                return await node_create_plan_impl(
                    app.gns3, project_id, None, node.x, node.y, node.name, node.compute_id,
                    node.properties or None, template_id=str(node.template_id), confirm=True,
                    expected_plan_sha256=local_hash,
                )

            dependent_links = {
                link.key for link in plan.links
                if node.key in {link.endpoint_a.node_key, link.endpoint_b.node_key}
            }
            stage_status, latest, detail = await _apply_planned_step(
                app, plan, baseline, kind="node", key=node.key, section="nodes",
                preview_call=preview_create, confirm_call=apply_create,
                accepted_statuses={"already_satisfied", "update_candidate"},
                dependent_link_keys=dependent_links,
            )
            stages.append({"action": "create", "status": stage_status, "planner_status": detail.get("planner_status")})
            if stage_status != "completed":
                return await stop(index, "node", node.key, stage_status, "Node creation did not reconcile to the declared node.", detail.get("planner_status"), latest)
            latest_node = _diff_record(latest or baseline, "nodes", node.key) or {}
            if latest_node.get("status") == "update_candidate":
                changed_keys = set(latest_node.get("changed_property_keys", []))
                properties = {key: node.properties[key] for key in changed_keys if key in node.properties}
                coordinates_changed = latest_node.get("coordinates_changed") is True

                async def preview_update_created() -> Any:
                    return await set_node_plan_impl(
                        app.gns3, project_id, node.name,
                        x=node.x if coordinates_changed else None,
                        y=node.y if coordinates_changed else None,
                        properties=properties or None,
                        confirm=False,
                    )

                async def apply_update_created(local_hash: str) -> Any:
                    return await set_node_plan_impl(
                        app.gns3, project_id, node.name,
                        x=node.x if coordinates_changed else None,
                        y=node.y if coordinates_changed else None,
                        properties=properties or None,
                        confirm=True,
                        expected_plan_sha256=local_hash,
                    )

                update_status, latest, update_detail = await _apply_planned_step(
                    app, plan, baseline, kind="node", key=node.key, section="nodes",
                    preview_call=preview_update_created, confirm_call=apply_update_created,
                    accepted_statuses={"already_satisfied"},
                )
                stages.append({"action": "apply_declared_settings", "status": update_status, "planner_status": update_detail.get("planner_status")})
                if update_status != "completed":
                    return await stop(index, "node", node.key, update_status, "The node exists, but its declared settings could not be verified; inspect it before resuming.", update_detail.get("planner_status"), latest)
            latest_node = _diff_record(baseline, "nodes", node.key) or {}
            outcomes.append(_operation_result("node", node.key, "completed", node_id=latest_node.get("node_id"), stages=stages))
        elif state == "update_candidate":
            changed_keys = set(item.get("changed_property_keys", [])) if item else set()
            properties = {key: node.properties[key] for key in changed_keys if key in node.properties}
            coordinates_changed = item.get("coordinates_changed") is True if item else False

            async def preview_update() -> Any:
                return await set_node_plan_impl(
                    app.gns3, project_id, node.name,
                    x=node.x if coordinates_changed else None,
                    y=node.y if coordinates_changed else None,
                    properties=properties or None,
                    confirm=False,
                )

            async def apply_update(local_hash: str) -> Any:
                return await set_node_plan_impl(
                    app.gns3, project_id, node.name,
                    x=node.x if coordinates_changed else None,
                    y=node.y if coordinates_changed else None,
                    properties=properties or None,
                    confirm=True,
                    expected_plan_sha256=local_hash,
                )

            stage_status, latest, detail = await _apply_planned_step(
                app, plan, baseline, kind="node", key=node.key, section="nodes",
                preview_call=preview_update, confirm_call=apply_update,
                accepted_statuses={"already_satisfied"},
            )
            if stage_status != "completed":
                return await stop(index, "node", node.key, stage_status, "Node settings did not reconcile to the declared values.", detail.get("planner_status"), latest)
            latest_node = _diff_record(baseline, "nodes", node.key) or {}
            outcomes.append(_operation_result("node", node.key, "completed", node_id=latest_node.get("node_id"), stages=[{"action": "apply_declared_settings", "status": "completed", "planner_status": detail.get("planner_status")}]))
        else:
            return await stop(index, "node", node.key, "failed", "Node state is not eligible for apply after dependency processing.", "unexpected_node_diff_state", baseline)

    index = project_step_index + len(plan.nodes)
    for link in plan.links:
        item = _diff_record(baseline, "links", link.key)
        state = item.get("status") if item else "unknown"
        if state == "already_satisfied":
            link_ids = item.get("link_ids") if item else None
            outcomes.append(_operation_result("link", link.key, "already_satisfied", link_id=link_ids[0] if isinstance(link_ids, list) and link_ids else None))
            index += 1
            continue
        if state != "create":
            return await stop(index, "link", link.key, "failed" if state == "dependency_pending" else "uncertain", "Link prerequisites did not resolve to a safe create operation.", f"link_diff_{state}", baseline)
        left = node_specs[link.endpoint_a.node_key]
        right = node_specs[link.endpoint_b.node_key]

        def _selector(port: LabPortSelector) -> tuple[str | int, int]:
            if port.port_name is not None:
                return port.port_name, 0
            return int(port.adapter_number), int(port.port_number)

        adapter_a, port_a = _selector(link.endpoint_a.port)
        adapter_b, port_b = _selector(link.endpoint_b.port)
        connection = {
            "action": "connect",
            "node_a": left.name,
            "node_b": right.name,
            "adapter_a": adapter_a,
            "port_a": port_a,
            "adapter_b": adapter_b,
            "port_b": port_b,
        }
        stage_status, latest, detail = await _apply_planned_step(
            app, plan, baseline, kind="link", key=link.key, section="links",
            preview_call=lambda connection=connection: link_batch_plan_impl(app.gns3, project_id, [connection]),
            confirm_call=lambda local_hash, connection=connection: link_batch_plan_impl(
                app.gns3, project_id, [connection], confirm=True, expected_plan_sha256=local_hash,
            ),
            accepted_statuses={"already_satisfied"},
        )
        if stage_status != "completed":
            return await stop(index, "link", link.key, stage_status, "Link creation did not reconcile to the declared endpoints.", detail.get("planner_status"), latest)
        link_record = _diff_record(baseline, "links", link.key) or {}
        link_ids = link_record.get("link_ids")
        outcomes.append(_operation_result("link", link.key, "completed", link_id=link_ids[0] if isinstance(link_ids, list) and link_ids else None, planner_status=detail.get("planner_status")))
        index += 1

    for note in plan.notes:
        item = _diff_record(baseline, "notes", note.key)
        state = item.get("status") if item else "unknown"
        if state == "already_satisfied":
            outcomes.append(_operation_result("note", note.key, "already_satisfied", drawing_id=item.get("drawing_id") if item else None))
            index += 1
            continue
        if state != "create":
            return await stop(index, "note", note.key, "failed" if state == "dependency_pending" else "uncertain", "Note prerequisites did not resolve to a safe create operation.", f"note_diff_{state}", baseline)
        request = {
            "drawing_type": "text",
            "x": note.x,
            "y": note.y,
            "z": note.z,
            "text": note.text,
            "font_size": note.font_size,
            "font_weight": "normal",
            "font_family": "Arial",
            "color": note.color,
        }
        stage_status, latest, detail = await _apply_planned_step(
            app, plan, baseline, kind="note", key=note.key, section="notes",
            preview_call=lambda request=request: drawing_plan_impl(app.gns3, project_id, "create", request),
            confirm_call=lambda local_hash, request=request: drawing_plan_impl(
                app.gns3, project_id, "create", request, confirm=True, expected_plan_sha256=local_hash,
            ),
            accepted_statuses={"already_satisfied"},
        )
        if stage_status != "completed":
            return await stop(index, "note", note.key, stage_status, "Note creation did not reconcile to the exact declared drawing.", detail.get("planner_status"), latest)
        note_record = _diff_record(baseline, "notes", note.key) or {}
        outcomes.append(_operation_result("note", note.key, "completed", drawing_id=note_record.get("drawing_id"), planner_status=detail.get("planner_status")))
        index += 1

    if plan.project_readme is not None:
        item = _diff_record(baseline, "project_readme")
        state = item.get("status") if item else "unknown"
        if state == "already_satisfied":
            outcomes.append(_operation_result("project_readme", "project_readme", "already_satisfied"))
        elif state in {"create", "update_candidate"}:
            stage_status, latest, detail = await _apply_planned_step(
                app, plan, baseline, kind="readme", key="project_readme", section="project_readme",
                preview_call=lambda: project_docs_plan_impl(app.gns3, project_id, plan.project_readme),
                confirm_call=lambda local_hash: project_docs_plan_impl(
                    app.gns3, project_id, plan.project_readme,
                    confirm=True, expected_plan_sha256=local_hash,
                ),
                accepted_statuses={"already_satisfied"},
            )
            if stage_status != "completed":
                return await stop(index, "project_readme", "project_readme", stage_status, "README update did not reconcile to the declared content fingerprint.", detail.get("planner_status"), latest)
            outcomes.append(_operation_result("project_readme", "project_readme", "completed", planner_status=detail.get("planner_status")))
        else:
            return await stop(index, "project_readme", "project_readme", "failed" if state == "dependency_pending" else "uncertain", "README state is not eligible for apply.", f"readme_diff_{state}", baseline)

    final_hash = _diff_hash(baseline)
    deferred = bool(plan.configurations or plan.verifications)
    return json.dumps(
        response_base
        | {
            "status": "partial" if deferred else "success",
            "read_only": False,
            "target": baseline.get("target"),
            "diff_sha256": final_hash,
            "last_verified_diff_sha256": final_hash,
            "diff": baseline.get("diff"),
            "operations": outcomes,
            "message": "Structural lab plan is satisfied." if not deferred else "Structural lab plan is satisfied; guest configuration and verification intents remain deferred until E1/E2.",
            "resume": None,
        },
        ensure_ascii=False,
        indent=2,
    )


def lab_plan_validate_impl(value: LabPlanV1 | dict[str, Any]) -> str:
    """Validate and fingerprint a declarative plan without reading or changing GNS3."""
    try:
        plan = value if isinstance(value, LabPlanV1) else LabPlanV1.model_validate(value)
        _, plan_sha256 = _canonical_plan(plan)
        summary = _redacted_summary(plan)
        summary_size = len(json.dumps(summary, ensure_ascii=False).encode("utf-8"))
        if summary_size > _MAX_PLAN_BYTES:
            raise ValueError("redacted plan summary exceeds the output size limit")
    except ValidationError as exc:
        issues = [
            {key: issue[key] for key in ("loc", "msg", "type") if key in issue}
            for issue in exc.errors(include_input=False)
        ]
        return create_error_response(
            error="Invalid declarative lab plan",
            error_code=ErrorCode.INVALID_PARAMETER.value,
            details=json.dumps(issues, ensure_ascii=False),
            suggested_action="Correct the versioned plan schema and retry validation; no GNS3 state was read or changed.",
        )
    except (TypeError, ValueError, OverflowError):
        return create_error_response(
            error="Invalid declarative lab plan",
            error_code=ErrorCode.INVALID_PARAMETER.value,
            details="The plan contains values that are not canonical JSON or exceeds the supported size limit.",
            suggested_action="Remove unsupported values or reduce the plan to at most 1 MiB; no GNS3 state was read or changed.",
        )

    return json.dumps(
        {
            "status": "valid",
            "schema_version": plan.schema_version,
            "desired_plan_sha256": plan_sha256,
            "summary": summary,
            "execution": {
                "performed": False,
                "scope": "schema validation only; no controller, compute, console, SSH, or filesystem access",
                "deferred_intents": {
                    "configurations": len(plan.configurations),
                    "verifications": len(plan.verifications),
                    "reason": "These require the structured workflow and wait engines tracked by E1/E2.",
                },
            },
        },
        indent=2,
        ensure_ascii=False,
    )
