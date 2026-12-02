"""Strict structured outputs for bounded GNS3 marker inventories."""

from __future__ import annotations

import json
from typing import Annotated, Literal, Union

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StrictStr,
    ValidationError,
    model_serializer,
    model_validator,
)


_UUID_PATTERN = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
_MAX_OUTPUT_BYTES = 2 * 1024 * 1024
_DEFINITION_OUTPUT_MAX_BYTES = 64 * 1024
_LINK_MARKER_MAX_RECORDS = 128
_PROJECT_MARKER_MAX_RECORDS = 5_000
_DEFINITION_MAX_RECORDS = 256


class _MarkerOutputModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        serialized = handler(self)
        if not isinstance(serialized, dict):
            return serialized
        return {key: value for key, value in serialized.items() if key in self.model_fields_set}


MarkerUuid = Annotated[
    StrictStr,
    Field(pattern=_UUID_PATTERN, min_length=36, max_length=36),
]
MarkerName = Annotated[
    StrictStr,
    Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,38}$", min_length=1, max_length=39),
]
MarkerBpf = Annotated[StrictStr, Field(max_length=4096)]
MarkerText = Annotated[StrictStr, Field(max_length=512)]


class MarkerLinkTargetOutput(_MarkerOutputModel):
    project_id: MarkerUuid
    link_id: MarkerUuid


class MarkerProjectTargetOutput(_MarkerOutputModel):
    project_id: MarkerUuid


class MarkerLinkItemOutput(_MarkerOutputModel):
    marker_name: MarkerName
    bpf: MarkerBpf
    tag: StrictInt | None = None
    enabled: StrictBool = True
    color: Annotated[StrictStr, Field(max_length=64)] | None = None
    highlight_duration: Annotated[StrictInt, Field(ge=1, le=2_147_483_647)] | None = None
    capture_node_id: MarkerUuid | None = None
    direction: Literal["tx", "rx", "both"] | None = None
    data_link_type: Annotated[StrictStr, Field(max_length=64)] | None = None
    inherited_from: MarkerName | None = None


class MarkerProjectItemOutput(_MarkerOutputModel):
    link_id: MarkerUuid
    marker_name: MarkerName
    bpf: MarkerBpf
    tag: StrictInt | None = None
    enabled: StrictBool = True
    color: Annotated[StrictStr, Field(max_length=64)] | None = None
    highlight_duration: Annotated[StrictInt, Field(ge=1, le=2_147_483_647)] | None = None
    capture_node_id: MarkerUuid | None = None
    direction: Literal["tx", "rx", "both"] | None = None
    data_link_type: Annotated[StrictStr, Field(max_length=64)] | None = None
    inherited_from: MarkerName | None = None
    node_id: MarkerUuid | None = None


class MarkerDefinitionItemOutput(_MarkerOutputModel):
    definition_name: MarkerName
    bpf: MarkerBpf
    tag: StrictInt | None = None
    direction: Literal["tx", "rx", "both"] | None = None
    color: Annotated[StrictStr, Field(max_length=64)] | None = None
    highlight_duration: Annotated[StrictInt, Field(ge=1, le=2_147_483_647)] | None = None
    data_link_type: Annotated[StrictStr, Field(max_length=64)] | None = None
    paused: StrictBool = False
    link_ids: Annotated[list[MarkerUuid], Field(max_length=_PROJECT_MARKER_MAX_RECORDS)]

    @model_validator(mode="after")
    def validate_link_ids(self):
        if len(set(self.link_ids)) != len(self.link_ids) or self.link_ids != sorted(self.link_ids):
            raise ValueError("marker definition link IDs must be sorted and unique")
        return self


class MarkerInventoryLimitsOutput(_MarkerOutputModel):
    response_bytes: Literal[2_097_152]
    project_records: Literal[5_000]
    link_markers: Literal[128]
    definitions: Literal[256]
    output_bytes: Literal[2_097_152]


class MarkerLinkInventoryOutput(_MarkerOutputModel):
    status: Literal["ok"]
    action: Literal["link"]
    target: MarkerLinkTargetOutput
    count: Annotated[StrictInt, Field(ge=0, le=_LINK_MARKER_MAX_RECORDS)]
    items: Annotated[list[MarkerLinkItemOutput], Field(max_length=_LINK_MARKER_MAX_RECORDS)]
    snapshot_atomic: Literal[False]
    limits: MarkerInventoryLimitsOutput

    @model_validator(mode="after")
    def validate_item_count(self):
        if self.count != len(self.items):
            raise ValueError("marker inventory count does not match its items")
        return self


class MarkerProjectInventoryOutput(_MarkerOutputModel):
    status: Literal["ok"]
    action: Literal["project"]
    target: MarkerProjectTargetOutput
    count: Annotated[StrictInt, Field(ge=0, le=_PROJECT_MARKER_MAX_RECORDS)]
    items: Annotated[list[MarkerProjectItemOutput], Field(max_length=_PROJECT_MARKER_MAX_RECORDS)]
    snapshot_atomic: Literal[False]
    limits: MarkerInventoryLimitsOutput

    @model_validator(mode="after")
    def validate_item_count(self):
        if self.count != len(self.items):
            raise ValueError("marker inventory count does not match its items")
        return self


class MarkerDefinitionInventoryOutput(_MarkerOutputModel):
    status: Literal["ok"]
    action: Literal["definitions"]
    target: MarkerProjectTargetOutput
    count: Annotated[StrictInt, Field(ge=0, le=_DEFINITION_MAX_RECORDS)]
    items: Annotated[list[MarkerDefinitionItemOutput], Field(max_length=_DEFINITION_MAX_RECORDS)]
    snapshot_atomic: Literal[False]
    limits: MarkerInventoryLimitsOutput

    @model_validator(mode="after")
    def validate_item_count(self):
        if self.count != len(self.items):
            raise ValueError("marker inventory count does not match its items")
        return self


class MarkerInventoryInvalidInputOutput(_MarkerOutputModel):
    status: Literal["invalid_input"]
    failure_category: Literal[
        "unsupported_marker_action",
        "link_id_required",
        "link_id_not_allowed_for_action",
        "invalid_target_uuid",
    ]


class MarkerInventoryTimedOutOutput(_MarkerOutputModel):
    status: Literal["timed_out"]
    failure_category: Literal["marker_inventory_timeout", "marker_inventory_deadline"]


class MarkerInventoryInvalidResponseOutput(_MarkerOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal[
        "marker_inventory_schema_mismatch",
        "marker_inventory_exceeded_response_limit",
        "marker_output_over_limit",
        "marker_output_invalid",
    ]


class MarkerInventoryForbiddenOutput(_MarkerOutputModel):
    status: Literal["forbidden"]
    failure_category: Literal[
        "link_audit_privilege_required", "project_audit_privilege_required"
    ]


class MarkerInventoryNotFoundOutput(_MarkerOutputModel):
    status: Literal["not_found"]
    failure_category: Literal[
        "link_not_found_or_project_not_open", "marker_project_not_found"
    ]


class MarkerInventoryReadErrorOutput(_MarkerOutputModel):
    status: Literal["read_error"]
    failure_category: MarkerText


MarkerInventoryOutput = Union[
    MarkerLinkInventoryOutput,
    MarkerProjectInventoryOutput,
    MarkerDefinitionInventoryOutput,
    MarkerInventoryInvalidInputOutput,
    MarkerInventoryTimedOutOutput,
    MarkerInventoryInvalidResponseOutput,
    MarkerInventoryForbiddenOutput,
    MarkerInventoryNotFoundOutput,
    MarkerInventoryReadErrorOutput,
]


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"unsupported JSON constant: {value}")


def _reject_duplicate_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _invalid_marker_output(category: str = "marker_output_invalid") -> MarkerInventoryInvalidResponseOutput:
    return MarkerInventoryInvalidResponseOutput(
        status="invalid_response", failure_category=category
    )


def structure_marker_inventory_output(
    value: str,
    requested_action: Literal["link", "project", "definitions"],
) -> MarkerInventoryOutput:
    """Validate one bounded marker inventory result without echoing malformed JSON."""
    try:
        if not isinstance(value, str):
            raise ValueError("marker output must be JSON text")
        if len(value.encode("utf-8")) > _MAX_OUTPUT_BYTES:
            return _invalid_marker_output("marker_output_over_limit")
        payload = json.loads(
            value,
            object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=_reject_json_constant,
        )
        if not isinstance(payload, dict):
            raise ValueError("marker output must be a JSON object")
        fields = set(payload)
        if fields == {
            "status",
            "action",
            "target",
            "count",
            "items",
            "snapshot_atomic",
            "limits",
        }:
            output_type = {
                "link": MarkerLinkInventoryOutput,
                "project": MarkerProjectInventoryOutput,
                "definitions": MarkerDefinitionInventoryOutput,
            }[requested_action]
            return output_type.model_validate(payload, strict=True)
        if fields != {"status", "failure_category"}:
            raise ValueError("marker output has an unsupported field set")
        status = payload.get("status")
        error_types = {
            "invalid_input": MarkerInventoryInvalidInputOutput,
            "timed_out": MarkerInventoryTimedOutOutput,
            "invalid_response": MarkerInventoryInvalidResponseOutput,
            "forbidden": MarkerInventoryForbiddenOutput,
            "not_found": MarkerInventoryNotFoundOutput,
            "read_error": MarkerInventoryReadErrorOutput,
        }
        error_type = error_types.get(status)
        if error_type is None:
            raise ValueError("marker output has an unsupported status")
        result = error_type.model_validate(payload, strict=True)
        if isinstance(result, MarkerInventoryForbiddenOutput):
            expected = (
                "link_audit_privilege_required"
                if requested_action == "link"
                else "project_audit_privilege_required"
            )
            if result.failure_category != expected:
                raise ValueError("marker forbidden category does not match the inventory action")
        if isinstance(result, MarkerInventoryNotFoundOutput):
            expected = (
                "link_not_found_or_project_not_open"
                if requested_action == "link"
                else "marker_project_not_found"
            )
            if result.failure_category != expected:
                raise ValueError("marker not-found category does not match the inventory action")
        if isinstance(result, MarkerInventoryInvalidInputOutput):
            if requested_action == "link" and result.failure_category == "link_id_not_allowed_for_action":
                raise ValueError("marker link input error does not match its inventory action")
            if requested_action != "link" and result.failure_category == "link_id_required":
                raise ValueError("marker project input error does not match its inventory action")
            if result.failure_category == "unsupported_marker_action":
                raise ValueError("marker inventory action must be one of the supported literals")
        return result
    except (UnicodeEncodeError, ValueError, TypeError, RecursionError, ValidationError):
        return _invalid_marker_output()


MarkerSha256 = Annotated[
    StrictStr,
    Field(pattern=r"^[0-9a-f]{64}$", min_length=64, max_length=64),
]
MarkerMutationText = Annotated[StrictStr, Field(max_length=2048)]
MarkerMutationBlocker = Annotated[StrictStr, Field(min_length=1, max_length=256)]
MarkerMutationErrorType = Annotated[StrictStr, Field(min_length=1, max_length=128)]


class MarkerMutationProjectOutput(_MarkerOutputModel):
    project_id: MarkerUuid
    status: Annotated[StrictStr, Field(min_length=1, max_length=64)]
    locked: StrictBool


class MarkerMutationTargetOutput(_MarkerOutputModel):
    project_id: MarkerUuid
    link_id: MarkerUuid


class MarkerPrivateMarkerTargetOutput(MarkerMutationTargetOutput):
    marker_name: MarkerName


class MarkerCreateEndpointOutput(_MarkerOutputModel):
    node_id: MarkerUuid
    node_type: Annotated[StrictStr, Field(min_length=1, max_length=64)]
    status: Literal["started", "stopped", "suspended", "starting", "stopping"] | None
    adapter_number: Annotated[StrictInt, Field(ge=0)]
    port_number: Annotated[StrictInt, Field(ge=0)]


class MarkerCreateLinkOutput(_MarkerOutputModel):
    link_id: MarkerUuid
    link_type: Literal["ethernet", "serial"] | None
    endpoints: Annotated[list[MarkerCreateEndpointOutput], Field(max_length=2)]

    @model_validator(mode="after")
    def require_both_endpoints(self):
        if len(self.endpoints) != 2:
            raise ValueError("marker link summary requires both endpoints")
        return self


class MarkerPrivateLinkOutput(_MarkerOutputModel):
    link_id: MarkerUuid
    link_type: Literal["ethernet", "serial"] | None
    endpoint_node_ids: Annotated[list[MarkerUuid], Field(max_length=2)]

    @model_validator(mode="after")
    def require_both_endpoints(self):
        if len(self.endpoint_node_ids) != 2:
            raise ValueError("marker link summary requires both endpoint IDs")
        return self


class MarkerCreateRequestOutput(_MarkerOutputModel):
    marker_name: MarkerName
    bpf: MarkerBpf
    capture_node_id: MarkerUuid
    tag: Annotated[StrictInt, Field(ge=0, le=2_147_483_647)] | None = None
    color: Annotated[StrictStr, Field(pattern=r"^#[0-9A-Fa-f]{6}$")] | None = None
    highlight_duration: Annotated[StrictInt, Field(ge=1, le=86_400_000)] | None = None
    direction: Literal["tx", "rx", "both"]
    data_link_type: Literal[
        "DLT_EN10MB",
        "DLT_C_HDLC",
        "DLT_PPP_SERIAL",
        "DLT_FRELAY",
        "DLT_ATM_RFC1483",
    ]


class MarkerBeforeOutput(_MarkerOutputModel):
    marker_name: MarkerName
    inherited: StrictBool


class MarkerUpdateFieldsOutput(_MarkerOutputModel):
    bpf: MarkerBpf | None = None
    tag: Annotated[StrictInt, Field(ge=0, le=2_147_483_647)] | None = None
    enabled: StrictBool | None = None
    color: Annotated[StrictStr, Field(pattern=r"^#[0-9A-Fa-f]{6}$")] | None = None
    highlight_duration: Annotated[StrictInt, Field(ge=1, le=86_400_000)] | None = None
    direction: Literal["tx", "rx", "both"] | None = None

    @model_validator(mode="after")
    def reject_null_values(self):
        if any(getattr(self, name) is None for name in self.model_fields_set):
            raise ValueError("marker update fields omit null values")
        return self


class MarkerPrivatePlanBase(_MarkerOutputModel):
    status: Literal["blocked", "ready_for_confirmation", "confirmation_required", "plan_changed"]
    message: MarkerMutationText
    server: Annotated[StrictStr, Field(min_length=1, max_length=2048)]
    project: MarkerMutationProjectOutput
    side_effects: Annotated[list[MarkerMutationText], Field(max_length=8)]
    blockers: Annotated[list[MarkerMutationBlocker], Field(max_length=64)]
    plan_sha256: MarkerSha256
    confirmation_required: StrictBool
    confirmation_scope: Annotated[StrictStr, Field(min_length=1, max_length=256)]
    next_action: MarkerMutationText | None
    snapshot_atomic: Literal[False]

    @model_validator(mode="after")
    def validate_confirmation_state(self):
        if self.confirmation_required != (self.status == "ready_for_confirmation"):
            raise ValueError("marker preview confirmation flag does not match its status")
        if (self.next_action is not None) != self.confirmation_required:
            raise ValueError("marker preview next action does not match confirmation state")
        if self.status == "blocked" and not self.blockers:
            raise ValueError("blocked marker previews require a blocker")
        if self.status != "blocked" and self.blockers:
            raise ValueError("unblocked marker previews cannot report blockers")
        return self


class MarkerCreatePlanOutput(MarkerPrivatePlanBase):
    action: Literal["create"]
    target: MarkerMutationTargetOutput
    link: MarkerCreateLinkOutput
    requested_marker: MarkerCreateRequestOutput
    markers_before: Annotated[list[MarkerBeforeOutput], Field(max_length=_LINK_MARKER_MAX_RECORDS)]

    @model_validator(mode="after")
    def validate_target_identity(self):
        if self.target.project_id != self.project.project_id or self.target.link_id != self.link.link_id:
            raise ValueError("marker create target does not match its preview")
        if self.requested_marker.marker_name in {item.marker_name for item in self.markers_before}:
            raise ValueError("marker create preview contains its requested name already")
        if self.requested_marker.capture_node_id not in {
            endpoint.node_id for endpoint in self.link.endpoints
        }:
            raise ValueError("marker create observer is not a target-link endpoint")
        return self


class MarkerUpdatePlanOutput(MarkerPrivatePlanBase):
    status: Literal[
        "blocked", "unchanged", "ready_for_confirmation", "confirmation_required", "plan_changed"
    ]
    action: Literal["update"]
    target: MarkerPrivateMarkerTargetOutput
    link: MarkerPrivateLinkOutput
    marker_before: MarkerLinkItemOutput
    requested_changes: MarkerUpdateFieldsOutput
    effective_changes: MarkerUpdateFieldsOutput

    @model_validator(mode="after")
    def validate_update_state(self):
        if self.target.project_id != self.project.project_id or self.target.link_id != self.link.link_id:
            raise ValueError("marker update target does not match its preview")
        if self.target.marker_name != self.marker_before.marker_name:
            raise ValueError("marker update target does not match the observed marker")
        if self.status == "unchanged":
            if self.confirmation_required or self.next_action is not None or self.blockers:
                raise ValueError("unchanged marker preview cannot require confirmation or report blockers")
            if self.effective_changes.model_fields_set:
                raise ValueError("unchanged marker preview cannot contain effective changes")
        if self.effective_changes.model_fields_set - self.requested_changes.model_fields_set:
            raise ValueError("effective marker changes must be part of the requested patch")
        return self


class MarkerDeletePlanOutput(MarkerPrivatePlanBase):
    action: Literal["delete"]
    target: MarkerPrivateMarkerTargetOutput
    link: MarkerPrivateLinkOutput
    marker_before: MarkerLinkItemOutput

    @model_validator(mode="after")
    def validate_target_identity(self):
        if self.target.project_id != self.project.project_id or self.target.link_id != self.link.link_id:
            raise ValueError("marker delete target does not match its preview")
        if self.target.marker_name != self.marker_before.marker_name:
            raise ValueError("marker delete target does not match the observed marker")
        return self


class MarkerPrivateOutcomeBase(_MarkerOutputModel):
    status: Literal["acknowledged", "failed", "uncertain"]
    message: MarkerMutationText
    controller_acknowledged: StrictBool
    http_status: Annotated[StrictInt, Field(ge=100, le=599)] | None
    error_type: MarkerMutationErrorType | None
    readback_error_type: MarkerMutationErrorType | None
    snapshot_atomic: Literal[False]
    plan_sha256: MarkerSha256
    next_action: Annotated[StrictStr, Field(min_length=1, max_length=1024)]


class MarkerCreateOutcomeOutput(MarkerPrivateOutcomeBase):
    action: Literal["create"]
    target: MarkerMutationTargetOutput
    marker_state_matches: StrictBool
    marker_observed: MarkerLinkItemOutput | None
    compute_effect_verified: Literal[False]
    pcap_path_returned: Literal[False]

    @model_validator(mode="after")
    def validate_target_identity(self):
        if self.marker_state_matches and self.marker_observed is None:
            raise ValueError("matching marker create outcome requires an observed marker")
        if self.status == "acknowledged":
            if not self.controller_acknowledged or not self.marker_state_matches:
                raise ValueError("acknowledged marker create requires matching controller read-back")
            if self.http_status != 201:
                raise ValueError("acknowledged marker create requires HTTP 201")
        if self.status == "failed":
            if self.controller_acknowledged or self.marker_state_matches:
                raise ValueError("failed marker create cannot be acknowledged or match the request")
            if self.http_status is None or not 400 <= self.http_status < 500:
                raise ValueError("failed marker create requires a client-error response")
        return self


class MarkerUpdateOutcomeOutput(MarkerPrivateOutcomeBase):
    action: Literal["update"]
    target: MarkerPrivateMarkerTargetOutput
    controller_state_matches: StrictBool
    marker_observed: MarkerLinkItemOutput | None
    compute_effect_verified: Literal[False]
    pcap_may_have_been_reopened: StrictBool
    pcap_path_returned: Literal[False]

    @model_validator(mode="after")
    def validate_target_identity(self):
        if self.marker_observed is not None:
            if self.marker_observed.marker_name != self.target.marker_name:
                raise ValueError("marker update outcome does not match the target name")
        if self.controller_state_matches and self.marker_observed is None:
            raise ValueError("matching marker update outcome requires an observed marker")
        if self.status == "acknowledged":
            if not self.controller_acknowledged or not self.controller_state_matches:
                raise ValueError("acknowledged marker update requires matching controller read-back")
            if self.http_status != 200:
                raise ValueError("acknowledged marker update requires HTTP 200")
        if self.status == "failed":
            if self.controller_acknowledged or self.controller_state_matches:
                raise ValueError("failed marker update cannot be acknowledged or match the patch")
            if self.http_status is None or not 400 <= self.http_status < 500:
                raise ValueError("failed marker update requires a client-error response")
        return self


class MarkerDeleteOutcomeOutput(MarkerPrivateOutcomeBase):
    action: Literal["delete"]
    target: MarkerPrivateMarkerTargetOutput
    controller_marker_absent: StrictBool
    marker_observed: MarkerLinkItemOutput | None
    pcap_deletion_verified: Literal[False]
    pcap_path_returned: Literal[False]

    @model_validator(mode="after")
    def validate_target_identity(self):
        if self.marker_observed is not None:
            if self.marker_observed.marker_name != self.target.marker_name:
                raise ValueError("marker delete outcome does not match the target name")
        if self.controller_marker_absent and self.marker_observed is not None:
            raise ValueError("absent marker cannot also be observed")
        if self.status == "acknowledged":
            if not self.controller_acknowledged or not self.controller_marker_absent:
                raise ValueError("acknowledged marker delete requires an absent controller marker")
            if self.http_status != 204:
                raise ValueError("acknowledged marker delete requires HTTP 204")
        if self.status == "failed":
            if self.controller_acknowledged or self.controller_marker_absent:
                raise ValueError("failed marker delete requires an unchanged controller marker")
            if self.marker_observed is None:
                raise ValueError("failed marker delete requires an observed marker")
            if self.http_status is None or not 400 <= self.http_status < 500:
                raise ValueError("failed marker delete requires a client-error response")
        return self


class MarkerPrivateInvalidInputOutput(_MarkerOutputModel):
    status: Literal["invalid_input"]
    failure_category: Literal[
        "invalid_marker_create_arguments",
        "invalid_marker_update_arguments",
        "invalid_marker_delete_arguments",
    ]


class MarkerPrivateTimedOutOutput(_MarkerOutputModel):
    status: Literal["timed_out"]
    failure_category: Literal[
        "marker_create_preflight_deadline",
        "marker_update_preflight_deadline",
        "marker_delete_preflight_deadline",
    ]


class MarkerPrivatePreflightFailedOutput(_MarkerOutputModel):
    status: Literal["blocked"]
    failure_category: Literal[
        "marker_create_preflight_failed",
        "marker_update_preflight_failed",
        "marker_delete_preflight_failed",
    ]
    http_status: Annotated[StrictInt, Field(ge=100, le=599)] | None
    error_type: MarkerMutationErrorType


class MarkerPrivateInvalidResponseOutput(_MarkerOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["marker_output_over_limit", "marker_output_invalid"]


def _invalid_private_marker_output(
    category: str = "marker_output_invalid",
) -> MarkerPrivateInvalidResponseOutput:
    return MarkerPrivateInvalidResponseOutput(
        status="invalid_response", failure_category=category
    )


MarkerPrivateMutationOutput = Union[
    MarkerCreatePlanOutput,
    MarkerUpdatePlanOutput,
    MarkerDeletePlanOutput,
    MarkerCreateOutcomeOutput,
    MarkerUpdateOutcomeOutput,
    MarkerDeleteOutcomeOutput,
    MarkerPrivateInvalidInputOutput,
    MarkerPrivateTimedOutOutput,
    MarkerPrivatePreflightFailedOutput,
    MarkerPrivateInvalidResponseOutput,
]


def _validate_private_error_action(
    result: MarkerPrivateMutationOutput,
    requested_action: Literal["create", "update", "delete"],
) -> MarkerPrivateMutationOutput:
    prefix = f"marker_{requested_action}_"
    if isinstance(result, MarkerPrivateInvalidInputOutput):
        if result.failure_category != f"invalid_marker_{requested_action}_arguments":
            raise ValueError("private marker input error does not match its action")
    elif isinstance(result, MarkerPrivateTimedOutOutput):
        if result.failure_category != f"{prefix}preflight_deadline":
            raise ValueError("private marker timeout does not match its action")
    elif isinstance(result, MarkerPrivatePreflightFailedOutput):
        if result.failure_category != f"{prefix}preflight_failed":
            raise ValueError("private marker preflight error does not match its action")
    return result


def structure_marker_private_mutation_output(
    value: str,
    requested_action: Literal["create", "update", "delete"],
) -> MarkerPrivateMutationOutput:
    """Validate one bounded private marker mutation result without echoing invalid JSON."""
    try:
        if not isinstance(value, str):
            raise ValueError("marker output must be JSON text")
        if len(value.encode("utf-8")) > 65_536:
            return _invalid_private_marker_output("marker_output_over_limit")
        payload = json.loads(
            value,
            object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=_reject_json_constant,
        )
        if not isinstance(payload, dict):
            raise ValueError("marker output must be a JSON object")
        fields = set(payload)
        status = payload.get("status")
        if fields == {"status", "failure_category"}:
            if status == "invalid_input":
                error = MarkerPrivateInvalidInputOutput.model_validate(payload, strict=True)
            elif status == "timed_out":
                error = MarkerPrivateTimedOutOutput.model_validate(payload, strict=True)
            elif status == "invalid_response":
                return MarkerPrivateInvalidResponseOutput.model_validate(payload, strict=True)
            else:
                raise ValueError("private marker error status is not supported")
            return _validate_private_error_action(error, requested_action)
        if fields == {"status", "failure_category", "http_status", "error_type"}:
            error = MarkerPrivatePreflightFailedOutput.model_validate(payload, strict=True)
            return _validate_private_error_action(error, requested_action)
        if "action" not in payload or payload.get("action") != requested_action:
            raise ValueError("private marker result action does not match the request")
        if "controller_acknowledged" in fields:
            output_type = {
                "create": MarkerCreateOutcomeOutput,
                "update": MarkerUpdateOutcomeOutput,
                "delete": MarkerDeleteOutcomeOutput,
            }[requested_action]
        else:
            output_type = {
                "create": MarkerCreatePlanOutput,
                "update": MarkerUpdatePlanOutput,
                "delete": MarkerDeletePlanOutput,
            }[requested_action]
        return output_type.model_validate(payload, strict=True)
    except (UnicodeEncodeError, ValueError, TypeError, RecursionError, ValidationError):
        return _invalid_private_marker_output()


MarkerDefinitionName = Annotated[
    StrictStr,
    Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$", min_length=1, max_length=32),
]
MarkerDlt = Literal[
    "DLT_EN10MB",
    "DLT_C_HDLC",
    "DLT_PPP_SERIAL",
    "DLT_FRELAY",
    "DLT_ATM_RFC1483",
]


class MarkerDefinitionTargetOutput(_MarkerOutputModel):
    project_id: MarkerUuid
    definition_name: MarkerDefinitionName


class MarkerDefinitionSnapshotOutput(_MarkerOutputModel):
    definition_name: MarkerDefinitionName
    bpf: MarkerBpf
    tag: StrictInt | None = None
    direction: Literal["tx", "rx", "both"] | None = None
    color: Annotated[StrictStr, Field(max_length=64)] | None = None
    highlight_duration: Annotated[StrictInt, Field(ge=1, le=2_147_483_647)] | None = None
    data_link_type: Annotated[StrictStr, Field(max_length=64)] | None = None
    paused: StrictBool = False
    link_ids: Annotated[list[MarkerUuid], Field(max_length=_PROJECT_MARKER_MAX_RECORDS)]

    @model_validator(mode="after")
    def validate_link_ids(self):
        if len(set(self.link_ids)) != len(self.link_ids) or self.link_ids != sorted(self.link_ids):
            raise ValueError("marker definition link IDs must be sorted and unique")
        return self


class MarkerDefinitionCreateRequestOutput(_MarkerOutputModel):
    definition_name: MarkerDefinitionName
    bpf: Annotated[StrictStr, Field(min_length=1, max_length=4096)]
    tag: Annotated[StrictInt, Field(ge=0, le=2_147_483_647)] | None = None
    direction: Literal["both"]
    color: Annotated[StrictStr, Field(pattern=r"^#[0-9A-Fa-f]{6}$")] | None = None
    highlight_duration: Annotated[StrictInt, Field(ge=1, le=86_400_000)] | None = None
    data_link_type: MarkerDlt

    @model_validator(mode="after")
    def reject_reserved_name(self):
        if self.definition_name.casefold().startswith("global"):
            raise ValueError("global prefix is reserved for project definition names")
        return self


class MarkerDefinitionUpdateFieldsOutput(_MarkerOutputModel):
    bpf: Annotated[StrictStr, Field(min_length=1, max_length=4096)] | None = None
    tag: Annotated[StrictInt, Field(ge=0, le=2_147_483_647)] | None = None
    direction: Literal["both"] | None = None
    color: Annotated[StrictStr, Field(pattern=r"^#[0-9A-Fa-f]{6}$")] | None = None
    highlight_duration: Annotated[StrictInt, Field(ge=1, le=86_400_000)] | None = None
    data_link_type: MarkerDlt | None = None

    @model_validator(mode="after")
    def reject_null_values(self):
        if any(getattr(self, name) is None for name in self.model_fields_set):
            raise ValueError("definition update fields omit null values")
        return self


class MarkerDefinitionEndpointProjectionOutput(_MarkerOutputModel):
    node_id: MarkerUuid
    node_type: Annotated[StrictStr, Field(min_length=1, max_length=64)]


class MarkerEligibleLinkOutput(_MarkerOutputModel):
    link_id: MarkerUuid
    link_type: Literal["ethernet", "serial"]
    endpoints: Annotated[
        list[MarkerDefinitionEndpointProjectionOutput], Field(max_length=2)
    ]
    marker_capable_endpoint_ids: Annotated[list[MarkerUuid], Field(max_length=2)]

    @model_validator(mode="after")
    def validate_endpoints(self):
        if len(self.endpoints) != 2:
            raise ValueError("definition fan-out link requires both endpoints")
        endpoint_ids = {endpoint.node_id for endpoint in self.endpoints}
        if any(item not in endpoint_ids for item in self.marker_capable_endpoint_ids):
            raise ValueError("marker-capable endpoint is outside its link")
        if not self.marker_capable_endpoint_ids:
            raise ValueError("eligible definition link requires a marker-capable endpoint")
        return self


class MarkerSkippedLinkOutput(_MarkerOutputModel):
    link_id: MarkerUuid
    link_type: Literal["ethernet", "serial"]
    endpoints: Annotated[
        list[MarkerDefinitionEndpointProjectionOutput], Field(max_length=2)
    ]
    marker_capable_endpoint_ids: Annotated[list[MarkerUuid], Field(max_length=2)]
    reason: Literal[
        "definition_dlt_does_not_match_link_type", "no_marker_capable_endpoint"
    ]

    @model_validator(mode="after")
    def validate_skip_reason(self):
        if len(self.endpoints) != 2:
            raise ValueError("definition fan-out link requires both endpoints")
        endpoint_ids = {endpoint.node_id for endpoint in self.endpoints}
        if any(item not in endpoint_ids for item in self.marker_capable_endpoint_ids):
            raise ValueError("marker-capable endpoint is outside its link")
        if self.reason == "no_marker_capable_endpoint" and self.marker_capable_endpoint_ids:
            raise ValueError("unsupported marker link cannot report a capable endpoint")
        if self.reason == "definition_dlt_does_not_match_link_type":
            if self.link_type != "serial":
                raise ValueError("DLT mismatch skip requires a serial link")
        return self


class MarkerDefinitionCreateFanoutOutput(_MarkerOutputModel):
    link_limit: Literal[64]
    project_link_count: Annotated[StrictInt, Field(ge=0, le=64)]
    eligible_link_ids: Annotated[list[MarkerUuid], Field(max_length=64)]
    eligible_links: Annotated[list[MarkerEligibleLinkOutput], Field(max_length=64)]
    skipped_links: Annotated[list[MarkerSkippedLinkOutput], Field(max_length=64)]
    existing_definition_count: Annotated[StrictInt, Field(ge=0, le=_DEFINITION_MAX_RECORDS)]
    existing_inherited_marker_count: Annotated[
        StrictInt, Field(ge=0, le=_PROJECT_MARKER_MAX_RECORDS)
    ]

    @model_validator(mode="after")
    def validate_fanout(self):
        eligible_ids = [item.link_id for item in self.eligible_links]
        skipped_ids = [item.link_id for item in self.skipped_links]
        if self.eligible_link_ids != eligible_ids or eligible_ids != sorted(eligible_ids):
            raise ValueError("definition eligible IDs do not match their sorted projections")
        if skipped_ids != sorted(skipped_ids):
            raise ValueError("definition skipped links must be sorted")
        if len(set(eligible_ids + skipped_ids)) != len(eligible_ids) + len(skipped_ids):
            raise ValueError("definition fan-out link sets overlap or contain duplicates")
        if self.project_link_count != len(eligible_ids) + len(skipped_ids):
            raise ValueError("definition project link count does not match fan-out")
        return self


class MarkerDefinitionUpdateFanoutOutput(_MarkerOutputModel):
    link_limit: Literal[64]
    project_link_count: Annotated[StrictInt, Field(ge=0, le=64)]
    existing_link_ids: Annotated[list[MarkerUuid], Field(max_length=64)]
    projected_current_link_ids: Annotated[list[MarkerUuid], Field(max_length=64)]
    expected_after_link_ids: Annotated[list[MarkerUuid], Field(max_length=64)]
    added_link_ids: Annotated[list[MarkerUuid], Field(max_length=64)]
    removed_link_ids: Annotated[list[MarkerUuid], Field(max_length=64)]
    eligible_links_after: Annotated[list[MarkerEligibleLinkOutput], Field(max_length=64)]
    skipped_links_after: Annotated[list[MarkerSkippedLinkOutput], Field(max_length=64)]

    @model_validator(mode="after")
    def validate_fanout(self):
        existing = self.existing_link_ids
        projected = self.projected_current_link_ids
        expected = self.expected_after_link_ids
        if any(items != sorted(items) for items in (existing, projected, expected)):
            raise ValueError("definition update link IDs must be sorted")
        if len(set(existing)) != len(existing) or len(set(projected)) != len(projected):
            raise ValueError("definition update before-link IDs must be unique")
        if len(set(expected)) != len(expected):
            raise ValueError("definition update after-link IDs must be unique")
        if self.added_link_ids != sorted(set(expected) - set(existing)):
            raise ValueError("definition added-link IDs do not match the fan-out delta")
        if self.removed_link_ids != sorted(set(existing) - set(expected)):
            raise ValueError("definition removed-link IDs do not match the fan-out delta")
        eligible_ids = [item.link_id for item in self.eligible_links_after]
        skipped_ids = [item.link_id for item in self.skipped_links_after]
        if eligible_ids != expected or eligible_ids != sorted(eligible_ids):
            raise ValueError("definition after-link IDs do not match eligible projections")
        if skipped_ids != sorted(skipped_ids):
            raise ValueError("definition skipped links must be sorted")
        if len(set(eligible_ids + skipped_ids)) != len(eligible_ids) + len(skipped_ids):
            raise ValueError("definition after fan-out sets overlap or contain duplicates")
        if self.project_link_count != len(eligible_ids) + len(skipped_ids):
            raise ValueError("definition project link count does not match the after fan-out")
        return self


class MarkerDefinitionLimitsOutput(_MarkerOutputModel):
    project_links: Literal[64]
    project_nodes: Literal[2_000]
    project_markers: Literal[5_000]
    definitions: Literal[256]
    output_bytes: Literal[65_536]


class MarkerDefinitionCreateResponseBytesOutput(_MarkerOutputModel):
    projects: Literal[8_388_608]
    links: Literal[8_388_608]
    nodes: Literal[8_388_608]
    markers_and_definitions: Literal[2_097_152]


class MarkerDefinitionCreateLimitsOutput(MarkerDefinitionLimitsOutput):
    response_bytes: MarkerDefinitionCreateResponseBytesOutput


class MarkerDefinitionCreatePlanOutput(MarkerPrivatePlanBase):
    action: Literal["definition_create"]
    target: MarkerDefinitionTargetOutput
    requested_definition: MarkerDefinitionCreateRequestOutput
    fanout: MarkerDefinitionCreateFanoutOutput
    limits: MarkerDefinitionCreateLimitsOutput

    @model_validator(mode="after")
    def validate_target_identity(self):
        if self.target.project_id != self.project.project_id:
            raise ValueError("definition create target does not match its project")
        if self.target.definition_name != self.requested_definition.definition_name:
            raise ValueError("definition create target does not match its request")
        if self.fanout.link_limit != self.limits.project_links:
            raise ValueError("definition create fan-out limit does not match its limits")
        return self


class MarkerDefinitionUpdatePlanOutput(MarkerPrivatePlanBase):
    action: Literal["definition_update"]
    target: MarkerDefinitionTargetOutput
    definition_before: MarkerDefinitionSnapshotOutput | None
    requested_changes: MarkerDefinitionUpdateFieldsOutput
    effective_changes: MarkerDefinitionUpdateFieldsOutput
    fanout: MarkerDefinitionUpdateFanoutOutput
    limits: MarkerDefinitionLimitsOutput

    @model_validator(mode="after")
    def validate_target_identity(self):
        if self.target.project_id != self.project.project_id:
            raise ValueError("definition update target does not match its project")
        if self.definition_before is not None:
            if self.target.definition_name != self.definition_before.definition_name:
                raise ValueError("definition update target does not match the prior definition")
        if self.effective_changes.model_fields_set - self.requested_changes.model_fields_set:
            raise ValueError("effective definition changes must be part of the requested patch")
        if self.fanout.link_limit != self.limits.project_links:
            raise ValueError("definition update fan-out limit does not match its limits")
        if self.fanout.project_link_count > self.limits.project_links:
            raise ValueError("definition update fan-out exceeds its declared limit")
        return self


class MarkerDefinitionOutcomeBase(_MarkerOutputModel):
    status: Literal["acknowledged", "uncertain", "partial", "failed"]
    message: MarkerMutationText
    controller_acknowledged: StrictBool
    http_status: Annotated[StrictInt, Field(ge=100, le=599)] | None
    error_type: MarkerMutationErrorType | None
    readback_error_type: MarkerMutationErrorType | None
    snapshot_atomic: Literal[False]
    plan_sha256: MarkerSha256
    next_action: Annotated[StrictStr, Field(min_length=1, max_length=1024)]


class MarkerDefinitionCreateOutcomeOutput(MarkerDefinitionOutcomeBase):
    action: Literal["definition_create"]
    target: MarkerDefinitionTargetOutput
    definition_state_matches: StrictBool
    fanout_matches: StrictBool
    expected_eligible_link_ids: Annotated[list[MarkerUuid], Field(max_length=64)]
    observed_definition_link_ids: Annotated[
        list[MarkerUuid], Field(max_length=_PROJECT_MARKER_MAX_RECORDS)
    ]
    observed_inherited_marker_link_ids: Annotated[
        list[MarkerUuid], Field(max_length=_PROJECT_MARKER_MAX_RECORDS)
    ]
    definition_observed: MarkerDefinitionSnapshotOutput | None
    compute_effect_verified: Literal[False]
    pcap_deletion_verified: Literal[False]

    @model_validator(mode="after")
    def validate_outcome(self):
        if self.expected_eligible_link_ids != sorted(set(self.expected_eligible_link_ids)):
            raise ValueError("expected definition links must be sorted and unique")
        for observed_ids in (
            self.observed_definition_link_ids,
            self.observed_inherited_marker_link_ids,
        ):
            if observed_ids != sorted(set(observed_ids)):
                raise ValueError("observed definition links must be sorted and unique")
        if self.fanout_matches and not self.definition_state_matches:
            raise ValueError("matching definition fan-out requires matching definition fields")
        if self.status == "acknowledged":
            if not self.controller_acknowledged or not self.fanout_matches:
                raise ValueError("acknowledged definition create requires matching controller fan-out")
            if self.http_status != 201:
                raise ValueError("acknowledged definition create requires HTTP 201")
        if self.status == "failed":
            if self.controller_acknowledged or self.definition_observed is not None:
                raise ValueError("failed definition create requires an absent definition")
            if self.http_status is None or not 400 <= self.http_status < 500:
                raise ValueError("failed definition create requires a client-error response")
        if self.status == "partial" and self.definition_observed is None:
            raise ValueError("partial definition create requires an observed definition")
        if self.definition_observed is not None:
            if self.definition_observed.definition_name != self.target.definition_name:
                raise ValueError("observed definition does not match the create target")
        return self


class MarkerDefinitionUpdateOutcomeOutput(MarkerDefinitionOutcomeBase):
    action: Literal["definition_update"]
    target: MarkerDefinitionTargetOutput
    definition_matches: StrictBool
    expected_after_link_ids: Annotated[list[MarkerUuid], Field(max_length=64)]
    observed_definition_link_ids: Annotated[
        list[MarkerUuid], Field(max_length=_PROJECT_MARKER_MAX_RECORDS)
    ]
    observed_inherited_marker_link_ids: Annotated[
        list[MarkerUuid], Field(max_length=_PROJECT_MARKER_MAX_RECORDS)
    ]
    definition_observed: MarkerDefinitionSnapshotOutput | None
    compute_effect_verified: Literal[False]
    pcap_effect_verified: Literal[False]

    @model_validator(mode="after")
    def validate_outcome(self):
        if self.expected_after_link_ids != sorted(set(self.expected_after_link_ids)):
            raise ValueError("expected definition links must be sorted and unique")
        for observed_ids in (
            self.observed_definition_link_ids,
            self.observed_inherited_marker_link_ids,
        ):
            if observed_ids != sorted(set(observed_ids)):
                raise ValueError("observed definition links must be sorted and unique")
        if self.definition_matches and self.definition_observed is None:
            raise ValueError("matching definition update requires an observed definition")
        if self.status == "acknowledged":
            if not self.controller_acknowledged or not self.definition_matches:
                raise ValueError("acknowledged definition update requires matching controller state")
            if self.http_status != 200:
                raise ValueError("acknowledged definition update requires HTTP 200")
        if self.status == "failed":
            if self.controller_acknowledged or self.definition_observed is not None:
                raise ValueError("failed definition update requires an absent definition")
            if self.http_status is None or not 400 <= self.http_status < 500:
                raise ValueError("failed definition update requires a client-error response")
        if self.status == "partial" and self.definition_observed is None:
            raise ValueError("partial definition update requires an observed definition")
        if self.definition_observed is not None:
            if self.definition_observed.definition_name != self.target.definition_name:
                raise ValueError("observed definition does not match the update target")
        return self


class MarkerDefinitionInheritedStateCopyOutput(_MarkerOutputModel):
    link_id: MarkerUuid
    marker_name: MarkerName
    enabled_before: StrictBool
    enabled_after: StrictBool


class MarkerDefinitionInheritedDeleteCopyOutput(_MarkerOutputModel):
    link_id: MarkerUuid
    marker_name: MarkerName
    capture_node_id: MarkerUuid | None


class MarkerDefinitionStatePlanOutput(MarkerPrivatePlanBase):
    action: Literal["definition_pause", "definition_resume"]
    target: MarkerDefinitionTargetOutput
    definition_before: MarkerDefinitionSnapshotOutput | None
    target_paused: StrictBool
    inherited_copies: Annotated[
        list[MarkerDefinitionInheritedStateCopyOutput],
        Field(max_length=_PROJECT_MARKER_MAX_RECORDS),
    ]
    affected_link_ids: Annotated[list[MarkerUuid], Field(max_length=64)]
    eligible_topology_link_ids: Annotated[list[MarkerUuid], Field(max_length=64)]
    limits: MarkerDefinitionLimitsOutput

    @model_validator(mode="after")
    def validate_target_identity(self):
        if self.target.project_id != self.project.project_id:
            raise ValueError("definition state target does not match its project")
        if self.definition_before is not None:
            if self.target.definition_name != self.definition_before.definition_name:
                raise ValueError("definition state target does not match the prior definition")
        if self.target_paused != (self.action == "definition_pause"):
            raise ValueError("definition action does not match its target paused state")
        if self.definition_before is not None:
            if self.affected_link_ids != self.definition_before.link_ids:
                raise ValueError("definition affected links do not match its stored fan-out")
        if self.affected_link_ids != sorted(set(self.affected_link_ids)):
            raise ValueError("definition affected link IDs must be sorted and unique")
        if self.eligible_topology_link_ids != sorted(set(self.eligible_topology_link_ids)):
            raise ValueError("definition topology link IDs must be sorted and unique")
        if any(copy.enabled_after is self.target_paused for copy in self.inherited_copies):
            raise ValueError("inherited marker enabled state does not match the target pause state")
        return self


class MarkerDefinitionDeletePlanOutput(MarkerPrivatePlanBase):
    action: Literal["definition_delete"]
    target: MarkerDefinitionTargetOutput
    definition_before: MarkerDefinitionSnapshotOutput | None
    affected_link_ids: Annotated[list[MarkerUuid], Field(max_length=64)]
    inherited_copies: Annotated[
        list[MarkerDefinitionInheritedDeleteCopyOutput],
        Field(max_length=_PROJECT_MARKER_MAX_RECORDS),
    ]
    limits: MarkerDefinitionLimitsOutput

    @model_validator(mode="after")
    def validate_target_identity(self):
        if self.target.project_id != self.project.project_id:
            raise ValueError("definition delete target does not match its project")
        if self.definition_before is not None:
            if self.target.definition_name != self.definition_before.definition_name:
                raise ValueError("definition delete target does not match the prior definition")
            if self.affected_link_ids != self.definition_before.link_ids:
                raise ValueError("definition affected links do not match its stored fan-out")
        if self.affected_link_ids != sorted(set(self.affected_link_ids)):
            raise ValueError("definition affected link IDs must be sorted and unique")
        return self


class MarkerDefinitionStateOutcomeOutput(MarkerDefinitionOutcomeBase):
    action: Literal["definition_pause", "definition_resume"]
    target: MarkerDefinitionTargetOutput
    definition_paused_expected: StrictBool
    definition_paused_observed: StrictBool | None
    state_matches: StrictBool
    expected_link_ids: Annotated[list[MarkerUuid], Field(max_length=64)]
    observed_link_ids: Annotated[list[MarkerUuid], Field(max_length=64)]
    compute_effect_verified: Literal[False]

    @model_validator(mode="after")
    def validate_outcome(self):
        if self.definition_paused_expected != (self.action == "definition_pause"):
            raise ValueError("definition state outcome action does not match its target")
        if self.expected_link_ids != sorted(set(self.expected_link_ids)):
            raise ValueError("expected definition links must be sorted and unique")
        if self.observed_link_ids != sorted(set(self.observed_link_ids)):
            raise ValueError("observed definition links must be sorted and unique")
        if self.state_matches:
            if self.definition_paused_observed is not self.definition_paused_expected:
                raise ValueError("matching definition state requires the observed target pause state")
            if self.observed_link_ids != self.expected_link_ids:
                raise ValueError("matching definition state requires the expected inherited links")
        if self.status == "acknowledged":
            if not self.controller_acknowledged or not self.state_matches:
                raise ValueError("acknowledged definition state requires controller read-back")
            if self.http_status != 204:
                raise ValueError("acknowledged definition state requires HTTP 204")
        if self.status == "failed":
            if self.controller_acknowledged or self.state_matches:
                raise ValueError("failed definition state cannot be acknowledged or match target")
            if self.http_status is None or not 400 <= self.http_status < 500:
                raise ValueError("failed definition state requires a client-error response")
        if self.status == "partial" and self.definition_paused_observed is None:
            raise ValueError("partial definition state requires an observed definition")
        return self


class MarkerDefinitionDeleteOutcomeOutput(MarkerDefinitionOutcomeBase):
    action: Literal["definition_delete"]
    target: MarkerDefinitionTargetOutput
    definition_present_after: StrictBool | None
    expected_removed_link_ids: Annotated[list[MarkerUuid], Field(max_length=64)]
    inherited_marker_link_ids_after: Annotated[list[MarkerUuid], Field(max_length=64)]
    pcap_deletion_verified: Literal[False]
    compute_effect_verified: Literal[False]

    @model_validator(mode="after")
    def validate_outcome(self):
        if self.expected_removed_link_ids != sorted(set(self.expected_removed_link_ids)):
            raise ValueError("expected removed links must be sorted and unique")
        if self.inherited_marker_link_ids_after != sorted(
            set(self.inherited_marker_link_ids_after)
        ):
            raise ValueError("observed inherited links must be sorted and unique")
        if self.status == "acknowledged":
            if self.controller_acknowledged is not True or self.definition_present_after is not False:
                raise ValueError("acknowledged definition delete requires an absent definition")
            if self.inherited_marker_link_ids_after or self.http_status != 204:
                raise ValueError("acknowledged definition delete requires HTTP 204 and no copies")
        if self.status == "failed":
            if self.controller_acknowledged or self.definition_present_after is not True:
                raise ValueError("failed definition delete requires the definition to remain")
            if self.http_status is None or not 400 <= self.http_status < 500:
                raise ValueError("failed definition delete requires a client-error response")
        if self.status == "uncertain":
            if self.definition_present_after is not False or self.inherited_marker_link_ids_after:
                raise ValueError("uncertain definition delete requires observed controller absence")
        if self.status == "partial":
            if self.definition_present_after is False and not self.inherited_marker_link_ids_after:
                raise ValueError("partial definition delete requires remaining or unknown state")
        return self


class MarkerDefinitionInvalidInputOutput(_MarkerOutputModel):
    status: Literal["invalid_input"]
    failure_category: Literal[
        "invalid_marker_definition_create_arguments",
        "invalid_marker_definition_update_arguments",
        "invalid_marker_definition_state_arguments",
        "invalid_marker_definition_delete_arguments",
    ]


class MarkerDefinitionTimedOutOutput(_MarkerOutputModel):
    status: Literal["timed_out"]
    failure_category: Literal[
        "marker_definition_create_preflight_deadline",
        "marker_definition_update_preflight_deadline",
        "marker_definition_state_preflight_deadline",
        "marker_definition_delete_preflight_deadline",
    ]


class MarkerDefinitionPreflightFailedOutput(_MarkerOutputModel):
    status: Literal["blocked"]
    failure_category: Literal[
        "marker_definition_create_preflight_failed",
        "marker_definition_update_preflight_failed",
        "marker_definition_state_preflight_failed",
        "marker_definition_delete_preflight_failed",
    ]
    http_status: Annotated[StrictInt, Field(ge=100, le=599)] | None
    error_type: MarkerMutationErrorType


class MarkerDefinitionLinkLimitOutput(_MarkerOutputModel):
    status: Literal["blocked"]
    action: Literal[
        "definition_create", "definition_update", "definition_pause", "definition_resume",
        "definition_delete",
    ]
    failure_category: Literal["project_link_fanout_limit_exceeded"]
    link_limit: Literal[64]
    message: MarkerMutationText | None = None

    @model_validator(mode="after")
    def validate_action_message(self):
        if (self.action == "definition_create") != ("message" in self.model_fields_set):
            raise ValueError("definition link-limit message does not match the action")
        return self


class MarkerDefinitionInvalidResponseOutput(_MarkerOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["marker_output_over_limit", "marker_output_invalid"]


MarkerDefinitionMutationOutput = Union[
    MarkerDefinitionCreatePlanOutput,
    MarkerDefinitionUpdatePlanOutput,
    MarkerDefinitionStatePlanOutput,
    MarkerDefinitionDeletePlanOutput,
    MarkerDefinitionCreateOutcomeOutput,
    MarkerDefinitionUpdateOutcomeOutput,
    MarkerDefinitionStateOutcomeOutput,
    MarkerDefinitionDeleteOutcomeOutput,
    MarkerDefinitionInvalidInputOutput,
    MarkerDefinitionTimedOutOutput,
    MarkerDefinitionPreflightFailedOutput,
    MarkerDefinitionLinkLimitOutput,
    MarkerDefinitionInvalidResponseOutput,
]


def _invalid_definition_marker_output(
    category: str = "marker_output_invalid",
) -> MarkerDefinitionInvalidResponseOutput:
    return MarkerDefinitionInvalidResponseOutput(
        status="invalid_response", failure_category=category
    )


def _validate_definition_error_action(
    result: MarkerDefinitionMutationOutput,
    requested_action: Literal[
        "definition_create", "definition_update", "definition_pause", "definition_resume",
        "definition_delete",
    ],
) -> MarkerDefinitionMutationOutput:
    operation = (
        "state"
        if requested_action in {"definition_pause", "definition_resume"}
        else requested_action.removeprefix("definition_")
    )
    if isinstance(result, MarkerDefinitionInvalidInputOutput):
        if result.failure_category != f"invalid_marker_definition_{operation}_arguments":
            raise ValueError("definition input error does not match its action")
    elif isinstance(result, MarkerDefinitionTimedOutOutput):
        if result.failure_category != f"marker_definition_{operation}_preflight_deadline":
            raise ValueError("definition timeout does not match its action")
    elif isinstance(result, MarkerDefinitionPreflightFailedOutput):
        if result.failure_category != f"marker_definition_{operation}_preflight_failed":
            raise ValueError("definition preflight error does not match its action")
    elif isinstance(result, MarkerDefinitionLinkLimitOutput):
        if result.action != requested_action:
            raise ValueError("definition link-limit action does not match the request")
    return result


def structure_marker_definition_mutation_output(
    value: str,
    requested_action: Literal[
        "definition_create", "definition_update", "definition_pause", "definition_resume",
        "definition_delete",
    ],
) -> MarkerDefinitionMutationOutput:
    """Validate one bounded project marker definition mutation result."""
    try:
        if not isinstance(value, str):
            raise ValueError("marker output must be JSON text")
        if len(value.encode("utf-8")) > _DEFINITION_OUTPUT_MAX_BYTES:
            return _invalid_definition_marker_output("marker_output_over_limit")
        payload = json.loads(
            value,
            object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=_reject_json_constant,
        )
        if not isinstance(payload, dict):
            raise ValueError("marker output must be a JSON object")
        fields = set(payload)
        status = payload.get("status")
        if fields == {"status", "failure_category"}:
            if status == "invalid_input":
                error = MarkerDefinitionInvalidInputOutput.model_validate(payload, strict=True)
            elif status == "timed_out":
                error = MarkerDefinitionTimedOutOutput.model_validate(payload, strict=True)
            elif status == "invalid_response":
                return MarkerDefinitionInvalidResponseOutput.model_validate(payload, strict=True)
            else:
                raise ValueError("definition error status is not supported")
            return _validate_definition_error_action(error, requested_action)
        if fields == {"status", "failure_category", "http_status", "error_type"}:
            error = MarkerDefinitionPreflightFailedOutput.model_validate(payload, strict=True)
            return _validate_definition_error_action(error, requested_action)
        if fields in (
            {"status", "action", "failure_category", "link_limit", "message"},
            {"status", "action", "failure_category", "link_limit"},
        ):
            error = MarkerDefinitionLinkLimitOutput.model_validate(payload, strict=True)
            return _validate_definition_error_action(error, requested_action)
        if payload.get("action") != requested_action:
            raise ValueError("definition result action does not match the request")
        if "controller_acknowledged" in fields:
            output_type = {
                "definition_create": MarkerDefinitionCreateOutcomeOutput,
                "definition_update": MarkerDefinitionUpdateOutcomeOutput,
                "definition_pause": MarkerDefinitionStateOutcomeOutput,
                "definition_resume": MarkerDefinitionStateOutcomeOutput,
                "definition_delete": MarkerDefinitionDeleteOutcomeOutput,
            }[requested_action]
        else:
            output_type = {
                "definition_create": MarkerDefinitionCreatePlanOutput,
                "definition_update": MarkerDefinitionUpdatePlanOutput,
                "definition_pause": MarkerDefinitionStatePlanOutput,
                "definition_resume": MarkerDefinitionStatePlanOutput,
                "definition_delete": MarkerDefinitionDeletePlanOutput,
            }[requested_action]
        return output_type.model_validate(payload, strict=True)
    except (UnicodeEncodeError, ValueError, TypeError, RecursionError, ValidationError):
        return _invalid_definition_marker_output()


MarkerAction = Literal[
    "link", "project", "definitions", "create", "update", "delete",
    "definition_create", "definition_update", "definition_pause", "definition_resume",
    "definition_delete",
]
MarkerToolOutput = Union[
    MarkerInventoryOutput,
    MarkerPrivateMutationOutput,
    MarkerDefinitionMutationOutput,
]


def structure_marker_output(value: str, action: MarkerAction) -> MarkerToolOutput:
    """Validate one `link_markers` action result and return MCP structured content."""
    if action in {"link", "project", "definitions"}:
        return structure_marker_inventory_output(value, action)
    if action in {"create", "update", "delete"}:
        return structure_marker_private_mutation_output(value, action)
    return structure_marker_definition_mutation_output(value, action)
