"""Strict structured output for selective node link isolation/restoration."""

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
_PLAN_SHA256_PATTERN = r"^[0-9a-f]{64}$"
_ISOLATION_ID_PATTERN = r"^iso_[0-9a-f]{64}$"
_MAX_NODE_CONNECTIVITY_OUTPUT_BYTES = 128 * 1024
_MAX_NODE_CONNECTIVITY_LINKS = 64
_MAX_NODE_CONNECTIVITY_NODES = 5000
_CONFIRMATION_SCOPE = (
    "This confirmation and isolation handle are process-local; server restart invalidates them."
)
_NEXT_ACTION_CONFIRM = (
    "Repeat with confirm=true and this exact expected_plan_sha256. Preserve "
    "isolation_id for selective restoration."
)
_PREFLIGHT_NEXT_ACTION = (
    "Inspect the exact project/node/link state. Do not use native unisolate "
    "to restore this operation."
)
_RETRY_POLICY = (
    "No automatic retry or rollback; obtain a fresh preview after inspecting "
    "the exact topology."
)


class _NodeConnectivityOutputModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, hide_input_in_errors=True)

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        serialized = handler(self)
        if not isinstance(serialized, dict):
            return serialized
        return {key: value for key, value in serialized.items() if key in self.model_fields_set}


ConnectivityText = Annotated[StrictStr, Field(max_length=_MAX_NODE_CONNECTIVITY_OUTPUT_BYTES)]
ConnectivityUUID = Annotated[
    StrictStr, Field(pattern=_UUID_PATTERN, min_length=36, max_length=36)
]
ConnectivityPlanSha256 = Annotated[
    StrictStr, Field(pattern=_PLAN_SHA256_PATTERN, min_length=64, max_length=64)
]
ConnectivityIsolationId = Annotated[
    StrictStr, Field(pattern=_ISOLATION_ID_PATTERN, min_length=68, max_length=68)
]
ConnectivityLockState = Union[StrictBool, Literal["unknown"]]


class ConnectivityProjectOutput(_NodeConnectivityOutputModel):
    server: ConnectivityText
    project_id: ConnectivityUUID
    name: Annotated[StrictStr, Field(max_length=255)] | None
    status: Annotated[StrictStr, Field(max_length=64)]
    locked: StrictBool


class ConnectivityNodeOutput(_NodeConnectivityOutputModel):
    node_id: ConnectivityUUID
    name: Annotated[StrictStr, Field(max_length=255)]
    node_type: Annotated[StrictStr, Field(max_length=64)]
    status: Annotated[StrictStr, Field(max_length=64)]
    locked: StrictBool


class ConnectivityEndpointOutput(_NodeConnectivityOutputModel):
    node_id: ConnectivityUUID
    adapter_number: StrictInt = Field(ge=0)
    port_number: StrictInt = Field(ge=0)


class ConnectivityIncidentLinkOutput(_NodeConnectivityOutputModel):
    link_id: ConnectivityUUID
    suspend_before: StrictBool
    will_set_suspend: StrictBool | None
    endpoints: list[ConnectivityEndpointOutput] = Field(min_length=2, max_length=2)

    @model_validator(mode="after")
    def validate_two_endpoints(self) -> "ConnectivityIncidentLinkOutput":
        endpoints = [
            (item.node_id, item.adapter_number, item.port_number)
            for item in self.endpoints
        ]
        if endpoints != sorted(endpoints):
            raise ValueError("link endpoints must use the canonical inventory order")
        return self


class ConnectivityPublicPlanOutput(_NodeConnectivityOutputModel):
    server: ConnectivityText
    project: ConnectivityProjectOutput
    node: ConnectivityNodeOutput
    action: Literal["isolate", "restore_connectivity"]
    incident_links: list[ConnectivityIncidentLinkOutput] = Field(
        max_length=_MAX_NODE_CONNECTIVITY_LINKS
    )
    already_restored_link_ids: list[ConnectivityUUID] = Field(
        max_length=_MAX_NODE_CONNECTIVITY_LINKS
    )
    isolation_id: ConnectivityIsolationId | None
    confirmation_scope: Literal[_CONFIRMATION_SCOPE]

    @model_validator(mode="after")
    def validate_plan(self) -> "ConnectivityPublicPlanOutput":
        if self.server != self.project.server:
            raise ValueError("project server identity does not match plan")
        link_ids = [item.link_id for item in self.incident_links]
        if len(link_ids) != len(set(link_ids)):
            raise ValueError("incident link IDs must be unique")
        if len(self.already_restored_link_ids) != len(set(self.already_restored_link_ids)):
            raise ValueError("already-restored link IDs must be unique")
        rows = {item.link_id: item for item in self.incident_links}
        if any(link_id not in rows for link_id in self.already_restored_link_ids):
            raise ValueError("already-restored links must be in the incident inventory")
        if self.action == "isolate":
            if self.already_restored_link_ids:
                raise ValueError("isolate plan cannot contain restored link IDs")
            for link in self.incident_links:
                expected = True if not link.suspend_before else None
                if link.will_set_suspend is not expected:
                    raise ValueError("isolate link action does not match its observed state")
        else:
            for link in self.incident_links:
                if link.suspend_before and link.will_set_suspend not in {False, None}:
                    raise ValueError("restore link action does not match its observed state")
                if not link.suspend_before and link.will_set_suspend is not None:
                    raise ValueError("restore link action does not match its observed state")
            if any(
                rows[link_id].suspend_before
                or rows[link_id].will_set_suspend is not None
                for link_id in self.already_restored_link_ids
            ):
                raise ValueError("already-restored link IDs must be observed unsuspended")
        return self


class ConnectivityPreviewOutput(_NodeConnectivityOutputModel):
    status: Literal[
        "blocked", "already_satisfied", "ready_for_confirmation", "confirmation_required", "plan_changed"
    ]
    message: ConnectivityText
    plan: ConnectivityPublicPlanOutput
    blockers: list[ConnectivityText] = Field(max_length=_MAX_NODE_CONNECTIVITY_LINKS + 8)
    plan_sha256: ConnectivityPlanSha256
    confirmation_required: StrictBool
    next_action: ConnectivityText | None

    @model_validator(mode="after")
    def validate_preview_state(self) -> "ConnectivityPreviewOutput":
        if self.confirmation_required != (self.status == "ready_for_confirmation"):
            raise ValueError("confirmation_required must be true only for a ready preview")
        if (self.status == "blocked") != bool(self.blockers):
            raise ValueError("connectivity blockers do not match preview status")
        if self.confirmation_required:
            if self.next_action != _NEXT_ACTION_CONFIRM:
                raise ValueError("ready preview has an unexpected next action")
        elif self.next_action is not None:
            raise ValueError("non-ready preview cannot contain a next action")
        operation_count = sum(item.will_set_suspend is not None for item in self.plan.incident_links)
        if self.status == "ready_for_confirmation" and operation_count == 0:
            raise ValueError("empty connectivity plan cannot require confirmation")
        if self.status == "already_satisfied" and operation_count != 0:
            raise ValueError("already-satisfied plan cannot contain pending operations")
        return self


class ConnectivityPreflightErrorOutput(_NodeConnectivityOutputModel):
    status: Literal["blocked", "timed_out"]
    message: ConnectivityText
    failure_category: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    next_action: Literal[_PREFLIGHT_NEXT_ACTION]

    @model_validator(mode="after")
    def validate_preflight_status(self) -> "ConnectivityPreflightErrorOutput":
        is_timeout = self.failure_category == "node_connectivity_snapshot_timeout"
        if (self.status == "timed_out") != is_timeout:
            raise ValueError("preflight status does not match failure category")
        return self


class ConnectivityOutputLimitOutput(_NodeConnectivityOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["node_connectivity_output_over_limit"]


class ConnectivityInvalidResponseOutput(_NodeConnectivityOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal["node_connectivity_output_invalid"]


class ConnectivityInvalidRequestOutput(_NodeConnectivityOutputModel):
    status: Literal["invalid_request"]
    message: Literal["Properties must be a bounded JSON object."]


class ConnectivityLinkReadbackFailureOutput(_NodeConnectivityOutputModel):
    link_id: ConnectivityUUID
    status: Literal["partial_or_uncertain"]
    controller_acknowledged: StrictBool
    http_status: StrictInt | None = Field(ge=100, le=599)
    error_type: Annotated[StrictStr, Field(max_length=128)] | None
    readback_error_type: Annotated[StrictStr, Field(min_length=1, max_length=128)]


class ConnectivityLinkEndpointChangedOutput(_NodeConnectivityOutputModel):
    link_id: ConnectivityUUID
    status: Literal["partial_or_uncertain"]
    controller_acknowledged: StrictBool
    observed_suspend: StrictBool
    error_type: Annotated[StrictStr, Field(max_length=128)] | None

    @model_validator(mode="after")
    def validate_unacknowledged_suspension(self) -> "ConnectivityLinkEndpointChangedOutput":
        if (
            not self.controller_acknowledged
            and self.observed_suspend
            and not self.error_type
        ):
            raise ValueError("unacknowledged suspension requires an error class")
        return self


class ConnectivityLinkSuspendedOutput(_NodeConnectivityOutputModel):
    link_id: ConnectivityUUID
    status: Literal["suspended_and_verified"]
    controller_acknowledged: Literal[True]


class ConnectivityLinkRestoredOutput(_NodeConnectivityOutputModel):
    link_id: ConnectivityUUID
    status: Literal["restored_and_verified", "restored_state_observed"]
    controller_acknowledged: StrictBool


class ConnectivityLinkTerminalOutput(_NodeConnectivityOutputModel):
    link_id: ConnectivityUUID
    status: Literal["partial_or_uncertain", "stale_plan", "failed"]
    controller_acknowledged: StrictBool
    http_status: StrictInt | None = Field(ge=100, le=599)
    error_type: Annotated[StrictStr, Field(max_length=128)] | None
    observed_suspend: StrictBool


ConnectivityLinkResultOutput = Union[
    ConnectivityLinkReadbackFailureOutput,
    ConnectivityLinkEndpointChangedOutput,
    ConnectivityLinkSuspendedOutput,
    ConnectivityLinkRestoredOutput,
    ConnectivityLinkTerminalOutput,
]


class ConnectivityResultOutput(_NodeConnectivityOutputModel):
    status: Literal["completed", "partial", "partial_or_uncertain", "stale_plan", "blocked", "failed"]
    message: ConnectivityText
    action: Literal["isolate", "restore_connectivity"]
    project_id: ConnectivityUUID
    node_id: ConnectivityUUID
    isolation_id: ConnectivityIsolationId | None
    controller_acknowledged_link_ids: list[ConnectivityUUID] = Field(
        max_length=_MAX_NODE_CONNECTIVITY_LINKS
    )
    reconciled_link_ids: list[ConnectivityUUID] = Field(max_length=_MAX_NODE_CONNECTIVITY_LINKS)
    not_attempted_link_ids: list[ConnectivityUUID] = Field(max_length=_MAX_NODE_CONNECTIVITY_LINKS)
    remaining_restore_link_ids: list[ConnectivityUUID] = Field(max_length=_MAX_NODE_CONNECTIVITY_LINKS)
    results: list[ConnectivityLinkResultOutput] = Field(max_length=_MAX_NODE_CONNECTIVITY_LINKS)
    failure_category: Annotated[StrictStr, Field(max_length=128)] | None
    retry_policy: Literal[_RETRY_POLICY]

    @model_validator(mode="after")
    def validate_result(self) -> "ConnectivityResultOutput":
        rows = self.results
        row_ids = [row.link_id for row in rows]
        if len(row_ids) != len(set(row_ids)):
            raise ValueError("connectivity result link IDs must be unique")
        if self.action == "isolate" and any(
            row.status in {"restored_and_verified", "restored_state_observed"}
            for row in rows
        ):
            raise ValueError("isolation result cannot contain restoration evidence")
        if self.action == "restore_connectivity" and any(
            row.status == "suspended_and_verified" for row in rows
        ):
            raise ValueError("restoration result cannot contain isolation evidence")
        for field_name in (
            "controller_acknowledged_link_ids",
            "reconciled_link_ids",
            "not_attempted_link_ids",
            "remaining_restore_link_ids",
        ):
            values = getattr(self, field_name)
            if len(values) != len(set(values)):
                raise ValueError(f"{field_name} must contain unique IDs")
        expected_ack = [row.link_id for row in rows if row.controller_acknowledged]
        if self.controller_acknowledged_link_ids != expected_ack:
            raise ValueError("acknowledged link IDs do not match per-link evidence")
        success_statuses = {
            "suspended_and_verified", "restored_and_verified", "restored_state_observed"
        }
        expected_reconciled = [row.link_id for row in rows if row.status in success_statuses]
        if self.reconciled_link_ids != expected_reconciled:
            raise ValueError("reconciled link IDs do not match per-link evidence")
        if set(row_ids).intersection(self.not_attempted_link_ids):
            raise ValueError("attempted and not-attempted link IDs overlap")
        if set(self.reconciled_link_ids).intersection(self.not_attempted_link_ids):
            raise ValueError("reconciled and not-attempted link IDs overlap")
        if (self.isolation_id is None) != (not self.remaining_restore_link_ids):
            raise ValueError("isolation handle must match pending restore links")
        if self.action == "isolate" and self.remaining_restore_link_ids != self.reconciled_link_ids:
            raise ValueError("isolation handle links must equal verified suspended links")
        if self.action == "restore_connectivity" and set(
            self.remaining_restore_link_ids
        ).intersection(self.reconciled_link_ids):
            raise ValueError("restored links cannot remain in the isolation handle")

        terminal_rows = [row for row in rows if row.status not in success_statuses]
        if len(terminal_rows) > 1 or (terminal_rows and terminal_rows[0] is not rows[-1]):
            raise ValueError("only the final attempted link may have a non-success result")
        if self.status == "completed":
            if (
                self.failure_category is not None
                or self.not_attempted_link_ids
                or terminal_rows
                or len(self.reconciled_link_ids) != len(rows)
                or not rows
            ):
                raise ValueError("completed connectivity result contains incomplete evidence")
            if self.action == "isolate" and any(
                row.status != "suspended_and_verified" for row in rows
            ):
                raise ValueError("completed isolation must verify every suspension")
            if self.action == "restore_connectivity" and any(
                row.status not in {"restored_and_verified", "restored_state_observed"}
                for row in rows
            ):
                raise ValueError("completed restoration must verify every restored link")
        elif self.status == "partial":
            if not self.reconciled_link_ids or self.failure_category is None:
                raise ValueError("partial result requires completed links and a failure reason")
        elif self.status == "partial_or_uncertain":
            if self.failure_category is None:
                raise ValueError("uncertain result requires a failure reason")
        elif self.status == "failed":
            if (
                self.reconciled_link_ids
                or self.failure_category is None
                or not terminal_rows
                or terminal_rows[-1].status != "failed"
            ):
                raise ValueError("failed result requires an unreconciled rejected link")
        elif self.status == "blocked":
            if self.reconciled_link_ids or rows or self.failure_category is None:
                raise ValueError("blocked result must precede link dispatch")
        elif self.status == "stale_plan":
            if self.reconciled_link_ids or self.failure_category is None:
                raise ValueError("stale plan cannot report reconciled links")
        else:
            raise ValueError("unsupported connectivity result status")
        if self.status == "completed" and self.action == "isolate":
            if self.isolation_id is None:
                raise ValueError("completed isolation requires a restore handle")
        return self


NodeConnectivityOutput = Union[
    ConnectivityPreviewOutput,
    ConnectivityPreflightErrorOutput,
    ConnectivityResultOutput,
    ConnectivityOutputLimitOutput,
    ConnectivityInvalidResponseOutput,
    ConnectivityInvalidRequestOutput,
]


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"unsupported JSON constant: {value}")


def _unique_object_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _parse_link_result(payload: object) -> ConnectivityLinkResultOutput:
    if not isinstance(payload, dict):
        raise ValueError
    fields = frozenset(payload)
    status = payload.get("status")
    model = {
        frozenset(
            {"link_id", "status", "controller_acknowledged", "http_status", "error_type", "readback_error_type"}
        ): ConnectivityLinkReadbackFailureOutput,
        frozenset(
            {"link_id", "status", "controller_acknowledged", "observed_suspend", "error_type"}
        ): {
            "partial_or_uncertain": ConnectivityLinkEndpointChangedOutput,
        }.get(status),
        frozenset({"link_id", "status", "controller_acknowledged"}): {
            "suspended_and_verified": ConnectivityLinkSuspendedOutput,
            "restored_and_verified": ConnectivityLinkRestoredOutput,
            "restored_state_observed": ConnectivityLinkRestoredOutput,
        }.get(status),
        frozenset(
            {"link_id", "status", "controller_acknowledged", "http_status", "error_type", "observed_suspend"}
        ): {
            "partial_or_uncertain": ConnectivityLinkTerminalOutput,
            "stale_plan": ConnectivityLinkTerminalOutput,
            "failed": ConnectivityLinkTerminalOutput,
        }.get(status),
    }.get(fields)
    if model is None:
        raise ValueError
    return model.model_validate(payload, strict=True)


def structure_node_connectivity_output(value: str) -> NodeConnectivityOutput:
    """Validate connectivity output, with an explicit output-limit sentinel."""
    try:
        if not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_NODE_CONNECTIVITY_OUTPUT_BYTES:
            raise ValueError
        payload = json.loads(
            value,
            object_pairs_hook=_unique_object_pairs,
            parse_constant=_reject_json_constant,
        )
        if not isinstance(payload, dict):
            raise ValueError
        fields = frozenset(payload)
        if fields == {"status", "failure_category"}:
            if payload.get("failure_category") == "node_connectivity_output_over_limit":
                return ConnectivityOutputLimitOutput.model_validate(payload, strict=True)
            if payload.get("failure_category") == "node_connectivity_output_invalid":
                return ConnectivityInvalidResponseOutput.model_validate(payload, strict=True)
        if fields == {
            "status", "message", "plan", "blockers", "plan_sha256", "confirmation_required", "next_action",
        }:
            return ConnectivityPreviewOutput.model_validate(payload, strict=True)
        if fields == {"status", "message", "failure_category", "next_action"}:
            return ConnectivityPreflightErrorOutput.model_validate(payload, strict=True)
        if fields == {
            "status", "message", "action", "project_id", "node_id", "isolation_id",
            "controller_acknowledged_link_ids", "reconciled_link_ids", "not_attempted_link_ids",
            "remaining_restore_link_ids", "results", "failure_category", "retry_policy",
        }:
            if not isinstance(payload["results"], list) or len(payload["results"]) > _MAX_NODE_CONNECTIVITY_LINKS:
                raise ValueError
            payload["results"] = [_parse_link_result(row) for row in payload["results"]]
            return ConnectivityResultOutput.model_validate(payload, strict=True)
        if fields == {"status", "message"} and payload.get("status") == "invalid_request":
            return ConnectivityInvalidRequestOutput.model_validate(payload, strict=True)
        raise ValueError
    except (RecursionError, UnicodeError, TypeError, ValueError, ValidationError):
        return ConnectivityInvalidResponseOutput(
            status="invalid_response",
            failure_category="node_connectivity_output_invalid",
        )
