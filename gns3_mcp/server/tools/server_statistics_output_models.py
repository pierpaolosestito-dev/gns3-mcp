"""Strict structured output for controller-wide GNS3 server statistics."""

from __future__ import annotations

import json
from typing import Annotated, Literal, Union

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictFloat,
    StrictInt,
    StrictStr,
    StringConstraints,
    TypeAdapter,
    ValidationError,
    model_serializer,
    model_validator,
)


_MAX_RECORDS = 20_000
_MAX_MAP_ENTRIES = 1_024
_MAX_COVERAGE_IDS = 256
_MAP_KEY = Annotated[StrictStr, StringConstraints(min_length=1, max_length=128)]
_SHORT_TEXT = Annotated[StrictStr, StringConstraints(max_length=256)]
_NON_NEGATIVE_INT = Annotated[StrictInt, Field(ge=0)]
_STAT_NUMBER = StrictInt | StrictFloat


class _ServerStatisticsModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        serialized = handler(self)
        if not isinstance(serialized, dict):
            return serialized
        return {key: value for key, value in serialized.items() if key in self.model_fields_set}


class ServerComputeResourceStatistics(_ServerStatisticsModel):
    memory_total: _NON_NEGATIVE_INT | None = None
    memory_free: _NON_NEGATIVE_INT | None = None
    memory_used: _NON_NEGATIVE_INT | None = None
    swap_total: _NON_NEGATIVE_INT | None = None
    swap_free: _NON_NEGATIVE_INT | None = None
    swap_used: _NON_NEGATIVE_INT | None = None
    cpu_usage_percent: _NON_NEGATIVE_INT | None = None
    cpu_count: _NON_NEGATIVE_INT | None = None
    cpu_count_physical: _NON_NEGATIVE_INT | None = None
    cpu_model: _SHORT_TEXT | None = None
    memory_usage_percent: _NON_NEGATIVE_INT | None = None
    swap_usage_percent: _NON_NEGATIVE_INT | None = None
    disk_usage_percent: _NON_NEGATIVE_INT | None = None
    disk_total: _NON_NEGATIVE_INT | None = None
    disk_used: _NON_NEGATIVE_INT | None = None
    disk_free: _NON_NEGATIVE_INT | None = None
    load_average: list[_STAT_NUMBER] | None = Field(default=None, max_length=16)
    load_average_percent: list[_STAT_NUMBER] | None = Field(default=None, max_length=16)


class ServerComputeStatistics(_ServerStatisticsModel):
    compute_id: Annotated[StrictStr, StringConstraints(min_length=1, max_length=256)]
    compute_name: _SHORT_TEXT
    statistics: ServerComputeResourceStatistics


class ServerProjectStatistics(_ServerStatisticsModel):
    total: _NON_NEGATIVE_INT
    opened: _NON_NEGATIVE_INT
    closed: _NON_NEGATIVE_INT


class ServerNodeStatistics(_ServerStatisticsModel):
    total: _NON_NEGATIVE_INT
    open_project_nodes: _NON_NEGATIVE_INT
    closed_project_nodes: _NON_NEGATIVE_INT
    by_type: dict[_MAP_KEY, _NON_NEGATIVE_INT] = Field(max_length=_MAX_MAP_ENTRIES)
    by_status: dict[_MAP_KEY, _NON_NEGATIVE_INT] = Field(max_length=_MAX_MAP_ENTRIES)


class ServerLinkStatistics(_ServerStatisticsModel):
    total: _NON_NEGATIVE_INT
    capturing: _NON_NEGATIVE_INT


class ServerWebWiresharkContainer(_ServerStatisticsModel):
    project_id: Annotated[StrictStr, StringConstraints(min_length=1, max_length=256)]
    project_name: _SHORT_TEXT
    container_id: Annotated[StrictStr, StringConstraints(min_length=1, max_length=256)]
    status: _SHORT_TEXT
    running: StrictBool
    active_sessions: _NON_NEGATIVE_INT | None = None
    memory_limit: _SHORT_TEXT | None = None
    cpu_limit: _SHORT_TEXT | None = None
    pids_limit: _NON_NEGATIVE_INT | _SHORT_TEXT | None = None
    memory: _SHORT_TEXT | None = None
    cpu: _SHORT_TEXT | None = None
    pids: _NON_NEGATIVE_INT | None = None


class ServerWebWiresharkStatistics(_ServerStatisticsModel):
    total_containers: _NON_NEGATIVE_INT
    running_containers: _NON_NEGATIVE_INT
    active_sessions: _NON_NEGATIVE_INT
    containers: list[ServerWebWiresharkContainer] = Field(max_length=_MAX_RECORDS)


class ServerStatisticsRecordCount(_ServerStatisticsModel):
    total: _NON_NEGATIVE_INT
    returned: _NON_NEGATIVE_INT
    omitted: _NON_NEGATIVE_INT

    @model_validator(mode="after")
    def omitted_matches_counts(self) -> "ServerStatisticsRecordCount":
        if self.returned + self.omitted != self.total:
            raise ValueError("statistics record counts do not reconcile")
        return self


class ServerStatisticsRecords(_ServerStatisticsModel):
    compute_statistics: ServerStatisticsRecordCount
    webwireshark_containers: ServerStatisticsRecordCount
    node_type_buckets: ServerStatisticsRecordCount
    node_status_buckets: ServerStatisticsRecordCount


class ServerStatisticsCoverage(_ServerStatisticsModel):
    compute_inventory_status: Literal["stable", "changed", "unavailable"]
    compute_statistics_coverage_complete: StrictBool
    inventory_before_count: _NON_NEGATIVE_INT | None
    inventory_after_count: _NON_NEGATIVE_INT | None
    connected_compute_count: _NON_NEGATIVE_INT | None
    disconnected_compute_count: _NON_NEGATIVE_INT | None
    unknown_connection_state_count: _NON_NEGATIVE_INT | None
    missing_connected_compute_count: _NON_NEGATIVE_INT | None
    missing_connected_compute_ids: list[
        Annotated[StrictStr, StringConstraints(min_length=1, max_length=256)]
    ] = Field(max_length=_MAX_COVERAGE_IDS)
    missing_connected_compute_ids_truncated: StrictBool
    unexpected_compute_count: _NON_NEGATIVE_INT | None
    unexpected_compute_ids: list[
        Annotated[StrictStr, StringConstraints(min_length=1, max_length=256)]
    ] = Field(max_length=_MAX_COVERAGE_IDS)
    unexpected_compute_ids_truncated: StrictBool
    before_failure_category: _SHORT_TEXT | None
    after_failure_category: _SHORT_TEXT | None

    @model_validator(mode="after")
    def coverage_counts_match_ids(self) -> "ServerStatisticsCoverage":
        if self.compute_inventory_status == "stable":
            if (
                self.inventory_before_count is None
                or self.inventory_after_count != self.inventory_before_count
            ):
                raise ValueError("stable compute inventory counts must match")
            state_counts = (
                self.connected_compute_count,
                self.disconnected_compute_count,
                self.unknown_connection_state_count,
            )
            if any(count is None for count in state_counts):
                raise ValueError("stable compute inventory requires observed connection states")
            if sum(count for count in state_counts if count is not None) != self.inventory_before_count:
                raise ValueError("compute connection states must cover the inventory")
        for count, ids, truncated in (
            (
                self.missing_connected_compute_count,
                self.missing_connected_compute_ids,
                self.missing_connected_compute_ids_truncated,
            ),
            (
                self.unexpected_compute_count,
                self.unexpected_compute_ids,
                self.unexpected_compute_ids_truncated,
            ),
        ):
            if count is None:
                if ids or truncated:
                    raise ValueError("unknown compute coverage cannot claim diagnostic IDs")
            elif count < len(ids) or (truncated and count == len(ids)):
                raise ValueError("compute coverage IDs do not match their count")
            elif not truncated and count != len(ids):
                raise ValueError("untruncated compute coverage IDs must match their count")
        return self


class ServerStatisticsLimits(_ServerStatisticsModel):
    response_bytes: Literal[8_388_608]
    record_limit: Literal[_MAX_RECORDS]
    map_entry_limit: Literal[_MAX_MAP_ENTRIES]
    coverage_id_limit: Literal[_MAX_COVERAGE_IDS]
    text_characters: Literal[256]
    map_key_characters: Literal[128]
    deadline_seconds: Literal[90]
    output_bytes: Literal[4_194_304]


class ServerStatisticsComputeOnlyLimits(_ServerStatisticsModel):
    response_bytes: Literal[8_388_608]
    record_limit: Literal[_MAX_RECORDS]
    text_characters: Literal[256]
    deadline_seconds: Literal[90]
    output_bytes: Literal[4_194_304]


class ServerStatisticsAvailable(_ServerStatisticsModel):
    status: Literal["complete", "partial"]
    observation: Literal[
        "controller_global_aggregation_is_not_an_atomic_snapshot; complete means no known omissions",
        "controller_global_aggregation_is_not_an_atomic_snapshot; uptime unavailable before v3.1.0a5",
    ]
    uptime_seconds: _NON_NEGATIVE_INT | None
    computes: list[ServerComputeStatistics] = Field(max_length=_MAX_RECORDS)
    projects: ServerProjectStatistics
    nodes: ServerNodeStatistics
    links: ServerLinkStatistics
    webwireshark: ServerWebWiresharkStatistics
    coverage: ServerStatisticsCoverage
    records: ServerStatisticsRecords
    limits: ServerStatisticsLimits

    @model_validator(mode="after")
    def complete_has_no_known_omissions(self) -> "ServerStatisticsAvailable":
        if self.status == "complete":
            if self.uptime_seconds is None:
                raise ValueError("complete statistics require observed uptime")
            record_counts = self.records.model_dump().values()
            if any(count["omitted"] for count in record_counts):
                raise ValueError("complete statistics cannot omit records")
            if self.coverage.compute_inventory_status != "stable":
                raise ValueError("complete statistics require a stable compute inventory")
            if not self.coverage.compute_statistics_coverage_complete:
                raise ValueError("complete statistics require a complete compute list")
            if self.coverage.unknown_connection_state_count != 0:
                raise ValueError("complete statistics require known compute states")
            if self.coverage.missing_connected_compute_count != 0:
                raise ValueError("complete statistics require all connected compute data")
            if self.coverage.unexpected_compute_count != 0:
                raise ValueError("complete statistics cannot contain unexpected computes")
            if (
                self.coverage.missing_connected_compute_ids
                or self.coverage.unexpected_compute_ids
                or self.coverage.missing_connected_compute_ids_truncated
                or self.coverage.unexpected_compute_ids_truncated
            ):
                raise ValueError("complete statistics cannot truncate coverage diagnostics")
        return self


class ServerStatisticsComputeOnlyAvailable(_ServerStatisticsModel):
    status: Literal["partial"]
    scope: Literal["compute_only"]
    observation: Literal[
        "v3_0_statistics_lists_compute_metrics_only_and_may_skip_failed_computes;_global_counts_and_uptime_unavailable"
    ]
    computes: list[ServerComputeStatistics] = Field(max_length=_MAX_RECORDS)
    records: ServerStatisticsRecordCount
    limits: ServerStatisticsComputeOnlyLimits


class ServerStatisticsError(_ServerStatisticsModel):
    status: Literal["error"]
    failure_category: Literal[
        "admin_profile_disabled",
        "superadmin_identity_required",
        "unsupported_controller_release",
        "statistics_unavailable",
        "deadline_exceeded",
        "output_limit_exceeded",
    ]


class ServerStatisticsInvalidResponse(_ServerStatisticsModel):
    status: Literal["invalid_response"]
    failure_category: Literal["server_statistics_output_invalid"]


ServerStatisticsOutput = Union[
    ServerStatisticsAvailable,
    ServerStatisticsComputeOnlyAvailable,
    ServerStatisticsError,
    ServerStatisticsInvalidResponse,
]
_SERVER_STATISTICS_OUTPUT_ADAPTER = TypeAdapter(ServerStatisticsOutput)


def structure_server_statistics_output(value: str) -> ServerStatisticsOutput:
    """Validate emitted JSON strictly and replace invalid results with a fixed error."""
    try:
        if not isinstance(value, str):
            raise ValueError
        payload = json.loads(value)
        return _SERVER_STATISTICS_OUTPUT_ADAPTER.validate_python(payload, strict=True)
    except (TypeError, ValueError, ValidationError):
        return ServerStatisticsInvalidResponse(
            status="invalid_response",
            failure_category="server_statistics_output_invalid",
        )
