"""Strict structured outputs for bounded local PCAP metadata analysis."""

from __future__ import annotations

import json
from typing import Annotated, Literal, Union

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StrictStr,
    ValidationError,
    model_validator,
)

_PCAP_OUTPUT_MAX_BYTES = 128 * 1024
_MAX_INPUT_BYTES = 512 * 1024 * 1024
_MAX_FRAMES = 500_000
_MAX_BUCKETS = 600
_MAX_BUCKET_SECONDS = 3_600
_UINT32_MAX = 0xFFFFFFFF
_MAX_TOTAL_FRAME_BYTES = _MAX_FRAMES * _UINT32_MAX
_MAX_TIMESTAMP_NS = _UINT32_MAX * 1_000_000_000 + 999_999_999
_SAFE_PCAP_NAME_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,119}\.[Pp][Cc][Aa][pP]$"
_WINDOWS_RESERVED_BASENAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
    | {f"COM{index}" for index in range(1, 10)}
    | {f"LPT{index}" for index in range(1, 10)}
)


def _validate_pcap_basename(value: str) -> str:
    if value.split(".", 1)[0].upper() in _WINDOWS_RESERVED_BASENAMES:
        raise ValueError("reserved PCAP filename")
    return value

PcapFilename = Annotated[
    StrictStr,
    Field(pattern=_SAFE_PCAP_NAME_PATTERN, min_length=6, max_length=125),
    AfterValidator(_validate_pcap_basename),
]
PcapOutputText = Annotated[StrictStr, Field(min_length=1, max_length=256)]
PcapInvalidFileReason = Literal[
    "file_changed_during_open",
    "file_read_failed",
    "invalid_file_size",
    "invalid_frame_length",
    "invalid_record_length",
    "invalid_snaplen",
    "invalid_timestamp_fraction",
    "not_regular_file",
    "pcapng_unsupported",
    "symlink_or_reparse_file",
    "truncated_header_or_frame",
    "unknown_format",
    "unsupported_pcap_version",
]
PcapPathBlockReason = Literal[
    "allowlist_unavailable",
    "file_unavailable",
    "invalid_file_size",
    "invalid_path",
    "not_regular_file",
    "outside_allowlist",
    "path_or_configuration_invalid",
    "path_preflight_failed",
    "path_unavailable",
    "symlink_or_reparse_file",
    "symlink_or_reparse_path",
    "unsafe_filename",
]
PcapTimestampResolution = Literal["microsecond", "nanosecond"]
PcapTimelineTermination = Literal[
    "eof", "frame_limit", "byte_limit", "deadline", "file_changed", "bucket_limit"
]
PcapFrameSearchTermination = Literal["eof", "frame_limit", "byte_limit", "deadline", "file_changed"]
PcapFrameSearchInputReason = Literal[
    "search_filter_required",
    "invalid_timestamp_bound",
    "reversed_timestamp_range",
    "invalid_length_bound",
    "reversed_length_range",
    "invalid_result_limit",
]


class _PcapOutputModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, hide_input_in_errors=True)


class PcapAnalysisInvalidResponseOutput(_PcapOutputModel):
    status: Literal["invalid_response"]
    reason: Literal["output_limit", "invalid_output"]
    message: PcapOutputText


class PcapAnalysisInvalidInputOutput(_PcapOutputModel):
    status: Literal["invalid_input"]
    reason: Literal[
        "invalid_bucket_seconds",
        "search_filter_required",
        "invalid_timestamp_bound",
        "reversed_timestamp_range",
        "invalid_length_bound",
        "reversed_length_range",
        "invalid_result_limit",
    ]
    message: PcapOutputText


class PcapAnalysisPathBlockedOutput(_PcapOutputModel):
    status: Literal["blocked"]
    reason: PcapPathBlockReason
    message: PcapOutputText


class PcapAnalysisFileOpenBlockedOutput(_PcapOutputModel):
    status: Literal["blocked"]
    reason: Literal["file_open_failed"]
    filename: PcapFilename
    message: PcapOutputText
    pcapng_supported: Literal[False]


class PcapAnalysisInvalidFileOutput(_PcapOutputModel):
    status: Literal["invalid_pcap"]
    reason: PcapInvalidFileReason
    filename: PcapFilename
    message: PcapOutputText
    pcapng_supported: Literal[False]

    @model_validator(mode="after")
    def reject_file_open_failure_reason(self):
        if self.reason == "file_open_failed":
            raise ValueError("PCAP open failure uses the blocked status")
        return self


class PcapTimelineDeadlineOutput(_PcapOutputModel):
    status: Literal["partial"]
    filename: PcapFilename
    scan_complete: Literal[False]
    termination_reason: Literal["deadline"]
    payload_included: Literal[False]
    timeline_complete: Literal[False]


class PcapTimelineBucketOutput(_PcapOutputModel):
    bucket_start_unix_seconds: Annotated[StrictInt, Field(ge=0, le=_UINT32_MAX)]
    packets: Annotated[StrictInt, Field(ge=1, le=_MAX_FRAMES)]
    captured_bytes: Annotated[StrictInt, Field(ge=0, le=_MAX_TOTAL_FRAME_BYTES)]
    original_bytes: Annotated[StrictInt, Field(ge=0, le=_MAX_TOTAL_FRAME_BYTES)]

    @model_validator(mode="after")
    def validate_counts(self):
        if self.captured_bytes > self.original_bytes:
            raise ValueError("PCAP bucket captured bytes exceed original bytes")
        return self


class PcapTimelineOverflowOutput(_PcapOutputModel):
    packets: Annotated[StrictInt, Field(ge=1, le=_MAX_FRAMES)]
    captured_bytes: Annotated[StrictInt, Field(ge=0, le=_MAX_TOTAL_FRAME_BYTES)]
    original_bytes: Annotated[StrictInt, Field(ge=0, le=_MAX_TOTAL_FRAME_BYTES)]

    @model_validator(mode="after")
    def validate_counts(self):
        if self.captured_bytes > self.original_bytes:
            raise ValueError("PCAP overflow captured bytes exceed original bytes")
        return self


class PcapTimelineScanOutput(_PcapOutputModel):
    status: Literal["complete", "partial"]
    format: Literal["pcap"]
    filename: PcapFilename
    pcap_version: Literal["2.4"]
    timestamp_resolution: PcapTimestampResolution | None
    link_layer_type: Annotated[StrictInt, Field(ge=0, le=0xFFFF)] | None
    snaplen: Annotated[StrictInt, Field(ge=1, le=_UINT32_MAX)] | None
    bucket_seconds: Annotated[StrictInt, Field(ge=1, le=_MAX_BUCKET_SECONDS)]
    bytes_examined: Annotated[StrictInt, Field(ge=0, le=_MAX_INPUT_BYTES)]
    frames_scanned: Annotated[StrictInt, Field(ge=0, le=_MAX_FRAMES)]
    captured_bytes: Annotated[StrictInt, Field(ge=0, le=_MAX_TOTAL_FRAME_BYTES)]
    original_bytes: Annotated[StrictInt, Field(ge=0, le=_MAX_TOTAL_FRAME_BYTES)]
    minimum_timestamp_unix_ns: Annotated[StrictInt, Field(ge=0, le=_MAX_TIMESTAMP_NS)] | None
    maximum_timestamp_unix_ns: Annotated[StrictInt, Field(ge=0, le=_MAX_TIMESTAMP_NS)] | None
    timeline: Annotated[list[PcapTimelineBucketOutput], Field(max_length=_MAX_BUCKETS)]
    overflow_bucket: PcapTimelineOverflowOutput | None
    scan_complete: StrictBool
    timeline_complete: StrictBool
    termination_reason: PcapTimelineTermination
    payload_included: Literal[False]

    @model_validator(mode="after")
    def validate_timeline(self):
        if self.captured_bytes > self.bytes_examined:
            raise ValueError("PCAP captured bytes exceed the bytes examined")
        if self.original_bytes < self.captured_bytes:
            raise ValueError("PCAP original bytes are below captured bytes")
        if (self.frames_scanned == 0) != (self.minimum_timestamp_unix_ns is None):
            raise ValueError("PCAP minimum timestamp does not match the scanned frame count")
        if (self.frames_scanned == 0) != (self.maximum_timestamp_unix_ns is None):
            raise ValueError("PCAP maximum timestamp does not match the scanned frame count")
        if self.minimum_timestamp_unix_ns is not None and self.maximum_timestamp_unix_ns is not None:
            if self.minimum_timestamp_unix_ns > self.maximum_timestamp_unix_ns:
                raise ValueError("PCAP timeline timestamp bounds are reversed")
        header_fields = (self.timestamp_resolution, self.link_layer_type, self.snaplen)
        if any(value is None for value in header_fields) != all(value is None for value in header_fields):
            raise ValueError("PCAP header metadata must be wholly present or absent")

        if any(bucket.bucket_start_unix_seconds % self.bucket_seconds for bucket in self.timeline):
            raise ValueError("PCAP bucket start does not align to the requested width")
        if any(
            left.bucket_start_unix_seconds >= right.bucket_start_unix_seconds
            for left, right in zip(self.timeline, self.timeline[1:])
        ):
            raise ValueError("PCAP timeline buckets are not in increasing order")
        count_rows = [(bucket.packets, bucket.captured_bytes, bucket.original_bytes) for bucket in self.timeline]
        if self.overflow_bucket is not None:
            if len(self.timeline) != _MAX_BUCKETS:
                raise ValueError("PCAP overflow requires a full bounded timeline")
            count_rows.append(
                (
                    self.overflow_bucket.packets,
                    self.overflow_bucket.captured_bytes,
                    self.overflow_bucket.original_bytes,
                )
            )
        elif self.termination_reason == "bucket_limit":
            raise ValueError("PCAP bucket limit requires an overflow aggregate")
        if sum(row[0] for row in count_rows) != self.frames_scanned:
            raise ValueError("PCAP bucket packet counts do not match scanned frames")
        if sum(row[1] for row in count_rows) != self.captured_bytes:
            raise ValueError("PCAP bucket captured bytes do not match the total")
        if sum(row[2] for row in count_rows) != self.original_bytes:
            raise ValueError("PCAP bucket original bytes do not match the total")

        scan_complete = self.termination_reason in {"eof", "bucket_limit"}
        timeline_complete = self.termination_reason == "eof" and self.overflow_bucket is None
        if self.scan_complete is not scan_complete or self.timeline_complete is not timeline_complete:
            raise ValueError("PCAP completion flags do not match the termination reason")
        if (self.status == "complete") is not timeline_complete:
            raise ValueError("PCAP timeline status does not match aggregation completeness")
        if self.termination_reason == "eof" and self.overflow_bucket is not None:
            raise ValueError("PCAP EOF with overflow must report bucket_limit")
        return self


class PcapFrameSearchInvalidInputOutput(_PcapOutputModel):
    status: Literal["invalid_input"]
    reason: PcapFrameSearchInputReason
    message: PcapOutputText


class PcapFrameSearchFiltersOutput(_PcapOutputModel):
    start_timestamp_unix_ns: Annotated[StrictInt, Field(ge=0, le=_MAX_TIMESTAMP_NS)] | None
    end_timestamp_unix_ns: Annotated[StrictInt, Field(ge=0, le=_MAX_TIMESTAMP_NS)] | None
    min_captured_bytes: Annotated[StrictInt, Field(ge=0, le=_UINT32_MAX)] | None
    max_captured_bytes: Annotated[StrictInt, Field(ge=0, le=_UINT32_MAX)] | None
    result_limit: Annotated[StrictInt, Field(ge=1, le=100)]

    @model_validator(mode="after")
    def validate_filters(self):
        if all(
            value is None
            for value in (
                self.start_timestamp_unix_ns,
                self.end_timestamp_unix_ns,
                self.min_captured_bytes,
                self.max_captured_bytes,
            )
        ):
            raise ValueError("PCAP frame search requires at least one filter")
        if (
            self.start_timestamp_unix_ns is not None
            and self.end_timestamp_unix_ns is not None
            and self.start_timestamp_unix_ns > self.end_timestamp_unix_ns
        ):
            raise ValueError("PCAP frame search timestamp range is reversed")
        if (
            self.min_captured_bytes is not None
            and self.max_captured_bytes is not None
            and self.min_captured_bytes > self.max_captured_bytes
        ):
            raise ValueError("PCAP frame search length range is reversed")
        return self


class PcapFrameSearchResultOutput(_PcapOutputModel):
    frame_index: Annotated[StrictInt, Field(ge=1, le=_MAX_FRAMES)]
    timestamp_unix_ns: Annotated[StrictInt, Field(ge=0, le=_MAX_TIMESTAMP_NS)]
    captured_length_bytes: Annotated[StrictInt, Field(ge=0, le=_UINT32_MAX)]
    original_length_bytes: Annotated[StrictInt, Field(ge=0, le=_UINT32_MAX)]

    @model_validator(mode="after")
    def validate_lengths(self):
        if self.captured_length_bytes > self.original_length_bytes:
            raise ValueError("PCAP frame captured length exceeds original length")
        return self


class PcapFrameSearchDeadlineOutput(_PcapOutputModel):
    status: Literal["partial"]
    filename: PcapFilename
    scan_complete: Literal[False]
    termination_reason: Literal["deadline"]
    filters: PcapFrameSearchFiltersOutput
    matches_observed: Literal[None]
    matches_total: Literal[None]
    results_truncated: Literal[None]
    results: Annotated[list[PcapFrameSearchResultOutput], Field(max_length=100)]
    payload_included: Literal[False]

    @model_validator(mode="after")
    def validate_deadline(self):
        if self.results:
            raise ValueError("PCAP deadline result cannot include frames")
        return self


class PcapFrameSearchScanOutput(_PcapOutputModel):
    status: Literal["complete", "partial"]
    format: Literal["pcap"]
    filename: PcapFilename
    pcap_version: Literal["2.4"]
    timestamp_resolution: PcapTimestampResolution
    link_layer_type: Annotated[StrictInt, Field(ge=0, le=0xFFFF)]
    snaplen: Annotated[StrictInt, Field(ge=1, le=_UINT32_MAX)]
    bytes_examined: Annotated[StrictInt, Field(ge=24, le=_MAX_INPUT_BYTES)]
    frames_scanned: Annotated[StrictInt, Field(ge=0, le=_MAX_FRAMES)]
    scan_complete: StrictBool
    termination_reason: PcapFrameSearchTermination
    filters: PcapFrameSearchFiltersOutput
    matches_observed: Annotated[StrictInt, Field(ge=0, le=_MAX_FRAMES)]
    matches_total: Annotated[StrictInt, Field(ge=0, le=_MAX_FRAMES)] | None
    results_truncated: StrictBool
    results: Annotated[list[PcapFrameSearchResultOutput], Field(max_length=100)]
    payload_included: Literal[False]

    @model_validator(mode="after")
    def validate_search(self):
        complete = self.termination_reason == "eof"
        if self.scan_complete is not complete or (self.status == "complete") is not complete:
            raise ValueError("PCAP search completion flags do not match termination reason")
        expected_total = self.matches_observed if complete else None
        if self.matches_total != expected_total:
            raise ValueError("PCAP search match total does not match scan completeness")
        if self.matches_observed > self.frames_scanned:
            raise ValueError("PCAP search matches exceed scanned frames")
        if self.results_truncated is not (self.matches_observed > self.filters.result_limit):
            raise ValueError("PCAP search truncation flag does not match observed matches")
        if len(self.results) != min(self.matches_observed, self.filters.result_limit):
            raise ValueError("PCAP search result count does not match observed matches and limit")
        minimum_examined = 24 + 16 * self.frames_scanned + sum(
            result.captured_length_bytes for result in self.results
        )
        if self.bytes_examined < minimum_examined:
            raise ValueError("PCAP bytes examined are below the scanned record minimum")

        previous_frame_index = 0
        for result in self.results:
            if result.frame_index <= previous_frame_index or result.frame_index > self.frames_scanned:
                raise ValueError("PCAP search frame indices are not ordered within the scan")
            if result.captured_length_bytes > self.snaplen:
                raise ValueError("PCAP search result exceeds the declared snap length")
            if (
                self.filters.start_timestamp_unix_ns is not None
                and result.timestamp_unix_ns < self.filters.start_timestamp_unix_ns
            ):
                raise ValueError("PCAP search result precedes the requested timestamp range")
            if (
                self.filters.end_timestamp_unix_ns is not None
                and result.timestamp_unix_ns > self.filters.end_timestamp_unix_ns
            ):
                raise ValueError("PCAP search result exceeds the requested timestamp range")
            if (
                self.filters.min_captured_bytes is not None
                and result.captured_length_bytes < self.filters.min_captured_bytes
            ):
                raise ValueError("PCAP search result is shorter than requested")
            if (
                self.filters.max_captured_bytes is not None
                and result.captured_length_bytes > self.filters.max_captured_bytes
            ):
                raise ValueError("PCAP search result exceeds the requested length range")
            previous_frame_index = result.frame_index
        return self


PcapTimelineOutput = Union[
    PcapAnalysisInvalidResponseOutput,
    PcapAnalysisInvalidInputOutput,
    PcapAnalysisPathBlockedOutput,
    PcapAnalysisFileOpenBlockedOutput,
    PcapAnalysisInvalidFileOutput,
    PcapTimelineDeadlineOutput,
    PcapTimelineScanOutput,
]
PcapFrameSearchOutput = Union[
    PcapAnalysisInvalidResponseOutput,
    PcapFrameSearchInvalidInputOutput,
    PcapAnalysisPathBlockedOutput,
    PcapAnalysisFileOpenBlockedOutput,
    PcapAnalysisInvalidFileOutput,
    PcapFrameSearchDeadlineOutput,
    PcapFrameSearchScanOutput,
]


def _reject_duplicate_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _reject_json_constant(value: str):
    raise ValueError(f"non-standard JSON constant {value} is not allowed")


def _invalid_pcap_output(reason: Literal["output_limit", "invalid_output"] = "invalid_output"):
    message = (
        "The bounded PCAP analysis exceeded its output limit."
        if reason == "output_limit"
        else "The PCAP analysis result did not match a supported output schema."
    )
    return PcapAnalysisInvalidResponseOutput(status="invalid_response", reason=reason, message=message)


def structure_pcap_timeline_output(value: str) -> PcapTimelineOutput:
    """Validate one bounded timeline result without exposing path or packet data."""
    try:
        if not isinstance(value, str):
            raise ValueError("PCAP timeline output must be JSON text")
        encoded = value.encode("utf-8")
        if len(encoded) > _PCAP_OUTPUT_MAX_BYTES:
            return _invalid_pcap_output("output_limit")
        payload = json.loads(
            value,
            object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=_reject_json_constant,
        )
        if not isinstance(payload, dict):
            raise ValueError("PCAP timeline output must be a JSON object")
        fields = set(payload)
        if fields == {"status", "reason", "message"}:
            if payload.get("status") == "invalid_input":
                if payload.get("reason") != "invalid_bucket_seconds":
                    raise ValueError("PCAP timeline input error reason is unsupported")
                output_type = PcapAnalysisInvalidInputOutput
            elif payload.get("status") == "blocked":
                output_type = PcapAnalysisPathBlockedOutput
            elif payload.get("status") == "invalid_response":
                output_type = PcapAnalysisInvalidResponseOutput
            else:
                raise ValueError("PCAP timeline status is unsupported")
        elif fields == {"status", "reason", "filename", "message", "pcapng_supported"}:
            if payload.get("status") == "blocked":
                output_type = PcapAnalysisFileOpenBlockedOutput
            elif payload.get("status") == "invalid_pcap":
                output_type = PcapAnalysisInvalidFileOutput
            else:
                raise ValueError("PCAP timeline file status is unsupported")
        elif fields == {
            "status",
            "filename",
            "scan_complete",
            "termination_reason",
            "payload_included",
            "timeline_complete",
        }:
            output_type = PcapTimelineDeadlineOutput
        elif fields == {
            "status",
            "format",
            "filename",
            "pcap_version",
            "timestamp_resolution",
            "link_layer_type",
            "snaplen",
            "bucket_seconds",
            "bytes_examined",
            "frames_scanned",
            "captured_bytes",
            "original_bytes",
            "minimum_timestamp_unix_ns",
            "maximum_timestamp_unix_ns",
            "timeline",
            "overflow_bucket",
            "scan_complete",
            "timeline_complete",
            "termination_reason",
            "payload_included",
        }:
            output_type = PcapTimelineScanOutput
        else:
            raise ValueError("PCAP timeline output fields are unsupported")
        return output_type.model_validate(payload, strict=True)
    except (UnicodeEncodeError, ValueError, TypeError, RecursionError, ValidationError):
        return _invalid_pcap_output()


def structure_pcap_frame_search_output(value: str) -> PcapFrameSearchOutput:
    """Validate one bounded frame-search result without exposing path or packet data."""
    try:
        if not isinstance(value, str):
            raise ValueError("PCAP frame-search output must be JSON text")
        encoded = value.encode("utf-8")
        if len(encoded) > _PCAP_OUTPUT_MAX_BYTES:
            return _invalid_pcap_output("output_limit")
        payload = json.loads(
            value,
            object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=_reject_json_constant,
        )
        if not isinstance(payload, dict):
            raise ValueError("PCAP frame-search output must be a JSON object")
        fields = set(payload)
        if fields == {"status", "reason", "message"}:
            if payload.get("status") == "invalid_input":
                output_type = PcapFrameSearchInvalidInputOutput
            elif payload.get("status") == "blocked":
                output_type = PcapAnalysisPathBlockedOutput
            elif payload.get("status") == "invalid_response":
                output_type = PcapAnalysisInvalidResponseOutput
            else:
                raise ValueError("PCAP frame-search status is unsupported")
        elif fields == {"status", "reason", "filename", "message", "pcapng_supported"}:
            if payload.get("status") == "blocked":
                output_type = PcapAnalysisFileOpenBlockedOutput
            elif payload.get("status") == "invalid_pcap":
                output_type = PcapAnalysisInvalidFileOutput
            else:
                raise ValueError("PCAP frame-search file status is unsupported")
        elif fields == {
            "status",
            "filename",
            "scan_complete",
            "termination_reason",
            "filters",
            "matches_observed",
            "matches_total",
            "results_truncated",
            "results",
            "payload_included",
        }:
            output_type = PcapFrameSearchDeadlineOutput
        elif fields == {
            "status",
            "format",
            "filename",
            "pcap_version",
            "timestamp_resolution",
            "link_layer_type",
            "snaplen",
            "bytes_examined",
            "frames_scanned",
            "scan_complete",
            "termination_reason",
            "filters",
            "matches_observed",
            "matches_total",
            "results_truncated",
            "results",
            "payload_included",
        }:
            output_type = PcapFrameSearchScanOutput
        else:
            raise ValueError("PCAP frame-search output fields are unsupported")
        return output_type.model_validate(payload, strict=True)
    except (UnicodeEncodeError, ValueError, TypeError, RecursionError, ValidationError):
        return _invalid_pcap_output()
