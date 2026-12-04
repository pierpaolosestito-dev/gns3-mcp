"""Strict structured output for controller connection diagnostics and recovery."""

from __future__ import annotations

import json
import re
from typing import Annotated, Literal, TypeAlias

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


_MAX_OUTPUT_BYTES = 4 * 1024 * 1024
_VERSION_RE = re.compile(r"^\d+(?:\.\d+)*$")
_LAST_ATTEMPT_RE = re.compile(
    r"^(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d (?:0[1-9]|[12]\d|3[01])\.(?:0[1-9]|1[0-2])\.\d{4}$"
)

ConnectionServer = Annotated[StrictStr, Field(min_length=1, max_length=2_048)]
ConnectionErrorText = Annotated[StrictStr, Field(min_length=1, max_length=2_048)]
ConnectionProjectId = Annotated[StrictStr, Field(min_length=1, max_length=128)]
ConnectionProjectName = Annotated[StrictStr, Field(max_length=512)]
ConnectionProjectStatus = Annotated[StrictStr, Field(max_length=64)]
ConnectionVersionText = Annotated[StrictStr, Field(min_length=1, max_length=128)]
ConnectionUpdateInstructions = Annotated[StrictStr, Field(min_length=1, max_length=2_048)]
ConnectionSessionCount = Annotated[StrictInt, Field(ge=0, le=2_147_483_647)]
ConnectionLastAttempt = Annotated[StrictStr, Field(min_length=19, max_length=19)]


class _ConnectionOutputModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, hide_input_in_errors=True)

    @model_serializer(mode="wrap")
    def serialize_set_fields_only(self, handler):
        value = handler(self)
        if isinstance(value, dict):
            return {key: item for key, item in value.items() if key in self.model_fields_set}
        return value


class GNS3ConnectionCurrentProjectOutput(_ConnectionOutputModel):
    id: ConnectionProjectId
    name: ConnectionProjectName | None = None
    status: ConnectionProjectStatus | None = None

    @model_validator(mode="after")
    def validate_details_shape(self):
        detail_fields = self.model_fields_set & {"name", "status"}
        if detail_fields not in (set(), {"name", "status"}):
            raise ValueError("project lookup details must include both name and status")
        return self


class GNS3ConnectionControllerVersionOutput(_ConnectionOutputModel):
    status: Literal["observed"]
    version: ConnectionVersionText

    @model_validator(mode="after")
    def validate_version(self):
        if self.version != self.version.strip() or any(
            not 32 <= ord(character) <= 126 for character in self.version
        ):
            raise ValueError("controller version must be printable ASCII without outer whitespace")
        return self


class GNS3ConnectionControllerVersionUnknownOutput(_ConnectionOutputModel):
    status: Literal["unknown"]
    version: None
    reason: Literal[
        "controller_not_connected",
        "version_request_timed_out",
        "version_endpoint_unavailable",
        "version_response_unrecognized",
    ]


GNS3ConnectionControllerVersionResult: TypeAlias = (
    GNS3ConnectionControllerVersionOutput | GNS3ConnectionControllerVersionUnknownOutput
)


class GNS3ConnectionActiveSessionsOutput(_ConnectionOutputModel):
    console: ConnectionSessionCount
    notification: StrictBool


class GNS3ConnectionReleaseNoticeOutput(_ConnectionOutputModel):
    installed: ConnectionVersionText
    latest: ConnectionVersionText
    how_to_update: ConnectionUpdateInstructions

    @model_validator(mode="after")
    def validate_update(self):
        if not _is_newer(self.latest, self.installed):
            raise ValueError("release notice must contain a newer supported numeric version")
        return self


class GNS3ConnectionCheckOutput(_ConnectionOutputModel):
    action: Literal["check"]
    connected: StrictBool
    api_version: Literal[2, 3]
    server: ConnectionServer
    mutation_policy: Literal["allow", "read_only"]
    mutations_allowed: StrictBool
    admin_profile_enabled: StrictBool
    error: ConnectionErrorText | None
    last_attempt: ConnectionLastAttempt | None
    current_project: GNS3ConnectionCurrentProjectOutput | None
    active_sessions: GNS3ConnectionActiveSessionsOutput
    version: ConnectionVersionText
    mcp_version: ConnectionVersionText
    controller_version: GNS3ConnectionControllerVersionResult
    update_available: GNS3ConnectionReleaseNoticeOutput | None = None

    @model_validator(mode="after")
    def validate_check_state(self):
        if self.last_attempt is not None and _LAST_ATTEMPT_RE.fullmatch(self.last_attempt) is None:
            raise ValueError("last_attempt must match the controller authentication timestamp format")
        if self.mutations_allowed != (self.mutation_policy == "allow"):
            raise ValueError("mutations_allowed must match mutation_policy")
        if self.version != self.mcp_version:
            raise ValueError("legacy version and mcp_version must match")
        if self.update_available is not None:
            if "update_available" not in self.model_fields_set:
                raise ValueError("update notice was not reported")
            if self.update_available.installed != self.mcp_version:
                raise ValueError("update notice installed version must match mcp_version")
        elif "update_available" in self.model_fields_set:
            raise ValueError("an absent update notice must be omitted")
        if not self.connected:
            if not isinstance(self.controller_version, GNS3ConnectionControllerVersionUnknownOutput):
                raise ValueError("controller version cannot be observed while disconnected")
            if self.controller_version.reason != "controller_not_connected":
                raise ValueError("disconnected output requires the controller_not_connected reason")
            if self.current_project is not None and self.current_project.model_fields_set != {"id"}:
                raise ValueError("project details cannot be reported while disconnected")
        elif (
            isinstance(self.controller_version, GNS3ConnectionControllerVersionUnknownOutput)
            and self.controller_version.reason == "controller_not_connected"
        ):
            raise ValueError("connected output cannot use the controller_not_connected reason")
        return self


class GNS3ConnectionRetrySuccessOutput(_ConnectionOutputModel):
    action: Literal["retry"]
    success: Literal[True]
    message: Literal["Successfully reconnected to GNS3 server"]
    server: ConnectionServer
    error: None
    current_project: ConnectionProjectName | None


class GNS3ConnectionRetryFailureOutput(_ConnectionOutputModel):
    action: Literal["retry"]
    success: Literal[False]
    message: Literal["Failed to reconnect to GNS3 server"]
    server: ConnectionServer
    error: ConnectionErrorText


class GNS3ConnectionSessionsClearedOutput(_ConnectionOutputModel):
    console: ConnectionSessionCount
    notification: StrictBool


class GNS3ConnectionReconnectOutput(_ConnectionOutputModel):
    action: Literal["reconnect"]
    success: StrictBool
    message: Literal["Full reconnect complete", "Reconnect failed"]
    server: ConnectionServer
    error: ConnectionErrorText | None
    sessions_cleared: GNS3ConnectionSessionsClearedOutput
    current_project: ConnectionProjectName | None

    @model_validator(mode="after")
    def validate_reconnect_state(self):
        expected_message = "Full reconnect complete" if self.success else "Reconnect failed"
        if self.message != expected_message:
            raise ValueError("reconnect message must match the success flag")
        if self.success and self.error is not None:
            raise ValueError("successful reconnect must clear the connection error")
        return self


class GNS3ConnectionInvalidResponseOutput(_ConnectionOutputModel):
    action: Literal["check", "retry", "reconnect"]
    status: Literal["invalid_response"]
    failure_category: Literal["gns3_connection_output_invalid"]


GNS3ConnectionOutput: TypeAlias = (
    GNS3ConnectionCheckOutput
    | GNS3ConnectionRetrySuccessOutput
    | GNS3ConnectionRetryFailureOutput
    | GNS3ConnectionReconnectOutput
    | GNS3ConnectionInvalidResponseOutput
)


def _version_key(version: str) -> tuple[int, ...] | None:
    if _VERSION_RE.fullmatch(version) is None:
        return None
    parts = [int(part) for part in version.split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def _is_newer(latest: str, installed: str) -> bool:
    latest_key = _version_key(latest)
    installed_key = _version_key(installed)
    return latest_key is not None and installed_key is not None and latest_key > installed_key


def structure_gns3_connection_output(action: str, value: str) -> GNS3ConnectionOutput:
    """Validate one action-specific legacy JSON result and add verified action context."""
    try:
        if action not in {"check", "retry", "reconnect"}:
            raise ValueError("unsupported connection action")
        if not isinstance(value, str) or len(value.encode("utf-8")) > _MAX_OUTPUT_BYTES:
            raise ValueError("connection output exceeds the configured bound")
        payload = json.loads(value)
        if not isinstance(payload, dict) or "action" in payload:
            raise ValueError("connection output must be an untagged JSON object")
        contextual_payload = {**payload, "action": action}

        if action == "check":
            result = GNS3ConnectionCheckOutput.model_validate(contextual_payload, strict=True)
            return result
        if action == "retry":
            if payload.get("success") is True:
                return GNS3ConnectionRetrySuccessOutput.model_validate(contextual_payload, strict=True)
            if payload.get("success") is False:
                return GNS3ConnectionRetryFailureOutput.model_validate(contextual_payload, strict=True)
            raise ValueError("retry output must report a boolean success value")
        return GNS3ConnectionReconnectOutput.model_validate(contextual_payload, strict=True)
    except (RecursionError, UnicodeError, TypeError, ValueError, ValidationError):
        return GNS3ConnectionInvalidResponseOutput(
            action=action if action in {"check", "retry", "reconnect"} else "check",
            status="invalid_response",
            failure_category="gns3_connection_output_invalid",
        )
