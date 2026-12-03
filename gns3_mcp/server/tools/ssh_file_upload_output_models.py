"""Strict structured outputs for the confirmed SSH SFTP upload tool."""

from __future__ import annotations

import json
import re
from typing import Annotated, Literal, Union
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictInt,
    StrictStr,
    ValidationError,
    field_validator,
)


_MAX_OUTPUT_BYTES = 32 * 1024
_MAX_UPLOAD_BYTES = 4 * 1024 * 1024
_MAX_NODE_NAME_CHARS = 128
_MAX_FILENAME_CHARS = 128
_MAX_ERROR_DETAILS_CHARS = 1_024
_UUID_PATTERN = r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$"
_SHA256_PATTERN = r"^[0-9a-f]{64}$"
_FILENAME_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$"
_ERROR_CODE_PATTERN = r"^[a-z0-9_]{1,64}$"
_LIMITATIONS = (
    "The upload uses only a basename in the server-normalized initial SFTP directory; "
    "no remote directory is caller-selectable.",
    "The proxy device_type label is not independent proof of the guest OS.",
    "The guest must run an SFTP subsystem; unsupported servers fail without a shell-command fallback.",
    "SHA-256 is verified by reading the remote temporary file before publish; "
    "durable storage is not guaranteed by SFTP.",
    "TFTP staging remains available for a guest-initiated pull workflow.",
)
_NEXT_ACTION = (
    "Review the exact node, session, basename and digest, then repeat with confirm=true and this plan_sha256."
)

UploadUUID = Annotated[StrictStr, Field(pattern=_UUID_PATTERN)]
UploadNodeName = Annotated[
    StrictStr, Field(min_length=1, max_length=_MAX_NODE_NAME_CHARS)
]
UploadFilename = Annotated[
    StrictStr, Field(min_length=1, max_length=_MAX_FILENAME_CHARS, pattern=_FILENAME_PATTERN)
]
UploadSHA256 = Annotated[StrictStr, Field(pattern=_SHA256_PATTERN)]
UploadErrorCode = Annotated[
    StrictStr, Field(min_length=1, max_length=64, pattern=_ERROR_CODE_PATTERN)
]
UploadErrorDetails = Annotated[
    StrictStr, Field(min_length=1, max_length=_MAX_ERROR_DETAILS_CHARS)
]


class _UploadOutputModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )


class SshFileUploadPlanFields(_UploadOutputModel):
    schema: Literal["gns3-mcp-guest-sftp-upload-v1"]
    project_id: UploadUUID
    node_id: UploadUUID
    node_name: UploadNodeName
    session_id: UploadUUID
    filename: UploadFilename
    size_bytes: Annotated[StrictInt, Field(ge=0, le=_MAX_UPLOAD_BYTES)]
    content_sha256: UploadSHA256
    remote_scope: Literal["sftp_session_directory"]
    overwrite: Literal[False]

    @field_validator("project_id", "node_id", "session_id")
    @classmethod
    def validate_canonical_uuid(cls, value: str) -> str:
        if str(UUID(value)) != value:
            raise ValueError("identity must be a canonical UUID")
        return value

    @field_validator("node_name")
    @classmethod
    def validate_node_name(cls, value: str) -> str:
        if any(ord(char) < 32 or ord(char) == 127 for char in value):
            raise ValueError("node name contains a control character")
        return value

    @field_validator("filename")
    @classmethod
    def validate_safe_basename(cls, value: str) -> str:
        if ".." in value:
            raise ValueError("filename is not a safe basename")
        return value


class SshFileUploadLimitsOutput(_UploadOutputModel):
    max_upload_bytes: Literal[4_194_304]
    proxy_response_bytes: Literal[16_384]
    operation_deadline_seconds: Literal[45]


class SshFileUploadPreviewOutput(SshFileUploadPlanFields):
    status: Literal["preview"]
    plan_sha256: UploadSHA256
    limits: SshFileUploadLimitsOutput
    limitations: list[StrictStr] = Field(min_length=5, max_length=5)
    next_action: Literal[_NEXT_ACTION]

    @field_validator("limitations")
    @classmethod
    def validate_limitations(cls, value: list[str]) -> list[str]:
        if tuple(value) != _LIMITATIONS:
            raise ValueError("upload preview limitations do not match the fixed contract")
        return value


class SshFileUploadConfirmationRequiredOutput(SshFileUploadPlanFields):
    status: Literal["confirmation_required"]
    plan_sha256: UploadSHA256
    limits: SshFileUploadLimitsOutput
    limitations: list[StrictStr] = Field(min_length=5, max_length=5)
    next_action: Literal[_NEXT_ACTION]
    error_code: Literal["confirmation_mismatch"]
    details: UploadErrorDetails

    @field_validator("limitations")
    @classmethod
    def validate_limitations(cls, value: list[str]) -> list[str]:
        if tuple(value) != _LIMITATIONS:
            raise ValueError("upload preview limitations do not match the fixed contract")
        return value


class _SshFileUploadErrorFields(_UploadOutputModel):
    error_code: UploadErrorCode
    details: UploadErrorDetails


class SshFileUploadBasicErrorOutput(_SshFileUploadErrorFields):
    status: Literal["invalid_request", "failed"]


class SshFileUploadIdentityErrorOutput(_SshFileUploadErrorFields):
    status: Literal["invalid_request", "limit_exceeded", "failed"]
    project_id: UploadUUID
    node_id: UploadUUID

    @field_validator("project_id", "node_id")
    @classmethod
    def validate_canonical_uuid(cls, value: str) -> str:
        if str(UUID(value)) != value:
            raise ValueError("identity must be a canonical UUID")
        return value


class SshFileUploadTargetErrorOutput(_SshFileUploadErrorFields):
    status: Literal["blocked", "failed"]
    project_id: UploadUUID
    node_id: UploadUUID
    filename: UploadFilename

    @field_validator("project_id", "node_id")
    @classmethod
    def validate_canonical_uuid(cls, value: str) -> str:
        if str(UUID(value)) != value:
            raise ValueError("identity must be a canonical UUID")
        return value

    @field_validator("filename")
    @classmethod
    def validate_safe_basename(cls, value: str) -> str:
        if ".." in value:
            raise ValueError("filename is not a safe basename")
        return value


class SshFileUploadPolicyErrorOutput(_SshFileUploadErrorFields):
    status: Literal["blocked_by_policy"]
    project_id: UploadUUID
    node_id: UploadUUID
    filename: UploadFilename
    plan_sha256: UploadSHA256

    @field_validator("project_id", "node_id")
    @classmethod
    def validate_canonical_uuid(cls, value: str) -> str:
        if str(UUID(value)) != value:
            raise ValueError("identity must be a canonical UUID")
        return value

    @field_validator("filename")
    @classmethod
    def validate_safe_basename(cls, value: str) -> str:
        if ".." in value:
            raise ValueError("filename is not a safe basename")
        return value


class SshFileUploadSessionErrorOutput(_SshFileUploadErrorFields):
    status: Literal["failed"]
    project_id: UploadUUID
    node_id: UploadUUID
    filename: UploadFilename
    session_id: UploadUUID

    @field_validator("project_id", "node_id", "session_id")
    @classmethod
    def validate_canonical_uuid(cls, value: str) -> str:
        if str(UUID(value)) != value:
            raise ValueError("identity must be a canonical UUID")
        return value

    @field_validator("filename")
    @classmethod
    def validate_safe_basename(cls, value: str) -> str:
        if ".." in value:
            raise ValueError("filename is not a safe basename")
        return value


class SshFileUploadTimeoutOutput(_SshFileUploadErrorFields):
    status: Literal["timeout"]
    project_id: UploadUUID
    node_id: UploadUUID
    filename: UploadFilename

    @field_validator("project_id", "node_id")
    @classmethod
    def validate_canonical_uuid(cls, value: str) -> str:
        if str(UUID(value)) != value:
            raise ValueError("identity must be a canonical UUID")
        return value

    @field_validator("filename")
    @classmethod
    def validate_safe_basename(cls, value: str) -> str:
        if ".." in value:
            raise ValueError("filename is not a safe basename")
        return value


class SshFileUploadUncertainOutput(_SshFileUploadErrorFields):
    status: Literal["uncertain"]
    project_id: UploadUUID
    node_id: UploadUUID
    filename: UploadFilename

    @field_validator("project_id", "node_id")
    @classmethod
    def validate_canonical_uuid(cls, value: str) -> str:
        if str(UUID(value)) != value:
            raise ValueError("identity must be a canonical UUID")
        return value

    @field_validator("filename")
    @classmethod
    def validate_safe_basename(cls, value: str) -> str:
        if ".." in value:
            raise ValueError("filename is not a safe basename")
        return value


class SshFileUploadDispatchedUncertainOutput(SshFileUploadUncertainOutput):
    session_id: UploadUUID
    content_sha256: UploadSHA256

    @field_validator("session_id")
    @classmethod
    def validate_canonical_session_id(cls, value: str) -> str:
        if str(UUID(value)) != value:
            raise ValueError("session identity must be a canonical UUID")
        return value


class SshFileUploadSuccessOutput(_UploadOutputModel):
    status: Literal["uploaded"]
    project_id: UploadUUID
    node_id: UploadUUID
    node_name: UploadNodeName
    session_id: UploadUUID
    filename: UploadFilename
    size_bytes: Annotated[StrictInt, Field(ge=0, le=_MAX_UPLOAD_BYTES)]
    sha256: UploadSHA256
    remote_scope: Literal["sftp_session_directory"]
    verification: Literal["remote_temporary_file_readback_sha256"]
    plan_sha256: UploadSHA256
    durability: Literal["not_guaranteed_by_sftp"]

    @field_validator("project_id", "node_id", "session_id")
    @classmethod
    def validate_canonical_uuid(cls, value: str) -> str:
        if str(UUID(value)) != value:
            raise ValueError("identity must be a canonical UUID")
        return value

    @field_validator("node_name")
    @classmethod
    def validate_node_name(cls, value: str) -> str:
        if any(ord(char) < 32 or ord(char) == 127 for char in value):
            raise ValueError("node name contains a control character")
        return value

    @field_validator("filename")
    @classmethod
    def validate_safe_basename(cls, value: str) -> str:
        if ".." in value:
            raise ValueError("filename is not a safe basename")
        return value


class SshFileUploadInvalidResponseOutput(_UploadOutputModel):
    status: Literal["invalid_response"]
    failure_category: Literal[
        "ssh_file_upload_output_limit", "ssh_file_upload_output_invalid"
    ]


SshFileUploadOutput = Union[
    SshFileUploadPreviewOutput,
    SshFileUploadConfirmationRequiredOutput,
    SshFileUploadBasicErrorOutput,
    SshFileUploadIdentityErrorOutput,
    SshFileUploadTargetErrorOutput,
    SshFileUploadPolicyErrorOutput,
    SshFileUploadSessionErrorOutput,
    SshFileUploadTimeoutOutput,
    SshFileUploadUncertainOutput,
    SshFileUploadDispatchedUncertainOutput,
    SshFileUploadSuccessOutput,
    SshFileUploadInvalidResponseOutput,
]

_PLAN_FIELDS = {
    "schema",
    "project_id",
    "node_id",
    "node_name",
    "session_id",
    "filename",
    "size_bytes",
    "content_sha256",
    "remote_scope",
    "overwrite",
}
_PREVIEW_FIELDS = _PLAN_FIELDS | {
    "status",
    "plan_sha256",
    "limits",
    "limitations",
    "next_action",
}
_ERROR_MODEL_BY_SHAPE = {
    ("invalid_request", frozenset({"status", "error_code", "details"})): (
        SshFileUploadBasicErrorOutput
    ),
    ("failed", frozenset({"status", "error_code", "details"})): (
        SshFileUploadBasicErrorOutput
    ),
    ("invalid_request", frozenset({"status", "error_code", "details", "project_id", "node_id"})): (
        SshFileUploadIdentityErrorOutput
    ),
    ("limit_exceeded", frozenset({"status", "error_code", "details", "project_id", "node_id"})): (
        SshFileUploadIdentityErrorOutput
    ),
    ("failed", frozenset({"status", "error_code", "details", "project_id", "node_id"})): (
        SshFileUploadIdentityErrorOutput
    ),
    ("blocked", frozenset({"status", "error_code", "details", "project_id", "node_id", "filename"})): (
        SshFileUploadTargetErrorOutput
    ),
    ("failed", frozenset({"status", "error_code", "details", "project_id", "node_id", "filename"})): (
        SshFileUploadTargetErrorOutput
    ),
    (
        "blocked_by_policy",
        frozenset({"status", "error_code", "details", "project_id", "node_id", "filename", "plan_sha256"}),
    ): SshFileUploadPolicyErrorOutput,
    ("failed", frozenset({"status", "error_code", "details", "project_id", "node_id", "filename", "session_id"})): (
        SshFileUploadSessionErrorOutput
    ),
    ("timeout", frozenset({"status", "error_code", "details", "project_id", "node_id", "filename"})): (
        SshFileUploadTimeoutOutput
    ),
    ("uncertain", frozenset({"status", "error_code", "details", "project_id", "node_id", "filename"})): (
        SshFileUploadUncertainOutput
    ),
    (
        "uncertain",
        frozenset(
            {
                "status",
                "error_code",
                "details",
                "project_id",
                "node_id",
                "filename",
                "session_id",
                "content_sha256",
            }
        ),
    ): SshFileUploadDispatchedUncertainOutput,
}


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("SSH file upload output contains duplicate JSON keys")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"non-standard JSON constant: {value}")


def structure_ssh_file_upload_output(value: str) -> SshFileUploadOutput:
    """Validate one upload result and return a redacted structured fallback on mismatch."""
    try:
        if not isinstance(value, str):
            raise ValueError("SSH file upload output is not text")
        if len(value.encode("utf-8")) > _MAX_OUTPUT_BYTES:
            return SshFileUploadInvalidResponseOutput(
                status="invalid_response", failure_category="ssh_file_upload_output_limit"
            )
        payload = json.loads(
            value,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_json_constant,
        )
        if not isinstance(payload, dict):
            raise ValueError("SSH file upload output is not an object")
        fields = frozenset(payload)
        status = payload.get("status")
        if status == "preview" and fields == _PREVIEW_FIELDS:
            return SshFileUploadPreviewOutput.model_validate(payload, strict=True)
        if status == "confirmation_required" and fields == (
            _PREVIEW_FIELDS | {"error_code", "details"}
        ):
            return SshFileUploadConfirmationRequiredOutput.model_validate(
                payload, strict=True
            )
        if status == "uploaded" and fields == {
            "status",
            "project_id",
            "node_id",
            "node_name",
            "session_id",
            "filename",
            "size_bytes",
            "sha256",
            "remote_scope",
            "verification",
            "plan_sha256",
            "durability",
        }:
            return SshFileUploadSuccessOutput.model_validate(payload, strict=True)
        model = _ERROR_MODEL_BY_SHAPE.get((status, fields))
        if model is not None:
            return model.model_validate(payload, strict=True)
        raise ValueError("SSH file upload output does not match a known result shape")
    except (RecursionError, UnicodeError, TypeError, ValueError, ValidationError):
        return SshFileUploadInvalidResponseOutput(
            status="invalid_response", failure_category="ssh_file_upload_output_invalid"
        )
