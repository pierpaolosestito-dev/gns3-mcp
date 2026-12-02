"""Strict structured output for confirmed Dynamips Idle-PC calibration."""

from __future__ import annotations

import json
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, model_validator


class _DynamipsIdlepcModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class DynamipsIdlepcTarget(_DynamipsIdlepcModel):
    project_id: str = Field(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
    node_id: str = Field(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
    compute_id: str = Field(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
    name: str = Field(min_length=1, max_length=256)
    node_type: Literal["dynamips"]
    status: Literal["started", "stopped"]
    platform: str = Field(min_length=1, max_length=64)
    image: str = Field(min_length=1, max_length=4096)
    ram: int = Field(ge=1, le=1_048_576)
    idlemax: int | None = Field(default=None, ge=0, le=2_147_483_647)
    idlesleep: int | None = Field(default=None, ge=0, le=2_147_483_647)
    current_idlepc: str | None = Field(
        default=None,
        pattern=r"^(?:0x[0-9a-fA-F]{1,8})?$",
        max_length=10,
    )


class DynamipsIdlepcOutput(_DynamipsIdlepcModel):
    status: Literal[
        "ready_for_confirmation",
        "calibrated",
        "no_candidate",
        "uncertain",
        "blocked",
        "blocked_by_policy",
        "confirmation_required",
        "preview_missing_or_expired",
        "plan_changed",
    ]
    operation: Literal["dynamips_idlepc_calibrate"]
    target: DynamipsIdlepcTarget | None = None
    idlepc: str | None = Field(
        default=None,
        pattern=r"^0x[0-9a-f]{8}$",
        max_length=10,
    )
    plan_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    confirmation_required: bool | None = None
    preview_expires_in_seconds: int | None = Field(default=None, ge=0, le=300)
    controller_mutation_attempted: bool
    controller_response_received: bool | None = None
    readback_status: Literal["not_attempted", "not_performed", "unknown"] | None = None
    runtime_idlepc_verified: Literal[False] = False
    causality_established: Literal[False] = False
    atomic_node_snapshot_precondition: Literal[False] = False
    automatic_retry: Literal[False] = False
    failure_category: str | None = Field(default=None, min_length=1, max_length=128)
    message: str | None = Field(default=None, min_length=1, max_length=512)
    warning: str | None = Field(default=None, min_length=1, max_length=512)
    next_action: str | None = Field(default=None, min_length=1, max_length=512)

    @model_validator(mode="after")
    def validate_status_fields(self) -> "DynamipsIdlepcOutput":
        if self.status == "ready_for_confirmation":
            if (
                self.target is None
                or self.plan_sha256 is None
                or self.confirmation_required is not True
                or self.preview_expires_in_seconds is None
                or self.controller_mutation_attempted
                or self.controller_response_received is not False
                or self.readback_status != "not_attempted"
            ):
                raise ValueError("ready_for_confirmation requires a complete exact-node preview")
        elif self.status == "calibrated":
            if (
                self.target is None
                or self.idlepc is None
                or self.plan_sha256 is not None
                or not self.controller_mutation_attempted
                or self.controller_response_received is not True
                or self.readback_status != "not_performed"
            ):
                raise ValueError("calibrated requires one acknowledged Idle-PC result")
        elif self.status == "no_candidate":
            if (
                self.target is None
                or self.idlepc is not None
                or not self.controller_mutation_attempted
                or self.controller_response_received is not True
                or self.readback_status != "not_performed"
            ):
                raise ValueError("no_candidate requires one acknowledged calculation")
        elif self.status == "uncertain":
            if (
                self.target is None
                or not self.controller_mutation_attempted
                or self.controller_response_received is None
                or self.readback_status != "unknown"
            ):
                raise ValueError("uncertain requires an attempted calculation without read-back")
        elif self.controller_mutation_attempted:
            raise ValueError("pre-dispatch statuses cannot claim a mutation attempt")
        return self


class DynamipsIdlepcInvalidOutput(_DynamipsIdlepcModel):
    status: Literal["invalid_output"]
    operation: Literal["dynamips_idlepc_calibrate"]
    failure_category: Literal["dynamips_idlepc_output_invalid"]
    controller_mutation_attempted: Literal[False]
    automatic_retry: Literal[False]
    causality_established: Literal[False]
    atomic_node_snapshot_precondition: Literal[False]
    runtime_idlepc_verified: Literal[False]


DynamipsIdlepcToolOutput = Annotated[
    DynamipsIdlepcOutput | DynamipsIdlepcInvalidOutput,
    Field(discriminator="status"),
]
_DYNAMIPS_IDLEPC_OUTPUT_ADAPTER = TypeAdapter(DynamipsIdlepcToolOutput)


def structure_dynamips_idlepc_output(value: str) -> DynamipsIdlepcToolOutput:
    try:
        payload = json.loads(value)
        return _DYNAMIPS_IDLEPC_OUTPUT_ADAPTER.validate_python(payload, strict=True)
    except Exception:
        return DynamipsIdlepcInvalidOutput(
            status="invalid_output",
            operation="dynamips_idlepc_calibrate",
            failure_category="dynamips_idlepc_output_invalid",
            controller_mutation_attempted=False,
            automatic_retry=False,
            causality_established=False,
            atomic_node_snapshot_precondition=False,
            runtime_idlepc_verified=False,
        )
