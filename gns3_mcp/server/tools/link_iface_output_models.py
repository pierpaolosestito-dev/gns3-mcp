"""Strict structured output for per-link Cloud/NAT interface details."""

from __future__ import annotations

import json
from typing import Annotated, Literal, Union

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictInt,
    StrictStr,
    StringConstraints,
    TypeAdapter,
    ValidationError,
    model_validator,
)


_UUID_TEXT = Annotated[
    StrictStr,
    StringConstraints(
        pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
        max_length=36,
    ),
]
_SHORT_TEXT = Annotated[StrictStr, StringConstraints(max_length=256)]


class _LinkIfaceModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, hide_input_in_errors=True
    )


class LinkIfaceTarget(_LinkIfaceModel):
    project_id: _UUID_TEXT
    link_id: _UUID_TEXT


class LinkIfaceEthernet(_LinkIfaceModel):
    kind: Literal["ethernet"]
    node_id: _UUID_TEXT
    type: _SHORT_TEXT
    interface: _SHORT_TEXT


class LinkIfaceUdp(_LinkIfaceModel):
    kind: Literal["udp"]
    node_id: _UUID_TEXT
    type: _SHORT_TEXT
    lport: Annotated[StrictInt, Field(ge=0, le=65_535)]
    rhost: _SHORT_TEXT
    rport: Annotated[StrictInt, Field(ge=0, le=65_535)]


class LinkIfaceSuccess(_LinkIfaceModel):
    status: Literal["ok"]
    source: Literal["controller_link_iface"]
    target: LinkIfaceTarget
    iface: Annotated[
        Union[LinkIfaceEthernet, LinkIfaceUdp], Field(discriminator="kind")
    ]


class LinkIfaceRecovered(_LinkIfaceModel):
    status: Literal["partial"]
    source: Literal["node_detail_fallback"]
    freshness: Literal["compute_refresh_or_controller_cache"]
    target: LinkIfaceTarget
    iface: Annotated[
        Union[LinkIfaceEthernet, LinkIfaceUdp], Field(discriminator="kind")
    ]


class LinkIfaceFailure(_LinkIfaceModel):
    status: Literal[
        "unsupported_api_version",
        "unsupported_controller_release",
        "not_found",
        "unavailable",
        "forbidden",
        "timed_out",
        "invalid_response",
        "read_error",
    ]
    failure_category: Literal[
        "unsupported_api_version",
        "unsupported_controller_release_feature",
        "link_not_found",
        "link_audit_privilege_required",
        "link_iface_fallback_requires_node_audit",
        "link_iface_mapping_unavailable",
        "link_iface_timeout",
        "link_iface_schema_mismatch",
        "link_iface_exceeded_response_limit",
        "link_iface_read_error",
        "link_iface_output_invalid",
    ]

    @model_validator(mode="after")
    def validate_status_category(self) -> "LinkIfaceFailure":
        allowed = {
            "unsupported_api_version": {"unsupported_api_version"},
            "unsupported_controller_release": {"unsupported_controller_release_feature"},
            "not_found": {"link_not_found"},
            "unavailable": {"link_iface_mapping_unavailable"},
            "forbidden": {
                "link_audit_privilege_required",
                "link_iface_fallback_requires_node_audit",
            },
            "timed_out": {"link_iface_timeout"},
            "invalid_response": {
                "link_iface_schema_mismatch",
                "link_iface_exceeded_response_limit",
                "link_iface_output_invalid",
            },
            "read_error": {"link_iface_read_error"},
        }
        if self.failure_category not in allowed[self.status]:
            raise ValueError("link interface failure status/category pair is invalid")
        return self


LinkIfaceOutput = Union[LinkIfaceSuccess, LinkIfaceRecovered, LinkIfaceFailure]
_LINK_IFACE_OUTPUT_ADAPTER = TypeAdapter(LinkIfaceOutput)


def structure_link_iface_output(value: str) -> LinkIfaceOutput:
    """Validate emitted JSON and replace malformed output with a fixed failure."""
    try:
        if not isinstance(value, str):
            raise ValueError
        payload = json.loads(value)
        return _LINK_IFACE_OUTPUT_ADAPTER.validate_python(payload, strict=True)
    except (TypeError, ValueError, ValidationError):
        return LinkIfaceFailure(
            status="invalid_response",
            failure_category="link_iface_output_invalid",
        )
