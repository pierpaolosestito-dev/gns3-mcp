"""Strict structured output for ambiguous template-creation outcomes."""

from __future__ import annotations

import re
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, StrictStr, TypeAdapter, model_validator


_SHA256_PATTERN = re.compile(r"^[a-fA-F0-9]{64}$")
_MAX_TEMPLATE_NAME_CHARS = 4096
_MAX_TEMPLATE_TYPE_CHARS = 128
_MAX_RECONCILIATION_MATCHES = 100
_MAX_RECONCILIATION_COUNT = 1_000_000
_UNKNOWN_OUTCOME_MESSAGE = (
    "The create request may have reached GNS3. Matching templates are observations only; "
    "inspect the inventory before deciding whether to retry."
)
_INVENTORY_UNREADABLE_MESSAGE = (
    "The bounded template inventory could not be read or validated after the create attempt."
)

TemplateCreateOperation = Literal[
    "create_qemu_template",
    "create_dynamips_template",
    "create_iou_template",
    "create_vpcs_template",
    "create_ethernet_hub_template",
    "create_ethernet_switch_template",
    "create_cloud_template",
    "create_docker_template",
    "create_virtualbox_template",
    "create_vmware_template",
]


class _CreationOutputModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class TemplateCreationMatchOutput(_CreationOutputModel):
    """Minimal inventory identity; never includes template settings or content."""

    template_id: Annotated[StrictStr, Field(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")]
    name: Annotated[StrictStr, Field(min_length=1, max_length=_MAX_TEMPLATE_NAME_CHARS)]
    version: Annotated[StrictStr, Field(max_length=_MAX_TEMPLATE_NAME_CHARS)] | None
    template_type: Annotated[StrictStr, Field(min_length=1, max_length=_MAX_TEMPLATE_TYPE_CHARS)]
    builtin: StrictBool

    @model_validator(mode="after")
    def require_canonical_uuid(self) -> "TemplateCreationMatchOutput":
        if str(UUID(self.template_id)) != self.template_id:
            raise ValueError("template reconciliation ID must be canonical")
        return self


class TemplateCreationOutcomeUnknownOutput(_CreationOutputModel):
    status: Literal["creation_outcome_unknown"]
    operation: TemplateCreateOperation
    error: Annotated[StrictStr, Field(min_length=1, max_length=4096)]
    reconciliation_state: Literal[
        "inventory_unreadable", "zero_matches", "one_match", "multiple_matches"
    ]
    matching_template_count: Annotated[
        StrictInt, Field(ge=0, le=_MAX_RECONCILIATION_COUNT)
    ] | None
    matching_templates_observed: list[TemplateCreationMatchOutput] = Field(
        max_length=_MAX_RECONCILIATION_MATCHES
    )
    matches_truncated: StrictBool
    causality_established: Literal[False]
    inventory_note: Literal[_INVENTORY_UNREADABLE_MESSAGE] | None = None
    message: Literal[_UNKNOWN_OUTCOME_MESSAGE]

    @model_validator(mode="after")
    def validate_reconciliation_shape(self) -> "TemplateCreationOutcomeUnknownOutput":
        fields = set(self.model_fields_set)
        required = {
            "status",
            "operation",
            "error",
            "reconciliation_state",
            "matching_template_count",
            "matching_templates_observed",
            "matches_truncated",
            "causality_established",
            "message",
        }
        if self.reconciliation_state == "inventory_unreadable":
            if fields != required | {"inventory_note"}:
                raise ValueError("unreadable inventory output has an invalid field-set")
            if (
                self.matching_template_count is not None
                or self.matching_templates_observed
                or self.matches_truncated
                or self.inventory_note != _INVENTORY_UNREADABLE_MESSAGE
            ):
                raise ValueError("unreadable inventory output has contradictory observations")
            return self

        if fields != required or self.inventory_note is not None:
            raise ValueError("readable inventory output has an invalid field-set")
        if self.matching_template_count is None:
            raise ValueError("readable inventory output requires a match count")
        expected_state = (
            "zero_matches"
            if self.matching_template_count == 0
            else "one_match"
            if self.matching_template_count == 1
            else "multiple_matches"
        )
        if self.reconciliation_state != expected_state:
            raise ValueError("reconciliation state does not match the total match count")
        expected_sample_size = min(self.matching_template_count, _MAX_RECONCILIATION_MATCHES)
        if len(self.matching_templates_observed) != expected_sample_size:
            raise ValueError("reconciliation sample size does not match the total match count")
        if self.matches_truncated is not (self.matching_template_count > _MAX_RECONCILIATION_MATCHES):
            raise ValueError("reconciliation truncation flag does not match the total match count")
        ids = [item.template_id for item in self.matching_templates_observed]
        if ids != sorted(ids) or len(ids) != len(set(ids)):
            raise ValueError("reconciliation sample IDs must be unique and sorted")
        return self


_TEMPLATE_CREATION_UNKNOWN_ADAPTER = TypeAdapter(TemplateCreationOutcomeUnknownOutput)


def validate_creation_outcome_unknown(
    value: Any,
    *,
    expected_payload: dict[str, Any],
    operation: TemplateCreateOperation,
    confirm: bool,
    expected_plan_sha256: str | None,
) -> TemplateCreationOutcomeUnknownOutput:
    """Validate an ambiguous result and tie its observations to the requested identity."""
    if type(confirm) is not bool or not confirm:
        raise ValueError("unknown template outcome requires a confirmed request")
    if (
        not isinstance(expected_plan_sha256, str)
        or _SHA256_PATTERN.fullmatch(expected_plan_sha256) is None
    ):
        raise ValueError("unknown template outcome requires a SHA-256 confirmation")
    result = _TEMPLATE_CREATION_UNKNOWN_ADAPTER.validate_python(value, strict=True)
    if result.operation != operation:
        raise ValueError("unknown template outcome does not match the requested operation")
    expected_name = expected_payload.get("name")
    expected_version = expected_payload.get("version")
    for template in result.matching_templates_observed:
        if template.name != expected_name or template.version != expected_version:
            raise ValueError("unknown template outcome contains an unrelated name/version match")
    return result
