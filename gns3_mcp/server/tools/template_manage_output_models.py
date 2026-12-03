"""Strict bounded outputs for template metadata update, duplicate, and delete."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Annotated, Any, Literal, Union
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictStr,
    TypeAdapter,
    ValidationError,
    field_validator,
    model_validator,
)

from tools.template_output_models import (
    TemplateErrorResponseOutput,
    TemplateInvalidResponseOutput,
    _INVALID_TEMPLATE_OUTPUT,
    _SHA256_PATTERN,
    _TEMPLATE_CATEGORIES,
    _TEMPLATE_ERROR_ADAPTER,
    _parse_template_json,
    _strict_json_equal,
    _validate_template_json_tree,
)


_MAX_TEMPLATE_MANAGE_CONFLICTS = 200_000
_MAX_TEMPLATE_MANAGE_RECONCILIATION_MATCHES = 100
_MAX_TEMPLATE_MANAGE_RECONCILIATION_COUNT = 1_000_000
_TEMPLATE_MANAGE_CONCURRENCY_NOTE = (
    "The template is re-read before the mutation, but the GNS3 API exposes no conditional "
    "write precondition; a narrow race remains between that read and the request."
)
_TEMPLATE_MANAGE_PREVIEW_NEXT_ACTION = (
    "Review the operation and repeat with confirm=True and the same plan_sha256."
)
_TEMPLATE_MANAGE_STALE_NEXT_ACTION = (
    "Review this current template state and confirm again using its plan_sha256."
)
_TEMPLATE_MANAGE_CONFLICT_MESSAGE = "Another template already has this exact name and version."
_TEMPLATE_MANAGE_DUPLICATE_NOTE = (
    "GNS3 duplicates the current settings under a new ID; the name may remain identical."
)
_TEMPLATE_MANAGE_DELETE_USAGE_GUARD = (
    "No separate read-only usage endpoint is exposed. The GNS3 3.1 controller delete service "
    "checks project references and can reject deletion if a project uses this template."
)
_UNKNOWN_UPDATE_OUTCOME_MESSAGE = (
    "The update request may have reached GNS3. The current read-back is an observation only "
    "and does not establish which actor made the change."
)
_UNKNOWN_DELETE_OUTCOME_MESSAGE = (
    "The delete request may have reached GNS3. The current read-back is an observation only "
    "and does not establish which actor removed the template."
)
_UNKNOWN_DUPLICATE_OUTCOME_MESSAGE = (
    "The duplicate request may have reached GNS3. New matching IDs are observations only; "
    "they do not establish which actor created them. Inspect the inventory before retrying."
)
_DUPLICATE_INVENTORY_UNREADABLE_MESSAGE = (
    "The bounded template inventory could not be read or validated for duplicate reconciliation."
)
_TEMPLATE_MANAGE_UPDATE_FIELDS = {
    "name",
    "version",
    "category",
    "usage",
    "netmiko_device_type",
    "tags",
}


class _TemplateManageOutputModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class TemplateManageSummaryOutput(_TemplateManageOutputModel):
    template_id: Annotated[StrictStr, Field(min_length=36, max_length=36)]
    name: Annotated[StrictStr, Field(min_length=1, max_length=4096)]
    version: Annotated[StrictStr, Field(max_length=4096)] | None
    template_type: Annotated[StrictStr, Field(min_length=1, max_length=128)]
    compute_id: Annotated[StrictStr, Field(max_length=255)] | None
    builtin: StrictBool
    updated_at: Annotated[StrictStr, Field(max_length=64)] | None

    @field_validator("template_id")
    @classmethod
    def require_canonical_uuid(cls, value: str) -> str:
        try:
            canonical = str(UUID(value))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("template summary ID must be a UUID") from exc
        if canonical != value:
            raise ValueError("template summary ID must be canonical")
        return value

    @field_validator("updated_at")
    @classmethod
    def require_timestamp_with_timezone(cls, value: str | None) -> str | None:
        if value is None:
            return None
        try:
            datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("template summary timestamp must be ISO-8601") from exc
        return value


class TemplateManagePlanOutput(_TemplateManageOutputModel):
    status: Literal["preview", "name_conflict", "changed_since_preview"]
    operation: Literal["update", "duplicate", "delete"]
    template: TemplateManageSummaryOutput
    changes: dict[str, Any]
    plan_sha256: Annotated[StrictStr, Field(pattern=_SHA256_PATTERN.pattern)]
    confirmation_required: Literal[True]
    concurrency_note: Literal[_TEMPLATE_MANAGE_CONCURRENCY_NOTE]
    conflicts: list[TemplateManageSummaryOutput] | None = Field(
        default=None, max_length=_MAX_TEMPLATE_MANAGE_CONFLICTS
    )
    note: StrictStr | None = None
    image_files_pruned: Literal[False] | None = None
    template_usage_guard: StrictStr | None = None
    message: StrictStr | None = None
    next_action: StrictStr | None = None

    @model_validator(mode="after")
    def validate_status_action_fieldset(self) -> "TemplateManagePlanOutput":
        fields = set(self.model_fields_set)
        required = {
            "status",
            "operation",
            "template",
            "changes",
            "plan_sha256",
            "confirmation_required",
            "concurrency_note",
        }
        status_fields = {
            "preview": {"next_action"},
            "name_conflict": {"message"},
            "changed_since_preview": {"next_action"},
        }[self.status]
        action_fields = {
            "update": set(),
            "duplicate": {"note"},
            "delete": {"image_files_pruned", "template_usage_guard"},
        }[self.operation]
        optional_conflicts = {"conflicts"} if "conflicts" in fields else set()
        if fields != required | status_fields | action_fields | optional_conflicts:
            raise ValueError("template-manage plan field-set does not match action and status")
        if self.status == "preview":
            if self.next_action != _TEMPLATE_MANAGE_PREVIEW_NEXT_ACTION:
                raise ValueError("template-manage preview has an unexpected next action")
        elif self.status == "changed_since_preview":
            if self.next_action != _TEMPLATE_MANAGE_STALE_NEXT_ACTION:
                raise ValueError("stale template-manage plan has an unexpected next action")
        elif self.message != _TEMPLATE_MANAGE_CONFLICT_MESSAGE:
            raise ValueError("template-manage conflict has an unexpected message")
        if self.operation == "duplicate" and self.note != _TEMPLATE_MANAGE_DUPLICATE_NOTE:
            raise ValueError("template duplicate note does not match GNS3 behavior")
        if self.operation == "delete" and self.template_usage_guard != _TEMPLATE_MANAGE_DELETE_USAGE_GUARD:
            raise ValueError("template delete guard note does not match GNS3 behavior")
        return self


class TemplateManageUpdatedOutput(_TemplateManageOutputModel):
    status: Literal["updated"]
    template: TemplateManageSummaryOutput
    changes: dict[str, Any]


class TemplateManageDuplicatedOutput(_TemplateManageOutputModel):
    status: Literal["duplicated"]
    source: TemplateManageSummaryOutput
    template: TemplateManageSummaryOutput


class TemplateManageDeletedOutput(_TemplateManageOutputModel):
    status: Literal["deleted"]
    template: TemplateManageSummaryOutput
    image_files_pruned: Literal[False]
    template_usage_guard: Literal[_TEMPLATE_MANAGE_DELETE_USAGE_GUARD]


class TemplateManageUpdateOutcomeUnknownOutput(_TemplateManageOutputModel):
    status: Literal["update_outcome_unknown"]
    operation: Literal["update"]
    template_id: Annotated[StrictStr, Field(min_length=36, max_length=36)]
    changes: dict[str, Any]
    reconciliation_state: Literal[
        "desired_state_observed",
        "desired_state_not_observed",
        "target_missing",
        "read_back_unavailable",
    ]
    observed_template: TemplateManageSummaryOutput | None
    causality_established: Literal[False]
    error: Annotated[StrictStr, Field(min_length=1, max_length=512)]
    message: Literal[_UNKNOWN_UPDATE_OUTCOME_MESSAGE]

    @field_validator("template_id")
    @classmethod
    def require_canonical_uuid(cls, value: str) -> str:
        try:
            canonical = str(UUID(value))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("template ID must be a UUID") from exc
        if canonical != value:
            raise ValueError("template ID must be canonical")
        return value

    @model_validator(mode="after")
    def validate_reconciliation_state(self) -> "TemplateManageUpdateOutcomeUnknownOutput":
        fields = {
            "status",
            "operation",
            "template_id",
            "changes",
            "reconciliation_state",
            "observed_template",
            "causality_established",
            "error",
            "message",
        }
        if set(self.model_fields_set) != fields:
            raise ValueError("unknown template update field-set is invalid")
        observed_state = self.reconciliation_state in {
            "desired_state_observed",
            "desired_state_not_observed",
        }
        if observed_state != (self.observed_template is not None):
            raise ValueError("unknown template update summary does not match its read-back state")
        return self


class TemplateManageDuplicateOutcomeUnknownOutput(_TemplateManageOutputModel):
    status: Literal["duplicate_outcome_unknown"]
    operation: Literal["duplicate"]
    template_id: Annotated[StrictStr, Field(min_length=36, max_length=36)]
    source: TemplateManageSummaryOutput
    reconciliation_state: Literal[
        "zero_matches", "one_match", "multiple_matches", "inventory_unreadable"
    ]
    matching_template_count: StrictInt | None = Field(
        ge=0, le=_MAX_TEMPLATE_MANAGE_RECONCILIATION_COUNT
    )
    matching_templates_observed: list[TemplateManageSummaryOutput] = Field(
        max_length=_MAX_TEMPLATE_MANAGE_RECONCILIATION_MATCHES
    )
    matches_truncated: StrictBool
    causality_established: Literal[False]
    error: Annotated[StrictStr, Field(min_length=1, max_length=512)]
    message: Literal[_UNKNOWN_DUPLICATE_OUTCOME_MESSAGE]
    inventory_note: Literal[_DUPLICATE_INVENTORY_UNREADABLE_MESSAGE] | None = None

    @field_validator("template_id")
    @classmethod
    def require_canonical_uuid(cls, value: str) -> str:
        try:
            canonical = str(UUID(value))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("template ID must be a UUID") from exc
        if canonical != value:
            raise ValueError("template ID must be canonical")
        return value

    @model_validator(mode="after")
    def validate_reconciliation_state(self) -> "TemplateManageDuplicateOutcomeUnknownOutput":
        fields = {
            "status",
            "operation",
            "template_id",
            "source",
            "reconciliation_state",
            "matching_template_count",
            "matching_templates_observed",
            "matches_truncated",
            "causality_established",
            "error",
            "message",
        }
        includes_note = "inventory_note" in self.model_fields_set
        if includes_note:
            fields.add("inventory_note")
        if set(self.model_fields_set) != fields:
            raise ValueError("unknown template duplicate field-set is invalid")
        if self.reconciliation_state == "inventory_unreadable":
            if (
                self.matching_template_count is not None
                or self.matching_templates_observed
                or self.matches_truncated
                or self.inventory_note != _DUPLICATE_INVENTORY_UNREADABLE_MESSAGE
                or not includes_note
            ):
                raise ValueError("unreadable duplicate inventory fields are inconsistent")
            return self
        if includes_note or self.inventory_note is not None:
            raise ValueError("duplicate inventory note is only valid for an unreadable snapshot")
        count = self.matching_template_count
        sample = self.matching_templates_observed
        if count is None:
            raise ValueError("readable duplicate inventory requires a match count")
        if count == 0:
            if self.reconciliation_state != "zero_matches" or sample or self.matches_truncated:
                raise ValueError("zero-match duplicate inventory fields are inconsistent")
        elif count == 1:
            if self.reconciliation_state != "one_match" or len(sample) != 1 or self.matches_truncated:
                raise ValueError("one-match duplicate inventory fields are inconsistent")
        elif (
            self.reconciliation_state != "multiple_matches"
            or len(sample) != min(count, _MAX_TEMPLATE_MANAGE_RECONCILIATION_MATCHES)
            or self.matches_truncated != (count > _MAX_TEMPLATE_MANAGE_RECONCILIATION_MATCHES)
        ):
            raise ValueError("multiple-match duplicate inventory fields are inconsistent")
        ids = [item.template_id for item in sample]
        if ids != sorted(ids) or len(ids) != len(set(ids)):
            raise ValueError("duplicate candidate summaries must be uniquely sorted by UUID")
        for item in sample:
            if (
                item.template_id == self.template_id
                or item.builtin is not False
                or item.name != self.source.name
                or item.version != self.source.version
                or item.template_type != self.source.template_type
                or item.compute_id != self.source.compute_id
            ):
                raise ValueError("duplicate candidate does not match the source template")
        return self


class TemplateManageDeleteOutcomeUnknownOutput(_TemplateManageOutputModel):
    status: Literal["delete_outcome_unknown"]
    operation: Literal["delete"]
    template_id: Annotated[StrictStr, Field(min_length=36, max_length=36)]
    reconciliation_state: Literal["target_absent", "target_present", "read_back_unavailable"]
    observed_template: TemplateManageSummaryOutput | None
    image_files_pruned: Literal[False]
    causality_established: Literal[False]
    error: Annotated[StrictStr, Field(min_length=1, max_length=512)]
    message: Literal[_UNKNOWN_DELETE_OUTCOME_MESSAGE]

    @field_validator("template_id")
    @classmethod
    def require_canonical_uuid(cls, value: str) -> str:
        try:
            canonical = str(UUID(value))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("template ID must be a UUID") from exc
        if canonical != value:
            raise ValueError("template ID must be canonical")
        return value

    @model_validator(mode="after")
    def validate_reconciliation_state(self) -> "TemplateManageDeleteOutcomeUnknownOutput":
        fields = {
            "status",
            "operation",
            "template_id",
            "reconciliation_state",
            "observed_template",
            "image_files_pruned",
            "causality_established",
            "error",
            "message",
        }
        if set(self.model_fields_set) != fields:
            raise ValueError("unknown template delete field-set is invalid")
        observed = self.reconciliation_state == "target_present"
        if observed != (self.observed_template is not None):
            raise ValueError("unknown template delete summary does not match its read-back state")
        return self


TemplateManageOutput = Union[
    TemplateManagePlanOutput,
    TemplateManageUpdatedOutput,
    TemplateManageDuplicatedOutput,
    TemplateManageDeletedOutput,
    TemplateManageUpdateOutcomeUnknownOutput,
    TemplateManageDuplicateOutcomeUnknownOutput,
    TemplateManageDeleteOutcomeUnknownOutput,
    TemplateErrorResponseOutput,
    TemplateInvalidResponseOutput,
]

_TEMPLATE_MANAGE_OUTPUT_ADAPTERS = {
    "preview": TypeAdapter(TemplateManagePlanOutput),
    "name_conflict": TypeAdapter(TemplateManagePlanOutput),
    "changed_since_preview": TypeAdapter(TemplateManagePlanOutput),
    "updated": TypeAdapter(TemplateManageUpdatedOutput),
    "duplicated": TypeAdapter(TemplateManageDuplicatedOutput),
    "deleted": TypeAdapter(TemplateManageDeletedOutput),
    "update_outcome_unknown": TypeAdapter(TemplateManageUpdateOutcomeUnknownOutput),
    "duplicate_outcome_unknown": TypeAdapter(TemplateManageDuplicateOutcomeUnknownOutput),
    "delete_outcome_unknown": TypeAdapter(TemplateManageDeleteOutcomeUnknownOutput),
}


def _validate_expected_changes(value: object, *, action: str) -> dict[str, Any]:
    if type(value) is not dict or len(value) > len(_TEMPLATE_MANAGE_UPDATE_FIELDS):
        raise ValueError("expected template changes must be a bounded object")
    _validate_template_json_tree(value)
    if set(value) - _TEMPLATE_MANAGE_UPDATE_FIELDS:
        raise ValueError("expected template changes contain unsupported fields")
    if action != "update":
        if value:
            raise ValueError("only template update accepts metadata changes")
        return value
    if not value or any(item is None for item in value.values()):
        raise ValueError("expected template update must contain non-null changes")
    name = value.get("name")
    if name is not None and (
        not isinstance(name, str) or not name or len(name) > 255 or name != name.strip()
    ):
        raise ValueError("expected template name update is invalid")
    version = value.get("version")
    if version is not None and (not isinstance(version, str) or len(version) > 255):
        raise ValueError("expected template version update is invalid")
    category = value.get("category")
    if category is not None and category not in _TEMPLATE_CATEGORIES:
        raise ValueError("expected template category update is invalid")
    usage = value.get("usage")
    if usage is not None and (not isinstance(usage, str) or len(usage) > 5000):
        raise ValueError("expected template usage update is invalid")
    device_type = value.get("netmiko_device_type")
    if device_type is not None and (
        not isinstance(device_type, str)
        or re.fullmatch(r"[a-z0-9_]*", device_type) is None
    ):
        raise ValueError("expected Netmiko device type update is invalid")
    tags = value.get("tags")
    if tags is not None and (
        not isinstance(tags, list)
        or len(tags) > 50
        or any(not isinstance(tag, str) or not tag.strip() or len(tag) > 200 for tag in tags)
    ):
        raise ValueError("expected template tags update is invalid")
    return value


def _normalized_template_id(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("template ID must be a UUID string")
    try:
        return str(UUID(value))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("template ID must be a UUID string") from exc


def _validate_target_summary(
    summary: TemplateManageSummaryOutput, *, template_id: str
) -> dict[str, Any]:
    if summary.template_id != template_id:
        raise ValueError("template summary does not match the requested template ID")
    if summary.builtin is not False:
        raise ValueError("template summary must identify a non-built-in template")
    return summary.model_dump(mode="json", exclude_none=False)


def _validate_update_outcome_unknown(
    result: TemplateManageUpdateOutcomeUnknownOutput,
    *,
    template_id: str,
    changes: dict[str, Any],
    action: str,
) -> TemplateManageUpdateOutcomeUnknownOutput:
    if action != "update" or result.template_id != template_id:
        raise ValueError("unknown template update does not match the requested target")
    if not _strict_json_equal(result.changes, changes):
        raise ValueError("unknown template update changes do not match the request")
    if result.observed_template is not None:
        if result.observed_template.template_id != template_id:
            raise ValueError("unknown template update read-back has the wrong target ID")
        if result.reconciliation_state == "desired_state_observed":
            for field in ("name", "version"):
                if field in changes and not _strict_json_equal(
                    getattr(result.observed_template, field), changes[field]
                ):
                    raise ValueError("observed template name/version does not match the request")
    return result


def _validate_duplicate_outcome_unknown(
    result: TemplateManageDuplicateOutcomeUnknownOutput,
    *,
    template_id: str,
    changes: dict[str, Any],
    action: str,
) -> TemplateManageDuplicateOutcomeUnknownOutput:
    if action != "duplicate" or changes or result.template_id != template_id:
        raise ValueError("unknown template duplicate does not match the requested action")
    _validate_target_summary(result.source, template_id=template_id)
    return result


def _validate_delete_outcome_unknown(
    result: TemplateManageDeleteOutcomeUnknownOutput,
    *,
    template_id: str,
    changes: dict[str, Any],
    action: str,
) -> TemplateManageDeleteOutcomeUnknownOutput:
    if action != "delete" or changes or result.template_id != template_id:
        raise ValueError("unknown template delete does not match the requested action")
    if result.observed_template is not None:
        if result.observed_template.template_id != template_id:
            raise ValueError("unknown template delete read-back has the wrong target ID")
    return result


def _validate_conflicts(
    conflicts: list[TemplateManageSummaryOutput],
    *,
    template_id: str,
    target_name: str | None,
    target_version: str | None,
) -> list[dict[str, Any]]:
    ids: set[str] = set()
    records: list[dict[str, Any]] = []
    for conflict in conflicts:
        if conflict.template_id == template_id:
            raise ValueError("template conflict inventory includes the target itself")
        if conflict.name != target_name or conflict.version != target_version:
            raise ValueError("template conflict does not match the requested name and version")
        if conflict.template_id in ids:
            raise ValueError("template conflict inventory contains a duplicate template ID")
        ids.add(conflict.template_id)
        records.append(conflict.model_dump(mode="json", exclude_none=False))
    return records


def _require_confirmed_mutation(
    *, confirm: bool, expected_plan_sha256: str | None
) -> None:
    if (
        not confirm
        or not isinstance(expected_plan_sha256, str)
        or _SHA256_PATTERN.fullmatch(expected_plan_sha256) is None
    ):
        raise ValueError("template mutation result is not bound to a valid confirmed plan")


def _validate_plan_conflicts(
    plan: TemplateManagePlanOutput,
    *,
    template_id: str,
    changes: dict[str, Any],
    confirm: bool,
    expected_plan_sha256: str | None,
) -> list[dict[str, Any]] | None:
    expects_conflicts = plan.operation == "update" and bool({"name", "version"} & set(changes))
    includes_conflicts = "conflicts" in plan.model_fields_set
    if expects_conflicts != includes_conflicts:
        raise ValueError("template-manage conflict snapshot does not match update fields")
    if not expects_conflicts:
        return None
    collisions = plan.conflicts
    if collisions is None:
        raise ValueError("template-manage conflict snapshot must be an array")
    target_name = changes.get("name", plan.template.name)
    target_version = changes.get("version", plan.template.version)
    records = _validate_conflicts(
        collisions,
        template_id=template_id,
        target_name=target_name,
        target_version=target_version,
    )
    if plan.status == "preview" and collisions:
        raise ValueError("template-manage preview cannot contain name/version conflicts")
    if plan.status == "name_conflict" and not collisions:
        raise ValueError("template-manage name conflict requires an observed collision")
    if plan.status == "name_conflict" and confirm and isinstance(expected_plan_sha256, str):
        if _SHA256_PATTERN.fullmatch(expected_plan_sha256) is not None and (
            expected_plan_sha256.casefold() != plan.plan_sha256.casefold()
        ):
            raise ValueError("template name conflict should be stale for a different confirmed digest")
    return records


def structure_template_manage_output(
    value: str,
    *,
    action: str,
    template_id: str,
    expected_changes: dict[str, Any],
    confirm: bool,
    expected_plan_sha256: str | None,
) -> TemplateManageOutput:
    """Validate `template_manage` output against its action, target, changes, and confirmation."""
    try:
        parsed = _parse_template_json(value)
        if "status" not in parsed:
            return _TEMPLATE_ERROR_ADAPTER.validate_python(parsed, strict=True)
        status = parsed.get("status")
        if status not in _TEMPLATE_MANAGE_OUTPUT_ADAPTERS:
            raise ValueError("template-manage output status is unsupported")
        if action not in {"update", "duplicate", "delete"} or type(confirm) is not bool:
            raise ValueError("template-manage input action or confirmation is invalid")
        normalized_id = _normalized_template_id(template_id)
        changes = _validate_expected_changes(expected_changes, action=action)
        result = _TEMPLATE_MANAGE_OUTPUT_ADAPTERS[status].validate_python(parsed, strict=True)

        if isinstance(result, TemplateManagePlanOutput):
            if result.operation != action:
                raise ValueError("template-manage operation does not match the requested action")
            if not _strict_json_equal(result.changes, changes):
                raise ValueError("template-manage plan changes do not match the request")
            _validate_target_summary(result.template, template_id=normalized_id)
            if result.operation == "update" and result.template.builtin is not False:
                raise ValueError("built-in templates cannot be updated")
            if result.operation == "duplicate" and result.template.builtin is not False:
                raise ValueError("built-in templates cannot be duplicated")
            if result.operation == "delete" and result.template.builtin is not False:
                raise ValueError("built-in templates cannot be deleted")
            conflicts = _validate_plan_conflicts(
                result,
                template_id=normalized_id,
                changes=changes,
                confirm=confirm,
                expected_plan_sha256=expected_plan_sha256,
            )
            if result.status == "preview" and confirm:
                raise ValueError("template-manage preview requires confirm=false")
            if result.status == "name_conflict" and (
                result.operation != "update" or not conflicts
            ):
                raise ValueError("template-manage conflict requires an update collision")
            if result.status == "changed_since_preview":
                if (
                    not confirm
                    or not isinstance(expected_plan_sha256, str)
                    or _SHA256_PATTERN.fullmatch(expected_plan_sha256) is None
                    or expected_plan_sha256.casefold() == result.plan_sha256.casefold()
                ):
                    raise ValueError("stale template-manage plan does not match confirmation state")
            return result

        _require_confirmed_mutation(
            confirm=confirm, expected_plan_sha256=expected_plan_sha256
        )
        if isinstance(result, TemplateManageUpdateOutcomeUnknownOutput):
            return _validate_update_outcome_unknown(
                result,
                template_id=normalized_id,
                changes=changes,
                action=action,
            )
        if isinstance(result, TemplateManageDuplicateOutcomeUnknownOutput):
            return _validate_duplicate_outcome_unknown(
                result,
                template_id=normalized_id,
                changes=changes,
                action=action,
            )
        if isinstance(result, TemplateManageDeleteOutcomeUnknownOutput):
            return _validate_delete_outcome_unknown(
                result,
                template_id=normalized_id,
                changes=changes,
                action=action,
            )
        if isinstance(result, TemplateManageUpdatedOutput):
            if action != "update" or not _strict_json_equal(result.changes, changes):
                raise ValueError("template update result does not match the requested changes")
            _validate_target_summary(result.template, template_id=normalized_id)
            if "name" in changes and result.template.name != changes["name"]:
                raise ValueError("updated template name does not match the request")
            if "version" in changes and result.template.version != changes["version"]:
                raise ValueError("updated template version does not match the request")
            return result
        if isinstance(result, TemplateManageDuplicatedOutput):
            if action != "duplicate" or changes:
                raise ValueError("template duplicate result does not match the requested action")
            _validate_target_summary(result.source, template_id=normalized_id)
            if result.template.template_id == normalized_id or result.template.builtin is not False:
                raise ValueError("duplicated template must have a distinct non-built-in ID")
            if result.template.template_type != result.source.template_type:
                raise ValueError("duplicated template type does not match its source")
            return result
        if isinstance(result, TemplateManageDeletedOutput):
            if action != "delete" or changes:
                raise ValueError("template delete result does not match the requested action")
            _validate_target_summary(result.template, template_id=normalized_id)
            if result.image_files_pruned is not False:
                raise ValueError("template deletion must preserve image files")
            return result
        return result
    except (
        AttributeError,
        KeyError,
        TypeError,
        ValueError,
        OverflowError,
        UnicodeEncodeError,
        ValidationError,
        RecursionError,
    ):
        return _INVALID_TEMPLATE_OUTPUT
