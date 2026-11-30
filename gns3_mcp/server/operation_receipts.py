"""Bounded, redacted process-local receipts for cancelled confirmed operations."""

from __future__ import annotations

import asyncio
import contextvars
import re
import time
from collections import OrderedDict
from collections.abc import Awaitable
from dataclasses import dataclass, field
from typing import Annotated, Literal, Union

from pydantic import BaseModel, ConfigDict, Field


ReceiptScope = Literal["lab_plan", "workflow_run", "image_upload"]
ReceiptStatus = Literal["completed", "partial", "uncertain", "not_attempted"]

MAX_OPERATION_RECEIPTS = 128
OPERATION_RECEIPT_TTL_SECONDS = 15 * 60
MAX_RECEIPT_OPERATIONS = 64
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_SCOPES = frozenset({"lab_plan", "workflow_run", "image_upload"})
_OPERATION_NAMES = frozenset(
    {
        "lab_plan",
        "workflow_run",
        "project_create",
        "project_open_select",
        "node",
        "node_runtime",
        "link",
        "note",
        "project_readme",
        "configuration",
        "verification",
        "controller_mutation",
        "guest_command",
        "image_upload",
    }
)
_OPERATION_STATUSES = frozenset(
    {"completed", "partial", "uncertain", "not_attempted"}
)

class _ReceiptOutputModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class InvalidReceiptScope(_ReceiptOutputModel):
    status: Literal["invalid_scope"]
    allowed_scopes: list[ReceiptScope]


class InvalidReceiptFingerprint(_ReceiptOutputModel):
    status: Literal["invalid_fingerprint"]
    message: str


class UnknownOperationReceipt(_ReceiptOutputModel):
    status: Literal["unknown"]
    scope: ReceiptScope
    fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")
    process_local: Literal[True]
    message: str


class _StandardReceiptOperation(_ReceiptOutputModel):
    operation: Literal[
        "lab_plan",
        "workflow_run",
        "project_create",
        "project_open_select",
        "node",
        "node_runtime",
        "link",
        "note",
        "project_readme",
        "configuration",
        "verification",
        "controller_mutation",
        "guest_command",
    ]
    status: ReceiptStatus


class _ImageUploadReceiptOperation(_ReceiptOutputModel):
    operation: Literal["image_upload"]
    status: ReceiptStatus
    readback_status: Literal["observed", "not_observed", "unknown"]
    desired_state_observed: bool | None
    causality_established: Literal[False]


ReceiptOperationOutput = Annotated[
    Union[_StandardReceiptOperation, _ImageUploadReceiptOperation],
    Field(discriminator="operation"),
]


class RecordedOperationReceipt(_ReceiptOutputModel):
    status: Literal["partial", "uncertain", "not_attempted"]
    scope: ReceiptScope
    fingerprint: str = Field(pattern=r"^[0-9a-f]{64}$")
    process_local: Literal[True]
    expires_in_seconds: int = Field(ge=0, le=OPERATION_RECEIPT_TTL_SECONDS)
    resume: str
    operations: list[ReceiptOperationOutput]
    later_steps_status: Literal["not_attempted"]
    operation_count_truncated: bool


OperationReceiptResult = Annotated[
    Union[
        InvalidReceiptScope,
        InvalidReceiptFingerprint,
        UnknownOperationReceipt,
        RecordedOperationReceipt,
    ],
    Field(discriminator="status"),
]


@dataclass(slots=True)
class ActiveOperationReceipt:
    """Ephemeral cancellation context; it never stores plans, commands, or output."""

    scope: ReceiptScope
    fingerprint: str
    operations: list[dict[str, object]] = field(default_factory=list)
    operation_count_truncated: bool = False
    current_operation: str | None = None
    current_phase: Literal["preflight", "dispatch", "readback"] = "preflight"
    current_dispatched: bool = False
    current_dispatch_uncertain: bool = False
    current_readback: Literal["observed", "not_observed", "unknown"] = "unknown"

    def begin(self, operation: str) -> None:
        self.current_operation = operation if operation in _OPERATION_NAMES else "workflow_run"
        self.current_dispatched = False
        self.current_dispatch_uncertain = False
        self.current_readback = "unknown"
        self.current_phase = "preflight"

    def mark_dispatch(self) -> None:
        if self.current_operation is not None:
            self.current_dispatched = True
            self.current_dispatch_uncertain = True
            self.current_phase = "dispatch"

    def mark_dispatch_result(self, status: str) -> None:
        if self.current_operation is None:
            return
        if status == "sent":
            self.current_dispatched = True
            self.current_dispatch_uncertain = False
            self.current_phase = "readback"
        elif status == "uncertain":
            self.current_dispatched = True
            self.current_dispatch_uncertain = True
            self.current_phase = "dispatch"

    def mark_readback(self, observed: bool | None) -> None:
        if self.current_operation is not None:
            if observed is None:
                self.current_readback = "unknown"
            else:
                self.current_readback = "observed" if observed else "not_observed"

    def set_phase(self, phase: Literal["preflight", "dispatch", "readback"]) -> None:
        if self.current_operation is not None:
            self.current_phase = phase

    def finish(self, status: str) -> None:
        if self.current_operation is None:
            return
        safe_status = status if status in _OPERATION_STATUSES else "uncertain"
        self._append(self.current_operation, safe_status)
        self.clear_current()

    def clear_current(self) -> None:
        self.current_operation = None
        self.current_dispatched = False
        self.current_dispatch_uncertain = False
        self.current_readback = "unknown"
        self.current_phase = "preflight"

    def _append(self, operation: str, status: str) -> None:
        safe_operation = operation if operation in _OPERATION_NAMES else "workflow_run"
        safe_status = status if status in _OPERATION_STATUSES else "uncertain"
        if len(self.operations) < MAX_RECEIPT_OPERATIONS:
            row: dict[str, object] = {"operation": safe_operation, "status": safe_status}
            if safe_operation == "image_upload":
                desired_state_observed: bool | None
                if self.current_readback == "observed":
                    desired_state_observed = True
                elif self.current_readback == "not_observed":
                    desired_state_observed = False
                else:
                    desired_state_observed = None
                row.update(
                    {
                        "readback_status": self.current_readback,
                        "desired_state_observed": desired_state_observed,
                        "causality_established": False,
                    }
                )
            self.operations.append(row)
        else:
            self.operation_count_truncated = True

    def record_outcome(self, operation: object, status: object) -> None:
        """Copy only allowlisted operation category and status from a lab row."""
        aliases = {
            "project.create": "project_create",
            "project.open_select": "project_open_select",
        }
        name = operation if isinstance(operation, str) else "lab_plan"
        name = aliases.get(name, name)
        if name not in _OPERATION_NAMES:
            name = "lab_plan"
        if isinstance(status, str) and status in {"completed", "already_satisfied"}:
            safe_status = "completed"
        elif isinstance(status, str) and status in {"not_attempted", "not_executable"}:
            safe_status = "not_attempted"
        else:
            safe_status = "uncertain"
        self._append(name, safe_status)

    def cancellation_snapshot(self) -> dict[str, object]:
        operations = list(self.operations)
        if self.current_operation is not None:
            if self.current_dispatched:
                current_status = (
                    "partial"
                    if self.current_readback == "observed"
                    and not self.current_dispatch_uncertain
                    else "uncertain"
                )
            else:
                current_status = "not_attempted"
            self._append(self.current_operation, current_status)
            operations = list(self.operations)

        statuses = {item["status"] for item in operations}
        if "uncertain" in statuses:
            overall: ReceiptStatus = "uncertain"
        elif "partial" in statuses:
            overall = "partial"
        elif "completed" in statuses:
            overall = "partial"
        else:
            overall = "not_attempted"
        return {
            "status": overall,
            "operations": operations,
            "later_steps_status": "not_attempted",
            "operation_count_truncated": self.operation_count_truncated,
        }


_ACTIVE_RECEIPT: contextvars.ContextVar[ActiveOperationReceipt | None] = contextvars.ContextVar(
    "gns3_mcp_active_operation_receipt", default=None
)
_MUTATION_DISPATCH_ENABLED: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "gns3_mcp_mutation_dispatch_enabled", default=False
)
_CONTROLLER_MUTATION_DISPATCH_ENABLED: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "gns3_mcp_controller_mutation_dispatch_enabled", default=False
)


def active_operation_receipt() -> ActiveOperationReceipt | None:
    return _ACTIVE_RECEIPT.get()


def set_active_operation_receipt(
    receipt: ActiveOperationReceipt,
) -> contextvars.Token[ActiveOperationReceipt | None]:
    return _ACTIVE_RECEIPT.set(receipt)


def reset_active_operation_receipt(
    token: contextvars.Token[ActiveOperationReceipt | None],
) -> None:
    _ACTIVE_RECEIPT.reset(token)


def mark_operation_dispatch() -> None:
    receipt = _ACTIVE_RECEIPT.get()
    if receipt is not None:
        receipt.mark_dispatch()


def mark_controller_mutation_dispatch() -> None:
    """Mark controller writes only inside a confirmed mutation call site."""
    if _CONTROLLER_MUTATION_DISPATCH_ENABLED.get():
        mark_operation_dispatch()


def set_controller_mutation_dispatch_enabled(
    enabled: bool,
) -> contextvars.Token[bool]:
    return _CONTROLLER_MUTATION_DISPATCH_ENABLED.set(enabled)


def reset_controller_mutation_dispatch_enabled(token: contextvars.Token[bool]) -> None:
    _CONTROLLER_MUTATION_DISPATCH_ENABLED.reset(token)


def mark_console_mutation_dispatch() -> None:
    """Mark a console write only while a server-owned runner declares mutation."""
    if _MUTATION_DISPATCH_ENABLED.get():
        mark_operation_dispatch()


def mark_console_mutation_result(status: str) -> None:
    if _MUTATION_DISPATCH_ENABLED.get():
        mark_operation_dispatch_result(status)


def set_mutation_dispatch_enabled(enabled: bool) -> contextvars.Token[bool]:
    return _MUTATION_DISPATCH_ENABLED.set(enabled)


def reset_mutation_dispatch_enabled(token: contextvars.Token[bool]) -> None:
    _MUTATION_DISPATCH_ENABLED.reset(token)


def mark_operation_dispatch_result(status: str) -> None:
    receipt = _ACTIVE_RECEIPT.get()
    if receipt is not None:
        receipt.mark_dispatch_result(status)


class CancellationReceiptStore:
    """Keep only the latest 128 safe cancellation receipts for 15 minutes."""

    def __init__(self) -> None:
        self._records: OrderedDict[tuple[str, str], tuple[float, dict[str, object]]] = OrderedDict()

    def _purge(self, now: float) -> None:
        expired = [
            key
            for key, (created, _) in self._records.items()
            if now - created >= OPERATION_RECEIPT_TTL_SECONDS
        ]
        for key in expired:
            self._records.pop(key, None)

    def record(self, receipt: ActiveOperationReceipt) -> None:
        if receipt.scope not in _SCOPES or _SHA256_RE.fullmatch(receipt.fingerprint) is None:
            return
        now = time.monotonic()
        self._purge(now)
        key = (receipt.scope, receipt.fingerprint.casefold())
        snapshot = receipt.cancellation_snapshot()
        self._records.pop(key, None)
        self._records[key] = (now, snapshot)
        while len(self._records) > MAX_OPERATION_RECEIPTS:
            self._records.popitem(last=False)

    def get(self, scope: str, fingerprint: str) -> dict[str, object] | None:
        if scope not in _SCOPES or not isinstance(fingerprint, str) or _SHA256_RE.fullmatch(fingerprint) is None:
            return None
        now = time.monotonic()
        self._purge(now)
        key = (scope, fingerprint.casefold())
        record = self._records.get(key)
        if record is None:
            return None
        created, payload = record
        self._records.move_to_end(key)
        return {
            **payload,
            "scope": scope,
            "fingerprint": fingerprint.casefold(),
            "process_local": True,
            "expires_in_seconds": max(
                0, int(OPERATION_RECEIPT_TTL_SECONDS - (now - created))
            ),
            "resume": (
                "Inspect image_inventory and request a fresh image_upload preview before another upload."
                if scope == "image_upload"
                else "Read a fresh lab diff or workflow preview before any new confirmation."
            ),
        }


_STORE = CancellationReceiptStore()


def record_cancelled_operation(receipt: ActiveOperationReceipt) -> None:
    _STORE.record(receipt)


def operation_receipt_impl(
    scope: str, fingerprint: str
) -> OperationReceiptResult:
    """Return a cancellation receipt or a safe unknown after expiry/restart."""
    if not isinstance(scope, str) or scope not in _SCOPES:
        return InvalidReceiptScope(
            status="invalid_scope",
            allowed_scopes=sorted(_SCOPES),
        )
    if not isinstance(fingerprint, str) or _SHA256_RE.fullmatch(fingerprint) is None:
        return InvalidReceiptFingerprint(
            status="invalid_fingerprint",
            message="A 64-character SHA-256 fingerprint is required.",
        )
    record = _STORE.get(scope, fingerprint)
    if record is None:
        return UnknownOperationReceipt(
            status="unknown",
            scope=scope,
            fingerprint=fingerprint.casefold(),
            process_local=True,
            message=(
                "No live cancellation receipt exists; process restart, expiry, or prior completion "
                "requires a fresh preview before another mutation."
            ),
        )
    return RecordedOperationReceipt.model_validate(record, strict=True)


async def bounded_shielded(
    awaitable: Awaitable[object], timeout_seconds: float
) -> object | None:
    """Settle one readback without letting a second cancellation cancel its task."""
    task = asyncio.ensure_future(awaitable)
    try:
        return await asyncio.wait_for(asyncio.shield(task), timeout=timeout_seconds)
    except (asyncio.TimeoutError, Exception):
        if not task.done():
            task.cancel()
            task.add_done_callback(_consume_task_result)
        return None
    except asyncio.CancelledError:
        if not task.done():
            task.cancel()
            task.add_done_callback(_consume_task_result)
        raise


def _consume_task_result(task: asyncio.Task[object]) -> None:
    try:
        task.exception()
    except (asyncio.CancelledError, Exception):
        pass
