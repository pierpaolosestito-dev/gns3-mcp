"""Typed local outcome for writes to a guest console."""

from dataclasses import dataclass
from typing import Literal


ConsoleSendStatus = Literal["not_sent", "sent", "uncertain"]
ConsoleSendReason = Literal[
    "session_not_found",
    "connection_unavailable",
    "writer_unavailable",
    "write_failed",
    "drain_failed",
    "drain_completed",
]


@dataclass(frozen=True, slots=True)
class ConsoleSendResult:
    """Outcome at the local writer boundary; `sent` is not guest acknowledgement."""

    status: ConsoleSendStatus
    reason: ConsoleSendReason
