"""Process-wide policy for mutations initiated by the GNS3 MCP server."""

from __future__ import annotations

import os
from collections.abc import Awaitable, Callable
from functools import wraps
from typing import Any, ParamSpec, TypeVar


MUTATION_POLICY_ENV = "GNS3_MCP_MUTATION_POLICY"
DEFAULT_MUTATION_POLICY = "allow"
SUPPORTED_MUTATION_POLICIES = frozenset({"allow", "read_only"})

P = ParamSpec("P")
R = TypeVar("R")


class MutationPolicyError(PermissionError):
    """Raised before a write when the process policy is read-only."""


def get_mutation_policy() -> str:
    """Return and validate the configured policy; call at startup and each write."""
    configured = os.getenv(MUTATION_POLICY_ENV, DEFAULT_MUTATION_POLICY).strip().lower()
    policy = configured or DEFAULT_MUTATION_POLICY
    if policy not in SUPPORTED_MUTATION_POLICIES:
        allowed = ", ".join(sorted(SUPPORTED_MUTATION_POLICIES))
        raise ValueError(f"{MUTATION_POLICY_ENV} must be one of: {allowed}")
    return policy


def ensure_mutations_allowed(operation: str) -> None:
    """Fail closed before performing a GNS3, guest, proxy, or local-file mutation."""
    if get_mutation_policy() == "read_only":
        raise MutationPolicyError(
            f"Mutation blocked by {MUTATION_POLICY_ENV}=read_only: {operation}. "
            "Set the policy to 'allow' and restart the MCP server to enable writes."
        )


def guard_controller_mutation(
    method: Callable[P, Awaitable[R]],
) -> Callable[P, Awaitable[R]]:
    """Apply the policy immediately before an async GNS3 client write method."""

    @wraps(method)
    async def guarded(*args: P.args, **kwargs: P.kwargs) -> R:
        ensure_mutations_allowed(f"GNS3 operation '{method.__name__}'")
        return await method(*args, **kwargs)

    return guarded


def policy_status() -> dict[str, Any]:
    """Safe status fields suitable for MCP diagnostics."""
    policy = get_mutation_policy()
    return {
        "mutation_policy": policy,
        "mutations_allowed": policy == "allow",
    }
