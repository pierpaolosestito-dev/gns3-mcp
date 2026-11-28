"""Project-aware identity helpers for in-memory SSH sessions."""

from dataclasses import dataclass
from uuid import UUID


@dataclass(frozen=True)
class ProjectNodeIdentity:
    """Hashable per-project node key that keeps logs human-readable."""

    project_id: str
    node_name: str

    def __str__(self) -> str:
        return self.node_name


SessionIdentity = str | ProjectNodeIdentity


def make_session_identity(project_id: str | UUID | None, node_name: str) -> SessionIdentity:
    """Return a legacy node key or a canonical project-scoped key."""
    if project_id is None:
        return node_name
    normalized_project_id = str(UUID(str(project_id)))
    return ProjectNodeIdentity(normalized_project_id, node_name)


def split_session_identity(identity: SessionIdentity) -> tuple[str | None, str]:
    if isinstance(identity, ProjectNodeIdentity):
        return identity.project_id, identity.node_name
    return None, identity

\n