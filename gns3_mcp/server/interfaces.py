"""Abstract Base Classes for GNS3 MCP Server

Defines interfaces for all major components to enable dependency inversion,
facilitate testing with mocks, and clarify component contracts.

v0.49.0: Initial interface definitions for architecture refactoring
"""

from abc import ABC, abstractmethod
from typing import Any, BinaryIO, Dict, List

from models import (
    ProjectMetadataChanges,
    ProjectMetadataSnapshot,
    ProjectStats,
    TrafficMarkerCreateRequest,
    TrafficMarkerDefinitionCreateRequest,
    TrafficMarkerDefinitionUpdateRequest,
    TrafficMarkerUpdateRequest,
)
from console_send import ConsoleSendResult


class IGns3Client(ABC):
    """Abstract interface for supported GNS3 controller API versions.

    Defines the contract for interacting with GNS3 server API.
    """

    api_version: int

    @property
    @abstractmethod
    def notification_authorization_header(self) -> str:
        """Return the active controller Authorization header for notification streams."""
        pass

    # Connection management
    @abstractmethod
    async def authenticate(
        self, retry: bool = False, retry_interval: int = 30, max_retries: int | None = None
    ) -> bool:
        """Authenticate with configured GNS3 credentials or validate a direct bearer API key.

        Args:
            retry: If True, retry on failure
            retry_interval: Seconds to wait between retries
            max_retries: Maximum number of retry attempts, None = infinite

        Returns:
            True if authentication succeeded, False if failed without retry
        """
        pass

    @abstractmethod
    async def ensure_authenticated(self) -> None:
        """Refresh or re-authenticate before a long-lived authenticated request."""
        pass

    @abstractmethod
    async def close(self) -> None:
        """Close HTTP client"""
        pass

    # Project operations
    @abstractmethod
    async def get_projects(self, *, max_response_bytes: int | None = None) -> List[Dict[str, Any]]:
        """GET /v3/projects - list all projects"""
        pass

    @abstractmethod
    async def get_project(
        self, project_id: str, *, max_response_bytes: int | None = None
    ) -> Dict[str, Any]:
        """GET /v3/projects/{project_id} - read one exact project."""
        pass

    @abstractmethod
    async def get_project_stats(self, project_id: str) -> ProjectStats:
        """GET /v3/projects/{project_id}/stats with a bounded, validated response."""
        pass

    @abstractmethod
    async def get_server_statistics(
        self, *, max_response_bytes: int | None = None
    ) -> Any:
        """GET bounded statistics in a source-audited controller response shape."""
        pass

    @abstractmethod
    async def get_server_settings(
        self, *, max_response_bytes: int
    ) -> Dict[str, Any]:
        """GET bounded controller settings from /v3/settings."""
        pass

    @abstractmethod
    async def update_server_settings(
        self, settings_patch: Dict[str, Any], *, timeout: float
    ) -> Dict[str, Any]:
        """PUT a bounded allowlisted partial update to /v3/settings."""
        pass

    @abstractmethod
    async def get_iou_license(
        self, *, max_response_bytes: int, timeout: float
    ) -> Dict[str, Any]:
        """GET bounded IOU license state from /v3/iou_license."""
        pass

    @abstractmethod
    async def update_iou_license(
        self,
        iourc_content: str,
        license_check: bool,
        *,
        timeout: float,
    ) -> Dict[str, Any]:
        """PUT bounded non-empty IOU license state to /v3/iou_license."""
        pass

    @abstractmethod
    async def reload_controller(self, *, timeout: float) -> None:
        """POST /v3/reload and require the upstream 204 No Content response."""
        pass

    @abstractmethod
    async def shutdown_controller(self, *, timeout: float) -> None:
        """POST /v3/shutdown and require the upstream 204 No Content response."""
        pass

    @abstractmethod
    async def get_project_markers(
        self, project_id: str, *, max_response_bytes: int
    ) -> Dict[str, Any]:
        """GET bounded project-wide traffic-insight markers."""
        pass

    @abstractmethod
    async def get_project_marker_definitions(
        self, project_id: str, *, max_response_bytes: int
    ) -> Dict[str, Any]:
        """GET bounded project marker definitions and their bound link IDs."""
        pass

    @abstractmethod
    async def create_project_marker_definition(
        self,
        project_id: str,
        definition: TrafficMarkerDefinitionCreateRequest,
        *,
        max_response_bytes: int,
    ) -> Dict[str, Any]:
        """POST one typed project marker definition; the controller fans it out to links."""
        pass

    @abstractmethod
    async def update_project_marker_definition(
        self,
        project_id: str,
        definition_name: str,
        changes: TrafficMarkerDefinitionUpdateRequest,
        *,
        current_bpf: str,
        max_response_bytes: int,
    ) -> Dict[str, Any]:
        """PUT one project definition while satisfying the upstream-required BPF body field."""
        pass

    @abstractmethod
    async def pause_project_marker_definition(
        self, project_id: str, definition_name: str
    ) -> None:
        """POST the global pause route and require the native 204 response."""
        pass

    @abstractmethod
    async def resume_project_marker_definition(
        self, project_id: str, definition_name: str
    ) -> None:
        """POST the global resume route and require the native 204 response."""
        pass

    @abstractmethod
    async def delete_project_marker_definition(
        self, project_id: str, definition_name: str
    ) -> None:
        """DELETE one global definition and require the native 204 response."""
        pass

    @abstractmethod
    async def get_project_metadata(self, project_id: str) -> ProjectMetadataSnapshot:
        """GET allowlisted metadata and the private ETag required for a later update."""
        pass

    @abstractmethod
    async def project_topology_file_exists(
        self, project_id: str, project_name: str
    ) -> bool:
        """Check one safe candidate .gns3 basename without reading its contents."""
        pass

    @abstractmethod
    async def update_project_metadata(
        self,
        project_id: str,
        changes: ProjectMetadataChanges,
        *,
        if_match: str,
    ) -> ProjectMetadataSnapshot:
        """PUT a partial metadata update using a mandatory If-Match ETag."""
        pass

    @abstractmethod
    async def export_project_archive(
        self,
        project_id: str,
        destination: BinaryIO,
        *,
        include_images: bool = False,
        include_snapshots: bool = False,
        max_bytes: int,
        timeout: float,
    ) -> tuple[int, str]:
        """Stream one stopped project's portable archive to a caller-owned file."""
        pass

    @abstractmethod
    async def import_project_archive(
        self,
        project_id: str,
        name: str,
        archive_file: BinaryIO,
        archive_size: int,
        *,
        archive_sha256: str,
        max_bytes: int,
        timeout: float,
    ) -> Dict[str, Any]:
        """Stream one validated project archive as a new project."""
        pass

    @abstractmethod
    async def get_project_locked(
        self, project_id: str, *, max_response_bytes: int | None = None
    ) -> bool:
        """GET /v3/projects/{project_id}/locked - read project lock state"""
        pass

    @abstractmethod
    async def lock_project(self, project_id: str) -> None:
        """POST /v3/projects/{project_id}/lock - lock all nodes and drawings."""
        pass

    @abstractmethod
    async def unlock_project(self, project_id: str) -> None:
        """POST /v3/projects/{project_id}/unlock - unlock all nodes and drawings."""
        pass

    @abstractmethod
    async def get_current_user(self, *, max_response_bytes: int | None = None) -> Dict[str, Any]:
        """GET /v3/access/users/me - identity and server-reported superadmin flag."""
        pass

    @abstractmethod
    async def get_users(self, *, max_response_bytes: int | None = None) -> List[Dict[str, Any]]:
        """GET /v3/access/users - list controller users; upstream requires User.Audit."""
        pass

    @abstractmethod
    async def get_user(
        self, user_id: str, *, max_response_bytes: int | None = None
    ) -> Dict[str, Any]:
        """GET /v3/access/users/{user_id} - read one controller user."""
        pass

    @abstractmethod
    async def get_roles(self, *, max_response_bytes: int | None = None) -> List[Dict[str, Any]]:
        """GET /v3/access/roles - list controller roles; requires Role.Audit."""
        pass

    @abstractmethod
    async def get_role(
        self, role_id: str, *, max_response_bytes: int | None = None
    ) -> Dict[str, Any]:
        """GET /v3/access/roles/{role_id} - read a role and its assigned privileges."""
        pass

    @abstractmethod
    async def create_role(
        self, name: str, description: str | None = None
    ) -> Dict[str, Any]:
        """POST /v3/access/roles - create one role without assigned privileges."""
        pass

    @abstractmethod
    async def update_role(
        self, role_id: str, patch: Dict[str, Any]
    ) -> Dict[str, Any]:
        """PUT /v3/access/roles/{role_id} - update selected role metadata fields."""
        pass

    @abstractmethod
    async def delete_role(self, role_id: str) -> None:
        """DELETE /v3/access/roles/{role_id} - delete one non-built-in role."""
        pass

    @abstractmethod
    async def add_role_privilege(self, role_id: str, privilege_id: str) -> None:
        """PUT /v3/access/roles/{role_id}/privileges/{privilege_id}; require HTTP 204."""
        pass

    @abstractmethod
    async def remove_role_privilege(self, role_id: str, privilege_id: str) -> None:
        """DELETE /v3/access/roles/{role_id}/privileges/{privilege_id}; require HTTP 204."""
        pass

    @abstractmethod
    async def get_user_groups(
        self, *, max_response_bytes: int | None = None
    ) -> List[Dict[str, Any]]:
        """GET /v3/access/groups - list controller groups; requires Group.Audit."""
        pass

    @abstractmethod
    async def get_user_group(
        self, group_id: str, *, max_response_bytes: int | None = None
    ) -> Dict[str, Any]:
        """GET /v3/access/groups/{group_id} - read one controller group."""
        pass

    @abstractmethod
    async def create_user_group(self, name: str) -> Dict[str, Any]:
        """POST /v3/access/groups - create one non-built-in controller group."""
        pass

    @abstractmethod
    async def update_user_group(self, group_id: str, name: str) -> Dict[str, Any]:
        """PUT /v3/access/groups/{group_id} - rename one non-built-in group."""
        pass

    @abstractmethod
    async def delete_user_group(self, group_id: str) -> None:
        """DELETE /v3/access/groups/{group_id} - delete one access group."""
        pass

    @abstractmethod
    async def get_user_group_members(
        self, group_id: str, *, max_response_bytes: int | None = None
    ) -> List[Dict[str, Any]]:
        """GET /v3/access/groups/{group_id}/members - read group members."""
        pass

    @abstractmethod
    async def add_user_group_member(self, group_id: str, user_id: str) -> None:
        """PUT /v3/access/groups/{group_id}/members/{user_id} - add one member."""
        pass

    @abstractmethod
    async def remove_user_group_member(self, group_id: str, user_id: str) -> None:
        """DELETE /v3/access/groups/{group_id}/members/{user_id} - remove one member."""
        pass

    @abstractmethod
    async def create_user(
        self,
        username: str,
        password: str,
        email: str | None = None,
        full_name: str | None = None,
    ) -> Dict[str, Any]:
        """POST /v3/access/users - create a regular user; never return the password."""
        pass

    @abstractmethod
    async def update_user(self, user_id: str, updates: Dict[str, Any]) -> Dict[str, Any]:
        """PUT /v3/access/users/{user_id} with a validated partial update."""
        pass

    @abstractmethod
    async def delete_user(self, user_id: str) -> None:
        """DELETE /v3/access/users/{user_id}; require one bounded HTTP 204."""
        pass

    @abstractmethod
    async def get_privileges(self, *, max_response_bytes: int | None = None) -> List[Dict[str, Any]]:
        """GET /v3/access/privileges - list controller privilege definitions."""
        pass

    @abstractmethod
    async def get_api_keys(self, *, max_response_bytes: int | None = None) -> List[Dict[str, Any]]:
        """GET /v3/access/api-keys - list current-user API key metadata."""
        pass

    @abstractmethod
    async def create_api_key(self, name: str) -> Dict[str, Any]:
        """POST /v3/access/api-keys - create a current-user API key; secret returned once."""
        pass

    @abstractmethod
    async def revoke_api_key(self, api_key_id: str) -> None:
        """POST /v3/access/api-keys/{api_key_id}/revoke for the current user's key."""
        pass

    @abstractmethod
    async def restore_api_key(self, api_key_id: str) -> None:
        """POST /v3/access/api-keys/{api_key_id}/restore for the current user's key."""
        pass

    @abstractmethod
    async def delete_api_key(self, api_key_id: str) -> None:
        """DELETE /v3/access/api-keys/{api_key_id} for the current user's key."""
        pass

    @abstractmethod
    async def create_project(self, name: str, path: str | None = None) -> Dict[str, Any]:
        """POST /v3/projects - create a new project

        Args:
            name: Project name
            path: Optional project directory path

        Returns:
            Created Project data with a normalized UUID project_id. A malformed successful
            response raises GNS3ProjectCreateResponseError; the create may still have applied.
        """
        pass

    @abstractmethod
    async def duplicate_project(
        self,
        project_id: str,
        name: str,
        reset_mac_addresses: bool = False,
        timeout: float = 300.0,
    ) -> Dict[str, Any]:
        """POST /v3/projects/{id}/duplicate using the native GNS3 operation."""
        pass

    @abstractmethod
    async def open_project(self, project_id: str) -> Dict[str, Any]:
        """POST /v3/projects/{project_id}/open; validate the bounded Project response identity."""
        pass

    @abstractmethod
    async def close_project(self, project_id: str) -> Dict[str, Any]:
        """POST /v3/projects/{id}/close - close a project"""
        pass

    @abstractmethod
    async def delete_project(self, project_id: str) -> None:
        """DELETE /v3/projects/{id} - delete a project and its files"""
        pass

    @abstractmethod
    async def get_snapshots(
        self, project_id: str, *, max_response_bytes: int | None = None
    ) -> List[Dict[str, Any]]:
        """GET /v3/projects/{id}/snapshots - list all snapshots for a project"""
        pass

    @abstractmethod
    async def create_snapshot(self, project_id: str, name: str) -> Dict[str, Any]:
        """POST /v3/projects/{id}/snapshots - create a project snapshot"""
        pass

    @abstractmethod
    async def delete_snapshot(self, project_id: str, snapshot_id: str) -> None:
        """DELETE /v3/projects/{id}/snapshots/{snapshot_id}"""
        pass

    @abstractmethod
    async def restore_snapshot(self, project_id: str, snapshot_id: str) -> Dict[str, Any]:
        """POST /v3/projects/{id}/snapshots/{snapshot_id}/restore"""
        pass

    # Node operations
    @abstractmethod
    async def get_nodes(
        self, project_id: str, *, max_response_bytes: int | None = None
    ) -> List[Dict[str, Any]]:
        """GET /v3/projects/{id}/nodes - list all nodes in project"""
        pass

    @abstractmethod
    async def get_node(
        self,
        project_id: str,
        node_id: str,
        *,
        max_response_bytes: int | None = None,
        timeout: float | None = None,
    ) -> Dict[str, Any]:
        """GET /v3/projects/{project_id}/nodes/{node_id} - read one exact node."""
        pass

    @abstractmethod
    async def calculate_dynamips_idlepc(
        self,
        project_id: str,
        node_id: str,
        *,
        expected_node_id: str | None = None,
        timeout: float = 250.0,
    ) -> str | None:
        """GET the side-effecting Dynamips auto-Idle-PC route for one exact node."""
        pass

    @abstractmethod
    async def get_node_with_etag(
        self,
        project_id: str,
        node_id: str,
        *,
        expected_node_id: str | None = None,
        max_response_bytes: int | None = None,
        timeout: float | None = None,
    ) -> tuple[Dict[str, Any], str | None]:
        """GET one node and optionally enforce a bounded exact-identity response."""
        pass

    @abstractmethod
    async def start_node(
        self,
        project_id: str,
        node_id: str,
        *,
        expected_node_id: str | None = None,
        max_response_bytes: int | None = None,
        timeout: float | None = None,
    ) -> Dict[str, Any]:
        """POST /v3/projects/{id}/nodes/{node_id}/start - start a node"""
        pass

    @abstractmethod
    async def stop_node(
        self,
        project_id: str,
        node_id: str,
        *,
        expected_node_id: str | None = None,
        max_response_bytes: int | None = None,
        timeout: float | None = None,
    ) -> Dict[str, Any]:
        """POST /v3/projects/{id}/nodes/{node_id}/stop - stop a node"""
        pass

    @abstractmethod
    async def suspend_node(self, project_id: str, node_id: str) -> Dict[str, Any]:
        """POST /v3/projects/{id}/nodes/{node_id}/suspend - suspend a node"""
        pass

    @abstractmethod
    async def reload_node(self, project_id: str, node_id: str) -> Dict[str, Any]:
        """POST /v3/projects/{id}/nodes/{node_id}/reload - reload a node"""
        pass

    @abstractmethod
    async def reset_node_console(self, project_id: str, node_id: str) -> None:
        """POST /v3/projects/{id}/nodes/{node_id}/console/reset - reset a node console"""
        pass

    @abstractmethod
    async def duplicate_node(
        self, project_id: str, node_id: str, *, x: int, y: int, z: int
    ) -> Dict[str, Any]:
        """POST /v3/projects/{id}/nodes/{node_id}/duplicate - duplicate one node"""
        pass

    @abstractmethod
    async def update_node(
        self,
        project_id: str,
        node_id: str,
        properties: Dict[str, Any],
        if_match: str | None = None,
        *,
        expected_node_id: str | None = None,
        max_response_bytes: int | None = None,
        timeout: float | None = None,
    ) -> Dict[str, Any]:
        """PUT /v3/projects/{id}/nodes/{node_id} - update node properties

        Args:
            project_id: Project ID
            node_id: Node ID
            properties: Dict with properties to update (x, y, z, locked, ports, etc.)
            if_match: Optional ETag precondition from GET /nodes/{node_id}

        When expected_node_id is provided, the response is bounded and must be HTTP 200
        JSON with a matching node_id UUID. The default call path preserves legacy behavior.
        """
        pass

    @abstractmethod
    async def delete_node(self, project_id: str, node_id: str) -> None:
        """DELETE /v3/projects/{id}/nodes/{node_id} - delete a node"""
        pass

    # Link operations
    @abstractmethod
    async def get_links(
        self, project_id: str, *, max_response_bytes: int | None = None
    ) -> List[Dict[str, Any]]:
        """GET /v3/projects/{id}/links - list all links in project"""
        pass

    @abstractmethod
    async def get_link_with_etag(
        self,
        project_id: str,
        link_id: str,
        *,
        max_response_bytes: int,
    ) -> tuple[Dict[str, Any], str | None]:
        """GET one exact link and return its bounded representation and optional ETag."""
        pass

    @abstractmethod
    async def get_link_available_filters(
        self,
        project_id: str,
        link_id: str,
        *,
        max_response_bytes: int,
    ) -> List[Dict[str, Any]]:
        """GET bounded per-link filter capabilities."""
        pass

    @abstractmethod
    async def get_link_iface(
        self,
        project_id: str,
        link_id: str,
        *,
        max_response_bytes: int,
    ) -> tuple[Dict[str, Any], str]:
        """GET bounded effective Cloud/NAT interface details for one exact link."""
        pass

    @abstractmethod
    async def get_link_markers(
        self,
        project_id: str,
        link_id: str,
        *,
        max_response_bytes: int,
    ) -> Dict[str, Any]:
        """GET bounded traffic-insight markers for one exact link."""
        pass

    @abstractmethod
    async def create_link_marker(
        self,
        project_id: str,
        link_id: str,
        marker: TrafficMarkerCreateRequest,
        *,
        max_response_bytes: int,
    ) -> Dict[str, Any]:
        """POST one typed traffic-insight marker to an exact link."""
        pass

    @abstractmethod
    async def update_link_marker(
        self,
        project_id: str,
        link_id: str,
        marker_name: str,
        changes: TrafficMarkerUpdateRequest,
        *,
        max_response_bytes: int,
    ) -> Dict[str, Any]:
        """PUT one typed partial update to an exact private link marker."""
        pass

    @abstractmethod
    async def delete_link_marker(
        self,
        project_id: str,
        link_id: str,
        marker_name: str,
    ) -> None:
        """DELETE one exact private marker from a GNS3 link; require native 204."""
        pass

    @abstractmethod
    async def update_link_with_etag(
        self,
        project_id: str,
        link_id: str,
        changes: Dict[str, Any],
        *,
        if_match: str,
        max_response_bytes: int,
    ) -> tuple[Dict[str, Any], str | None]:
        """PUT exactly one allowlisted link update branch with mandatory If-Match."""
        pass

    @abstractmethod
    async def reset_link(
        self,
        project_id: str,
        link_id: str,
        *,
        max_response_bytes: int,
    ) -> Dict[str, Any]:
        """POST one exact link reset; upstream does not support If-Match."""
        pass

    @abstractmethod
    async def start_link_capture(
        self,
        project_id: str,
        link_id: str,
        capture_file_name: str,
        *,
        max_response_bytes: int,
    ) -> Dict[str, Any]:
        """Start one exact link capture using a safe local basename."""
        pass

    @abstractmethod
    async def stop_link_capture(self, project_id: str, link_id: str) -> None:
        """Stop capture on one exact link; the native route has no response body."""
        pass

    @abstractmethod
    async def restart_link_capture_viewer(
        self,
        project_id: str,
        link_id: str,
        *,
        max_response_bytes: int,
    ) -> Dict[str, Any]:
        """Restart Web Wireshark for one link and return only its status acknowledgement."""
        pass

    @abstractmethod
    async def download_link_capture_file(
        self,
        project_id: str,
        link_id: str,
        destination: BinaryIO,
        *,
        max_bytes: int,
        timeout: float,
    ) -> tuple[int, str]:
        """Stream one stopped link capture to a caller-owned binary file."""
        pass

    @abstractmethod
    async def stream_link_capture(
        self,
        project_id: str,
        link_id: str,
        destination: BinaryIO,
        *,
        max_bytes: int,
        timeout: float,
    ) -> tuple[int, str, str, str | None]:
        """Stream one active link capture into a bounded caller-owned file."""
        pass

    @abstractmethod
    async def create_link(
        self,
        project_id: str,
        link_spec: Dict[str, Any],
        timeout: float = 10.0,
        *,
        max_response_bytes: int | None = None,
    ) -> Dict[str, Any]:
        """POST /v3/projects/{id}/links - create a new link

        Args:
            project_id: Project ID
            link_spec: Link specification with nodes and ports
            timeout: Operation timeout in seconds
            max_response_bytes: Decoded response limit; the client always applies a 512 KiB default

        Successful responses require HTTP 201, a JSON object, and a valid link_id UUID.
        """
        pass

    @abstractmethod
    async def delete_link(self, project_id: str, link_id: str, timeout: float = 10.0) -> None:
        """DELETE /v3/projects/{id}/links/{link_id} - delete a link

        Args:
            project_id: Project ID
            link_id: Link ID to delete
            timeout: Operation timeout in seconds
        """
        pass

    # Image inventory operations
    @abstractmethod
    async def get_image(
        self,
        image_path: str,
        *,
        max_response_bytes: int = 512 * 1024,
        timeout: float = 10.0,
    ) -> Dict[str, Any]:
        """GET one exact controller image path with bounded JSON and timeout."""
        pass

    @abstractmethod
    async def get_images(
        self,
        image_type: str | None = None,
        availability: str | None = None,
        name: str | None = None,
        *,
        max_response_bytes: int | None = None,
    ) -> List[Dict[str, Any]]:
        """GET /v3/images - controller inventory, bounded to 8 MiB by default."""
        pass

    @abstractmethod
    async def delete_image(self, image_path: str, *, timeout: float = 15.0) -> None:
        """DELETE one exact controller image path and require a bodyless 204."""
        pass

    @abstractmethod
    async def start_image_sync_job(
        self,
        *,
        dry_run: bool,
        force_checksum: bool,
        timeout: float = 35.0,
    ) -> Dict[str, Any]:
        """POST /v3/images/sync - queue one controller-wide reconciliation job"""
        pass

    @abstractmethod
    async def get_image_sync_job(
        self,
        job_id: str,
        *,
        offset: int = 0,
        limit: int = 100,
        max_response_bytes: int = 768 * 1024,
    ) -> Dict[str, Any]:
        """GET one controller image sync job and one bounded error page"""
        pass

    @abstractmethod
    async def create_qemu_image(self, image_path: str, options: Dict[str, Any]) -> Dict[str, Any]:
        """POST /v3/images/qemu/{image_path} - create a blank catalog QEMU image"""
        pass

    @abstractmethod
    async def create_qemu_node_disk_image(
        self, project_id: str, node_id: str, disk_name: str, options: Dict[str, Any]
    ) -> None:
        """POST /v3/projects/{id}/nodes/{node_id}/qemu/disk_image/{disk_name}"""
        pass

    @abstractmethod
    async def resize_qemu_node_disk_image(
        self, project_id: str, node_id: str, disk_name: str, extend_mb: int
    ) -> None:
        """PUT the QEMU node-local disk resize endpoint using an additive MiB value."""
        pass

    @abstractmethod
    async def delete_qemu_node_disk_image(self, project_id: str, node_id: str, disk_name: str) -> None:
        """DELETE one QEMU disk image from a node's working directory."""
        pass

    @abstractmethod
    async def get_node_files(
        self,
        project_id: str,
        node_id: str,
        recursive: bool = False,
        *,
        max_response_bytes: int = 4 * 1024 * 1024,
        max_entries: int = 10_000,
    ) -> List[Dict[str, Any]]:
        """GET node working-directory files with local response and record limits."""
        pass

    @abstractmethod
    async def get_image_compatibility_catalog(
        self,
        *,
        max_response_bytes: int | None = None,
        timeout: float | None = None,
    ) -> Dict[str, Any]:
        """GET the compatibility size catalog with explicit response and request bounds."""
        pass

    @abstractmethod
    async def check_image_compatibility(
        self,
        checksums: List[str],
        *,
        max_response_bytes: int | None = None,
        timeout: float | None = None,
    ) -> List[Dict[str, Any]]:
        """POST checksum compatibility lookup with explicit response and request bounds."""
        pass

    @abstractmethod
    async def upload_image(
        self,
        image_file: BinaryIO,
        filename: str,
        file_size: int,
        install_appliances: bool = False,
        timeout: float = 1800.0,
        expected_sha256: str | None = None,
        expected_md5: str | None = None,
    ) -> Dict[str, Any]:
        """POST /v3/images/upload/{image_path} with byte hashes checked while streaming."""
        pass

    @abstractmethod
    async def get_appliances(
        self, *, max_response_bytes: int | None = None
    ) -> List[Dict[str, Any]]:
        """GET /v3/appliances?update=false with a bounded local catalog response."""
        pass

    @abstractmethod
    async def sync_appliance_registry(self) -> List[Dict[str, Any]]:
        """GET the explicitly confirmed appliance registry update route."""
        pass

    @abstractmethod
    async def get_controller_release_version(self) -> str:
        """Return the bounded, cached and validated controller release string."""
        pass

    @abstractmethod
    async def refresh_controller_release_feature(self, feature: str) -> None:
        """Refresh the controller release and reapply one registered feature gate."""
        pass

    @abstractmethod
    async def get_appliance(
        self, appliance_id: str, *, max_response_bytes: int | None = None
    ) -> Dict[str, Any]:
        """GET /v3/appliances/{appliance_id} with a bounded definition response."""
        pass

    @abstractmethod
    async def install_appliance(
        self, appliance_id: str, version: str | None = None
    ) -> Dict[str, Any] | None:
        """POST /v3/appliances/{appliance_id}/install - create a template"""
        pass

    @abstractmethod
    async def install_image_templates(self) -> Dict[str, Any] | None:
        """POST /v3/images/install - create templates from matching image checksums"""
        pass

    # Template operations
    @abstractmethod
    async def get_templates(self, *, max_response_bytes: int | None = None) -> List[Dict[str, Any]]:
        """GET /v3/templates - list all templates"""
        pass

    @abstractmethod
    async def create_template(self, template: Dict[str, Any]) -> Dict[str, Any]:
        """POST /v3/templates - create a validated template"""
        pass

    @abstractmethod
    async def update_template(self, template_id: str, changes: Dict[str, Any]) -> Dict[str, Any]:
        """PUT /v3/templates/{template_id} - update template metadata"""
        pass

    @abstractmethod
    async def duplicate_template(self, template_id: str) -> Dict[str, Any]:
        """POST /v3/templates/{template_id}/duplicate - duplicate a template"""
        pass

    @abstractmethod
    async def delete_template(self, template_id: str, prune_images: bool = False) -> None:
        """DELETE /v3/templates/{template_id} - remove a template"""
        pass

    @abstractmethod
    async def get_template_base_configs(
        self, template_id: str, *, max_response_bytes: int | None = None
    ) -> List[Dict[str, Any]]:
        """GET /v3/templates/{template_id}/base-configs - list template base configs"""
        pass

    @abstractmethod
    async def get_template_base_config(
        self, template_id: str, filename: str, *, max_response_bytes: int | None = None
    ) -> Dict[str, Any]:
        """GET /v3/templates/{template_id}/base-config/{filename} - read base config"""
        pass

    @abstractmethod
    async def update_template_base_config(
        self, template_id: str, filename: str, content: str
    ) -> Dict[str, Any]:
        """PUT /v3/templates/{template_id}/base-config/{filename} - write base config"""
        pass

    @abstractmethod
    async def get_computes(
        self, name: str | None = None, *, max_response_bytes: int | None = None
    ) -> List[Dict[str, Any]]:
        """GET /v3/computes - list registered and local computes with runtime state"""
        pass

    @abstractmethod
    async def get_compute(
        self, compute_id: str, *, max_response_bytes: int | None = None
    ) -> Dict[str, Any]:
        """GET /v3/computes/{compute_id} - get one compute and its available capabilities"""
        pass

    @abstractmethod
    async def get_resource_pools(self, *, max_response_bytes: int | None = None) -> List[Dict[str, Any]]:
        """GET /v3/pools - list controller resource pools"""
        pass

    @abstractmethod
    async def get_resource_pool(
        self, resource_pool_id: str, *, max_response_bytes: int | None = None
    ) -> Dict[str, Any]:
        """GET /v3/pools/{resource_pool_id} - read one resource pool"""
        pass

    @abstractmethod
    async def get_pool_resources(
        self, resource_pool_id: str, *, max_response_bytes: int | None = None
    ) -> List[Dict[str, Any]]:
        """GET /v3/pools/{resource_pool_id}/resources - list project members"""
        pass

    @abstractmethod
    async def get_acl_endpoints(self, *, max_response_bytes: int | None = None) -> List[Dict[str, Any]]:
        """GET /v3/access/acl/endpoints - list controller ACL endpoint paths (ACE.Audit)"""
        pass

    @abstractmethod
    async def get_aces(self, *, max_response_bytes: int | None = None) -> List[Dict[str, Any]]:
        """GET /v3/access/acl - list all ACL entries (ACE.Audit)"""
        pass

    @abstractmethod
    async def get_ace(self, ace_id: str, *, max_response_bytes: int | None = None) -> Dict[str, Any]:
        """GET /v3/access/acl/{ace_id} - read one ACL entry (ACE.Audit)"""
        pass

    @abstractmethod
    async def create_ace(self, ace: Dict[str, Any]) -> Dict[str, Any]:
        """POST /v3/access/acl - create one ACL entry (ACE.Allocate)"""
        pass

    @abstractmethod
    async def update_ace(self, ace_id: str, ace: Dict[str, Any]) -> Dict[str, Any]:
        """PUT /v3/access/acl/{ace_id} - update one ACL entry (ACE.Modify)"""
        pass

    @abstractmethod
    async def delete_ace(self, ace_id: str) -> None:
        """DELETE /v3/access/acl/{ace_id} - delete one ACL entry (ACE.Allocate)"""
        pass

    @abstractmethod
    async def create_resource_pool(self, name: str) -> Dict[str, Any]:
        """POST /v3/pools - create one resource pool"""
        pass

    @abstractmethod
    async def update_resource_pool(self, resource_pool_id: str, name: str) -> Dict[str, Any]:
        """PUT /v3/pools/{resource_pool_id} - rename one resource pool"""
        pass

    @abstractmethod
    async def delete_resource_pool(self, resource_pool_id: str) -> None:
        """DELETE /v3/pools/{resource_pool_id} - delete one resource pool"""
        pass

    @abstractmethod
    async def add_project_to_resource_pool(self, resource_pool_id: str, project_id: str) -> None:
        """PUT /v3/pools/{resource_pool_id}/resources/{project_id} - add one project"""
        pass

    @abstractmethod
    async def remove_project_from_resource_pool(self, resource_pool_id: str, project_id: str) -> None:
        """DELETE /v3/pools/{resource_pool_id}/resources/{project_id} - remove one project"""
        pass

    @abstractmethod
    async def get_gns3vm_settings(self, *, max_response_bytes: int | None = None) -> Dict[str, Any]:
        """GET /v3/gns3vm - read controller GNS3 VM settings"""
        pass

    @abstractmethod
    async def get_gns3vm_engines(self, *, max_response_bytes: int | None = None) -> List[Dict[str, Any]]:
        """GET /v3/gns3vm/engines - list GNS3 VM engines"""
        pass

    @abstractmethod
    async def get_gns3vm_engine_vms(
        self, engine_id: str, *, max_response_bytes: int | None = None
    ) -> List[Dict[str, Any]]:
        """GET /v3/gns3vm/engines/{engine_id}/vms - list VMs for one engine"""
        pass

    @abstractmethod
    async def update_gns3vm_settings(
        self, settings: Dict[str, Any], *, timeout: float | None = None
    ) -> Dict[str, Any]:
        """PUT /v3/gns3vm with a complete settings object and bounded JSON response"""
        pass

    @abstractmethod
    async def get_compute_docker_images(
        self, compute_id: str, *, max_response_bytes: int | None = None
    ) -> List[Dict[str, Any]]:
        """GET /v3/computes/{compute_id}/docker/images - list Docker images on one compute"""
        pass

    @abstractmethod
    async def get_compute_virtualbox_vms(
        self, compute_id: str, *, max_response_bytes: int | None = None
    ) -> List[Dict[str, Any]]:
        """GET /v3/computes/{compute_id}/virtualbox/vms - list VirtualBox VMs on one compute"""
        pass

    @abstractmethod
    async def get_compute_vmware_vms(
        self, compute_id: str, *, max_response_bytes: int | None = None
    ) -> List[Dict[str, Any]]:
        """GET /v3/computes/{compute_id}/vmware/vms - list VMware VMs on one compute"""
        pass

    @abstractmethod
    async def get_compute_network_interfaces(
        self, compute_id: str, *, max_response_bytes: int | None = None
    ) -> List[Dict[str, Any]]:
        """GET /v3/computes/{compute_id}/compute/network/interfaces via the fixed forward route"""
        pass

    @abstractmethod
    async def get_compute_emulator_images(
        self,
        compute_id: str,
        emulator: str,
        *,
        max_response_bytes: int | None = None,
    ) -> List[Dict[str, Any]]:
        """GET the v2 per-compute QEMU, Dynamips, or IOU image inventory."""
        pass

    @abstractmethod
    async def pull_compute_docker_image(self, compute_id: str, image: str) -> None:
        """POST /v3/computes/{compute_id}/docker/images/pull - start an asynchronous image pull"""
        pass

    @abstractmethod
    async def load_compute_docker_image(
        self,
        compute_id: str,
        image_file: BinaryIO,
        file_size: int,
        timeout: float,
    ) -> str:
        """POST /v3/computes/{compute_id}/docker/images/load - stream a docker save archive"""
        pass

    @abstractmethod
    async def delete_compute_docker_image(self, compute_id: str, image: str, force: bool = False) -> None:
        """DELETE /v3/computes/{compute_id}/docker/images/{image} - remove a compute image"""
        pass

    @abstractmethod
    async def get_template(
        self, template_id: str, *, max_response_bytes: int | None = None
    ) -> Dict[str, Any]:
        """GET one exact template with an optional decoded-body cap."""
        pass

    @abstractmethod
    async def create_node_from_template(
        self,
        project_id: str,
        template_id: str,
        payload: Dict[str, Any],
        timeout: float | None = None,
    ) -> Dict[str, Any]:
        """POST /v3/projects/{id}/templates/{template_id} - create node from template

        timeout: read timeout for this request in seconds (None = client default)
        """
        pass

    # Drawing operations
    @abstractmethod
    async def get_drawings(
        self, project_id: str, *, max_response_bytes: int | None = None
    ) -> List[Dict[str, Any]]:
        """GET /v3/projects/{id}/drawings - list all drawings"""
        pass

    @abstractmethod
    async def create_drawing(
        self,
        project_id: str,
        drawing_data: Dict[str, Any],
        *,
        timeout: float | None = None,
        max_response_bytes: int | None = None,
    ) -> Dict[str, Any]:
        """POST /v3/projects/{id}/drawings - create a drawing"""
        pass

    @abstractmethod
    async def update_drawing(
        self,
        project_id: str,
        drawing_id: str,
        drawing_data: Dict[str, Any],
        *,
        timeout: float | None = None,
        max_response_bytes: int | None = None,
    ) -> Dict[str, Any]:
        """PUT /v3/projects/{id}/drawings/{drawing_id} - update a drawing"""
        pass

    @abstractmethod
    async def delete_drawing(
        self, project_id: str, drawing_id: str, *, timeout: float | None = None
    ) -> None:
        """DELETE /v3/projects/{id}/drawings/{drawing_id} - delete a drawing"""
        pass

    # File operations
    @abstractmethod
    async def get_node_file(
        self,
        project_id: str,
        node_id: str,
        file_path: str,
        *,
        max_response_bytes: int,
    ) -> str:
        """GET /v3/projects/{id}/nodes/{node_id}/files/{path} - read file from node filesystem

        Args:
            project_id: Project ID
            node_id: Node ID
            file_path: Path relative to container root

        Returns:
            File contents as string
        """
        pass

    @abstractmethod
    async def write_node_file(
        self,
        project_id: str,
        node_id: str,
        file_path: str,
        content: str,
        *,
        max_content_bytes: int,
    ) -> None:
        """POST /v3/projects/{id}/nodes/{node_id}/files/{path} - write file to node filesystem

        Args:
            project_id: Project ID
            node_id: Node ID
            file_path: Path relative to container root
            content: File contents to write
        """
        pass

    @abstractmethod
    async def get_project_readme(self, project_id: str) -> str:
        """GET /v3/projects/{project_id}/files/README.txt - get project README/notes

        Args:
            project_id: Project ID

        Returns:
            README content as string, empty string if doesn't exist
        """
        pass

    @abstractmethod
    async def get_project_readme_state(
        self, project_id: str, *, max_bytes: int | None = None
    ) -> tuple[bool, str]:
        """GET the project README and distinguish missing/empty, optionally with a transfer cap.

        Returns:
            A tuple of (exists, content). A missing README is (False, ""); an
            existing empty README is (True, "").
        """
        pass

    @abstractmethod
    async def update_project_readme(self, project_id: str, content: str) -> bool:
        """POST /v3/projects/{project_id}/files/README.txt - update project README/notes

        Args:
            project_id: Project ID
            content: README content to save

        Returns:
            True if successful, False otherwise
        """
        pass

    # Symbol operations
    @abstractmethod
    async def get_symbols(
        self, *, max_response_bytes: int | None = None
    ) -> List[Dict[str, Any]]:
        """GET /v3/symbols - list built-in and custom controller symbols."""
        pass

    @abstractmethod
    async def get_symbol_raw(
        self, symbol_id: str, *, max_bytes: int = 8 * 1024 * 1024
    ) -> bytes:
        """GET /v3/symbols/{symbol_id}/raw - get raw symbol file (PNG/SVG)

        Args:
            symbol_id: Symbol filename
            max_bytes: Maximum identity-encoded response body size.

        Returns:
            Raw bytes of the symbol file, or raises if the response exceeds max_bytes.
        """
        pass

    @abstractmethod
    async def delete_symbol(self, symbol_id: str) -> None:
        """DELETE /v3/symbols/{symbol_id} - delete one custom controller symbol."""
        pass

    @abstractmethod
    async def get_version(self, *, max_response_bytes: int | None = None) -> Dict[str, Any]:
        """GET /v3/version - get GNS3 server version"""
        pass

    @abstractmethod
    async def require_controller_release_feature(self, feature: str) -> None:
        """Fail closed unless the selected controller API/release has this audited feature."""
        pass

    # Connection state attributes (not properties - simple state variables)
    # These are set in __init__ and updated during operation:
    # - base_url: str
    # - is_connected: bool
    # - connection_error: str | None


class IConsoleManager(ABC):
    """Abstract interface for console session management

    Defines the contract for managing telnet connections to GNS3 node consoles.
    """

    @abstractmethod
    async def connect(self, host: str, port: int, node_name: str, node_id: str = "") -> str:
        """Connect to a console and return session ID

        Args:
            host: Console host (GNS3 server IP)
            port: Console port number
            node_name: Name of the node for logging
            node_id: GNS3 node UUID - used to detect stale sessions after node recreation

        Returns:
            session_id: Unique session identifier
        """
        pass

    @abstractmethod
    async def send(self, session_id: str, data: str) -> ConsoleSendResult:
        """Send data to console

        Args:
            session_id: Session identifier
            data: Data to send (command or keystrokes)

        Returns:
            Local write outcome; `sent` means the writer drain completed, not that
            the guest acknowledged or applied the bytes.
        """
        pass

    @abstractmethod
    def get_output(self, session_id: str) -> str | None:
        """Get current console output buffer

        Args:
            session_id: Session identifier

        Returns:
            Full console buffer (ANSI codes stripped) or None if session not found
        """
        pass

    @abstractmethod
    def get_diff(self, session_id: str) -> str | None:
        """Get new console output since last read

        Args:
            session_id: Session identifier

        Returns:
            New output since last read (ANSI codes stripped), or None if session not found
        """
        pass

    @abstractmethod
    def has_accessed_terminal(self, session_id: str) -> bool:
        """Check if terminal has been accessed (read) at least once

        Args:
            session_id: Session identifier

        Returns:
            True if terminal has been read, False otherwise or if session not found
        """
        pass

    @abstractmethod
    def has_accessed_terminal_by_node(self, node_name: str) -> bool:
        """Check if terminal has been accessed (read) at least once by node name

        Args:
            node_name: Name of the node

        Returns:
            True if terminal has been read, False otherwise or if session not found
        """
        pass

    @abstractmethod
    async def disconnect(self, session_id: str) -> bool:
        """Disconnect console session

        Args:
            session_id: Session identifier

        Returns:
            Success status
        """
        pass

    @abstractmethod
    async def cleanup_expired(self) -> None:
        """Remove expired sessions"""
        pass

    @abstractmethod
    async def close_all(self) -> None:
        """Close all console sessions"""
        pass

    @abstractmethod
    def list_sessions(self) -> Dict[str, Dict[str, Any]]:
        """List all active sessions

        Returns:
            Dict of session info keyed by session_id
        """
        pass

    @abstractmethod
    def is_connected(self, session_id: str) -> bool:
        """True if the session exists and its telnet connection is open"""
        pass

    @abstractmethod
    def pop_notice_by_node(self, node_name: str) -> str | None:
        """Return and clear the pending notice of a node's session (reopened / lost)"""
        pass

    @abstractmethod
    def last_error_by_node(self, node_name: str) -> str | None:
        """Why the node's console connection was last lost or failed to reopen"""
        pass

    # Node-name based convenience methods
    @abstractmethod
    def get_session_id(self, node_name: str) -> str | None:
        """Get session ID for a node

        Args:
            node_name: Node name

        Returns:
            session_id or None if not found
        """
        pass

    @abstractmethod
    def has_session(self, node_name: str) -> bool:
        """Check if a session exists for a node

        Args:
            node_name: Node name

        Returns:
            True if session exists and is active
        """
        pass

    @abstractmethod
    async def send_by_node(self, node_name: str, data: str) -> ConsoleSendResult:
        """Send data to console by node name

        Args:
            node_name: Node name
            data: Data to send

        Returns:
            Local write outcome; `sent` means the writer drain completed, not that
            the guest acknowledged or applied the bytes.
        """
        pass

    @abstractmethod
    def get_output_by_node(self, node_name: str) -> str | None:
        """Get console output by node name

        Args:
            node_name: Node name

        Returns:
            Console buffer or None
        """
        pass

    @abstractmethod
    def get_diff_by_node(self, node_name: str) -> str | None:
        """Get new console output by node name

        Args:
            node_name: Node name

        Returns:
            New output since last read or None
        """
        pass

    @abstractmethod
    async def disconnect_by_node(self, node_name: str) -> bool:
        """Disconnect console by node name

        Args:
            node_name: Node name

        Returns:
            Success status
        """
        pass


class IResourceManager(ABC):
    """Abstract interface for MCP resource management

    Defines the contract for managing and serving MCP protocol resources.
    """

    @abstractmethod
    def parse_uri(self, uri: str) -> tuple[str | None, Dict[str, str] | None]:
        """Parse resource URI and extract handler name and parameters

        Args:
            uri: Resource URI (e.g., nodes://abc123/)

        Returns:
            Tuple of (handler_name, parameters_dict) or (None, None) if no match
        """
        pass

    @abstractmethod
    async def get_resource(self, uri: str) -> str:
        """Get resource by URI

        Args:
            uri: Resource URI

        Returns:
            JSON string with resource data or error
        """
        pass

    # Project resources
    @abstractmethod
    async def list_projects(self) -> str:
        """List all GNS3 projects with their statuses and IDs"""
        pass

    @abstractmethod
    async def list_images(self) -> str:
        """Read the bounded controller-wide image catalog."""
        pass

    @abstractmethod
    async def list_appliances(self) -> str:
        """Read bounded local appliance summaries without registry updates."""
        pass

    @abstractmethod
    async def get_appliance_definition(self, appliance_id: str) -> str:
        """Read one bounded local appliance definition by exact UUID."""
        pass

    @abstractmethod
    async def list_computes(self) -> str:
        """Read bounded summaries for computes known to the controller."""
        pass

    @abstractmethod
    async def list_resource_pools(self) -> str:
        """Read the bounded controller resource-pool catalog."""
        pass

    @abstractmethod
    async def get_resource_pool_details(self, pool_id: str) -> str:
        """Read one exact pool and its bounded project membership."""
        pass

    @abstractmethod
    async def get_gns3vm_inventory(self) -> str:
        """Read the bounded controller-managed GNS3 VM inventory."""
        pass

    @abstractmethod
    async def get_compute_details(self, compute_id: str) -> str:
        """Read one bounded controller-known compute and its safe capabilities."""
        pass

    @abstractmethod
    async def get_compute_docker_images(self, compute_id: str) -> str:
        """Read bounded Docker image inventory for one exact compute ID."""
        pass

    @abstractmethod
    async def get_compute_virtualbox_vms(self, compute_id: str) -> str:
        """Read bounded VirtualBox VM inventory for one exact compute ID."""
        pass

    @abstractmethod
    async def get_compute_vmware_vms(self, compute_id: str) -> str:
        """Read bounded VMware VM inventory for one exact compute ID."""
        pass

    @abstractmethod
    async def get_compute_network_interfaces(self, compute_id: str) -> str:
        """Read safe, bounded host-interface inventory for one exact compute ID."""
        pass

    @abstractmethod
    async def get_project_stats(self, project_id: str) -> str:
        """Read native statistics for one exact project UUID."""
        pass

    @abstractmethod
    async def get_project_manifest(self, project_id: str) -> str:
        """Read the bounded dependency manifest for one exact project UUID."""
        pass

    @abstractmethod
    async def get_project(self, project_id: str) -> str:
        """Get project details"""
        pass

    @abstractmethod
    async def list_snapshots(self, project_id: str) -> str:
        """List snapshot metadata for one project."""
        pass

    @abstractmethod
    async def get_snapshot(self, project_id: str, snapshot_id: str) -> str:
        """Read one snapshot from the project's snapshot inventory."""
        pass

    @abstractmethod
    async def list_nodes(self, project_id: str) -> str:
        """List nodes in project"""
        pass

    @abstractmethod
    async def get_node(self, project_id: str, node_id: str) -> str:
        """Get node details"""
        pass

    @abstractmethod
    async def list_links(self, project_id: str) -> str:
        """List links in project"""
        pass

    @abstractmethod
    async def list_templates(self) -> str:
        """List available templates"""
        pass

    @abstractmethod
    async def list_drawings(self, project_id: str) -> str:
        """List drawings in project"""
        pass

    @abstractmethod
    async def get_project_readme(self, project_id: str) -> str:
        """Get project README/notes"""
        pass

    @abstractmethod
    async def get_topology_report(self, project_id: str) -> str:
        """Get unified topology report with nodes, links, and statistics"""
        pass

    @abstractmethod
    async def get_topology_diagram(self, project_id: str) -> str:
        """SVG topology diagram (diagrams://{project_id}/topology)"""
        pass

    @abstractmethod
    async def get_template(self, template_id: str) -> str:
        """Get template details with usage notes"""
        pass

    @abstractmethod
    async def get_node_template_usage(self, project_id: str, node_id: str) -> str:
        """Get template usage notes for a specific node"""
        pass

    # Session resources
    @abstractmethod
    async def list_console_sessions(self, project_id: str | None = None) -> str:
        """List all active console sessions (optionally filtered by project_id)"""
        pass

    @abstractmethod
    async def get_console_session(self, node_name: str) -> str:
        """Get console session status"""
        pass

    @abstractmethod
    async def list_ssh_sessions(self, project_id: str | None = None) -> str:
        """List all active SSH sessions (optionally filtered by project_id)"""
        pass

    @abstractmethod
    async def get_ssh_session(self, node_name: str) -> str:
        """Get SSH session status"""
        pass

    @abstractmethod
    async def get_ssh_history(self, node_name: str) -> str:
        """Get SSH command history"""
        pass

    @abstractmethod
    async def get_ssh_buffer(self, node_name: str) -> str:
        """Get SSH continuous buffer"""
        pass

    # Proxy resources
    @abstractmethod
    async def get_proxy_status(self) -> str:
        """Get SSH proxy service status"""
        pass

    @abstractmethod
    async def get_proxy_registry(self) -> str:
        """Get proxy registry (discovered lab proxies)"""
        pass

    @abstractmethod
    async def list_proxy_sessions(self) -> str:
        """List all SSH proxy sessions"""
        pass

    @abstractmethod
    async def list_project_proxies(self, project_id: str) -> str:
        """List proxies for specific project"""
        pass

    @abstractmethod
    async def get_proxy(self, proxy_id: str) -> str:
        """Get specific proxy details by proxy_id"""
        pass


class IAppContext(ABC):
    """Abstract interface for application context

    Defines the contract for the main application context that holds
    all major components and shared state.

    Note: This interface uses simple attributes (not properties) for most fields
    to match the dataclass implementation pattern. Only resource_manager and
    current_project_id use property setters for lifecycle management.
    """

    admin_profile_enabled: bool

    # Simple attributes (set in __init__, accessed during operation)
    # These are not @property/@abstractmethod because they're dataclass fields:
    # - gns3: IGns3Client - GNS3 API client
    # - console: IConsoleManager - Console session manager
    # - dependencies: Dependencies - DI container
    # - ssh_proxy_mapping: Dict[tuple[str, str], str] - (project ID, node name) to proxy URL mapping
    # - docker_pull_tracker: bounded process-local Docker pull operation metadata

    @property
    @abstractmethod
    def resource_manager(self) -> IResourceManager | None:
        """Get resource manager (may be None during initialization)"""
        pass

    @resource_manager.setter
    @abstractmethod
    def resource_manager(self, value: IResourceManager) -> None:
        """Set resource manager"""
        pass

    @property
    @abstractmethod
    def current_project_id(self) -> str | None:
        """Get current project ID (None if no project open)"""
        pass

    @current_project_id.setter
    @abstractmethod
    def current_project_id(self, value: str | None) -> None:
        """Set current project ID"""
        pass
