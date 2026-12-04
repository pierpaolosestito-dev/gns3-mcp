"""GNS3 API v3 Client

Handles authentication and API interactions with GNS3 server.
Based on actual traffic analysis from GNS3 v3.0.5.
"""

import asyncio
import base64
import hashlib
import hmac
import json
import logging
import re
import time
from datetime import datetime
from typing import Any, BinaryIO, Callable, Dict, List
from urllib.parse import quote
from uuid import UUID

import httpx
from exceptions import (
    GNS3AccessAceCreateResponseError,
    GNS3AccessAceDeleteResponseError,
    GNS3AccessAceUpdateResponseError,
    GNS3AccessUserCreateResponseError,
    GNS3AccessGroupCreateResponseError,
    GNS3AccessGroupDeleteResponseError,
    GNS3AccessGroupMembershipResponseError,
    GNS3AccessGroupUpdateResponseError,
    GNS3AccessRoleCreateResponseError,
    GNS3AccessRoleDeleteResponseError,
    GNS3AccessRolePrivilegeMutationError,
    GNS3AccessRoleUpdateResponseError,
    GNS3AccessUserDeleteResponseError,
    GNS3AccessUserUpdateResponseError,
    GNS3ApiKeyCreateResponseError,
    GNS3ApiKeyMutationError,
    GNS3ApiVersionUnsupportedError,
    GNS3ControllerReleaseFeatureUnsupportedError,
    GNS3LinkIfaceFallbackPrivilegeError,
    GNS3LinkCreateResponseError,
    GNS3ImageNotFoundError,
    GNS3NodeCreateResponseError,
    GNS3NodeLifecycleResponseError,
    GNS3NodeUpdateResponseError,
    GNS3ProjectCreateResponseError,
    GNS3ProjectOpenResponseError,
    GNS3NodeFileLimitError,
)
from interfaces import IGns3Client
from iou_license_secrets import MAX_IOU_LICENSE_SECRET_BYTES
from models import (
    ProjectMetadata,
    ProjectMetadataChanges,
    ProjectMetadataSnapshot,
    ProjectStats,
    TrafficMarkerCreateRequest,
    TrafficMarkerDefinitionCreateRequest,
    TrafficMarkerDefinitionMutationResponse,
    TrafficMarkerDefinitionUpdateRequest,
    TrafficMarkerSnapshot,
    TrafficMarkerUpdateRequest,
    is_safe_project_name,
)
from mutation_policy import guard_controller_mutation
from operation_receipts import (
    active_operation_receipt,
    mark_api_key_controller_mutation_response,
    mark_access_acl_controller_mutation_response,
    mark_access_group_controller_mutation_response,
    mark_access_role_controller_mutation_response,
    mark_access_user_controller_mutation_response,
    mark_controller_mutation_dispatch,
    mark_controller_resource_mutation_response,
    controller_resource_mutation_route_matches,
    mark_controller_settings_mutation_response,
    mark_controller_reload_mutation_response,
    mark_controller_shutdown_mutation_response,
    mark_drawing_controller_mutation_response,
    mark_dynamips_idlepc_controller_mutation_response,
    dynamips_idlepc_route_matches,
    mark_image_delete_controller_mutation_response,
    mark_link_capture_controller_mutation_response,
    mark_iou_license_mutation_response,
    mark_link_controller_mutation_response,
    mark_node_controller_mutation_response,
)
from error_utils import redacted_exception_summary

logger = logging.getLogger(__name__)

_MAX_BOUNDED_JSON_RESPONSE_BYTES = 8 * 1024 * 1024
_V3_AUTH_RESPONSE_MAX_BYTES = 16 * 1024
_V3_AUTH_REQUEST_TIMEOUT_SECONDS = 10.0
_V3_TOKEN_MAX_BYTES = 16 * 1024
_V3_TOKEN_REFRESH_SKEW_SECONDS = 60
_BOUNDED_EMPTY_RESPONSE = object()
_MAX_MUTATION_JSON_RESPONSE_BYTES = 1024 * 1024
_MAX_MUTATION_ACK_RESPONSE_BYTES = 64 * 1024
_MAX_SYMBOL_RAW_RESPONSE_BYTES = 16 * 1024 * 1024
_SYMBOL_RAW_TIMEOUT_SECONDS = 60.0
_PROJECT_METADATA_RESPONSE_MAX_BYTES = 2 * 1024 * 1024
_PROJECT_CREATE_RESPONSE_MAX_BYTES = 512 * 1024
_PROJECT_OPEN_RESPONSE_MAX_BYTES = 512 * 1024
_NODE_CREATE_RESPONSE_MAX_BYTES = 512 * 1024
_NODE_LIFECYCLE_RESPONSE_MAX_BYTES = 512 * 1024
_LINK_CREATE_RESPONSE_MAX_BYTES = 512 * 1024
_STRONG_ETAG = re.compile(r'^"[\x21\x23-\x7e\x80-\xff]*"$')
_SERVER_SETTINGS_UPDATE_RESPONSE_BYTES = 1024 * 1024
_IOU_LICENSE_RESPONSE_BYTES = 1024 * 1024
_IOU_LICENSE_REQUEST_BODY_BYTES = 256 * 1024
_API_VERSION_UUID_SEGMENT = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
_API_VERSION_COMPUTE_SEGMENT = r"[A-Za-z0-9._~-]{1,128}"
_CONTROLLER_RELEASE_VERSION_PATTERN = re.compile(
    r"^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:\.(0|[1-9][0-9]*))?(?:(a|b|rc)(0|[1-9][0-9]*))?$"
)
_CONTROLLER_RELEASE_FEATURE_MINIMUMS = {
    "api_key_authentication": (3, 1, 0, 0, 4),
    "appliance_registry_sync_v2": (2, 2, 0, 3, 0),
    "appliance_registry_sync_v3": (3, 0, 0, 3, 0),
    "cloud_nat_node_detail_refresh": (3, 1, 0, 0, 5),
    "controller_statistics": (3, 1, 0, 0, 5),
    "link_iface": (3, 0, 5, 3, 0),
    "link_port_auto": (3, 1, 0, 0, 7),
    "link_show_filters_icon": (3, 1, 0, 0, 3),
    "node_file_inventory": (3, 1, 0, 0, 2),
    "snapshot_restore_symlink_safe": (3, 1, 0, 0, 5),
    "template_base_config": (3, 1, 0, 0, 5),
    "template_usage_node_name_v2": (2, 2, 40, 3, 0),
    "traffic_markers": (3, 1, 0, 0, 5),
}
_CONTROLLER_RELEASE_FEATURE_API_VERSIONS = {
    "template_usage_node_name_v2": 2,
    "appliance_registry_sync_v2": 2,
    "appliance_registry_sync_v3": 3,
}
_CONTROLLER_STATISTICS_COMPUTE_ONLY_RELEASES = frozenset(
    (3, 0, patch, 3, 0) for patch in range(7)
)
_CONTROLLER_STATISTICS_PRE_UPTIME_RELEASES = frozenset(
    (3, 1, 0, 0, alpha) for alpha in range(1, 5)
)
_CONTROLLER_STATISTICS_COMPATIBLE_RELEASES = (
    _CONTROLLER_STATISTICS_COMPUTE_ONLY_RELEASES
    | _CONTROLLER_STATISTICS_PRE_UPTIME_RELEASES
)
_CONTROLLER_LINK_IFACE_COMPATIBLE_RELEASES = frozenset(
    {(3, 0, 5, 3, 0), (3, 0, 6, 3, 0)}
    | {(3, 1, 0, 0, alpha) for alpha in range(1, 8)}
)
_CONTROLLER_CLOUD_NAT_NODE_DETAIL_REFRESH_RELEASES = frozenset(
    (3, 1, 0, 0, alpha) for alpha in range(5, 8)
)
_CONTROLLER_SNAPSHOT_RESTORE_SAFE_RELEASES = frozenset(
    (3, 1, 0, 0, alpha) for alpha in range(5, 8)
)
_CONTROLLER_V2_TEMPLATE_NAME_COMPATIBLE_RELEASES = frozenset(
    {(2, 2, patch, 3, 0) for patch in range(40, 63)}
    | {(2, 2, patch, 3, 1) for patch in (40, 44, 48, 56, 58)}
)
_CONTROLLER_APPLIANCE_REGISTRY_SYNC_V2_RELEASES = frozenset(
    {(2, 2, patch, 3, 0) for patch in range(63)}
    | {(2, 2, patch, 3, 1) for patch in (33, 35, 40, 44, 48, 56, 58)}
)
_CONTROLLER_APPLIANCE_REGISTRY_SYNC_V3_RELEASES = frozenset(
    {(3, 0, patch, 3, 0) for patch in range(7)}
    | {(3, 1, 0, 0, alpha) for alpha in range(1, 8)}
)
_CONTROLLER_RELEASE_FEATURE_COMPATIBLE_RELEASES = {
    "appliance_registry_sync_v2": _CONTROLLER_APPLIANCE_REGISTRY_SYNC_V2_RELEASES,
    "appliance_registry_sync_v3": _CONTROLLER_APPLIANCE_REGISTRY_SYNC_V3_RELEASES,
    "cloud_nat_node_detail_refresh": _CONTROLLER_CLOUD_NAT_NODE_DETAIL_REFRESH_RELEASES,
    "link_iface": _CONTROLLER_LINK_IFACE_COMPATIBLE_RELEASES,
    "link_port_auto": frozenset({(3, 1, 0, 0, 7)}),
    "snapshot_restore_symlink_safe": _CONTROLLER_SNAPSHOT_RESTORE_SAFE_RELEASES,
    "template_usage_node_name_v2": _CONTROLLER_V2_TEMPLATE_NAME_COMPATIBLE_RELEASES,
}
_CONTROLLER_RELEASE_PREFLIGHT_TIMEOUT_SECONDS = 3.0
_CONTROLLER_RELEASE_PREFLIGHT_RESPONSE_BYTES = 16 * 1024
_CONTROLLER_RELEASE_FEATURE_ROUTES: tuple[tuple[str, tuple[re.Pattern[str], ...]], ...] = (
    (
        "traffic_markers",
        (
            re.compile(
                rf"^/v3/projects/{_API_VERSION_UUID_SEGMENT}/"
                r"(?:markers|marker-definitions(?:/[A-Za-z0-9_.~-]+(?:/(?:pause|resume))?)?)$"
            ),
            re.compile(
                rf"^/v3/projects/{_API_VERSION_UUID_SEGMENT}/links/"
                rf"{_API_VERSION_UUID_SEGMENT}/markers(?:/[A-Za-z0-9_.~-]+)?$"
            ),
        ),
    ),
    (
        "template_base_config",
        (
            re.compile(rf"^/v3/templates/{_API_VERSION_UUID_SEGMENT}/base-configs$"),
            re.compile(
                rf"^/v3/templates/{_API_VERSION_UUID_SEGMENT}/base-config/[^/]+$"
            ),
        ),
    ),
    (
        "node_file_inventory",
        (
            re.compile(
                rf"^/v3/projects/{_API_VERSION_UUID_SEGMENT}/nodes/"
                rf"{_API_VERSION_UUID_SEGMENT}/files$"
            ),
        ),
    ),
    (
        "link_iface",
        (
            re.compile(
                rf"^/v3/projects/{_API_VERSION_UUID_SEGMENT}/links/"
                rf"{_API_VERSION_UUID_SEGMENT}/iface$"
            ),
        ),
    ),
    ("controller_statistics", (re.compile(r"^/v3/statistics$"),)),
    (
        "snapshot_restore_symlink_safe",
        (
            re.compile(
                rf"^/v3/projects/{_API_VERSION_UUID_SEGMENT}/snapshots/"
                rf"{_API_VERSION_UUID_SEGMENT}/restore$"
            ),
        ),
    ),
)
_V2_ROUTE_ALLOWLIST: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("GET", re.compile(r"^/v3/version$"), "server_version"),
    ("GET", re.compile(r"^/v3/projects$"), "project_inventory"),
    ("POST", re.compile(r"^/v3/projects$"), "project_create"),
    (
        "GET",
        re.compile(rf"^/v3/projects/{_API_VERSION_UUID_SEGMENT}$"),
        "project_detail",
    ),
    (
        "DELETE",
        re.compile(rf"^/v3/projects/{_API_VERSION_UUID_SEGMENT}$"),
        "project_delete",
    ),
    (
        "GET",
        re.compile(rf"^/v3/projects/{_API_VERSION_UUID_SEGMENT}/stats$"),
        "project_stats",
    ),
    (
        "POST",
        re.compile(rf"^/v3/projects/{_API_VERSION_UUID_SEGMENT}/(open|close)$"),
        "project_lifecycle",
    ),
    (
        "GET",
        re.compile(rf"^/v3/projects/{_API_VERSION_UUID_SEGMENT}/nodes$"),
        "node_inventory",
    ),
    (
        "GET",
        re.compile(
            rf"^/v3/projects/{_API_VERSION_UUID_SEGMENT}/nodes/{_API_VERSION_UUID_SEGMENT}$"
        ),
        "node_detail",
    ),
    (
        "PUT",
        re.compile(
            rf"^/v3/projects/{_API_VERSION_UUID_SEGMENT}/nodes/{_API_VERSION_UUID_SEGMENT}$"
        ),
        "node_update",
    ),
    (
        "DELETE",
        re.compile(
            rf"^/v3/projects/{_API_VERSION_UUID_SEGMENT}/nodes/{_API_VERSION_UUID_SEGMENT}$"
        ),
        "node_delete",
    ),
    (
        "POST",
        re.compile(
            rf"^/v3/projects/{_API_VERSION_UUID_SEGMENT}/nodes/{_API_VERSION_UUID_SEGMENT}/(start|stop)$"
        ),
        "node_lifecycle",
    ),
    (
        "POST",
        re.compile(
            rf"^/v3/projects/{_API_VERSION_UUID_SEGMENT}/templates/{_API_VERSION_UUID_SEGMENT}$"
        ),
        "node_create_from_template",
    ),
    (
        "GET",
        re.compile(rf"^/v3/projects/{_API_VERSION_UUID_SEGMENT}/links$"),
        "link_inventory",
    ),
    (
        "POST",
        re.compile(rf"^/v3/projects/{_API_VERSION_UUID_SEGMENT}/links$"),
        "link_create",
    ),
    (
        "GET",
        re.compile(
            rf"^/v3/projects/{_API_VERSION_UUID_SEGMENT}/links/{_API_VERSION_UUID_SEGMENT}$"
        ),
        "link_detail",
    ),
    (
        "DELETE",
        re.compile(
            rf"^/v3/projects/{_API_VERSION_UUID_SEGMENT}/links/{_API_VERSION_UUID_SEGMENT}$"
        ),
        "link_delete",
    ),
    ("GET", re.compile(r"^/v3/templates$"), "template_inventory"),
    (
        "GET",
        re.compile(rf"^/v3/templates/{_API_VERSION_UUID_SEGMENT}$"),
        "template_detail",
    ),
    ("GET", re.compile(r"^/v3/computes$"), "compute_inventory"),
    (
        "GET",
        re.compile(rf"^/v3/computes/{_API_VERSION_COMPUTE_SEGMENT}$"),
        "compute_detail",
    ),
    (
        "GET",
        re.compile(
            rf"^/v3/computes/{_API_VERSION_COMPUTE_SEGMENT}/"
            r"(docker/images|virtualbox/vms|vmware/vms|compute/network/interfaces)$"
        ),
        "compute_asset_inventory",
    ),
    (
        "GET",
        re.compile(
            rf"^/v3/computes/{_API_VERSION_COMPUTE_SEGMENT}/(qemu|dynamips|iou)/images$"
        ),
        "compute_image_inventory",
    ),
    ("GET", re.compile(r"^/v3/appliances$"), "appliance_inventory"),
)


def _controller_release_feature_for_request(method: str, url: str) -> str | None:
    """Return the release-gated capability for one exact controller route."""
    try:
        path = httpx.URL(url).path
    except (TypeError, ValueError):
        return None
    if method.upper() not in {"GET", "POST", "PUT", "PATCH", "DELETE"}:
        return None
    for feature, patterns in _CONTROLLER_RELEASE_FEATURE_ROUTES:
        if any(pattern.fullmatch(path) is not None for pattern in patterns):
            return feature
    return None


def _controller_release_order(version: str) -> tuple[int, int, int, int, int] | None:
    """Parse the bounded GNS3 release string for a fail-closed feature floor check."""
    match = _CONTROLLER_RELEASE_VERSION_PATTERN.fullmatch(version)
    if match is None:
        return None
    major, minor, patch, build, prerelease, prerelease_number = match.groups()
    if build is not None and (prerelease is not None or (major, minor) != ("2", "2")):
        return None
    stage = {"a": 0, "b": 1, "rc": 2, None: 3}[prerelease]
    return (
        int(major),
        int(minor),
        int(patch),
        stage,
        int(prerelease_number or build or 0),
    )


def _unsupported_v2_feature(path: str) -> str:
    """Classify an unmapped API path without exposing the raw route to callers."""
    if path.startswith("/v3/images"):
        return "controller_image_management"
    if path.startswith("/v3/appliances"):
        return "appliance_detail_or_install"
    if path.endswith("/base-configs"):
        return "template_base_config_inventory"
    if path.startswith("/v3/templates"):
        return "template_management"
    if path.startswith("/v3/computes"):
        return "compute_management"
    if path.startswith("/v3/access"):
        return "controller_access_management"
    if path.startswith("/v3/pools"):
        return "resource_pool_management"
    if path.startswith("/v3/gns3vm"):
        return "gns3vm_management"
    if path.startswith("/v3/settings"):
        return "controller_settings"
    if path.startswith("/v3/statistics"):
        return "controller_statistics"
    if path.startswith("/v3/notifications"):
        return "controller_notifications"
    if path.startswith("/v3/projects/"):
        if "/snapshots" in path:
            return "project_snapshot_management"
        if "/files/" in path:
            return "project_file_management"
        if "/drawings" in path:
            return "project_drawing_management"
        if "/nodes/" in path:
            return "node_management"
        if "/links" in path:
            return "link_management"
        return "project_management"
    return "unmapped_controller_route"


_API_KEY_CREATE_RESPONSE_BYTES = 16 * 1024
_API_KEY_CREATE_REQUEST_BYTES = 4 * 1024
_API_KEY_MUTATION_RESPONSE_BYTES = 16 * 1024
_ACCESS_USER_CREATE_RESPONSE_BYTES = 32 * 1024
_ACCESS_USER_CREATE_REQUEST_BYTES = 16 * 1024
_ACCESS_USER_UPDATE_RESPONSE_BYTES = 32 * 1024
_ACCESS_USER_UPDATE_REQUEST_BYTES = 16 * 1024
_ACCESS_USER_DELETE_RESPONSE_BYTES = 4 * 1024
_ACCESS_GROUP_CREATE_RESPONSE_BYTES = 16 * 1024
_ACCESS_GROUP_CREATE_REQUEST_BYTES = 4 * 1024
_ACCESS_GROUP_UPDATE_RESPONSE_BYTES = 16 * 1024
_ACCESS_GROUP_UPDATE_REQUEST_BYTES = 4 * 1024
_ACCESS_ROLE_CREATE_RESPONSE_BYTES = 64 * 1024
_ACCESS_ROLE_CREATE_REQUEST_BYTES = 8 * 1024
_ACCESS_ROLE_UPDATE_RESPONSE_BYTES = 64 * 1024
_ACCESS_ROLE_UPDATE_REQUEST_BYTES = 8 * 1024
_ACCESS_ROLE_PRIVILEGE_MUTATION_RESPONSE_BYTES = 4 * 1024
_ACCESS_ROLE_DELETE_RESPONSE_BYTES = 4 * 1024
_ACCESS_GROUP_DELETE_RESPONSE_BYTES = 4 * 1024
_ACCESS_GROUP_MEMBERS_RESPONSE_BYTES = 1024 * 1024
_ACCESS_GROUP_MEMBERSHIP_WRITE_RESPONSE_BYTES = 4 * 1024
_ACCESS_ACE_DELETE_RESPONSE_BYTES = 4 * 1024
_ACCESS_ACE_CREATE_RESPONSE_BYTES = 64 * 1024
_ACCESS_ACE_CREATE_REQUEST_BYTES = 8 * 1024
_ACCESS_GROUP_NAME_PATTERN = re.compile(r"^[A-Za-z0-9_-]{3,128}$")
_GNS3_API_KEY_PATTERN = re.compile(
    r"^gns3_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}_[0-9a-f]{64}$"
)
_JWT_BASE64URL_SEGMENT = re.compile(r"^[A-Za-z0-9_-]+$")
_SERVER_SETTINGS_UPDATE_FIELDS = frozenset(
    {
        "default_symbol_theme",
        "report_errors",
        "auto_discover_images",
        "image_sync_interval",
    }
)
_SERVER_SYMBOL_THEMES = frozenset(
    {
        "Classic",
        "Affinity-square-blue",
        "Affinity-square-red",
        "Affinity-square-gray",
        "Affinity-circle-blue",
        "Affinity-circle-red",
        "Affinity-circle-gray",
    }
)


def _raw_url_path(url: httpx.URL) -> str | None:
    """Return the percent-encoded path and query for exact mutative route matching."""
    raw_path = url.raw_path
    try:
        return raw_path.decode("ascii")
    except UnicodeDecodeError:
        return None


def _jwt_expiry_epoch(token: str) -> int | None:
    """Read the bounded JWT exp claim for renewal scheduling; the controller verifies signatures."""
    if not isinstance(token, str) or len(token) > _V3_TOKEN_MAX_BYTES:
        return None
    parts = token.split(".")
    if len(parts) != 3 or any(
        not _JWT_BASE64URL_SEGMENT.fullmatch(part) for part in parts
    ):
        return None
    try:
        payload_bytes = base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4))
        payload = json.loads(payload_bytes.decode("utf-8", errors="strict"))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(payload, dict) or type(payload.get("exp")) is not int:
        return None
    return payload["exp"]


def _v3_token_pair(
    payload: Any, *, require_refresh_token: bool = False
) -> tuple[str, str | None, int]:
    """Validate the bounded GNS3 token response and return access, refresh, and expiry."""
    if not isinstance(payload, dict):
        raise ValueError("GNS3 authentication response is invalid")
    access_token = payload.get("access_token")
    if (
        not isinstance(access_token, str)
        or not access_token
        or len(access_token) > _V3_TOKEN_MAX_BYTES
    ):
        raise ValueError("GNS3 authentication response is invalid")
    expires_at = _jwt_expiry_epoch(access_token)
    if expires_at is None:
        raise ValueError("GNS3 authentication response is invalid")
    refresh_token = payload.get("refresh_token")
    if require_refresh_token and (
        not isinstance(refresh_token, str)
        or not refresh_token
        or len(refresh_token) > _V3_TOKEN_MAX_BYTES
    ):
        raise ValueError("GNS3 authentication response is invalid")
    if refresh_token is not None and (
        not isinstance(refresh_token, str)
        or not refresh_token
        or len(refresh_token) > _V3_TOKEN_MAX_BYTES
    ):
        raise ValueError("GNS3 authentication response is invalid")
    return access_token, refresh_token, expires_at


def _canonical_api_path(request: httpx.Request) -> str:
    path = request.extensions.get("gns3_canonical_path")
    return path if isinstance(path, str) else request.url.path


def _canonical_raw_api_path(request: httpx.Request) -> str | None:
    path = request.extensions.get("gns3_canonical_raw_path")
    return path if isinstance(path, str) else _raw_url_path(request.url)


def _track_confirmed_controller_dispatch(request: httpx.Request) -> None:
    """Mark controller writes inside an explicitly confirmed mutation call."""
    method = request.method.upper()
    request_path = _canonical_api_path(request)
    raw_path = _canonical_raw_api_path(request)
    receipt = active_operation_receipt()
    appliance_sync_get = bool(
        method == "GET"
        and receipt is not None
        and receipt.scope == "controller_resource_mutation"
        and receipt.current_action
        in {"appliance_registry_sync_v2", "appliance_registry_sync_v3"}
        and raw_path is not None
        and controller_resource_mutation_route_matches(
            receipt.current_action, method, raw_path
        )
    )
    if (
        method not in {"GET", "HEAD", "OPTIONS"}
        and request_path
        not in {
            "/v3/access/users/authenticate",
            "/v3/access/users/refresh",
        }
    ) or dynamips_idlepc_route_matches(method, request_path) or appliance_sync_get:
        mark_controller_mutation_dispatch(
            request.method,
            request_path,
            raw_path=raw_path,
        )


def _track_confirmed_controller_response(response: httpx.Response) -> None:
    """Record a response only for a confirmed mutation receipt context."""
    method = response.request.method
    request_path = _canonical_api_path(response.request)
    raw_path = _canonical_raw_api_path(response.request)
    mark_controller_resource_mutation_response(
        method,
        request_path,
        response.status_code,
        raw_path=raw_path,
    )
    mark_node_controller_mutation_response(
        method,
        request_path,
    )
    mark_image_delete_controller_mutation_response(
        method,
        request_path,
    )
    mark_dynamips_idlepc_controller_mutation_response(
        method,
        request_path,
    )
    mark_link_controller_mutation_response(
        method,
        request_path,
    )
    mark_link_capture_controller_mutation_response(
        method,
        request_path,
    )
    mark_api_key_controller_mutation_response(
        method,
        request_path,
    )
    mark_access_user_controller_mutation_response(
        method,
        request_path,
    )
    mark_access_acl_controller_mutation_response(
        method,
        request_path,
    )
    mark_access_group_controller_mutation_response(
        method,
        request_path,
    )
    mark_access_role_controller_mutation_response(
        method,
        request_path,
    )
    mark_drawing_controller_mutation_response(
        method,
        request_path,
    )
    mark_controller_settings_mutation_response(
        method,
        request_path,
    )
    mark_iou_license_mutation_response(
        method,
        request_path,
    )
    mark_controller_reload_mutation_response(
        method,
        request_path,
    )
    mark_controller_shutdown_mutation_response(
        method,
        request_path,
    )


class GNS3ResponseTooLargeError(ValueError):
    """Raised when a bounded GNS3 response exceeds its byte budget."""


class GNS3NodeFileLimitError(ValueError):
    """Raised before returning or dispatching a node-file body over its byte budget."""


class GNS3ProjectReadmeTooLargeError(ValueError):
    """Raised when a streamed project README exceeds its configured byte budget."""


class GNS3ProjectArchiveTooLargeError(ValueError):
    """Raised when a streamed project archive exceeds its configured byte budget."""


class GNS3LinkCaptureTooLargeError(ValueError):
    """Raised when a streamed link capture exceeds its configured byte budget."""


class GNS3ProjectArchiveSourceChangedError(ValueError):
    """Raised before the final upload chunk if the validated local archive changed."""


def _canonical_snapshot_uuid(value: str, field: str) -> str:
    try:
        normalized = str(UUID(value))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError(f"{field} must be a canonical UUID") from exc
    if normalized != value:
        raise ValueError(f"{field} must be a canonical UUID")
    return normalized


def timeout_message(exc: httpx.TimeoutException, request: httpx.Request) -> str:
    """Readable text for an httpx timeout (they carry an empty message)"""
    limits = request.extensions.get("timeout") or {}

    def seconds(kind: str) -> str:
        value = limits.get(kind)
        return f"{value:g}s" if isinstance(value, int | float) else "the timeout"

    if isinstance(exc, httpx.ConnectTimeout):
        return (
            f"GNS3 controller connection timed out after {seconds('connect')}"
        )
    if isinstance(exc, httpx.PoolTimeout):
        return (
            f"GNS3 controller request pool timed out after {seconds('pool')}"
        )
    return (
        f"GNS3 controller response timed out after {seconds('read')}"
    )


class _ExplainTimeouts(httpx.AsyncBaseTransport):
    """Re-raise httpx timeouts with a message (GM-98)

    httpx raises ReadTimeout(''); the client reports a bounded timeout category.
    while GNS3 was busy. Same exception type, so `except httpx.TimeoutException` still works.
    """

    def __init__(self, inner: httpx.AsyncBaseTransport):
        self._inner = inner

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        try:
            return await self._inner.handle_async_request(request)
        except httpx.TimeoutException as e:
            raise type(e)(timeout_message(e, request), request=request) from e

    async def aclose(self) -> None:
        await self._inner.aclose()


class GNS3Client(IGns3Client):
    """Async client for the supported GNS3 controller API versions."""

    def __init__(
        self,
        host: str = "localhost",
        port: int = 80,
        username: str = "admin",
        password: str = "",
        use_https: bool = False,
        verify_ssl: bool = True,
        *,
        api_key: str | None = None,
        api_version: int = 3,
    ):
        """Initialize GNS3 API client

        Args:
            host: GNS3 server hostname/IP
            port: GNS3 server port
            username: GNS3 username
            password: GNS3 password
            use_https: Use HTTPS instead of HTTP (default: False)
            verify_ssl: Verify SSL certificate, set False for self-signed (default: True)
            api_key: Optional GNS3 API key used directly as a bearer credential
            api_version: GNS3 controller API namespace, currently 2 or 3
        """
        if type(api_version) is not int or api_version not in {2, 3}:
            raise ValueError("GNS3_API_VERSION must be either 2 or 3")
        if api_key is not None and _GNS3_API_KEY_PATTERN.fullmatch(api_key) is None:
            raise ValueError("GNS3 API key has an invalid format")
        if api_key is not None and password:
            raise ValueError("Configure either GNS3_API_KEY or GNS3_PASSWORD, not both")
        if api_version == 2 and api_key is not None:
            raise ValueError("GNS3 API v2 uses HTTP Basic password authentication, not API keys")
        if api_version == 2 and ":" in username:
            raise ValueError("GNS3 API v2 usernames cannot contain a colon")
        scheme = "https" if use_https else "http"
        self.base_url = f"{scheme}://{host}:{port}"
        self.api_version = api_version
        self.username = username
        self.password = password
        self._api_key = api_key
        encoded_basic = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
        self._basic_authorization = f"Basic {encoded_basic}"
        self.token: str | None = None
        self.refresh_token: str | None = None
        self._authentication_lock = asyncio.Lock()
        self._controller_version_cache: str | None = None
        self._controller_version_lock = asyncio.Lock()
        # Connection status tracking (v0.38.0)
        self.is_connected: bool = False
        self.connection_error: str | None = None
        self.last_auth_attempt: datetime | None = None
        # Support HTTPS with self-signed certificates (CWE-319 fix)
        self.client = httpx.AsyncClient(
            timeout=30.0,
            verify=verify_ssl,
            transport=_ExplainTimeouts(httpx.AsyncHTTPTransport(verify=verify_ssl)),
            event_hooks={
                "request": [
                    self._adapt_api_version_request,
                    self._ensure_authenticated_request,
                    _track_confirmed_controller_dispatch,
                ],
                "response": [_track_confirmed_controller_response],
            },
        )

    async def _read_controller_release_version(self) -> str:
        payload = await self.get_version(
            max_response_bytes=_CONTROLLER_RELEASE_PREFLIGHT_RESPONSE_BYTES
        )
        if not isinstance(payload, dict):
            raise ValueError("GNS3 controller version response is not an object")
        version = payload.get("version")
        if (
            not isinstance(version, str)
            or not version
            or len(version) > 128
            or _controller_release_order(version) is None
        ):
            raise ValueError("GNS3 controller version response is invalid")
        return version

    async def _cached_controller_release_version(self) -> str:
        async with self._controller_version_lock:
            if self._controller_version_cache is None:
                self._controller_version_cache = await self._read_controller_release_version()
            return self._controller_version_cache

    async def get_controller_release_version(self) -> str:
        """Return the cached controller release after a bounded version read."""
        return await self._cached_controller_release_version()

    async def refresh_controller_release_feature(self, feature: str) -> None:
        """Read the controller release again, then fail closed on an unsupported version."""
        feature_api_version = _CONTROLLER_RELEASE_FEATURE_API_VERSIONS.get(feature, 3)
        if self.api_version != feature_api_version:
            raise GNS3ApiVersionUnsupportedError(self.api_version, feature)
        async with self._controller_version_lock:
            self._controller_version_cache = None
            self._controller_version_cache = await self._read_controller_release_version()
        await self._ensure_controller_release_feature(feature)

    async def _ensure_controller_release_feature(self, feature: str) -> None:
        """Fail closed when the controller release cannot provide a registered capability."""
        feature_api_version = _CONTROLLER_RELEASE_FEATURE_API_VERSIONS.get(feature, 3)
        if self.api_version != feature_api_version:
            return
        minimum_release = _CONTROLLER_RELEASE_FEATURE_MINIMUMS.get(feature)
        if minimum_release is None:
            raise ValueError("controller release feature is not registered")
        try:
            version = await asyncio.wait_for(
                self._cached_controller_release_version(),
                timeout=_CONTROLLER_RELEASE_PREFLIGHT_TIMEOUT_SECONDS,
            )
        except asyncio.CancelledError:
            raise
        except Exception:
            raise GNS3ControllerReleaseFeatureUnsupportedError(
                feature, None, "version_unavailable"
            ) from None
        release_order = _controller_release_order(version)
        if release_order is None:
            self._controller_version_cache = None
            raise GNS3ControllerReleaseFeatureUnsupportedError(
                feature, None, "version_unavailable"
            )
        statistics_compatibility = (
            feature == "controller_statistics"
            and release_order in _CONTROLLER_STATISTICS_COMPATIBLE_RELEASES
        )
        if release_order < minimum_release and not statistics_compatibility:
            raise GNS3ControllerReleaseFeatureUnsupportedError(
                feature, version, "release_too_old"
            )
        compatible_releases = _CONTROLLER_RELEASE_FEATURE_COMPATIBLE_RELEASES.get(feature)
        if compatible_releases is not None and release_order not in compatible_releases:
            raise GNS3ControllerReleaseFeatureUnsupportedError(
                feature, version, "release_not_audited"
            )

    async def require_controller_release_feature(self, feature: str) -> None:
        """Require a registered release-gated feature for the selected controller API."""
        feature_api_version = _CONTROLLER_RELEASE_FEATURE_API_VERSIONS.get(feature, 3)
        if self.api_version != feature_api_version:
            raise GNS3ApiVersionUnsupportedError(self.api_version, feature)
        await self._ensure_controller_release_feature(feature)

    async def _ensure_controller_release_request(self, method: str, url: str) -> None:
        """Apply version gating only to routes whose release floor was source-audited."""
        if self.api_version != 3:
            return
        feature = _controller_release_feature_for_request(method, url)
        if feature is not None:
            await self._ensure_controller_release_feature(feature)

    async def _ensure_authenticated_request(self, request: httpx.Request) -> None:
        """Refresh credentials at the final dispatch boundary, including legacy callers."""
        request_path = request.url.path
        authorization = request.headers.get("Authorization")
        if request_path in {
            "/v3/access/users/authenticate",
            "/v3/access/users/refresh",
        }:
            return
        if (
            self.api_version == 2
            and request_path == "/v2/version"
            and not self.token
        ):
            return
        if (
            self._api_key is not None
            and request_path == "/v3/version"
            and authorization is None
        ):
            return
        if (
            self._api_key is not None
            and request_path == "/v3/access/users/me"
            and authorization == f"Bearer {self._api_key}"
        ):
            return

        await self._ensure_authenticated()
        if self.api_version == 2:
            request.headers["Authorization"] = self._basic_authorization
        elif self._api_key is not None:
            request.headers["Authorization"] = f"Bearer {self._api_key}"
        elif self.token:
            request.headers["Authorization"] = f"Bearer {self.token}"

    def _adapt_api_version_request(self, request: httpx.Request) -> None:
        """Map only audited v3-shaped calls to the v2 routes we have verified."""
        if self.api_version != 2:
            return

        method = request.method.upper()
        path = request.url.path
        if path == "/v2/version" and method == "GET":
            request.extensions["gns3_canonical_path"] = "/v3/version"
            request.extensions["gns3_canonical_raw_path"] = "/v3/version"
        else:
            route = next(
                (
                    feature
                    for allowed_method, pattern, feature in _V2_ROUTE_ALLOWLIST
                    if method == allowed_method and pattern.fullmatch(path) is not None
                ),
                None,
            )
            if route is None or not path.startswith("/v3/"):
                raise GNS3ApiVersionUnsupportedError(2, _unsupported_v2_feature(path))

            raw_path = _raw_url_path(request.url)
            request.extensions["gns3_canonical_path"] = path
            request.extensions["gns3_canonical_raw_path"] = raw_path or path
            request.url = request.url.copy_with(path=path.replace("/v3/", "/v2/", 1))

        request.headers["Authorization"] = self._basic_authorization

    async def authenticate(
        self, retry: bool = False, retry_interval: int = 30, max_retries: int | None = None
    ) -> bool:
        """Authenticate with Basic on v2 or JWT/API key bearer on v3.

        GNS3 v2 password mode: GET /v2/version with HTTP Basic.
        GNS3 v3 password mode: POST /v3/access/users/authenticate
        Body: {"username": "admin", "password": "password"}
        Response: {"access_token": "JWT", "token_type": "bearer"}

        GNS3 v3 API-key mode: bounded GET /v3/access/users/me; the key itself remains the bearer.

        Args:
            retry: If True, retry on failure (default: False)
            retry_interval: Seconds to wait between retries (default: 30)
            max_retries: Maximum number of retry attempts, None = infinite (default: None)

        Returns:
            True if authentication succeeded, False if failed without retry
        """
        attempt = 0
        while True:
            attempt += 1
            self.last_auth_attempt = datetime.now()
            try:
                if self._api_key is not None:
                    self.token = None
                    self.refresh_token = None
                    await self._ensure_controller_release_feature(
                        "api_key_authentication"
                    )
                    data = await asyncio.wait_for(
                        self._get_json(
                            f"{self.base_url}/v3/access/users/me",
                            headers={"Authorization": f"Bearer {self._api_key}"},
                            max_response_bytes=64 * 1024,
                        ),
                        timeout=10.0,
                    )
                    if (
                        not isinstance(data, dict)
                        or data.get("is_active") is not True
                        or not isinstance(data.get("user_id"), str)
                    ):
                        raise ValueError("GNS3 API key identity response is invalid")
                    try:
                        if str(UUID(data["user_id"])) != data["user_id"]:
                            raise ValueError("GNS3 API key identity response is invalid")
                    except (TypeError, ValueError, AttributeError):
                        raise ValueError("GNS3 API key identity response is invalid") from None
                    self.token = self._api_key
                elif self.api_version == 2:
                    self.token = None
                    self.refresh_token = None
                    data = await asyncio.wait_for(
                        self._get_json(
                            f"{self.base_url}/v2/version",
                            headers={"Authorization": self._basic_authorization},
                            max_response_bytes=16 * 1024,
                        ),
                        timeout=10.0,
                    )
                    if not isinstance(data, dict) or not isinstance(data.get("version"), str):
                        raise ValueError("GNS3 v2 version response is invalid")
                    self.token = "__gns3_v2_basic_authenticated__"
                else:
                    data = await asyncio.wait_for(
                        self._request_bounded_json_response(
                            "POST",
                            f"{self.base_url}/v3/access/users/authenticate",
                            json_body={
                                "username": self.username,
                                "password": self.password,
                            },
                            timeout=_V3_AUTH_REQUEST_TIMEOUT_SECONDS,
                            max_response_bytes=_V3_AUTH_RESPONSE_MAX_BYTES,
                            expected_statuses=(200,),
                        ),
                        timeout=_V3_AUTH_REQUEST_TIMEOUT_SECONDS,
                    )
                    self.token, self.refresh_token, _ = _v3_token_pair(data)
                # Update connection status on success
                self.is_connected = True
                self.connection_error = None
                if attempt > 1:
                    logger.info(
                        f"[{datetime.now().strftime('%H:%M:%S %d.%m.%Y')}] Authentication succeeded on attempt {attempt}"
                    )
                else:
                    logger.info(
                        "[%s] Authenticated to GNS3 controller%s",
                        datetime.now().strftime("%H:%M:%S %d.%m.%Y"),
                        " with API key" if self._api_key is not None else "",
                    )
                return True
            except Exception as e:
                # Update connection status on failure
                self.is_connected = False
                self.connection_error = (
                    e.error_code
                    if isinstance(e, GNS3ControllerReleaseFeatureUnsupportedError)
                    else self._extract_error(e)
                )
                safe_error = redacted_exception_summary(e, label="GNS3 authentication")

                api_key_rejected = (
                    self._api_key is not None
                    and isinstance(e, httpx.HTTPStatusError)
                    and e.response.status_code in {401, 403}
                )
                if (
                    not retry
                    or (max_retries is not None and attempt > max_retries)
                    or isinstance(e, GNS3ControllerReleaseFeatureUnsupportedError)
                    or api_key_rejected
                ):
                    logger.error(
                        f"[{datetime.now().strftime('%H:%M:%S %d.%m.%Y')}] Authentication failed: {safe_error}"
                    )
                    return False

                # Log retry attempt
                retry_msg = f"attempt {attempt}"
                if max_retries is not None:
                    retry_msg = f"attempt {attempt}/{max_retries}"

                logger.warning(
                    "[%s] Authentication failed (%s): %s",
                    datetime.now().strftime("%H:%M:%S %d.%m.%Y"),
                    retry_msg,
                    safe_error,
                )
                logger.info(
                    f"[{datetime.now().strftime('%H:%M:%S %d.%m.%Y')}] Retrying in {retry_interval} seconds..."
                )

                await asyncio.sleep(retry_interval)

    async def _ensure_authenticated(self) -> None:
        """Ensure authentication is valid before dispatching a controller operation."""
        async with self._authentication_lock:
            if not self.token:
                logger.info("No auth token - attempting authentication...")
                success = await self.authenticate(
                    retry=True, retry_interval=3, max_retries=1
                )
                if not success:
                    raise RuntimeError(
                        "GNS3 controller is unavailable or authentication failed"
                    )
                return

            if self.api_version != 3 or self._api_key is not None:
                return

            expires_at = _jwt_expiry_epoch(self.token)
            refresh_at = time.time() + _V3_TOKEN_REFRESH_SKEW_SECONDS
            if expires_at is not None and expires_at > refresh_at:
                return

            refreshed = False
            if self.refresh_token is not None:
                try:
                    payload = await asyncio.wait_for(
                        self._request_bounded_json_response(
                            "POST",
                            f"{self.base_url}/v3/access/users/refresh",
                            json_body={"refresh_token": self.refresh_token},
                            timeout=_V3_AUTH_REQUEST_TIMEOUT_SECONDS,
                            max_response_bytes=_V3_AUTH_RESPONSE_MAX_BYTES,
                            expected_statuses=(200,),
                        ),
                        timeout=_V3_AUTH_REQUEST_TIMEOUT_SECONDS,
                    )
                    access_token, refresh_token, _ = _v3_token_pair(
                        payload, require_refresh_token=True
                    )
                    self.token = access_token
                    self.refresh_token = refresh_token
                    self.is_connected = True
                    self.connection_error = None
                    refreshed = True
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    safe_error = redacted_exception_summary(
                        exc, label="GNS3 token refresh"
                    )
                    logger.warning(
                        "GNS3 access token refresh failed (%s); re-authenticating",
                        safe_error,
                    )

            if not refreshed:
                success = await self.authenticate(
                    retry=True, retry_interval=3, max_retries=1
                )
                if not success:
                    raise RuntimeError(
                        "GNS3 controller is unavailable or authentication failed"
                    )

    async def ensure_authenticated(self) -> None:
        """Refresh or re-authenticate before using the controller notification stream."""
        await self._ensure_authenticated()

    @property
    def notification_authorization_header(self) -> str:
        """Return the active REST-compatible auth header for the notification stream."""
        if not self.token:
            raise RuntimeError("GNS3 controller is unavailable or authentication failed")
        return (
            self._basic_authorization
            if self.api_version == 2
            else f"Bearer {self.token}"
        )

    def _headers(self, *, if_match: str | None = None) -> Dict[str, str]:
        """Get authorization headers and an optional conditional-update ETag."""
        headers = {"Authorization": self.notification_authorization_header}
        if if_match is not None:
            headers["If-Match"] = if_match
        return headers

    async def _get_json(
        self,
        url: str,
        *,
        headers: Dict[str, str] | None = None,
        params: Dict[str, str] | None = None,
        max_response_bytes: int | None = None,
    ) -> Any:
        """GET JSON, optionally enforcing a decoded-body limit while streaming."""
        await self._ensure_controller_release_request("GET", url)
        if max_response_bytes is None:
            if params is None:
                response = await self.client.get(url, headers=headers)
            else:
                response = await self.client.get(url, headers=headers, params=params)
            response.raise_for_status()
            return response.json()
        if type(max_response_bytes) is not int or not 1 <= max_response_bytes <= _MAX_BOUNDED_JSON_RESPONSE_BYTES:
            raise ValueError(
                f"max_response_bytes must be an integer from 1 to {_MAX_BOUNDED_JSON_RESPONSE_BYTES}"
            )

        body = bytearray()
        request_headers = dict(headers or {})
        request_headers["Accept-Encoding"] = "identity"
        if params is None:
            response_context = self.client.stream("GET", url, headers=request_headers)
        else:
            response_context = self.client.stream(
                "GET", url, headers=request_headers, params=params
            )
        async with response_context as response:
            response.raise_for_status()
            content_encoding = response.headers.get("Content-Encoding", "identity").strip().casefold()
            if content_encoding not in {"", "identity"}:
                raise ValueError("GNS3 returned a compressed response to a bounded identity request")
            content_length = response.headers.get("Content-Length")
            if content_length is not None:
                try:
                    declared_length = int(content_length)
                except ValueError:
                    declared_length = -1
                if declared_length > max_response_bytes:
                    raise GNS3ResponseTooLargeError(
                        "GNS3 JSON response exceeded the configured byte limit"
                    )

            async for chunk in response.aiter_bytes(chunk_size=64 * 1024):
                if len(body) + len(chunk) > max_response_bytes:
                    raise GNS3ResponseTooLargeError(
                        "GNS3 JSON response exceeded the configured byte limit"
                    )
                body.extend(chunk)
        return json.loads(body)

    async def _request_bounded_response_bytes(
        self,
        method: str,
        url: str,
        *,
        headers: Dict[str, str] | None = None,
        params: Dict[str, Any] | None = None,
        json_body: Dict[str, Any] | None = None,
        content: Any = None,
        timeout: float | httpx.Timeout | None = None,
        max_response_bytes: int,
    ) -> tuple[int, bytes]:
        """Send one request and stream a capped identity-encoded response body."""
        if (
            type(max_response_bytes) is not int
            or not 1 <= max_response_bytes <= _MAX_BOUNDED_JSON_RESPONSE_BYTES
        ):
            raise ValueError("max_response_bytes is outside the supported range")
        if json_body is not None and content is not None:
            raise ValueError("A bounded request cannot combine JSON and streamed content")

        await self._ensure_controller_release_request(method, url)
        request_headers = dict(headers or {})
        request_headers["Accept-Encoding"] = "identity"
        request_kwargs: Dict[str, Any] = {"headers": request_headers}
        if params is not None:
            request_kwargs["params"] = params
        if json_body is not None:
            request_kwargs["json"] = json_body
        if content is not None:
            request_kwargs["content"] = content
        if timeout is not None:
            request_kwargs["timeout"] = timeout

        body = bytearray()
        async with self.client.stream(method, url, **request_kwargs) as response:
            response.raise_for_status()
            content_encoding = (
                response.headers.get("Content-Encoding", "identity").strip().casefold()
            )
            if content_encoding not in {"", "identity"}:
                raise ValueError("GNS3 returned a compressed response to a bounded identity request")
            content_length = response.headers.get("Content-Length")
            if content_length is not None:
                try:
                    declared_length = int(content_length)
                except ValueError:
                    declared_length = -1
                if declared_length > max_response_bytes:
                    raise GNS3ResponseTooLargeError(
                        "GNS3 response exceeded the configured byte limit"
                    )
            async for chunk in response.aiter_bytes(chunk_size=64 * 1024):
                if len(body) + len(chunk) > max_response_bytes:
                    raise GNS3ResponseTooLargeError(
                        "GNS3 response exceeded the configured byte limit"
                    )
                body.extend(chunk)
            return response.status_code, bytes(body)

    async def _request_bounded_json_response(
        self,
        method: str,
        url: str,
        *,
        headers: Dict[str, str] | None = None,
        params: Dict[str, Any] | None = None,
        json_body: Dict[str, Any] | None = None,
        content: Any = None,
        timeout: float | httpx.Timeout | None = None,
        max_response_bytes: int,
        allow_empty: bool = False,
        expected_statuses: tuple[int, ...] | None = None,
        empty_response_statuses: tuple[int, ...] = (),
    ) -> Any:
        """Send one request and parse its capped JSON response."""
        status, body = await self._request_bounded_response_bytes(
            method,
            url,
            headers=headers,
            params=params,
            json_body=json_body,
            content=content,
            timeout=timeout,
            max_response_bytes=max_response_bytes,
        )
        if expected_statuses is not None:
            if any(type(value) is not int or not 100 <= value <= 599 for value in expected_statuses):
                raise ValueError("expected statuses are outside the supported range")
            if status not in expected_statuses:
                raise ValueError("GNS3 returned an unexpected status for the bounded JSON request")
        if any(value not in (expected_statuses or ()) for value in empty_response_statuses):
            raise ValueError("empty response statuses must be expected statuses")
        if status in empty_response_statuses:
            if body:
                raise ValueError("GNS3 returned a body for a bodyless bounded response")
            return None
        if not body and allow_empty:
            return None
        return json.loads(body)

    async def _request_bounded_json_with_etag(
        self,
        method: str,
        url: str,
        *,
        headers: Dict[str, str],
        max_response_bytes: int,
        json_body: Dict[str, Any] | None = None,
        expected_status: int | None = None,
        additional_expected_statuses: tuple[int, ...] = (),
        empty_response_statuses: tuple[int, ...] = (),
        expected_status_error_factory: Callable[[int], Exception] | None = None,
        expected_content_type: str | None = None,
        max_request_bytes: int | None = None,
        timeout: float | httpx.Timeout | None = None,
    ) -> tuple[Any, str | None]:
        """Stream a small JSON response and preserve its ETag without buffering it unbounded."""
        if (
            type(max_response_bytes) is not int
            or not 1 <= max_response_bytes <= _MAX_BOUNDED_JSON_RESPONSE_BYTES
        ):
            raise ValueError("max_response_bytes is outside the supported range")
        accepted_statuses = set(additional_expected_statuses)
        if expected_status is not None:
            accepted_statuses.add(expected_status)
        if any(type(status) is not int or not 100 <= status <= 599 for status in accepted_statuses):
            raise ValueError("expected statuses are outside the supported range")
        if any(status not in accepted_statuses for status in empty_response_statuses):
            raise ValueError("empty response statuses must be expected statuses")
        body = bytearray()
        request_headers = dict(headers)
        request_headers["Accept-Encoding"] = "identity"
        request_kwargs: Dict[str, Any] = {"headers": request_headers}
        if json_body is not None:
            if max_request_bytes is None:
                request_kwargs["json"] = json_body
            else:
                if (
                    type(max_request_bytes) is not int
                    or not 1 <= max_request_bytes <= _MAX_BOUNDED_JSON_RESPONSE_BYTES
                ):
                    raise ValueError("JSON request limit is outside the supported range")
                try:
                    encoded_json = json.dumps(
                        json_body,
                        separators=(",", ":"),
                        ensure_ascii=False,
                        allow_nan=False,
                    ).encode("utf-8", errors="strict")
                except (TypeError, ValueError, UnicodeEncodeError):
                    raise ValueError("GNS3 JSON request body could not be encoded") from None
                if len(encoded_json) > max_request_bytes:
                    raise ValueError("GNS3 JSON request body exceeds the configured byte limit")
                request_headers["Content-Type"] = "application/json"
                request_kwargs["content"] = encoded_json
        elif max_request_bytes is not None:
            raise ValueError("JSON request limit requires a JSON body")
        if timeout is not None:
            request_kwargs["timeout"] = timeout
        await self._ensure_controller_release_request(method, url)
        async with self.client.stream(method, url, **request_kwargs) as response:
            response.raise_for_status()
            if accepted_statuses and response.status_code not in accepted_statuses:
                if expected_status_error_factory is not None:
                    raise expected_status_error_factory(response.status_code)
                raise ValueError(
                    "GNS3 returned an unexpected status for the bounded JSON request"
                )
            empty_response = response.status_code in empty_response_statuses
            if expected_content_type is not None and not empty_response:
                content_type = response.headers.get("Content-Type", "").split(";", 1)[0].strip()
                if content_type.casefold() != expected_content_type.casefold():
                    raise ValueError("GNS3 returned an unexpected content type for the bounded JSON request")
            content_encoding = response.headers.get("Content-Encoding", "identity").strip().casefold()
            if content_encoding not in {"", "identity"}:
                raise ValueError("GNS3 returned a compressed response to a bounded identity request")
            content_length = response.headers.get("Content-Length")
            if content_length is not None:
                try:
                    declared_length = int(content_length)
                except ValueError:
                    declared_length = -1
                if declared_length > max_response_bytes:
                    raise GNS3ResponseTooLargeError(
                        "GNS3 JSON response exceeded the configured byte limit"
                    )
            etag = response.headers.get("ETag")
            if (
                not isinstance(etag, str)
                or not etag
                or len(etag) > 512
                or "\r" in etag
                or "\n" in etag
            ):
                etag = None
            async for chunk in response.aiter_bytes(chunk_size=64 * 1024):
                if len(body) + len(chunk) > max_response_bytes:
                    raise GNS3ResponseTooLargeError(
                        "GNS3 JSON response exceeded the configured byte limit"
                    )
                body.extend(chunk)
            if empty_response:
                if body:
                    raise ValueError("GNS3 returned a body for a bodyless bounded response")
                return _BOUNDED_EMPTY_RESPONSE, etag
        return json.loads(body), etag

    async def _request_bodyless_204(
        self,
        method: str,
        url: str,
        *,
        max_response_bytes: int,
        timeout: float | httpx.Timeout,
    ) -> tuple[str, int | None] | None:
        """Send one bodyless mutation and require exact HTTP 204 with no body."""
        if type(max_response_bytes) is not int or not 1 <= max_response_bytes <= 64 * 1024:
            raise ValueError("bodyless response limit is outside the supported range")
        request_headers = self._headers()
        request_headers["Accept-Encoding"] = "identity"
        try:
            async with self.client.stream(
                method, url, headers=request_headers, timeout=timeout
            ) as response:
                if response.status_code != 204:
                    status = response.status_code
                    try:
                        response.raise_for_status()
                    except httpx.HTTPStatusError:
                        category = (
                            "request_rejected"
                            if 400 <= status < 500
                            else "unexpected_status"
                        )
                        return category, status
                    return "unexpected_status", status
                content_encoding = (
                    response.headers.get("Content-Encoding", "identity")
                    .strip()
                    .casefold()
                )
                if content_encoding not in {"", "identity"}:
                    return "unexpected_response_encoding", 204
                content_length = response.headers.get("Content-Length")
                if content_length is not None:
                    try:
                        declared_length = int(content_length)
                    except ValueError:
                        declared_length = -1
                    if declared_length < 0:
                        return "invalid_response_length", 204
                    if declared_length > max_response_bytes:
                        return "response_too_large", 204
                    if declared_length != 0:
                        return "unexpected_response_body", 204
                received_bytes = 0
                async for chunk in response.aiter_bytes(
                    chunk_size=min(64 * 1024, max_response_bytes + 1)
                ):
                    received_bytes += len(chunk)
                    if received_bytes > max_response_bytes:
                        return "response_too_large", 204
                    if chunk:
                        return "unexpected_response_body", 204
        except httpx.TimeoutException:
            return "timeout", None
        except Exception:
            return "request_error", None
        return None

    @staticmethod
    def _project_metadata_snapshot(
        payload: Any, project_id: str, etag: str | None
    ) -> ProjectMetadataSnapshot:
        if not isinstance(payload, dict):
            raise ValueError("GNS3 project metadata response must be a JSON object")
        fields = (
            "project_id",
            "name",
            "status",
            "auto_start",
            "auto_close",
            "auto_open",
            "scene_height",
            "scene_width",
            "zoom",
            "show_layers",
            "snap_to_grid",
            "show_grid",
            "grid_size",
            "drawing_grid_size",
            "show_interface_labels",
        )
        supplier = payload.get("supplier")
        if supplier is not None and not isinstance(supplier, dict):
            raise ValueError("GNS3 project metadata supplier field has an invalid shape")
        metadata_payload = {key: payload[key] for key in fields if key in payload}
        metadata_payload["supplier_configured"] = bool(supplier)
        metadata = ProjectMetadata.model_validate(
            metadata_payload
        )
        if metadata.project_id != project_id:
            raise ValueError("GNS3 project metadata response ID did not match the requested project")

        variable_count: int | None = None
        configured_count: int | None = None
        variable_state = "unknown"
        if "variables" in payload and payload["variables"] is None:
            variable_count = 0
            configured_count = 0
            variable_state = "empty"
        elif isinstance(payload.get("variables"), list):
            variables = payload["variables"]
            if len(variables) <= 10_000 and all(
                isinstance(item, dict)
                and (item.get("value") is None or isinstance(item.get("value"), str))
                for item in variables
            ):
                variable_count = len(variables)
                configured_count = sum(item.get("value") is not None for item in variables)
                variable_state = "values_present" if configured_count else "empty"

        filename = payload.get("filename")
        filename_matches_name = (
            filename == f"{metadata.name}.gns3"
            if isinstance(filename, str)
            else None
        )

        return ProjectMetadataSnapshot(
            metadata=metadata,
            etag=etag,
            variables_state=variable_state,
            variable_count=variable_count,
            configured_variable_count=configured_count,
            project_filename_matches_name=filename_matches_name,
        )

    def _extract_error(self, exception: Exception) -> str:
        """Return status/type metadata without exposing the URL or upstream body."""
        return redacted_exception_summary(exception, label="GNS3 request")

    @staticmethod
    def _validate_controller_image_path(image_path: str) -> str:
        """Validate an exact image path for the controller's path route."""
        if not isinstance(image_path, str) or not image_path.strip():
            raise ValueError("GNS3 image path must be a non-empty string")
        try:
            encoded_path = image_path.encode("utf-8", errors="strict")
        except UnicodeEncodeError:
            raise ValueError("GNS3 image path is not valid UTF-8") from None
        if len(encoded_path) > 4096:
            raise ValueError("GNS3 image path exceeds the 4096-byte limit")
        if "%" in image_path or any(
            ord(char) < 32 or ord(char) == 127 for char in image_path
        ):
            raise ValueError("GNS3 image path contains an unsupported character")
        if any(part in {".", ".."} for part in re.split(r"[/\\]", image_path)):
            raise ValueError("GNS3 image path contains a dot segment")
        return image_path

    async def get_projects(self, *, max_response_bytes: int | None = None) -> List[Dict[str, Any]]:
        """GET /v3/projects - list all projects"""
        await self._ensure_authenticated()
        return await self._get_json(
            f"{self.base_url}/v3/projects",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )

    async def get_project(
        self, project_id: str, *, max_response_bytes: int | None = None
    ) -> Dict[str, Any]:
        """GET one exact project with an optional decoded-body cap."""
        project_id = _canonical_snapshot_uuid(project_id, "project_id")
        await self._ensure_authenticated()
        return await self._get_json(
            f"{self.base_url}/v3/projects/{quote(project_id, safe='')}",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )

    async def get_project_stats(self, project_id: str) -> ProjectStats:
        """GET bounded native counts for one canonical project UUID."""
        project_id = _canonical_snapshot_uuid(project_id, "project_id")
        await self._ensure_authenticated()
        response = await self._get_json(
            f"{self.base_url}/v3/projects/{quote(project_id, safe='')}/stats",
            headers=self._headers(),
            max_response_bytes=4 * 1024,
        )
        if not isinstance(response, dict):
            raise ValueError("GNS3 project stats response must be a JSON object")
        return ProjectStats.model_validate(response)

    async def get_server_statistics(
        self, *, max_response_bytes: int | None = None
    ) -> Any:
        """GET statistics in an audited aggregate-object or legacy compute-list shape."""
        await self._ensure_authenticated()
        response = await self._get_json(
            f"{self.base_url}/v3/statistics",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )
        release_order = _controller_release_order(self._controller_version_cache or "")
        if release_order in _CONTROLLER_STATISTICS_COMPUTE_ONLY_RELEASES:
            if not isinstance(response, list):
                raise ValueError("GNS3 v3.0 server statistics response must be an array")
        elif not isinstance(response, dict):
            raise ValueError("GNS3 server statistics response must be an object")
        elif (
            release_order in _CONTROLLER_STATISTICS_PRE_UPTIME_RELEASES
            and "uptime_seconds" in response
        ):
            raise ValueError("GNS3 pre-a5 statistics response unexpectedly includes uptime")
        return response

    async def get_server_settings(
        self, *, max_response_bytes: int
    ) -> Dict[str, Any]:
        """GET controller settings with a decoded-body cap."""
        await self._ensure_authenticated()
        response = await self._get_json(
            f"{self.base_url}/v3/settings",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )
        if not isinstance(response, dict):
            raise ValueError("GNS3 server settings response must be a JSON object")
        return response

    @guard_controller_mutation
    async def update_server_settings(
        self, settings_patch: Dict[str, Any], *, timeout: float
    ) -> Dict[str, Any]:
        """PUT one allowlisted partial settings patch with a bounded JSON response."""
        if (
            not isinstance(settings_patch, dict)
            or set(settings_patch) != {"Server"}
            or not isinstance(settings_patch.get("Server"), dict)
            or not settings_patch["Server"]
            or set(settings_patch["Server"]) - _SERVER_SETTINGS_UPDATE_FIELDS
        ):
            raise ValueError("GNS3 server settings patch is outside the supported allowlist")
        server_patch = settings_patch["Server"]
        for field in ("report_errors", "auto_discover_images"):
            if field in server_patch and type(server_patch[field]) is not bool:
                raise ValueError("GNS3 server settings boolean patch has an invalid value")
        if "default_symbol_theme" in server_patch:
            theme = server_patch["default_symbol_theme"]
            if not isinstance(theme, str) or theme not in _SERVER_SYMBOL_THEMES:
                raise ValueError("GNS3 server settings symbol theme is unsupported")
        if "image_sync_interval" in server_patch and (
            type(server_patch["image_sync_interval"]) is not int
            or server_patch["image_sync_interval"] < 10
        ):
            raise ValueError("GNS3 server image sync interval must be an integer of at least 10")
        if (
            type(timeout) not in {int, float}
            or not 0 < timeout <= 25
        ):
            raise ValueError("GNS3 server settings timeout is outside the supported range")
        await self._ensure_authenticated()
        data, _etag = await self._request_bounded_json_with_etag(
            "PUT",
            f"{self.base_url}/v3/settings",
            headers=self._headers(),
            max_response_bytes=_SERVER_SETTINGS_UPDATE_RESPONSE_BYTES,
            json_body=settings_patch,
            expected_status=200,
            expected_content_type="application/json",
            timeout=float(timeout),
        )
        if not isinstance(data, dict):
            raise ValueError("GNS3 server settings update response must be a JSON object")
        return data

    async def get_iou_license(
        self, *, max_response_bytes: int, timeout: float
    ) -> Dict[str, Any]:
        """GET IOU license settings with strict response and body bounds."""
        if (
            type(max_response_bytes) is not int
            or not 1 <= max_response_bytes <= _IOU_LICENSE_RESPONSE_BYTES
        ):
            raise ValueError("IOU license response limit is outside the supported range")
        if type(timeout) not in {int, float} or not 0 < timeout <= 20:
            raise ValueError("IOU license request timeout is outside the supported range")
        await self._ensure_authenticated()
        payload, _etag = await self._request_bounded_json_with_etag(
            "GET",
            f"{self.base_url}/v3/iou_license",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
            expected_status=200,
            expected_content_type="application/json",
            timeout=float(timeout),
        )
        if not isinstance(payload, dict):
            raise ValueError("GNS3 IOU license response must be a JSON object")
        return payload

    @guard_controller_mutation
    async def update_iou_license(
        self,
        iourc_content: str,
        license_check: bool,
        *,
        timeout: float,
    ) -> Dict[str, Any]:
        """PUT bounded non-empty IOU license text without exposing the request body."""
        if type(iourc_content) is not str or not iourc_content:
            raise ValueError("IOU license content must be non-empty text")
        if type(license_check) is not bool:
            raise ValueError("IOU license check flag must be a boolean")
        if any(
            (ord(char) < 32 and char not in "\r\n\t") or ord(char) == 127
            for char in iourc_content
        ):
            raise ValueError("IOU license content contains an unsupported control character")
        try:
            content_size = len(iourc_content.encode("utf-8", errors="strict"))
        except UnicodeEncodeError:
            raise ValueError("IOU license content is not valid UTF-8 text") from None
        if content_size > MAX_IOU_LICENSE_SECRET_BYTES:
            raise ValueError("IOU license content exceeds the configured byte limit")
        if type(timeout) not in {int, float} or not 0 < timeout <= 25:
            raise ValueError("IOU license request timeout is outside the supported range")

        await self._ensure_authenticated()
        payload, _etag = await self._request_bounded_json_with_etag(
            "PUT",
            f"{self.base_url}/v3/iou_license",
            headers=self._headers(),
            max_response_bytes=_IOU_LICENSE_RESPONSE_BYTES,
            json_body={
                "iourc_content": iourc_content,
                "license_check": license_check,
            },
            expected_status=200,
            expected_content_type="application/json",
            max_request_bytes=_IOU_LICENSE_REQUEST_BODY_BYTES,
            timeout=float(timeout),
        )
        if (
            not isinstance(payload, dict)
            or set(payload) != {"iourc_content", "license_check"}
            or type(payload.get("iourc_content")) is not str
            or type(payload.get("license_check")) is not bool
        ):
            raise ValueError("GNS3 IOU license update response is invalid")
        return payload

    @guard_controller_mutation
    async def reload_controller(self, *, timeout: float) -> None:
        """POST /v3/reload once and require a body-free HTTP 204 response."""
        if type(timeout) not in {int, float} or not 0 < timeout <= 300:
            raise ValueError("GNS3 controller reload timeout is outside the supported range")
        await self._ensure_authenticated()
        async with self.client.stream(
            "POST",
            f"{self.base_url}/v3/reload",
            headers=self._headers(),
            timeout=httpx.Timeout(float(timeout), connect=min(10.0, float(timeout))),
        ) as response:
            response.raise_for_status()
            if response.status_code != 204:
                raise ValueError("GNS3 controller reload returned an unexpected status")
            async for _chunk in response.aiter_raw():
                raise ValueError("GNS3 controller reload returned an unexpected response body")

    @guard_controller_mutation
    async def shutdown_controller(self, *, timeout: float) -> None:
        """POST /v3/shutdown once and require a body-free HTTP 204 response."""
        if type(timeout) not in {int, float} or not 0 < timeout <= 300:
            raise ValueError("GNS3 controller shutdown timeout is outside the supported range")
        await self._ensure_authenticated()
        async with self.client.stream(
            "POST",
            f"{self.base_url}/v3/shutdown",
            headers=self._headers(),
            timeout=httpx.Timeout(float(timeout), connect=min(10.0, float(timeout))),
        ) as response:
            response.raise_for_status()
            if response.status_code != 204:
                raise ValueError("GNS3 controller shutdown returned an unexpected status")
            async for _chunk in response.aiter_raw():
                raise ValueError("GNS3 controller shutdown returned an unexpected response body")

    async def get_project_markers(
        self, project_id: str, *, max_response_bytes: int
    ) -> Dict[str, Any]:
        """GET bounded project-wide traffic-insight markers."""
        project_id = _canonical_snapshot_uuid(project_id, "project_id")
        await self._ensure_authenticated()
        payload = await self._get_json(
            f"{self.base_url}/v3/projects/{quote(project_id, safe='')}/markers",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )
        if not isinstance(payload, dict) or any(
            not isinstance(key, str) or not isinstance(value, dict)
            for key, value in payload.items()
        ):
            raise ValueError("GNS3 project markers response must be an object of marker records")
        return payload

    async def get_project_marker_definitions(
        self, project_id: str, *, max_response_bytes: int
    ) -> Dict[str, Any]:
        """GET bounded project-level marker definitions and their bound links."""
        project_id = _canonical_snapshot_uuid(project_id, "project_id")
        await self._ensure_authenticated()
        payload = await self._get_json(
            f"{self.base_url}/v3/projects/{quote(project_id, safe='')}/marker-definitions",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )
        if not isinstance(payload, dict) or any(
            not isinstance(key, str) or not isinstance(value, dict)
            for key, value in payload.items()
        ):
            raise ValueError("GNS3 marker definitions response must be an object of definitions")
        return payload

    @guard_controller_mutation
    async def create_project_marker_definition(
        self,
        project_id: str,
        definition: TrafficMarkerDefinitionCreateRequest,
        *,
        max_response_bytes: int,
    ) -> Dict[str, Any]:
        """Create one project marker definition with one bounded, non-retried POST."""
        project_id = _canonical_snapshot_uuid(project_id, "project_id")
        if not isinstance(definition, TrafficMarkerDefinitionCreateRequest):
            raise ValueError("definition must be a validated TrafficMarkerDefinitionCreateRequest")
        if type(max_response_bytes) is not int or not 1 <= max_response_bytes <= 512 * 1024:
            raise ValueError("max_response_bytes is outside the supported definition response range")
        body: Dict[str, Any] = {
            "name": definition.definition_name,
            "bpf": definition.bpf,
            # The global route accepts both directions only; upstream normalizes it to None.
            "direction": None,
            "data_link_type": definition.data_link_type,
        }
        for field in ("tag", "color", "highlight_duration"):
            value = getattr(definition, field)
            if value is not None:
                body[field] = value
        try:
            encoded_body = json.dumps(
                body, separators=(",", ":"), ensure_ascii=True, allow_nan=False
            )
        except (TypeError, ValueError) as exc:
            raise ValueError("marker definition request is not valid finite JSON") from exc
        if len(encoded_body.encode("utf-8")) > 16 * 1024:
            raise ValueError("marker definition request exceeds the 16 KiB body limit")

        await self._ensure_authenticated()
        payload, _etag = await self._request_bounded_json_with_etag(
            "POST",
            f"{self.base_url}/v3/projects/{quote(project_id, safe='')}/marker-definitions",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
            json_body=body,
            expected_status=201,
            timeout=httpx.Timeout(330.0, connect=10.0),
        )
        if not isinstance(payload, dict):
            raise ValueError("GNS3 marker definition create response must be an object")
        return TrafficMarkerDefinitionMutationResponse.model_validate(payload).model_dump(
            exclude_none=True
        )

    @guard_controller_mutation
    async def update_project_marker_definition(
        self,
        project_id: str,
        definition_name: str,
        changes: TrafficMarkerDefinitionUpdateRequest,
        *,
        current_bpf: str,
        max_response_bytes: int,
    ) -> Dict[str, Any]:
        """Update one project definition; v3.1.0a7 still requires BPF in the body."""
        project_id = _canonical_snapshot_uuid(project_id, "project_id")
        if (
            not isinstance(definition_name, str)
            or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}", definition_name) is None
            or definition_name.casefold().startswith("global")
        ):
            raise ValueError("definition_name is outside the supported safe format")
        if not isinstance(changes, TrafficMarkerDefinitionUpdateRequest):
            raise ValueError("changes must be a validated TrafficMarkerDefinitionUpdateRequest")
        if (
            not isinstance(current_bpf, str)
            or not 1 <= len(current_bpf) <= 4096
            or not current_bpf.strip()
        ):
            raise ValueError("current_bpf must be a non-empty bounded string from the observed definition")
        if type(max_response_bytes) is not int or not 1 <= max_response_bytes <= 512 * 1024:
            raise ValueError("max_response_bytes is outside the supported definition response range")

        body: Dict[str, Any] = {"bpf": changes.bpf if changes.bpf is not None else current_bpf}
        requested = changes.model_dump(mode="json", exclude_unset=True)
        for field, value in requested.items():
            if field == "bpf":
                continue
            if field == "direction":
                body[field] = None if value in {None, "both"} else value
            else:
                body[field] = value
        if set(body).difference(
            {"bpf", "tag", "direction", "color", "highlight_duration", "data_link_type"}
        ):
            raise ValueError("project marker definition update contains an unsupported field")
        try:
            encoded_body = json.dumps(
                body, separators=(",", ":"), ensure_ascii=True, allow_nan=False
            )
        except (TypeError, ValueError) as exc:
            raise ValueError("marker definition update is not valid finite JSON") from exc
        if len(encoded_body.encode("utf-8")) > 16 * 1024:
            raise ValueError("marker definition update exceeds the 16 KiB body limit")

        await self._ensure_authenticated()
        payload, _etag = await self._request_bounded_json_with_etag(
            "PUT",
            f"{self.base_url}/v3/projects/{quote(project_id, safe='')}/marker-definitions/"
            f"{quote(definition_name, safe='')}",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
            json_body=body,
            expected_status=200,
            timeout=httpx.Timeout(330.0, connect=10.0),
        )
        if not isinstance(payload, dict):
            raise ValueError("GNS3 marker definition update response must be an object")
        return TrafficMarkerDefinitionMutationResponse.model_validate(payload).model_dump(
            exclude_none=True
        )

    def _project_marker_definition_url(
        self, project_id: str, definition_name: str
    ) -> str:
        project_id = _canonical_snapshot_uuid(project_id, "project_id")
        if (
            not isinstance(definition_name, str)
            or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}", definition_name) is None
            or definition_name.casefold().startswith("global")
        ):
            raise ValueError("definition_name is outside the supported safe format")
        return (
            f"{self.base_url}/v3/projects/{quote(project_id, safe='')}/marker-definitions/"
            f"{quote(definition_name, safe='')}"
        )

    async def _project_marker_definition_no_content(
        self,
        method: str,
        project_id: str,
        definition_name: str,
        *,
        action: str | None = None,
    ) -> None:
        if not (
            method == "POST" and action in {"pause", "resume"}
            or method == "DELETE" and action is None
        ):
            raise ValueError("unsupported project marker definition route")
        url = self._project_marker_definition_url(project_id, definition_name)
        if action is not None:
            url = f"{url}/{action}"
        await self._ensure_controller_release_request(method, url)
        await self._ensure_authenticated()
        async with self.client.stream(
            method,
            url,
            headers=self._headers(),
            timeout=httpx.Timeout(330.0, connect=10.0),
        ) as response:
            if response.status_code != 204:
                response.raise_for_status()
                raise ValueError("GNS3 marker definition action returned an unexpected status")

    @guard_controller_mutation
    async def pause_project_marker_definition(
        self, project_id: str, definition_name: str
    ) -> None:
        """Pause all controller copies through the project definition route."""
        await self._project_marker_definition_no_content(
            "POST", project_id, definition_name, action="pause"
        )

    @guard_controller_mutation
    async def resume_project_marker_definition(
        self, project_id: str, definition_name: str
    ) -> None:
        """Resume all controller copies through the project definition route."""
        await self._project_marker_definition_no_content(
            "POST", project_id, definition_name, action="resume"
        )

    @guard_controller_mutation
    async def delete_project_marker_definition(
        self, project_id: str, definition_name: str
    ) -> None:
        """Delete one project definition and all controller marker copies."""
        await self._project_marker_definition_no_content(
            "DELETE", project_id, definition_name
        )

    async def get_project_metadata(self, project_id: str) -> ProjectMetadataSnapshot:
        """GET allowlisted project metadata and a private ETag/variables safety summary."""
        project_id = _canonical_snapshot_uuid(project_id, "project_id")
        await self._ensure_authenticated()
        payload, etag = await self._request_bounded_json_with_etag(
            "GET",
            f"{self.base_url}/v3/projects/{quote(project_id, safe='')}",
            headers=self._headers(),
            max_response_bytes=_PROJECT_METADATA_RESPONSE_MAX_BYTES,
        )
        return self._project_metadata_snapshot(payload, project_id, etag)

    async def project_topology_file_exists(
        self, project_id: str, project_name: str
    ) -> bool:
        """Check the presence of a safe project .gns3 file without consuming it."""
        project_id = _canonical_snapshot_uuid(project_id, "project_id")
        if not is_safe_project_name(project_name):
            raise ValueError("project_name must be a safe project name")
        await self._ensure_authenticated()
        file_name = quote(f"{project_name}.gns3", safe="")
        url = (
            f"{self.base_url}/v3/projects/{quote(project_id, safe='')}"
            f"/files/{file_name}"
        )
        async with self.client.stream("GET", url, headers=self._headers()) as response:
            if response.status_code == 404:
                return False
            response.raise_for_status()
            if response.status_code != 200:
                raise ValueError("Unexpected status while checking project file")
            return True

    @guard_controller_mutation
    async def update_project_metadata(
        self,
        project_id: str,
        changes: ProjectMetadataChanges,
        *,
        if_match: str,
    ) -> ProjectMetadataSnapshot:
        """PUT a typed partial project update; an exact ETag is mandatory."""
        project_id = _canonical_snapshot_uuid(project_id, "project_id")
        if (
            not isinstance(if_match, str)
            or not if_match.strip()
            or len(if_match) > 512
            or "\r" in if_match
            or "\n" in if_match
        ):
            raise ValueError("if_match must be a nonempty safe ETag from GET project metadata")
        if not isinstance(changes, ProjectMetadataChanges):
            raise ValueError("changes must be a validated ProjectMetadataChanges instance")
        await self._ensure_authenticated()
        payload, etag = await self._request_bounded_json_with_etag(
            "PUT",
            f"{self.base_url}/v3/projects/{quote(project_id, safe='')}",
            headers=self._headers(if_match=if_match),
            max_response_bytes=_PROJECT_METADATA_RESPONSE_MAX_BYTES,
            json_body=changes.model_dump(exclude_unset=True),
        )
        return self._project_metadata_snapshot(payload, project_id, etag)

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
        """Stream a portable GNS3 project export to a caller-owned binary file.

        GNS3 emits an unbounded streaming response, so this method enforces the
        caller's byte limit before writing each chunk and hashes exactly the
        bytes persisted to the destination.
        """
        project_id = _canonical_snapshot_uuid(project_id, "project_id")
        if type(include_images) is not bool or type(include_snapshots) is not bool:
            raise ValueError("Project archive inclusion flags must be booleans")
        if type(max_bytes) is not int or not 1_048_576 <= max_bytes <= 100 * 1024**3:
            raise ValueError("Project archive max_bytes is outside its supported range")
        if isinstance(timeout, bool) or not isinstance(timeout, int | float) or not 5 <= timeout <= 7_200:
            raise ValueError("Project archive timeout is outside its supported range")

        await self._ensure_authenticated()
        url = f"{self.base_url}/v3/projects/{quote(project_id, safe='')}/export"
        params = {
            "include_images": str(include_images).lower(),
            "include_snapshots": str(include_snapshots).lower(),
            # ZIP_DEFLATED is interoperable with CPython 3.10 and the C3b validator.
            "compression": "zip",
        }
        headers = {**self._headers(), "Accept-Encoding": "identity"}
        digest = hashlib.sha256()
        total = 0

        async with self.client.stream(
            "GET", url, headers=headers, params=params, timeout=float(timeout)
        ) as response:
            response.raise_for_status()
            content_type = response.headers.get("Content-Type", "").split(";", 1)[0].strip().casefold()
            if content_type != "application/gns3project":
                raise ValueError("GNS3 returned an unexpected project archive content type")
            content_encoding = response.headers.get("Content-Encoding", "identity").strip().casefold()
            if content_encoding not in {"", "identity"}:
                raise ValueError("GNS3 compressed an archive response despite identity encoding")
            content_length = response.headers.get("Content-Length")
            if content_length is not None:
                try:
                    declared_length = int(content_length)
                except ValueError as exc:
                    raise ValueError("GNS3 returned an invalid archive Content-Length") from exc
                if declared_length < 0:
                    raise ValueError("GNS3 returned an invalid archive Content-Length")
                if declared_length > max_bytes:
                    raise GNS3ProjectArchiveTooLargeError(
                        "GNS3 project archive exceeds the configured byte limit"
                    )

            async for chunk in response.aiter_bytes(chunk_size=64 * 1024):
                if total + len(chunk) > max_bytes:
                    raise GNS3ProjectArchiveTooLargeError(
                        "GNS3 project archive exceeds the configured byte limit"
                    )
                write_task = asyncio.create_task(asyncio.to_thread(destination.write, chunk))
                try:
                    written = await asyncio.shield(write_task)
                except asyncio.CancelledError:
                    try:
                        await asyncio.shield(write_task)
                    except Exception:
                        pass
                    raise
                if written != len(chunk):
                    raise OSError("The local project archive staging file accepted a short write")
                digest.update(chunk)
                total += len(chunk)

        if total == 0:
            raise ValueError("GNS3 returned an empty project archive")
        return total, digest.hexdigest()

    @guard_controller_mutation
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
        """Send one bounded ZIP project import without retrying an uncertain POST."""
        project_id = _canonical_snapshot_uuid(project_id, "project_id")
        if UUID(project_id).version != 4:
            raise ValueError("Imported project_id must be a version 4 UUID")
        if (
            not isinstance(name, str)
            or name != name.strip()
            or not 1 <= len(name) <= 128
            or any(ord(char) < 32 or ord(char) == 127 for char in name)
        ):
            raise ValueError("Imported project name must contain 1 to 128 characters")
        if type(max_bytes) is not int or not 1_048_576 <= max_bytes <= 100 * 1024**3:
            raise ValueError("Project archive max_bytes is outside its supported range")
        if type(archive_size) is not int or not 1 <= archive_size <= max_bytes:
            raise ValueError("Project archive size is outside its configured byte limit")
        if (
            not isinstance(archive_sha256, str)
            or len(archive_sha256) != 64
            or any(char not in "0123456789abcdefABCDEF" for char in archive_sha256)
        ):
            raise ValueError("Project archive SHA-256 must be 64 hexadecimal characters")
        if isinstance(timeout, bool) or not isinstance(timeout, int | float) or not 5 <= timeout <= 7_200:
            raise ValueError("Project archive timeout is outside its supported range")

        await self._ensure_authenticated()

        async def file_io(function, *args):
            task = asyncio.create_task(asyncio.to_thread(function, *args))
            try:
                return await asyncio.shield(task)
            except asyncio.CancelledError:
                try:
                    await asyncio.shield(task)
                except Exception:
                    pass
                raise

        await file_io(archive_file.seek, 0)
        digest = hashlib.sha256()
        total = 0

        async def content_stream():
            nonlocal total
            remaining = archive_size
            while remaining:
                chunk = await file_io(archive_file.read, min(64 * 1024, remaining))
                if not chunk or len(chunk) > remaining:
                    raise GNS3ProjectArchiveSourceChangedError(
                        "The validated project archive changed or ended during upload"
                    )
                digest.update(chunk)
                total += len(chunk)
                remaining -= len(chunk)
                if remaining == 0:
                    extra = await file_io(archive_file.read, 1)
                    if extra or not hmac.compare_digest(
                        digest.hexdigest(), archive_sha256.casefold()
                    ):
                        raise GNS3ProjectArchiveSourceChangedError(
                            "The validated project archive changed before upload completion"
                        )
                yield chunk

        url = f"{self.base_url}/v3/projects/{quote(project_id, safe='')}/import"
        headers = {
            **self._headers(),
            "Content-Type": "application/zip",
            "Content-Length": str(archive_size),
            "Accept-Encoding": "identity",
        }
        async with self.client.stream(
            "POST",
            url,
            headers=headers,
            params={"name": name},
            content=content_stream(),
            timeout=float(timeout),
        ) as response:
            response.raise_for_status()
            if response.status_code != 201:
                raise ValueError("GNS3 returned an unexpected project import status")
            content_type = (
                response.headers.get("Content-Type", "").split(";", 1)[0].strip().casefold()
            )
            if content_type != "application/json":
                raise ValueError("GNS3 returned an unexpected project import response type")
            content_encoding = (
                response.headers.get("Content-Encoding", "identity").strip().casefold()
            )
            if content_encoding not in {"", "identity"}:
                raise ValueError("GNS3 compressed the project import response unexpectedly")
            content_length = response.headers.get("Content-Length")
            if content_length is not None:
                try:
                    declared_length = int(content_length)
                except ValueError as exc:
                    raise ValueError("GNS3 returned an invalid project import response length") from exc
                if declared_length < 0 or declared_length > 1024 * 1024:
                    raise GNS3ResponseTooLargeError(
                        "GNS3 project import response exceeded the configured byte limit"
                    )
            body = bytearray()
            async for chunk in response.aiter_bytes(chunk_size=64 * 1024):
                if len(body) + len(chunk) > 1024 * 1024:
                    raise GNS3ResponseTooLargeError(
                        "GNS3 project import response exceeded the configured byte limit"
                    )
                body.extend(chunk)
        result = json.loads(body)
        if not isinstance(result, dict):
            raise ValueError("GNS3 project import response must be a JSON object")
        if total != archive_size or not hmac.compare_digest(
            digest.hexdigest(), archive_sha256.casefold()
        ):
            raise GNS3ProjectArchiveSourceChangedError(
                "The project archive upload did not match its validated size and SHA-256"
            )
        return result

    async def get_project_locked(
        self, project_id: str, *, max_response_bytes: int | None = None
    ) -> bool:
        """GET /v3/projects/{project_id}/locked - read project lock state."""
        await self._ensure_authenticated()
        locked = await self._get_json(
            f"{self.base_url}/v3/projects/{project_id}/locked",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )
        if not isinstance(locked, bool):
            raise ValueError("GNS3 project lock response must be a boolean")
        return locked

    @guard_controller_mutation
    async def lock_project(self, project_id: str) -> None:
        """POST /v3/projects/{project_id}/lock - lock every node and drawing."""
        project_id = _canonical_snapshot_uuid(project_id, "project_id")
        response = await self.client.post(
            f"{self.base_url}/v3/projects/{quote(project_id, safe='')}/lock",
            headers=self._headers(),
        )
        response.raise_for_status()
        if response.status_code != 204 or response.content:
            raise ValueError("GNS3 project lock endpoint returned an unexpected response")

    @guard_controller_mutation
    async def unlock_project(self, project_id: str) -> None:
        """POST /v3/projects/{project_id}/unlock - unlock every node and drawing."""
        project_id = _canonical_snapshot_uuid(project_id, "project_id")
        response = await self.client.post(
            f"{self.base_url}/v3/projects/{quote(project_id, safe='')}/unlock",
            headers=self._headers(),
        )
        response.raise_for_status()
        if response.status_code != 204 or response.content:
            raise ValueError("GNS3 project unlock endpoint returned an unexpected response")

    async def get_current_user(self, *, max_response_bytes: int | None = None) -> Dict[str, Any]:
        """GET /v3/access/users/me - return the authenticated GNS3 user."""
        await self._ensure_authenticated()
        data = await self._get_json(
            f"{self.base_url}/v3/access/users/me",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )
        if not isinstance(data, dict):
            raise ValueError("GNS3 current-user response must be a JSON object")
        return data

    async def get_users(self, *, max_response_bytes: int | None = None) -> List[Dict[str, Any]]:
        """GET /v3/access/users - return the bounded controller user inventory."""
        await self._ensure_authenticated()
        data = await self._get_json(
            f"{self.base_url}/v3/access/users",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )
        if not isinstance(data, list):
            raise ValueError("GNS3 user inventory response must be a JSON array")
        return data

    async def get_user(
        self, user_id: str, *, max_response_bytes: int | None = None
    ) -> Dict[str, Any]:
        """GET /v3/access/users/{user_id} - return one bounded user record."""
        if not isinstance(user_id, str):
            raise ValueError("GNS3 user ID must be a UUID")
        try:
            canonical_id = str(UUID(user_id))
        except (TypeError, ValueError, AttributeError):
            raise ValueError("GNS3 user ID must be a UUID") from None
        if user_id.casefold() != canonical_id:
            raise ValueError("GNS3 user ID must be a canonical UUID")
        await self._ensure_authenticated()
        data = await self._get_json(
            f"{self.base_url}/v3/access/users/{quote(canonical_id, safe='')}",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )
        if not isinstance(data, dict):
            raise ValueError("GNS3 user detail response must be a JSON object")
        return data

    async def get_roles(self, *, max_response_bytes: int | None = None) -> List[Dict[str, Any]]:
        """GET /v3/access/roles - return the bounded controller role inventory."""
        await self._ensure_authenticated()
        data = await self._get_json(
            f"{self.base_url}/v3/access/roles",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )
        if not isinstance(data, list):
            raise ValueError("GNS3 role inventory response must be a JSON array")
        return data

    async def get_role(
        self, role_id: str, *, max_response_bytes: int | None = None
    ) -> Dict[str, Any]:
        """GET /v3/access/roles/{role_id} - return one bounded role record."""
        if not isinstance(role_id, str):
            raise ValueError("GNS3 role ID must be a UUID")
        try:
            canonical_id = str(UUID(role_id))
        except (TypeError, ValueError, AttributeError):
            raise ValueError("GNS3 role ID must be a UUID") from None
        if role_id.casefold() != canonical_id:
            raise ValueError("GNS3 role ID must be a canonical UUID")
        await self._ensure_authenticated()
        data = await self._get_json(
            f"{self.base_url}/v3/access/roles/{quote(canonical_id, safe='')}",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )
        if not isinstance(data, dict):
            raise ValueError("GNS3 role detail response must be a JSON object")
        return data

    @guard_controller_mutation
    async def create_role(
        self, name: str, description: str | None = None
    ) -> Dict[str, Any]:
        """POST one bounded role-create request; never retry or log its body."""
        self._validate_access_role_text(name, optional=False, limit=256)
        if description is not None:
            self._validate_access_role_text(description, optional=True, limit=2048)
        body: Dict[str, Any] = {"name": name}
        if description is not None:
            body["description"] = description
        await self._ensure_authenticated()
        try:
            data, _etag = await self._request_bounded_json_with_etag(
                "POST",
                f"{self.base_url}/v3/access/roles",
                headers=self._headers(),
                max_response_bytes=_ACCESS_ROLE_CREATE_RESPONSE_BYTES,
                json_body=body,
                expected_status=201,
                expected_status_error_factory=lambda status: GNS3AccessRoleCreateResponseError(
                    "unexpected_status", status
                ),
                expected_content_type="application/json",
                max_request_bytes=_ACCESS_ROLE_CREATE_REQUEST_BYTES,
                timeout=httpx.Timeout(connect=5.0, read=15.0, write=5.0, pool=5.0),
            )
        except GNS3AccessRoleCreateResponseError:
            raise
        except httpx.HTTPStatusError as exc:
            status = exc.response.status_code
            category = "request_rejected" if 400 <= status < 500 else "unexpected_status"
            raise GNS3AccessRoleCreateResponseError(category, status) from None
        except GNS3ResponseTooLargeError:
            raise GNS3AccessRoleCreateResponseError("response_too_large", 201) from None
        except (json.JSONDecodeError, UnicodeError):
            raise GNS3AccessRoleCreateResponseError("response_parse_error", 201) from None
        except httpx.TimeoutException:
            raise GNS3AccessRoleCreateResponseError("timeout") from None
        except Exception:
            raise GNS3AccessRoleCreateResponseError("request_error") from None
        if not isinstance(data, dict):
            raise GNS3AccessRoleCreateResponseError("response_schema_mismatch", 201)
        return data

    @guard_controller_mutation
    async def update_role(
        self, role_id: str, patch: Dict[str, Any]
    ) -> Dict[str, Any]:
        """PUT selected role metadata fields once, with bounded redacted errors."""
        if not isinstance(role_id, str):
            raise ValueError("GNS3 role ID must be a UUID")
        try:
            canonical_id = str(UUID(role_id))
        except (TypeError, ValueError, AttributeError):
            raise ValueError("GNS3 role ID must be a UUID") from None
        if role_id.casefold() != canonical_id:
            raise ValueError("GNS3 role ID must be a canonical UUID")
        if not isinstance(patch, dict) or not patch or set(patch) - {"name", "description"}:
            raise ValueError("GNS3 role update patch is invalid")
        if "name" in patch:
            self._validate_access_role_text(patch["name"], optional=False, limit=256)
        if "description" in patch and patch["description"] is not None:
            self._validate_access_role_text(
                patch["description"], optional=True, limit=2048
            )
        await self._ensure_authenticated()
        try:
            data, _etag = await self._request_bounded_json_with_etag(
                "PUT",
                f"{self.base_url}/v3/access/roles/{quote(canonical_id, safe='')}",
                headers=self._headers(),
                max_response_bytes=_ACCESS_ROLE_UPDATE_RESPONSE_BYTES,
                json_body=patch,
                expected_status=200,
                expected_status_error_factory=lambda status: GNS3AccessRoleUpdateResponseError(
                    "unexpected_status", status
                ),
                expected_content_type="application/json",
                max_request_bytes=_ACCESS_ROLE_UPDATE_REQUEST_BYTES,
                timeout=httpx.Timeout(connect=5.0, read=15.0, write=5.0, pool=5.0),
            )
        except GNS3AccessRoleUpdateResponseError:
            raise
        except httpx.HTTPStatusError as exc:
            status = exc.response.status_code
            category = "request_rejected" if 400 <= status < 500 else "unexpected_status"
            raise GNS3AccessRoleUpdateResponseError(category, status) from None
        except GNS3ResponseTooLargeError:
            raise GNS3AccessRoleUpdateResponseError("response_too_large", 200) from None
        except (json.JSONDecodeError, UnicodeError):
            raise GNS3AccessRoleUpdateResponseError("response_parse_error", 200) from None
        except httpx.TimeoutException:
            raise GNS3AccessRoleUpdateResponseError("timeout") from None
        except Exception:
            raise GNS3AccessRoleUpdateResponseError("request_error") from None
        if not isinstance(data, dict):
            raise GNS3AccessRoleUpdateResponseError("response_schema_mismatch", 200)
        return data

    @guard_controller_mutation
    async def delete_role(self, role_id: str) -> None:
        """Delete one non-built-in role using exact body-free HTTP 204; never retry."""
        canonical_id = self._canonical_access_role_id(role_id)
        await self._ensure_authenticated()
        failure = await self._request_bodyless_204(
            "DELETE",
            f"{self.base_url}/v3/access/roles/{quote(canonical_id, safe='')}",
            max_response_bytes=_ACCESS_ROLE_DELETE_RESPONSE_BYTES,
            timeout=httpx.Timeout(connect=5.0, read=15.0, write=5.0, pool=5.0),
        )
        if failure is not None:
            raise GNS3AccessRoleDeleteResponseError(*failure)

    @staticmethod
    def _validate_access_role_text(
        value: Any, *, optional: bool, limit: int
    ) -> None:
        if value is None and optional:
            return
        if not isinstance(value, str) or (not optional and not value) or len(value) > limit:
            raise ValueError("GNS3 role text is invalid")
        if any(ord(char) < 32 or ord(char) == 127 for char in value):
            raise ValueError("GNS3 role text is invalid")
        try:
            value.encode("utf-8", errors="strict")
        except UnicodeError:
            raise ValueError("GNS3 role text is invalid") from None

    @staticmethod
    def _canonical_access_role_id(role_id: str) -> str:
        if not isinstance(role_id, str):
            raise ValueError("GNS3 role ID must be a UUID")
        try:
            canonical_id = str(UUID(role_id))
        except (TypeError, ValueError, AttributeError):
            raise ValueError("GNS3 role ID must be a UUID") from None
        if role_id.casefold() != canonical_id:
            raise ValueError("GNS3 role ID must be a canonical UUID")
        return canonical_id

    @staticmethod
    def _canonical_access_privilege_id(privilege_id: str) -> str:
        if not isinstance(privilege_id, str):
            raise ValueError("GNS3 privilege ID must be a UUID")
        try:
            canonical_id = str(UUID(privilege_id))
        except (TypeError, ValueError, AttributeError):
            raise ValueError("GNS3 privilege ID must be a UUID") from None
        if privilege_id.casefold() != canonical_id:
            raise ValueError("GNS3 privilege ID must be a canonical UUID")
        return canonical_id

    @guard_controller_mutation
    async def add_role_privilege(self, role_id: str, privilege_id: str) -> None:
        """Add one role privilege using exact body-free HTTP 204; never retry."""
        canonical_role_id = self._canonical_access_role_id(role_id)
        canonical_privilege_id = self._canonical_access_privilege_id(privilege_id)
        await self._ensure_authenticated()
        failure = await self._request_bodyless_204(
            "PUT",
            f"{self.base_url}/v3/access/roles/{quote(canonical_role_id, safe='')}"
            f"/privileges/{quote(canonical_privilege_id, safe='')}",
            max_response_bytes=_ACCESS_ROLE_PRIVILEGE_MUTATION_RESPONSE_BYTES,
            timeout=httpx.Timeout(connect=5.0, read=15.0, write=5.0, pool=5.0),
        )
        if failure is not None:
            raise GNS3AccessRolePrivilegeMutationError(*failure)

    @guard_controller_mutation
    async def remove_role_privilege(self, role_id: str, privilege_id: str) -> None:
        """Remove one role privilege using exact body-free HTTP 204; never retry."""
        canonical_role_id = self._canonical_access_role_id(role_id)
        canonical_privilege_id = self._canonical_access_privilege_id(privilege_id)
        await self._ensure_authenticated()
        failure = await self._request_bodyless_204(
            "DELETE",
            f"{self.base_url}/v3/access/roles/{quote(canonical_role_id, safe='')}"
            f"/privileges/{quote(canonical_privilege_id, safe='')}",
            max_response_bytes=_ACCESS_ROLE_PRIVILEGE_MUTATION_RESPONSE_BYTES,
            timeout=httpx.Timeout(connect=5.0, read=15.0, write=5.0, pool=5.0),
        )
        if failure is not None:
            raise GNS3AccessRolePrivilegeMutationError(*failure)

    async def get_user_groups(
        self, *, max_response_bytes: int | None = None
    ) -> List[Dict[str, Any]]:
        """GET /v3/access/groups - return the bounded controller group inventory."""
        await self._ensure_authenticated()
        data = await self._get_json(
            f"{self.base_url}/v3/access/groups",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )
        if not isinstance(data, list):
            raise ValueError("GNS3 group inventory response must be a JSON array")
        return data

    async def get_user_group(
        self, group_id: str, *, max_response_bytes: int | None = None
    ) -> Dict[str, Any]:
        """GET /v3/access/groups/{group_id} - return one bounded group record."""
        if not isinstance(group_id, str):
            raise ValueError("GNS3 group ID must be a UUID")
        try:
            canonical_id = str(UUID(group_id))
        except (TypeError, ValueError, AttributeError):
            raise ValueError("GNS3 group ID must be a UUID") from None
        if group_id.casefold() != canonical_id:
            raise ValueError("GNS3 group ID must be a canonical UUID")
        await self._ensure_authenticated()
        data = await self._get_json(
            f"{self.base_url}/v3/access/groups/{quote(canonical_id, safe='')}",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )
        if not isinstance(data, dict):
            raise ValueError("GNS3 group detail response must be a JSON object")
        return data

    @guard_controller_mutation
    async def create_user_group(self, name: str) -> Dict[str, Any]:
        """POST one bounded group-create request; never retry or log its body."""
        if not isinstance(name, str) or _ACCESS_GROUP_NAME_PATTERN.fullmatch(name) is None:
            raise ValueError("GNS3 group name is invalid")
        await self._ensure_authenticated()
        try:
            data, _etag = await self._request_bounded_json_with_etag(
                "POST",
                f"{self.base_url}/v3/access/groups",
                headers=self._headers(),
                max_response_bytes=_ACCESS_GROUP_CREATE_RESPONSE_BYTES,
                json_body={"name": name},
                expected_status=201,
                expected_status_error_factory=lambda status: GNS3AccessGroupCreateResponseError(
                    "unexpected_status", status
                ),
                expected_content_type="application/json",
                max_request_bytes=_ACCESS_GROUP_CREATE_REQUEST_BYTES,
                timeout=httpx.Timeout(connect=5.0, read=15.0, write=5.0, pool=5.0),
            )
        except GNS3AccessGroupCreateResponseError:
            raise
        except httpx.HTTPStatusError as exc:
            status = exc.response.status_code
            category = "request_rejected" if 400 <= status < 500 else "unexpected_status"
            raise GNS3AccessGroupCreateResponseError(category, status) from None
        except GNS3ResponseTooLargeError:
            raise GNS3AccessGroupCreateResponseError("response_too_large", 201) from None
        except (json.JSONDecodeError, UnicodeError):
            raise GNS3AccessGroupCreateResponseError("response_parse_error", 201) from None
        except httpx.TimeoutException:
            raise GNS3AccessGroupCreateResponseError("timeout") from None
        except Exception:
            raise GNS3AccessGroupCreateResponseError("request_error") from None
        if not isinstance(data, dict):
            raise GNS3AccessGroupCreateResponseError("response_schema_mismatch", 201)
        return data

    @guard_controller_mutation
    async def update_user_group(self, group_id: str, name: str) -> Dict[str, Any]:
        """PUT one bounded group rename; never retry or log its body."""
        if not isinstance(group_id, str):
            raise ValueError("GNS3 group ID must be a UUID")
        try:
            canonical_id = str(UUID(group_id))
        except (TypeError, ValueError, AttributeError):
            raise ValueError("GNS3 group ID must be a UUID") from None
        if group_id.casefold() != canonical_id:
            raise ValueError("GNS3 group ID must be a canonical UUID")
        if not isinstance(name, str) or _ACCESS_GROUP_NAME_PATTERN.fullmatch(name) is None:
            raise ValueError("GNS3 group name is invalid")
        await self._ensure_authenticated()
        try:
            data, _etag = await self._request_bounded_json_with_etag(
                "PUT",
                f"{self.base_url}/v3/access/groups/{quote(canonical_id, safe='')}",
                headers=self._headers(),
                max_response_bytes=_ACCESS_GROUP_UPDATE_RESPONSE_BYTES,
                json_body={"name": name},
                expected_status=200,
                expected_status_error_factory=lambda status: GNS3AccessGroupUpdateResponseError(
                    "unexpected_status", status
                ),
                expected_content_type="application/json",
                max_request_bytes=_ACCESS_GROUP_UPDATE_REQUEST_BYTES,
                timeout=httpx.Timeout(connect=5.0, read=15.0, write=5.0, pool=5.0),
            )
        except GNS3AccessGroupUpdateResponseError:
            raise
        except httpx.HTTPStatusError as exc:
            status = exc.response.status_code
            category = "request_rejected" if 400 <= status < 500 else "unexpected_status"
            raise GNS3AccessGroupUpdateResponseError(category, status) from None
        except GNS3ResponseTooLargeError:
            raise GNS3AccessGroupUpdateResponseError("response_too_large", 200) from None
        except (json.JSONDecodeError, UnicodeError):
            raise GNS3AccessGroupUpdateResponseError("response_parse_error", 200) from None
        except httpx.TimeoutException:
            raise GNS3AccessGroupUpdateResponseError("timeout") from None
        except Exception:
            raise GNS3AccessGroupUpdateResponseError("request_error") from None
        if not isinstance(data, dict):
            raise GNS3AccessGroupUpdateResponseError("response_schema_mismatch", 200)
        return data

    @guard_controller_mutation
    async def delete_user_group(self, group_id: str) -> None:
        """Delete one group with exact body-free HTTP 204; never retry."""
        canonical_id = self._canonical_access_group_id(group_id)
        await self._ensure_authenticated()
        failure = await self._request_bodyless_204(
            "DELETE",
            f"{self.base_url}/v3/access/groups/{quote(canonical_id, safe='')}",
            max_response_bytes=_ACCESS_GROUP_DELETE_RESPONSE_BYTES,
            timeout=httpx.Timeout(connect=5.0, read=15.0, write=5.0, pool=5.0),
        )
        if failure is not None:
            raise GNS3AccessGroupDeleteResponseError(*failure)

    async def get_user_group_members(
        self, group_id: str, *, max_response_bytes: int | None = None
    ) -> List[Dict[str, Any]]:
        """GET one group's bounded member list; group existence is checked by the tool."""
        if not isinstance(group_id, str):
            raise ValueError("GNS3 group ID must be a UUID")
        try:
            canonical_id = str(UUID(group_id))
        except (TypeError, ValueError, AttributeError):
            raise ValueError("GNS3 group ID must be a UUID") from None
        if group_id.casefold() != canonical_id:
            raise ValueError("GNS3 group ID must be a canonical UUID")
        await self._ensure_authenticated()
        data = await self._get_json(
            f"{self.base_url}/v3/access/groups/{quote(canonical_id, safe='')}/members",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )
        if not isinstance(data, list):
            raise ValueError("GNS3 group members response must be a JSON array")
        return data

    @guard_controller_mutation
    async def add_user_group_member(self, group_id: str, user_id: str) -> None:
        """Add one member with an exact bodyless HTTP 204 request; never retry."""
        canonical_group_id = self._canonical_access_group_id(group_id)
        canonical_user_id = self._canonical_access_group_user_id(user_id)
        await self._ensure_authenticated()
        failure = await self._request_bodyless_204(
            "PUT",
            (
                f"{self.base_url}/v3/access/groups/"
                f"{quote(canonical_group_id, safe='')}/members/"
                f"{quote(canonical_user_id, safe='')}"
            ),
            max_response_bytes=_ACCESS_GROUP_MEMBERSHIP_WRITE_RESPONSE_BYTES,
            timeout=httpx.Timeout(connect=5.0, read=15.0, write=5.0, pool=5.0),
        )
        if failure is not None:
            raise GNS3AccessGroupMembershipResponseError(*failure)

    @guard_controller_mutation
    async def remove_user_group_member(self, group_id: str, user_id: str) -> None:
        """Remove one member with an exact bodyless HTTP 204 request; never retry."""
        canonical_group_id = self._canonical_access_group_id(group_id)
        canonical_user_id = self._canonical_access_group_user_id(user_id)
        await self._ensure_authenticated()
        failure = await self._request_bodyless_204(
            "DELETE",
            (
                f"{self.base_url}/v3/access/groups/"
                f"{quote(canonical_group_id, safe='')}/members/"
                f"{quote(canonical_user_id, safe='')}"
            ),
            max_response_bytes=_ACCESS_GROUP_MEMBERSHIP_WRITE_RESPONSE_BYTES,
            timeout=httpx.Timeout(connect=5.0, read=15.0, write=5.0, pool=5.0),
        )
        if failure is not None:
            raise GNS3AccessGroupMembershipResponseError(*failure)

    @staticmethod
    def _canonical_access_group_id(group_id: str) -> str:
        if not isinstance(group_id, str):
            raise ValueError("GNS3 group ID must be a UUID")
        try:
            canonical_id = str(UUID(group_id))
        except (TypeError, ValueError, AttributeError):
            raise ValueError("GNS3 group ID must be a UUID") from None
        if group_id.casefold() != canonical_id:
            raise ValueError("GNS3 group ID must be a canonical UUID")
        return canonical_id

    @staticmethod
    def _canonical_access_ace_id(ace_id: str) -> str:
        if not isinstance(ace_id, str):
            raise ValueError("GNS3 access-control entry ID must be a UUID")
        try:
            canonical_id = str(UUID(ace_id))
        except (TypeError, ValueError, AttributeError):
            raise ValueError("GNS3 access-control entry ID must be a UUID") from None
        if ace_id.casefold() != canonical_id:
            raise ValueError("GNS3 access-control entry ID must be a canonical UUID")
        return canonical_id

    @staticmethod
    def _canonical_access_group_user_id(user_id: str) -> str:
        if not isinstance(user_id, str):
            raise ValueError("GNS3 user ID must be a UUID")
        try:
            canonical_id = str(UUID(user_id))
        except (TypeError, ValueError, AttributeError):
            raise ValueError("GNS3 user ID must be a UUID") from None
        if user_id.casefold() != canonical_id:
            raise ValueError("GNS3 user ID must be a canonical UUID")
        return canonical_id

    @guard_controller_mutation
    async def create_user(
        self,
        username: str,
        password: str,
        email: str | None = None,
        full_name: str | None = None,
    ) -> Dict[str, Any]:
        """POST one bounded user-create request; never retry or log its password."""
        await self._ensure_authenticated()
        body: dict[str, Any] = {"username": username, "password": password}
        if email is not None:
            body["email"] = email
        if full_name is not None:
            body["full_name"] = full_name
        try:
            data, _etag = await self._request_bounded_json_with_etag(
                "POST",
                f"{self.base_url}/v3/access/users",
                headers=self._headers(),
                max_response_bytes=_ACCESS_USER_CREATE_RESPONSE_BYTES,
                json_body=body,
                expected_status=201,
                expected_status_error_factory=lambda status: GNS3AccessUserCreateResponseError(
                    "unexpected_status", status
                ),
                expected_content_type="application/json",
                max_request_bytes=_ACCESS_USER_CREATE_REQUEST_BYTES,
                timeout=httpx.Timeout(connect=5.0, read=15.0, write=5.0, pool=5.0),
            )
        except GNS3AccessUserCreateResponseError:
            raise
        except httpx.HTTPStatusError as exc:
            status = exc.response.status_code
            category = "request_rejected" if 400 <= status < 500 else "unexpected_status"
            raise GNS3AccessUserCreateResponseError(category, status) from None
        except GNS3ResponseTooLargeError:
            raise GNS3AccessUserCreateResponseError("response_too_large", 201) from None
        except (json.JSONDecodeError, UnicodeError):
            raise GNS3AccessUserCreateResponseError("response_parse_error", 201) from None
        except httpx.TimeoutException:
            raise GNS3AccessUserCreateResponseError("timeout") from None
        except Exception:
            raise GNS3AccessUserCreateResponseError("request_error") from None
        if not isinstance(data, dict):
            raise GNS3AccessUserCreateResponseError("response_schema_mismatch", 201)
        return data

    @guard_controller_mutation
    async def update_user(self, user_id: str, updates: Dict[str, Any]) -> Dict[str, Any]:
        """PUT one bounded user patch; never retry or log its password."""
        if not isinstance(user_id, str):
            raise ValueError("GNS3 user ID must be a UUID")
        try:
            canonical_id = str(UUID(user_id))
        except (TypeError, ValueError, AttributeError):
            raise ValueError("GNS3 user ID must be a UUID") from None
        if user_id.casefold() != canonical_id:
            raise ValueError("GNS3 user ID must be a canonical UUID")
        allowed_fields = {"username", "email", "full_name", "is_active", "password"}
        if not isinstance(updates, dict) or not updates or set(updates) - allowed_fields:
            raise ValueError("GNS3 user update patch is invalid")
        body = dict(updates)
        if "password" in body and (
            not isinstance(body["password"], str)
            or not 8 <= len(body["password"]) <= 100
        ):
            raise ValueError("GNS3 user update patch is invalid")
        if "is_active" in body and type(body["is_active"]) is not bool:
            raise ValueError("GNS3 user update patch is invalid")
        for field in ("username", "email", "full_name"):
            if field in body and body[field] is not None and not isinstance(body[field], str):
                raise ValueError("GNS3 user update patch is invalid")
        await self._ensure_authenticated()
        try:
            data, _etag = await self._request_bounded_json_with_etag(
                "PUT",
                f"{self.base_url}/v3/access/users/{quote(canonical_id, safe='')}",
                headers=self._headers(),
                max_response_bytes=_ACCESS_USER_UPDATE_RESPONSE_BYTES,
                json_body=body,
                expected_status=200,
                expected_status_error_factory=lambda status: GNS3AccessUserUpdateResponseError(
                    "unexpected_status", status
                ),
                expected_content_type="application/json",
                max_request_bytes=_ACCESS_USER_UPDATE_REQUEST_BYTES,
                timeout=httpx.Timeout(connect=5.0, read=15.0, write=5.0, pool=5.0),
            )
        except GNS3AccessUserUpdateResponseError:
            raise
        except httpx.HTTPStatusError as exc:
            status = exc.response.status_code
            category = "request_rejected" if 400 <= status < 500 else "unexpected_status"
            raise GNS3AccessUserUpdateResponseError(category, status) from None
        except GNS3ResponseTooLargeError:
            raise GNS3AccessUserUpdateResponseError("response_too_large", 200) from None
        except (json.JSONDecodeError, UnicodeError):
            raise GNS3AccessUserUpdateResponseError("response_parse_error", 200) from None
        except httpx.TimeoutException:
            raise GNS3AccessUserUpdateResponseError("timeout") from None
        except Exception:
            raise GNS3AccessUserUpdateResponseError("request_error") from None
        if not isinstance(data, dict):
            raise GNS3AccessUserUpdateResponseError("response_schema_mismatch", 200)
        return data

    @guard_controller_mutation
    async def delete_user(self, user_id: str) -> None:
        """DELETE one exact user and require a body-free, bounded HTTP 204."""
        if not isinstance(user_id, str):
            raise ValueError("GNS3 user ID must be a UUID")
        try:
            canonical_id = str(UUID(user_id))
        except (TypeError, ValueError, AttributeError):
            raise ValueError("GNS3 user ID must be a UUID") from None
        if user_id.casefold() != canonical_id:
            raise ValueError("GNS3 user ID must be a canonical UUID")
        await self._ensure_authenticated()
        request_headers = self._headers()
        request_headers["Accept-Encoding"] = "identity"
        try:
            async with self.client.stream(
                "DELETE",
                f"{self.base_url}/v3/access/users/{quote(canonical_id, safe='')}",
                headers=request_headers,
                timeout=httpx.Timeout(connect=5.0, read=15.0, write=5.0, pool=5.0),
            ) as response:
                if response.status_code != 204:
                    status = response.status_code
                    try:
                        response.raise_for_status()
                    except httpx.HTTPStatusError:
                        category = (
                            "request_rejected"
                            if 400 <= status < 500
                            else "unexpected_status"
                        )
                        raise GNS3AccessUserDeleteResponseError(category, status) from None
                    raise GNS3AccessUserDeleteResponseError("unexpected_status", status)
                content_encoding = (
                    response.headers.get("Content-Encoding", "identity").strip().casefold()
                )
                if content_encoding not in {"", "identity"}:
                    raise GNS3AccessUserDeleteResponseError(
                        "unexpected_response_encoding", 204
                    )
                content_length = response.headers.get("Content-Length")
                if content_length is not None:
                    try:
                        declared_length = int(content_length)
                    except ValueError:
                        declared_length = -1
                    if declared_length < 0:
                        raise GNS3AccessUserDeleteResponseError(
                            "invalid_response_length", 204
                        )
                    if declared_length > _ACCESS_USER_DELETE_RESPONSE_BYTES:
                        raise GNS3AccessUserDeleteResponseError(
                            "response_too_large", 204
                        )
                    if declared_length != 0:
                        raise GNS3AccessUserDeleteResponseError(
                            "unexpected_response_body", 204
                        )
                async for chunk in response.aiter_bytes(chunk_size=64 * 1024):
                    if chunk:
                        raise GNS3AccessUserDeleteResponseError(
                            "unexpected_response_body", 204
                        )
        except GNS3AccessUserDeleteResponseError:
            raise
        except httpx.TimeoutException:
            raise GNS3AccessUserDeleteResponseError("timeout") from None
        except Exception:
            raise GNS3AccessUserDeleteResponseError("request_error") from None

    async def get_privileges(self, *, max_response_bytes: int | None = None) -> List[Dict[str, Any]]:
        """GET /v3/access/privileges - return controller privilege definitions."""
        await self._ensure_authenticated()
        data = await self._get_json(
            f"{self.base_url}/v3/access/privileges",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )
        if not isinstance(data, list):
            raise ValueError("GNS3 privilege response must be a JSON array")
        return data

    async def get_api_keys(self, *, max_response_bytes: int | None = None) -> List[Dict[str, Any]]:
        """GET /v3/access/api-keys - list metadata for the authenticated user's keys."""
        await self._ensure_authenticated()
        data = await self._get_json(
            f"{self.base_url}/v3/access/api-keys",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )
        if not isinstance(data, list):
            raise ValueError("GNS3 API key inventory response must be a JSON array")
        return data

    @guard_controller_mutation
    async def create_api_key(self, name: str) -> Dict[str, Any]:
        """POST /v3/access/api-keys with bounded I/O; never retry the one-time secret response."""
        await self._ensure_authenticated()
        try:
            data, _etag = await self._request_bounded_json_with_etag(
                "POST",
                f"{self.base_url}/v3/access/api-keys",
                headers=self._headers(),
                max_response_bytes=_API_KEY_CREATE_RESPONSE_BYTES,
                json_body={"name": name},
                expected_status=201,
                expected_status_error_factory=lambda status: GNS3ApiKeyCreateResponseError(
                    "unexpected_status", status
                ),
                expected_content_type="application/json",
                max_request_bytes=_API_KEY_CREATE_REQUEST_BYTES,
                timeout=httpx.Timeout(connect=5.0, read=15.0, write=5.0, pool=5.0),
            )
        except GNS3ApiKeyCreateResponseError:
            raise
        except GNS3ResponseTooLargeError:
            raise GNS3ApiKeyCreateResponseError("response_too_large", 201) from None
        except (json.JSONDecodeError, UnicodeError):
            raise GNS3ApiKeyCreateResponseError("response_parse_error", 201) from None
        except httpx.TimeoutException:
            raise GNS3ApiKeyCreateResponseError("timeout") from None
        except Exception:
            raise GNS3ApiKeyCreateResponseError("request_error") from None
        if not isinstance(data, dict):
            raise GNS3ApiKeyCreateResponseError("response_schema_mismatch", 201)
        return data

    @staticmethod
    def _canonical_api_key_id(api_key_id: str) -> str:
        if not isinstance(api_key_id, str):
            raise ValueError("API key ID must be a UUID")
        try:
            canonical_id = str(UUID(api_key_id))
        except (TypeError, ValueError, AttributeError):
            raise ValueError("API key ID must be a UUID") from None
        if api_key_id.casefold() != canonical_id:
            raise ValueError("API key ID must be a canonical UUID")
        return canonical_id

    async def _post_api_key_lifecycle(self, api_key_id: str, action: str) -> None:
        canonical_id = self._canonical_api_key_id(api_key_id)
        encoded_id = quote(canonical_id, safe="")
        try:
            data, _etag = await self._request_bounded_json_with_etag(
                "POST",
                f"{self.base_url}/v3/access/api-keys/{encoded_id}/{action}",
                headers=self._headers(),
                max_response_bytes=_API_KEY_MUTATION_RESPONSE_BYTES,
                expected_status=200,
                expected_status_error_factory=lambda status: GNS3ApiKeyMutationError(
                    "unexpected_status", status
                ),
                expected_content_type="application/json",
                timeout=httpx.Timeout(connect=5.0, read=15.0, write=5.0, pool=5.0),
            )
        except GNS3ApiKeyMutationError:
            raise
        except GNS3ResponseTooLargeError:
            raise GNS3ApiKeyMutationError("response_too_large", 200) from None
        except (json.JSONDecodeError, UnicodeError):
            raise GNS3ApiKeyMutationError("response_parse_error", 200) from None
        except httpx.TimeoutException:
            raise GNS3ApiKeyMutationError("timeout") from None
        except Exception:
            raise GNS3ApiKeyMutationError("request_error") from None
        message = data.get("message") if isinstance(data, dict) else None
        if not isinstance(message, str) or len(message) > 512:
            raise GNS3ApiKeyMutationError("response_schema_mismatch", 200)

    @guard_controller_mutation
    async def revoke_api_key(self, api_key_id: str) -> None:
        """POST /v3/access/api-keys/{id}/revoke; discard the upstream key-name message."""
        await self._ensure_authenticated()
        await self._post_api_key_lifecycle(api_key_id, "revoke")

    @guard_controller_mutation
    async def restore_api_key(self, api_key_id: str) -> None:
        """POST /v3/access/api-keys/{id}/restore; discard the upstream key-name message."""
        await self._ensure_authenticated()
        await self._post_api_key_lifecycle(api_key_id, "restore")

    @guard_controller_mutation
    async def delete_api_key(self, api_key_id: str) -> None:
        """DELETE /v3/access/api-keys/{id}; require exact 204 with no body and never retry."""
        canonical_id = self._canonical_api_key_id(api_key_id)
        encoded_id = quote(canonical_id, safe="")
        headers = self._headers()
        headers["Accept-Encoding"] = "identity"
        timeout = httpx.Timeout(connect=5.0, read=15.0, write=5.0, pool=5.0)
        try:
            async with self.client.stream(
                "DELETE",
                f"{self.base_url}/v3/access/api-keys/{encoded_id}",
                headers=headers,
                timeout=timeout,
            ) as response:
                response.raise_for_status()
                if response.status_code != 204:
                    raise GNS3ApiKeyMutationError("unexpected_status", response.status_code)
                content_length = response.headers.get("Content-Length")
                if content_length is not None:
                    try:
                        declared_length = int(content_length)
                    except ValueError:
                        raise GNS3ApiKeyMutationError("invalid_response_length", 204) from None
                    if declared_length != 0:
                        raise GNS3ApiKeyMutationError("unexpected_response_body", 204)
                encoding = response.headers.get("Content-Encoding", "identity").strip().casefold()
                if encoding not in {"", "identity"}:
                    raise GNS3ApiKeyMutationError("unexpected_response_encoding", 204)
                async for chunk in response.aiter_bytes(chunk_size=1):
                    if chunk:
                        raise GNS3ApiKeyMutationError("unexpected_response_body", 204)
        except GNS3ApiKeyMutationError:
            raise
        except httpx.TimeoutException:
            raise GNS3ApiKeyMutationError("timeout") from None
        except Exception:
            raise GNS3ApiKeyMutationError("request_error") from None

    @guard_controller_mutation
    async def create_project(self, name: str, path: str | None = None) -> Dict[str, Any]:
        """POST /v3/projects - create a new project

        Args:
            name: Project name
            path: Optional project directory path

        Returns:
            The bounded Project response with a normalized UUID project_id.
        """
        payload = {"name": name}
        if path:
            payload["path"] = path

        try:
            data, _etag = await self._request_bounded_json_with_etag(
                "POST",
                f"{self.base_url}/v3/projects",
                headers=self._headers(),
                max_response_bytes=_PROJECT_CREATE_RESPONSE_MAX_BYTES,
                json_body=payload,
                expected_status=201,
                expected_status_error_factory=lambda status: GNS3ProjectCreateResponseError(
                    "unexpected_success_status", status
                ),
                expected_content_type="application/json",
            )
        except GNS3ProjectCreateResponseError:
            raise
        except GNS3ResponseTooLargeError as exc:
            raise GNS3ProjectCreateResponseError(
                "response_too_large", 201
            ) from exc
        except (json.JSONDecodeError, UnicodeError) as exc:
            raise GNS3ProjectCreateResponseError(
                "response_parse_error", 201
            ) from exc
        except ValueError as exc:
            raise GNS3ProjectCreateResponseError(
                "response_representation_invalid", 201
            ) from exc
        if not isinstance(data, dict):
            raise GNS3ProjectCreateResponseError(
                "response_schema_mismatch", response.status_code
            )
        if "name" in data and not isinstance(data["name"], str):
            raise GNS3ProjectCreateResponseError(
                "response_schema_mismatch", response.status_code
            )
        raw_project_id = data.get("project_id")
        if not isinstance(raw_project_id, str):
            raise GNS3ProjectCreateResponseError(
                "resource_identity_invalid", response.status_code
            )
        try:
            data["project_id"] = str(UUID(raw_project_id))
        except ValueError as exc:
            raise GNS3ProjectCreateResponseError(
                "resource_identity_invalid", response.status_code
            ) from exc
        return data

    @guard_controller_mutation
    async def duplicate_project(
        self,
        project_id: str,
        name: str,
        reset_mac_addresses: bool = False,
        timeout: float = 300.0,
    ) -> Dict[str, Any]:
        """POST /v3/projects/{id}/duplicate - duplicate a project natively."""
        if type(reset_mac_addresses) is not bool:
            raise ValueError("reset_mac_addresses must be a boolean")
        response = await self.client.post(
            f"{self.base_url}/v3/projects/{quote(project_id, safe='')}/duplicate",
            headers=self._headers(),
            json={"name": name, "reset_mac_addresses": reset_mac_addresses},
            timeout=timeout,
        )
        response.raise_for_status()
        result = response.json()
        if not isinstance(result, dict):
            raise ValueError("GNS3 project duplicate response must be a JSON object")
        return result

    @guard_controller_mutation
    async def open_project(self, project_id: str) -> Dict[str, Any]:
        """POST /v3/projects/{id}/open - open a project"""
        project_id = _canonical_snapshot_uuid(project_id, "project_id")
        expected_status = 201 if self.api_version == 2 else 200
        additional_expected_statuses = (201,) if self.api_version == 3 else ()
        try:
            data, _etag = await self._request_bounded_json_with_etag(
                "POST",
                f"{self.base_url}/v3/projects/{quote(project_id, safe='')}/open",
                headers=self._headers(),
                max_response_bytes=_PROJECT_OPEN_RESPONSE_MAX_BYTES,
                json_body={},
                expected_status=expected_status,
                additional_expected_statuses=additional_expected_statuses,
                expected_status_error_factory=lambda status: GNS3ProjectOpenResponseError(
                    "unexpected_success_status", status
                ),
                expected_content_type="application/json",
            )
        except GNS3ProjectOpenResponseError:
            raise
        except GNS3ResponseTooLargeError as exc:
            raise GNS3ProjectOpenResponseError("response_too_large", expected_status) from exc
        except (json.JSONDecodeError, UnicodeError) as exc:
            raise GNS3ProjectOpenResponseError("response_parse_error", expected_status) from exc
        except ValueError as exc:
            raise GNS3ProjectOpenResponseError(
                "response_representation_invalid", expected_status
            ) from exc
        if not isinstance(data, dict):
            raise GNS3ProjectOpenResponseError("response_schema_mismatch", expected_status)
        raw_response_id = data.get("project_id")
        if not isinstance(raw_response_id, str):
            raise GNS3ProjectOpenResponseError("resource_identity_invalid", expected_status)
        try:
            response_project_id = str(UUID(raw_response_id))
        except ValueError as exc:
            raise GNS3ProjectOpenResponseError("resource_identity_invalid", expected_status) from exc
        if response_project_id != project_id:
            raise GNS3ProjectOpenResponseError("response_identity_mismatch", expected_status)
        data["project_id"] = response_project_id
        return data

    @guard_controller_mutation
    async def close_project(self, project_id: str) -> Dict[str, Any]:
        """POST /v3/projects/{id}/close - close a project"""
        response = await self.client.post(
            f"{self.base_url}/v3/projects/{project_id}/close", headers=self._headers(), json={}
        )
        response.raise_for_status()
        # Both mapped GNS3 controller lines answer 204 No Content on close.
        if response.status_code == 204 or not response.content:
            return {}
        return response.json()

    @guard_controller_mutation
    async def delete_project(self, project_id: str) -> None:
        """DELETE /v3/projects/{id} - delete a project and its files (GNS3 answers 204)"""
        response = await self.client.delete(
            f"{self.base_url}/v3/projects/{project_id}", headers=self._headers()
        )
        response.raise_for_status()

    async def get_snapshots(
        self, project_id: str, *, max_response_bytes: int | None = None
    ) -> List[Dict[str, Any]]:
        """GET /v3/projects/{id}/snapshots - list all snapshots for a project

        Args:
            project_id: Project ID

        Returns:
            List of snapshot data dictionaries
        """
        project_id = _canonical_snapshot_uuid(project_id, "project_id")
        snapshots = await self._get_json(
            f"{self.base_url}/v3/projects/{project_id}/snapshots",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )
        if not isinstance(snapshots, list) or any(not isinstance(item, dict) for item in snapshots):
            raise ValueError("GNS3 snapshot list response has an invalid shape")
        return snapshots

    @guard_controller_mutation
    async def create_snapshot(self, project_id: str, name: str) -> Dict[str, Any]:
        """POST /v3/projects/{project_id}/snapshots; GNS3 performs this synchronously."""
        project_id = _canonical_snapshot_uuid(project_id, "project_id")
        response = await self.client.post(
            f"{self.base_url}/v3/projects/{project_id}/snapshots",
            headers=self._headers(),
            json={"name": name},
            timeout=180.0,
        )
        response.raise_for_status()
        if not response.content:
            return {}
        payload = response.json()
        if not isinstance(payload, dict):
            raise ValueError("GNS3 snapshot create response has an invalid shape")
        return payload

    @guard_controller_mutation
    async def delete_snapshot(self, project_id: str, snapshot_id: str) -> None:
        """DELETE /v3/projects/{project_id}/snapshots/{snapshot_id}."""
        project_id = _canonical_snapshot_uuid(project_id, "project_id")
        snapshot_id = _canonical_snapshot_uuid(snapshot_id, "snapshot_id")
        response = await self.client.delete(
            f"{self.base_url}/v3/projects/{project_id}/snapshots/{snapshot_id}",
            headers=self._headers(),
        )
        response.raise_for_status()

    @guard_controller_mutation
    async def restore_snapshot(self, project_id: str, snapshot_id: str) -> Dict[str, Any]:
        """POST /v3/projects/{project_id}/snapshots/{snapshot_id}/restore."""
        project_id = _canonical_snapshot_uuid(project_id, "project_id")
        snapshot_id = _canonical_snapshot_uuid(snapshot_id, "snapshot_id")
        await self.require_controller_release_feature("snapshot_restore_symlink_safe")
        response = await self.client.post(
            f"{self.base_url}/v3/projects/{project_id}/snapshots/{snapshot_id}/restore",
            headers=self._headers(),
            timeout=180.0,
        )
        response.raise_for_status()
        payload = response.json()
        if not isinstance(payload, dict):
            raise ValueError("GNS3 snapshot restore response has an invalid shape")
        return payload

    async def get_nodes(
        self, project_id: str, *, max_response_bytes: int | None = None
    ) -> List[Dict[str, Any]]:
        """GET /v3/projects/{id}/nodes - list all nodes in project"""
        project_id = _canonical_snapshot_uuid(project_id, "project_id")
        await self._ensure_authenticated()
        return await self._get_json(
            f"{self.base_url}/v3/projects/{quote(project_id, safe='')}/nodes",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )

    async def get_node(
        self,
        project_id: str,
        node_id: str,
        *,
        max_response_bytes: int | None = None,
        timeout: float | None = None,
    ) -> Dict[str, Any]:
        """GET one exact node with optional decoded-body and time limits."""
        project_id = _canonical_snapshot_uuid(project_id, "project_id")
        node_id = _canonical_snapshot_uuid(node_id, "node_id")
        await self._ensure_authenticated()
        if max_response_bytes is not None or timeout is not None:
            response_limit = (
                8 * 1024 * 1024
                if max_response_bytes is None
                else max_response_bytes
            )
            payload, _etag = await self._request_bounded_json_with_etag(
                "GET",
                f"{self.base_url}/v3/projects/{quote(project_id, safe='')}"
                f"/nodes/{quote(node_id, safe='')}",
                headers=self._headers(),
                max_response_bytes=response_limit,
                expected_status=200,
                expected_content_type="application/json",
                timeout=timeout,
            )
            return payload
        return await self._get_json(
            f"{self.base_url}/v3/projects/{quote(project_id, safe='')}/nodes/{quote(node_id, safe='')}",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )

    @guard_controller_mutation
    async def calculate_dynamips_idlepc(
        self,
        project_id: str,
        node_id: str,
        *,
        expected_node_id: str | None = None,
        timeout: float = 250.0,
    ) -> str | None:
        """Run GNS3's side-effecting auto-Idle-PC operation on one exact Dynamips node."""
        project_id = _canonical_snapshot_uuid(project_id, "project_id")
        node_id = _canonical_snapshot_uuid(node_id, "node_id")
        if expected_node_id is not None:
            expected_node_id = _canonical_snapshot_uuid(expected_node_id, "expected_node_id")
            if expected_node_id != node_id:
                raise ValueError("The expected node identity does not match the Idle-PC target")
        if (
            not isinstance(timeout, int | float)
            or isinstance(timeout, bool)
            or not 1 <= timeout <= 255
        ):
            raise ValueError("Dynamips Idle-PC timeout must be from 1 to 255 seconds")
        await self._ensure_authenticated()
        url = (
            f"{self.base_url}/v3/projects/{quote(project_id, safe='')}/nodes/"
            f"{quote(node_id, safe='')}/dynamips/auto_idlepc"
        )
        try:
            payload, _etag = await self._request_bounded_json_with_etag(
                "GET",
                url,
                headers=self._headers(),
                max_response_bytes=4 * 1024,
                expected_status=200,
                expected_content_type="application/json",
                timeout=float(timeout),
            )
        except Exception as exc:
            raise RuntimeError(self._extract_error(exc)) from None
        if not isinstance(payload, dict) or set(payload) != {"idlepc"}:
            raise ValueError("GNS3 returned an invalid Dynamips Idle-PC response")
        idlepc = payload["idlepc"]
        if idlepc is not None and (
            not isinstance(idlepc, str)
            or re.fullmatch(r"0x[0-9a-f]{8}", idlepc) is None
        ):
            raise ValueError("GNS3 returned an invalid Dynamips Idle-PC value")
        return idlepc

    async def get_node_with_etag(
        self,
        project_id: str,
        node_id: str,
        *,
        expected_node_id: str | None = None,
        max_response_bytes: int | None = None,
        timeout: float | None = None,
    ) -> tuple[Dict[str, Any], str | None]:
        """GET one node and optionally bound its representation and verify its ETag."""
        if expected_node_id is not None:
            project_id = _canonical_snapshot_uuid(project_id, "project_id")
            node_id = _canonical_snapshot_uuid(node_id, "node_id")
            expected_node_id = _canonical_snapshot_uuid(expected_node_id, "expected_node_id")
            if node_id != expected_node_id:
                raise ValueError("The expected node identity does not match the read target")
            response_limit = (
                8 * 1024 * 1024
                if max_response_bytes is None
                else max_response_bytes
            )
            await self._ensure_authenticated()
            payload, etag = await self._request_bounded_json_with_etag(
                "GET",
                f"{self.base_url}/v3/projects/{quote(project_id, safe='')}"
                f"/nodes/{quote(node_id, safe='')}",
                headers=self._headers(),
                max_response_bytes=response_limit,
                expected_status=200,
                expected_content_type="application/json",
                timeout=timeout,
            )
            if not isinstance(payload, dict):
                raise ValueError("GNS3 node ETag response is not an object")
            raw_node_id = payload.get("node_id")
            if not isinstance(raw_node_id, str):
                raise ValueError("GNS3 node ETag response has no node identity")
            try:
                response_node_id = str(UUID(raw_node_id))
            except ValueError as exc:
                raise ValueError("GNS3 node ETag response has an invalid identity") from exc
            if response_node_id != expected_node_id:
                raise ValueError("GNS3 node ETag response identity did not match the target")
            payload["node_id"] = response_node_id
            if not (
                isinstance(etag, str)
                and len(etag) == 34
                and etag.startswith('"')
                and etag.endswith('"')
                and all(char in "0123456789abcdef" for char in etag[1:-1])
            ):
                etag = None
            return payload, etag
        if max_response_bytes is not None or timeout is not None:
            raise ValueError("Bounded node ETag reads require an expected_node_id")
        response = await self.client.get(
            f"{self.base_url}/v3/projects/{project_id}/nodes/{node_id}", headers=self._headers()
        )
        response.raise_for_status()
        return response.json(), response.headers.get("ETag")

    async def get_links(
        self, project_id: str, *, max_response_bytes: int | None = None
    ) -> List[Dict[str, Any]]:
        """GET /v3/projects/{id}/links - list all links in project"""
        project_id = _canonical_snapshot_uuid(project_id, "project_id")
        await self._ensure_authenticated()
        return await self._get_json(
            f"{self.base_url}/v3/projects/{quote(project_id, safe='')}/links",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )

    async def get_link_with_etag(
        self,
        project_id: str,
        link_id: str,
        *,
        max_response_bytes: int,
    ) -> tuple[Dict[str, Any], str | None]:
        """GET one exact link with a bounded body and its opaque ETag."""
        project_id = _canonical_snapshot_uuid(project_id, "project_id")
        link_id = _canonical_snapshot_uuid(link_id, "link_id")
        await self._ensure_authenticated()
        payload, etag = await self._request_bounded_json_with_etag(
            "GET",
            f"{self.base_url}/v3/projects/{quote(project_id, safe='')}/links/{quote(link_id, safe='')}",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )
        if not isinstance(payload, dict):
            raise ValueError("GNS3 link detail response must be a JSON object")
        return payload, etag

    async def get_link_available_filters(
        self,
        project_id: str,
        link_id: str,
        *,
        max_response_bytes: int,
    ) -> List[Dict[str, Any]]:
        """GET bounded per-link filter capabilities for exact UUID targets."""
        project_id = _canonical_snapshot_uuid(project_id, "project_id")
        link_id = _canonical_snapshot_uuid(link_id, "link_id")
        await self._ensure_authenticated()
        payload = await self._get_json(
            f"{self.base_url}/v3/projects/{quote(project_id, safe='')}/links/{quote(link_id, safe='')}/available_filters",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )
        if not isinstance(payload, list) or any(not isinstance(item, dict) for item in payload):
            raise ValueError("GNS3 available link filters response must be an array of objects")
        return payload

    async def get_link_iface(
        self,
        project_id: str,
        link_id: str,
        *,
        max_response_bytes: int,
    ) -> tuple[Dict[str, Any], str]:
        """Read exact-link Cloud/NAT interface data, with an audited optional fallback."""
        project_id = _canonical_snapshot_uuid(project_id, "project_id")
        link_id = _canonical_snapshot_uuid(link_id, "link_id")
        await self.require_controller_release_feature("link_iface")
        await self._ensure_authenticated()
        try:
            payload = await asyncio.wait_for(
                self._get_json(
                    f"{self.base_url}/v3/projects/{quote(project_id, safe='')}/links/"
                    f"{quote(link_id, safe='')}/iface",
                    headers=self._headers(),
                    max_response_bytes=max_response_bytes,
                ),
                timeout=20,
            )
        except Exception as exc:
            if getattr(getattr(exc, "response", None), "status_code", None) != 409:
                raise
            try:
                await self.require_controller_release_feature(
                    "cloud_nat_node_detail_refresh"
                )
            except (
                GNS3ApiVersionUnsupportedError,
                GNS3ControllerReleaseFeatureUnsupportedError,
            ):
                raise exc from None
            payload = await self._get_link_iface_from_node_details(
                project_id, link_id
            )
            if payload is None:
                raise exc from None
            return payload, "node_detail_fallback"
        if not isinstance(payload, dict):
            raise ValueError("GNS3 link interface response must be an object")
        return payload, "controller_link_iface"

    async def _get_link_iface_from_node_details(
        self, project_id: str, link_id: str
    ) -> Dict[str, Any] | None:
        """Recover a port-zero mapping from a refreshed Cloud/NAT node detail."""
        link, _etag = await asyncio.wait_for(
            self.get_link_with_etag(
                project_id, link_id, max_response_bytes=512 * 1024
            ),
            timeout=10,
        )
        if not isinstance(link, dict):
            raise ValueError("GNS3 link detail identity is invalid")
        try:
            returned_link_id = _canonical_snapshot_uuid(link.get("link_id"), "link_id")
        except (TypeError, ValueError) as exc:
            raise ValueError("GNS3 link detail identity is invalid") from exc
        if returned_link_id != link_id:
            raise ValueError("GNS3 link detail identity did not match the target")
        returned_project_id = link.get("project_id")
        if returned_project_id is not None:
            try:
                returned_project_id = _canonical_snapshot_uuid(
                    returned_project_id, "project_id"
                )
            except (TypeError, ValueError) as exc:
                raise ValueError("GNS3 link project identity is invalid") from exc
            if returned_project_id != project_id:
                raise ValueError("GNS3 link project identity did not match the target")
        endpoints = link.get("nodes")
        if not isinstance(endpoints, list) or len(endpoints) != 2:
            raise ValueError("GNS3 link detail endpoints are invalid")

        matches: list[Dict[str, Any]] = []
        for endpoint in endpoints:
            if not isinstance(endpoint, dict):
                raise ValueError("GNS3 link endpoint is invalid")
            node_id = _canonical_snapshot_uuid(endpoint.get("node_id"), "node_id")
            adapter_number = endpoint.get("adapter_number")
            port_number = endpoint.get("port_number")
            if (
                type(adapter_number) is not int
                or adapter_number < 0
                or type(port_number) is not int
                or not 0 <= port_number <= 65_535
            ):
                raise ValueError("GNS3 link endpoint port is invalid")
            try:
                node, _node_etag = await asyncio.wait_for(
                    self.get_node_with_etag(
                        project_id,
                        node_id,
                        expected_node_id=node_id,
                        max_response_bytes=512 * 1024,
                        timeout=10,
                    ),
                    timeout=10,
                )
            except Exception as exc:
                if getattr(getattr(exc, "response", None), "status_code", None) == 403:
                    raise GNS3LinkIfaceFallbackPrivilegeError() from None
                raise
            if not isinstance(node, dict):
                raise ValueError("GNS3 node detail response is invalid")
            if node.get("node_type") not in {"cloud", "nat"}:
                continue
            properties = node.get("properties")
            ports_mapping = properties.get("ports_mapping") if isinstance(properties, dict) else None
            if not isinstance(ports_mapping, list) or len(ports_mapping) > 512:
                return None
            for mapping in ports_mapping:
                if not isinstance(mapping, dict):
                    raise ValueError("GNS3 Cloud/NAT mapping entry is invalid")
                raw_port_number = mapping.get("port_number")
                if type(raw_port_number) is int:
                    mapped_port = raw_port_number
                elif isinstance(raw_port_number, str) and re.fullmatch(
                    r"[0-9]{1,5}", raw_port_number
                ):
                    mapped_port = int(raw_port_number)
                else:
                    raise ValueError("GNS3 Cloud/NAT mapping port is invalid")
                if not 0 <= mapped_port <= 65_535:
                    raise ValueError("GNS3 Cloud/NAT mapping port is invalid")
                if mapped_port != port_number:
                    continue
                port_type = mapping.get("type")
                if not isinstance(port_type, str) or len(port_type) > 256:
                    raise ValueError("GNS3 Cloud/NAT mapping type is invalid")
                if "udp" in port_type.casefold():
                    candidate = {
                        "kind": "udp",
                        "node_id": node_id,
                        "type": port_type,
                        "lport": mapping.get("lport"),
                        "rhost": mapping.get("rhost"),
                        "rport": mapping.get("rport"),
                    }
                else:
                    candidate = {
                        "kind": "ethernet",
                        "node_id": node_id,
                        "type": port_type,
                        "interface": mapping.get("interface"),
                    }
                matches.append(candidate)
                if len(matches) > 1:
                    raise ValueError("GNS3 link has ambiguous Cloud/NAT port mappings")
        if not matches:
            return None
        return matches[0]

    async def get_link_markers(
        self,
        project_id: str,
        link_id: str,
        *,
        max_response_bytes: int,
    ) -> Dict[str, Any]:
        """GET bounded marker records for one exact link UUID pair."""
        project_id = _canonical_snapshot_uuid(project_id, "project_id")
        link_id = _canonical_snapshot_uuid(link_id, "link_id")
        await self._ensure_authenticated()
        payload = await self._get_json(
            f"{self.base_url}/v3/projects/{quote(project_id, safe='')}/links/"
            f"{quote(link_id, safe='')}/markers",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )
        if not isinstance(payload, dict) or any(
            not isinstance(key, str) or not isinstance(value, dict)
            for key, value in payload.items()
        ):
            raise ValueError("GNS3 link markers response must be an object of marker records")
        return payload

    @guard_controller_mutation
    async def create_link_marker(
        self,
        project_id: str,
        link_id: str,
        marker: TrafficMarkerCreateRequest,
        *,
        max_response_bytes: int,
    ) -> Dict[str, Any]:
        """Create one private traffic marker on an exact GNS3 link."""
        project_id = _canonical_snapshot_uuid(project_id, "project_id")
        link_id = _canonical_snapshot_uuid(link_id, "link_id")
        if not isinstance(marker, TrafficMarkerCreateRequest):
            raise ValueError("marker must be a validated TrafficMarkerCreateRequest")
        if type(max_response_bytes) is not int or not 1 <= max_response_bytes <= 512 * 1024:
            raise ValueError("max_response_bytes is outside the supported marker response range")
        body = {
            "name": marker.marker_name,
            "bpf": marker.bpf,
            "capture_node_id": marker.capture_node_id,
            "data_link_type": marker.data_link_type,
        }
        for field in ("tag", "color", "highlight_duration"):
            value = getattr(marker, field)
            if value is not None:
                body[field] = value
        if marker.direction != "both":
            body["direction"] = marker.direction
        try:
            encoded_body = json.dumps(body, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise ValueError("marker request is not valid finite JSON") from exc
        if len(encoded_body.encode("utf-8")) > 16 * 1024:
            raise ValueError("marker request exceeds the 16 KiB body limit")

        await self._ensure_authenticated()
        payload, _etag = await self._request_bounded_json_with_etag(
            "POST",
            f"{self.base_url}/v3/projects/{quote(project_id, safe='')}/links/"
            f"{quote(link_id, safe='')}/markers",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
            json_body=body,
            expected_status=201,
            timeout=httpx.Timeout(60.0, connect=10.0),
        )
        if not isinstance(payload, dict):
            raise ValueError("GNS3 marker creation response must be an object")
        return TrafficMarkerSnapshot.model_validate(payload).model_dump(exclude_none=True)

    @guard_controller_mutation
    async def update_link_marker(
        self,
        project_id: str,
        link_id: str,
        marker_name: str,
        changes: TrafficMarkerUpdateRequest,
        *,
        max_response_bytes: int,
    ) -> Dict[str, Any]:
        """Update fields on one exact private GNS3 traffic marker."""
        project_id = _canonical_snapshot_uuid(project_id, "project_id")
        link_id = _canonical_snapshot_uuid(link_id, "link_id")
        if (
            not isinstance(marker_name, str)
            or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,38}", marker_name) is None
        ):
            raise ValueError("marker_name is outside the supported safe format")
        if marker_name.casefold().startswith("global"):
            raise ValueError("project-inherited markers must be changed via marker definitions")
        if not isinstance(changes, TrafficMarkerUpdateRequest):
            raise ValueError("changes must be a validated TrafficMarkerUpdateRequest")
        if type(max_response_bytes) is not int or not 1 <= max_response_bytes <= 512 * 1024:
            raise ValueError("max_response_bytes is outside the supported marker response range")
        body = changes.model_dump(mode="json", exclude_unset=True)
        if not body or set(body).difference(
            {"bpf", "tag", "enabled", "color", "highlight_duration", "direction"}
        ):
            raise ValueError("marker update body is empty or contains unsupported fields")
        try:
            encoded_body = json.dumps(
                body, separators=(",", ":"), ensure_ascii=True, allow_nan=False
            )
        except (TypeError, ValueError) as exc:
            raise ValueError("marker update request is not valid finite JSON") from exc
        if len(encoded_body.encode("utf-8")) > 16 * 1024:
            raise ValueError("marker update request exceeds the 16 KiB body limit")

        await self._ensure_authenticated()
        payload, _etag = await self._request_bounded_json_with_etag(
            "PUT",
            f"{self.base_url}/v3/projects/{quote(project_id, safe='')}/links/"
            f"{quote(link_id, safe='')}/markers/{quote(marker_name, safe='')}",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
            json_body=body,
            expected_status=200,
            timeout=httpx.Timeout(60.0, connect=10.0),
        )
        if not isinstance(payload, dict):
            raise ValueError("GNS3 marker update response must be an object")
        return TrafficMarkerSnapshot.model_validate(payload).model_dump(exclude_none=True)

    @guard_controller_mutation
    async def delete_link_marker(
        self,
        project_id: str,
        link_id: str,
        marker_name: str,
    ) -> None:
        """Delete one exact private marker; close the no-content response without retries."""
        project_id = _canonical_snapshot_uuid(project_id, "project_id")
        link_id = _canonical_snapshot_uuid(link_id, "link_id")
        if (
            not isinstance(marker_name, str)
            or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,38}", marker_name) is None
        ):
            raise ValueError("marker_name is outside the supported safe format")
        if marker_name.casefold().startswith("global"):
            raise ValueError("project-inherited markers must be changed via marker definitions")

        url = (
            f"{self.base_url}/v3/projects/{quote(project_id, safe='')}/links/"
            f"{quote(link_id, safe='')}/markers/{quote(marker_name, safe='')}"
        )
        await self._ensure_controller_release_request("DELETE", url)
        await self._ensure_authenticated()
        async with self.client.stream(
            "DELETE",
            url,
            headers=self._headers(),
            timeout=httpx.Timeout(60.0, connect=10.0),
        ) as response:
            if response.status_code != 204:
                response.raise_for_status()
                raise ValueError("GNS3 marker deletion returned an unexpected status")

    @guard_controller_mutation
    async def update_link_with_etag(
        self,
        project_id: str,
        link_id: str,
        changes: Dict[str, Any],
        *,
        if_match: str,
        max_response_bytes: int,
    ) -> tuple[Dict[str, Any], str | None]:
        """PUT exactly one bounded, allowlisted link update using mandatory If-Match."""
        project_id = _canonical_snapshot_uuid(project_id, "project_id")
        link_id = _canonical_snapshot_uuid(link_id, "link_id")
        if (
            not isinstance(if_match, str)
            or len(if_match) > 512
            or _STRONG_ETAG.fullmatch(if_match) is None
        ):
            raise ValueError("A strong exact observed link ETag is required for a conditional update")
        allowed_branches = {"suspend", "filters", "link_style", "show_filters_icon"}
        if not isinstance(changes, dict) or len(changes) != 1:
            raise ValueError("A link update must contain exactly one mutating branch")
        branch, value = next(iter(changes.items()))
        if branch not in allowed_branches or value is None:
            raise ValueError("The requested link update branch is not supported")
        if branch in {"suspend", "show_filters_icon"} and type(value) is not bool:
            raise ValueError("Boolean link update branches require a boolean value")
        if branch in {"filters", "link_style"} and not isinstance(value, dict):
            raise ValueError("Structured link update branches require an object")
        if branch == "show_filters_icon":
            await self.require_controller_release_feature("link_show_filters_icon")
        allowed_style_fields = {
            "color",
            "width",
            "type",
            "link_type",
            "bezier_curviness",
            "flowchart_roundness",
            "control_offset",
        }
        if branch == "link_style" and set(value).difference(allowed_style_fields):
            raise ValueError("The link style update contains unsupported fields")
        try:
            encoded_body = json.dumps(
                changes, separators=(",", ":"), ensure_ascii=False, allow_nan=False
            )
        except (TypeError, ValueError) as exc:
            raise ValueError("The link update is not valid finite JSON") from exc
        if len(encoded_body.encode("utf-8")) > 64 * 1024:
            raise ValueError("The bounded link update body exceeds 64 KiB")
        if type(max_response_bytes) is not int or not 1 <= max_response_bytes <= 8 * 1024 * 1024:
            raise ValueError("max_response_bytes is outside the supported range")

        await self._ensure_authenticated()
        payload, etag = await self._request_bounded_json_with_etag(
            "PUT",
            f"{self.base_url}/v3/projects/{quote(project_id, safe='')}/links/{quote(link_id, safe='')}",
            headers=self._headers(if_match=if_match),
            max_response_bytes=max_response_bytes,
            json_body=changes,
            expected_status=200,
        )
        if not isinstance(payload, dict):
            raise ValueError("GNS3 link update response must be a JSON object")
        return payload, etag

    @guard_controller_mutation
    async def reset_link(
        self,
        project_id: str,
        link_id: str,
        *,
        max_response_bytes: int,
    ) -> Dict[str, Any]:
        """POST one bounded exact link reset; GNS3 provides no If-Match here."""
        project_id = _canonical_snapshot_uuid(project_id, "project_id")
        link_id = _canonical_snapshot_uuid(link_id, "link_id")
        if type(max_response_bytes) is not int or not 1 <= max_response_bytes <= 8 * 1024 * 1024:
            raise ValueError("max_response_bytes is outside the supported range")

        await self._ensure_authenticated()
        payload, _etag = await self._request_bounded_json_with_etag(
            "POST",
            f"{self.base_url}/v3/projects/{quote(project_id, safe='')}"
            f"/links/{quote(link_id, safe='')}/reset",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
            expected_status=200,
            timeout=httpx.Timeout(60.0, connect=10.0),
        )
        if not isinstance(payload, dict):
            raise ValueError("GNS3 link reset response must be a JSON object")
        return payload

    @guard_controller_mutation
    async def start_link_capture(
        self,
        project_id: str,
        link_id: str,
        capture_file_name: str,
        *,
        max_response_bytes: int,
    ) -> Dict[str, Any]:
        """Start one bounded exact-link PCAP capture using Ethernet DLT."""
        project_id = _canonical_snapshot_uuid(project_id, "project_id")
        link_id = _canonical_snapshot_uuid(link_id, "link_id")
        if (
            not isinstance(capture_file_name, str)
            or len(capture_file_name) > 85
            or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}\.pcap", capture_file_name)
            is None
        ):
            raise ValueError("capture_file_name must be one safe ASCII .pcap basename")
        if type(max_response_bytes) is not int or not 1 <= max_response_bytes <= 8 * 1024 * 1024:
            raise ValueError("max_response_bytes is outside the supported range")

        await self._ensure_authenticated()
        payload, _etag = await self._request_bounded_json_with_etag(
            "POST",
            f"{self.base_url}/v3/projects/{quote(project_id, safe='')}"
            f"/links/{quote(link_id, safe='')}/capture/start",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
            json_body={
                "data_link_type": "DLT_EN10MB",
                "capture_file_name": capture_file_name,
                "wireshark": False,
            },
            expected_status=201,
            timeout=httpx.Timeout(60.0, connect=10.0),
        )
        if not isinstance(payload, dict):
            raise ValueError("GNS3 link capture start response must be a JSON object")
        return payload

    @guard_controller_mutation
    async def stop_link_capture(self, project_id: str, link_id: str) -> None:
        """Stop one exact link capture and require the native 204 response."""
        project_id = _canonical_snapshot_uuid(project_id, "project_id")
        link_id = _canonical_snapshot_uuid(link_id, "link_id")
        await self._ensure_authenticated()
        url = (
            f"{self.base_url}/v3/projects/{quote(project_id, safe='')}"
            f"/links/{quote(link_id, safe='')}/capture/stop"
        )
        async with self.client.stream(
            "POST",
            url,
            headers=self._headers(),
            timeout=httpx.Timeout(60.0, connect=10.0),
        ) as response:
            response.raise_for_status()
            if response.status_code != 204:
                raise ValueError("GNS3 returned an unexpected status for link capture stop")

    @guard_controller_mutation
    async def restart_link_capture_viewer(
        self,
        project_id: str,
        link_id: str,
        *,
        max_response_bytes: int,
    ) -> Dict[str, Any]:
        """Restart the Web Wireshark session without exposing its notification URL."""
        project_id = _canonical_snapshot_uuid(project_id, "project_id")
        link_id = _canonical_snapshot_uuid(link_id, "link_id")
        if type(max_response_bytes) is not int or not 1 <= max_response_bytes <= 64 * 1024:
            raise ValueError("max_response_bytes is outside the supported restart response range")

        await self._ensure_authenticated()
        payload, _etag = await self._request_bounded_json_with_etag(
            "POST",
            f"{self.base_url}/v3/projects/{quote(project_id, safe='')}"
            f"/links/{quote(link_id, safe='')}/capture/wireshark/restart",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
            expected_status=200,
            expected_content_type="application/json",
            timeout=httpx.Timeout(60.0, connect=10.0),
        )
        if payload != {"status": "restarted"}:
            raise ValueError("GNS3 returned an unexpected Web Wireshark restart response")
        return {"status": "restarted"}

    async def download_link_capture_file(
        self,
        project_id: str,
        link_id: str,
        destination: BinaryIO,
        *,
        max_bytes: int,
        timeout: float,
    ) -> tuple[int, str]:
        """Stream a PCAP response in bounded chunks and hash the persisted bytes."""
        project_id = _canonical_snapshot_uuid(project_id, "project_id")
        link_id = _canonical_snapshot_uuid(link_id, "link_id")
        if type(max_bytes) is not int or not 1 <= max_bytes <= 100 * 1024**3:
            raise ValueError("Link capture max_bytes is outside its supported range")
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, int | float)
            or not 5 <= timeout <= 7_200
        ):
            raise ValueError("Link capture timeout is outside its supported range")

        await self._ensure_authenticated()
        url = (
            f"{self.base_url}/v3/projects/{quote(project_id, safe='')}"
            f"/links/{quote(link_id, safe='')}/capture/file"
        )
        headers = {
            **self._headers(),
            "Accept": "application/vnd.tcpdump.pcap",
            "Accept-Encoding": "identity",
        }
        digest = hashlib.sha256()
        total = 0
        declared_length: int | None = None

        async with self.client.stream(
            "GET", url, headers=headers, timeout=float(timeout)
        ) as response:
            response.raise_for_status()
            if response.status_code != 200:
                raise ValueError("GNS3 returned an unexpected status for PCAP download")
            content_type = response.headers.get("Content-Type", "").split(";", 1)[0]
            if content_type.strip().casefold() != "application/vnd.tcpdump.pcap":
                raise ValueError("GNS3 returned an unexpected PCAP content type")
            content_encoding = response.headers.get("Content-Encoding", "identity").strip().casefold()
            if content_encoding not in {"", "identity"}:
                raise ValueError("GNS3 returned an encoded PCAP despite identity encoding")
            raw_content_length = response.headers.get("Content-Length")
            if raw_content_length is not None:
                normalized_length = raw_content_length.strip()
                if not re.fullmatch(r"[0-9]+", normalized_length):
                    raise ValueError("GNS3 returned an invalid PCAP Content-Length")
                declared_length = int(normalized_length)
                if declared_length > max_bytes:
                    raise GNS3LinkCaptureTooLargeError(
                        "GNS3 PCAP exceeds the configured byte limit"
                    )

            async for chunk in response.aiter_bytes(chunk_size=64 * 1024):
                if total + len(chunk) > max_bytes:
                    raise GNS3LinkCaptureTooLargeError(
                        "GNS3 PCAP exceeds the configured byte limit"
                    )
                write_task = asyncio.create_task(asyncio.to_thread(destination.write, chunk))
                try:
                    written = await asyncio.shield(write_task)
                except asyncio.CancelledError:
                    try:
                        await asyncio.shield(write_task)
                    except Exception:
                        pass
                    raise
                if written != len(chunk):
                    raise OSError("The local PCAP staging file accepted a short write")
                digest.update(chunk)
                total += len(chunk)

        if total == 0:
            raise ValueError("GNS3 returned an empty PCAP file")
        if declared_length is not None and declared_length != total:
            raise ValueError("GNS3 PCAP byte count did not match Content-Length")
        return total, digest.hexdigest()

    async def stream_link_capture(
        self,
        project_id: str,
        link_id: str,
        destination: BinaryIO,
        *,
        max_bytes: int,
        timeout: float,
    ) -> tuple[int, str, str, str | None]:
        """Stream a live PCAP with a wall-clock deadline and byte cap.

        The result contains only locally written bytes, their digest, and a bounded
        termination reason. A timeout or upstream transport error after data arrives
        returns the available partial bytes; cancellation still propagates.
        """
        project_id = _canonical_snapshot_uuid(project_id, "project_id")
        link_id = _canonical_snapshot_uuid(link_id, "link_id")
        if type(max_bytes) is not int or not 1 <= max_bytes <= 100 * 1024**3:
            raise ValueError("Live link capture max_bytes is outside its supported range")
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, int | float)
            or not 5 <= timeout <= 7_200
        ):
            raise ValueError("Live link capture timeout is outside its supported range")

        await self._ensure_authenticated()
        url = (
            f"{self.base_url}/v3/projects/{quote(project_id, safe='')}"
            f"/links/{quote(link_id, safe='')}/capture/stream"
        )
        headers = {
            **self._headers(),
            "Accept": "application/vnd.tcpdump.pcap",
            "Accept-Encoding": "identity",
        }
        digest = hashlib.sha256()
        total = 0
        source_error_type: str | None = None

        async def _consume() -> str:
            nonlocal total
            async with self.client.stream(
                "GET",
                url,
                headers=headers,
                timeout=httpx.Timeout(None, connect=10.0),
            ) as response:
                response.raise_for_status()
                if response.status_code != 200:
                    raise ValueError("GNS3 returned an unexpected status for live PCAP streaming")
                content_type = response.headers.get("Content-Type", "").split(";", 1)[0]
                if content_type.strip().casefold() != "application/vnd.tcpdump.pcap":
                    raise ValueError("GNS3 returned an unexpected live PCAP content type")
                content_encoding = response.headers.get("Content-Encoding", "identity")
                if content_encoding.strip().casefold() not in {"", "identity"}:
                    raise ValueError("GNS3 returned an encoded PCAP despite identity encoding")

                async for chunk in response.aiter_bytes(chunk_size=64 * 1024):
                    if not chunk:
                        continue
                    remaining = max_bytes - total
                    if remaining <= 0:
                        return "byte_limit"
                    bounded_chunk = chunk[:remaining]
                    write_task = asyncio.create_task(
                        asyncio.to_thread(destination.write, bounded_chunk)
                    )
                    try:
                        written = await asyncio.shield(write_task)
                    except asyncio.CancelledError:
                        try:
                            await asyncio.shield(write_task)
                        except Exception:
                            pass
                        raise
                    if written != len(bounded_chunk):
                        raise OSError("The local live PCAP staging file accepted a short write")
                    digest.update(bounded_chunk)
                    total += len(bounded_chunk)
                    if len(bounded_chunk) < len(chunk) or total >= max_bytes:
                        return "byte_limit"
            return "upstream_eof"

        try:
            termination_reason = await asyncio.wait_for(_consume(), timeout=float(timeout))
        except asyncio.TimeoutError:
            if total == 0:
                raise
            termination_reason = "deadline"
        except httpx.TransportError as exc:
            if total == 0:
                raise
            termination_reason = "upstream_error"
            source_error_type = type(exc).__name__

        if total == 0:
            raise ValueError("GNS3 returned an empty live PCAP stream")
        return total, digest.hexdigest(), termination_reason, source_error_type

    async def _post_node_lifecycle(
        self,
        action: str,
        project_id: str,
        node_id: str,
        *,
        expected_node_id: str | None,
        max_response_bytes: int | None,
        timeout: float | None,
    ) -> Dict[str, Any]:
        if expected_node_id is None:
            if max_response_bytes is not None or timeout is not None:
                raise ValueError("Bounded node lifecycle calls require an expected_node_id")
            response = await self.client.post(
                f"{self.base_url}/v3/projects/{project_id}/nodes/{node_id}/{action}",
                headers=self._headers(),
                json={},
            )
            response.raise_for_status()
            if response.status_code == 204 or not response.content:
                return {}
            return response.json()

        project_id = _canonical_snapshot_uuid(project_id, "project_id")
        node_id = _canonical_snapshot_uuid(node_id, "node_id")
        expected_node_id = _canonical_snapshot_uuid(expected_node_id, "expected_node_id")
        if node_id != expected_node_id:
            raise ValueError("The expected node identity does not match the lifecycle target")
        response_limit = (
            _NODE_LIFECYCLE_RESPONSE_MAX_BYTES
            if max_response_bytes is None
            else max_response_bytes
        )
        deadline = (
            asyncio.get_running_loop().time() + timeout if timeout is not None else None
        )
        try:
            payload, _etag = await self._request_bounded_json_with_etag(
                "POST",
                f"{self.base_url}/v3/projects/{quote(project_id, safe='')}"
                f"/nodes/{quote(node_id, safe='')}/{action}",
                headers=self._headers(),
                max_response_bytes=response_limit,
                json_body={},
                expected_status=200,
                additional_expected_statuses=(204,),
                empty_response_statuses=(204,),
                expected_status_error_factory=lambda status: GNS3NodeLifecycleResponseError(
                    "unexpected_success_status", status
                ),
                expected_content_type="application/json",
                timeout=timeout,
            )
        except GNS3NodeLifecycleResponseError:
            raise
        except GNS3ResponseTooLargeError as exc:
            raise GNS3NodeLifecycleResponseError("response_too_large", 200) from exc
        except (json.JSONDecodeError, UnicodeError) as exc:
            raise GNS3NodeLifecycleResponseError("response_parse_error", 200) from exc
        except ValueError as exc:
            raise GNS3NodeLifecycleResponseError("response_representation_invalid", 200) from exc
        response_status = 200
        if payload is _BOUNDED_EMPTY_RESPONSE:
            response_status = 204
            readback_timeout = timeout
            if deadline is not None:
                readback_timeout = deadline - asyncio.get_running_loop().time()
                if readback_timeout <= 0:
                    raise GNS3NodeLifecycleResponseError("readback_timeout", response_status)
            try:
                payload, _etag = await self._request_bounded_json_with_etag(
                    "GET",
                    f"{self.base_url}/v3/projects/{quote(project_id, safe='')}"
                    f"/nodes/{quote(node_id, safe='')}",
                    headers=self._headers(),
                    max_response_bytes=response_limit,
                    expected_status=200,
                    expected_content_type="application/json",
                    timeout=readback_timeout,
                )
            except GNS3ResponseTooLargeError as exc:
                raise GNS3NodeLifecycleResponseError(
                    "response_too_large", response_status
                ) from exc
            except (asyncio.TimeoutError, httpx.TimeoutException) as exc:
                raise GNS3NodeLifecycleResponseError("readback_timeout", response_status) from exc
            except (json.JSONDecodeError, UnicodeError) as exc:
                raise GNS3NodeLifecycleResponseError("response_parse_error", response_status) from exc
            except ValueError as exc:
                raise GNS3NodeLifecycleResponseError(
                    "response_representation_invalid", response_status
                ) from exc
            except Exception as exc:
                raise GNS3NodeLifecycleResponseError("readback_failed", response_status) from exc
        if not isinstance(payload, dict):
            raise GNS3NodeLifecycleResponseError("response_schema_mismatch", response_status)
        raw_node_id = payload.get("node_id")
        if not isinstance(raw_node_id, str):
            raise GNS3NodeLifecycleResponseError("resource_identity_invalid", response_status)
        try:
            response_node_id = str(UUID(raw_node_id))
        except ValueError as exc:
            raise GNS3NodeLifecycleResponseError(
                "resource_identity_invalid", response_status
            ) from exc
        if response_node_id != expected_node_id:
            raise GNS3NodeLifecycleResponseError("response_identity_mismatch", response_status)
        payload["node_id"] = response_node_id
        return payload

    @guard_controller_mutation
    async def start_node(
        self,
        project_id: str,
        node_id: str,
        *,
        expected_node_id: str | None = None,
        max_response_bytes: int | None = None,
        timeout: float | None = None,
    ) -> Dict[str, Any]:
        """POST node start; optionally bound and validate one exact Node response."""
        return await self._post_node_lifecycle(
            "start",
            project_id,
            node_id,
            expected_node_id=expected_node_id,
            max_response_bytes=max_response_bytes,
            timeout=timeout,
        )

    @guard_controller_mutation
    async def stop_node(
        self,
        project_id: str,
        node_id: str,
        *,
        expected_node_id: str | None = None,
        max_response_bytes: int | None = None,
        timeout: float | None = None,
    ) -> Dict[str, Any]:
        """POST node stop; optionally bound and validate one exact Node response."""
        return await self._post_node_lifecycle(
            "stop",
            project_id,
            node_id,
            expected_node_id=expected_node_id,
            max_response_bytes=max_response_bytes,
            timeout=timeout,
        )

    @guard_controller_mutation
    async def suspend_node(self, project_id: str, node_id: str) -> Dict[str, Any]:
        """POST /v3/projects/{id}/nodes/{node_id}/suspend - suspend a node"""
        response = await self.client.post(
            f"{self.base_url}/v3/projects/{project_id}/nodes/{node_id}/suspend",
            headers=self._headers(),
            json={},
        )
        response.raise_for_status()
        # Handle empty response (204 No Content)
        if response.status_code == 204 or not response.content:
            return {}
        return response.json()

    @guard_controller_mutation
    async def reload_node(self, project_id: str, node_id: str) -> Dict[str, Any]:
        """POST /v3/projects/{id}/nodes/{node_id}/reload - reload a node"""
        response = await self.client.post(
            f"{self.base_url}/v3/projects/{project_id}/nodes/{node_id}/reload",
            headers=self._headers(),
            json={},
        )
        response.raise_for_status()
        # Handle empty response (204 No Content)
        if response.status_code == 204 or not response.content:
            return {}
        return response.json()

    @guard_controller_mutation
    async def reset_node_console(self, project_id: str, node_id: str) -> None:
        """POST /v3/projects/{id}/nodes/{node_id}/console/reset - reset one console.

        The controller waits up to 240 seconds for the compute. Use a slightly
        larger read timeout so a successful upstream reset is not cut off at
        HTTPX's default timeout.
        """
        response = await self.client.post(
            f"{self.base_url}/v3/projects/{project_id}/nodes/{node_id}/console/reset",
            headers=self._headers(),
            timeout=httpx.Timeout(250.0, connect=10.0),
        )
        if response.status_code != 204:
            response.raise_for_status()
            raise ValueError("GNS3 console reset returned an unexpected status")

    @guard_controller_mutation
    async def duplicate_node(
        self, project_id: str, node_id: str, *, x: int, y: int, z: int
    ) -> Dict[str, Any]:
        """POST /v3/projects/{id}/nodes/{node_id}/duplicate with bounded response.

        The compute can copy a node working directory, so allow a longer read
        timeout. The request is deliberately sent once; callers reconcile the
        node inventory if the response is lost or malformed.
        """
        response_cap = 2 * 1024 * 1024
        headers = self._headers()
        headers["Accept-Encoding"] = "identity"
        async with self.client.stream(
            "POST",
            f"{self.base_url}/v3/projects/{project_id}/nodes/{node_id}/duplicate",
            headers=headers,
            json={"x": x, "y": y, "z": z},
            timeout=httpx.Timeout(300.0, connect=10.0),
        ) as response:
            if response.status_code != 201:
                response.raise_for_status()
                raise ValueError("GNS3 node duplicate returned an unexpected status")
            encoding = response.headers.get("Content-Encoding", "identity").strip().casefold()
            if encoding not in {"", "identity"}:
                raise ValueError("GNS3 returned a compressed node duplicate response")
            content_length = response.headers.get("Content-Length")
            if content_length is not None:
                try:
                    declared_length = int(content_length)
                except ValueError:
                    declared_length = -1
                if declared_length > response_cap:
                    raise GNS3ResponseTooLargeError(
                        "GNS3 node duplicate response exceeded the configured byte limit"
                    )
            body = bytearray()
            async for chunk in response.aiter_bytes():
                if len(body) + len(chunk) > response_cap:
                    raise GNS3ResponseTooLargeError(
                        "GNS3 node duplicate response exceeded the configured byte limit"
                    )
                body.extend(chunk)
        result = json.loads(body.decode("utf-8"))
        if not isinstance(result, dict):
            raise ValueError("GNS3 node duplicate response is not an object")
        return result

    @guard_controller_mutation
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
        """
        if expected_node_id is not None:
            project_id = _canonical_snapshot_uuid(project_id, "project_id")
            node_id = _canonical_snapshot_uuid(node_id, "node_id")
            expected_node_id = _canonical_snapshot_uuid(expected_node_id, "expected_node_id")
            if node_id != expected_node_id:
                raise ValueError("The expected node identity does not match the update target")
            response_limit = (
                8 * 1024 * 1024
                if max_response_bytes is None
                else max_response_bytes
            )
            try:
                payload, _etag = await self._request_bounded_json_with_etag(
                    "PUT",
                    f"{self.base_url}/v3/projects/{quote(project_id, safe='')}"
                    f"/nodes/{quote(node_id, safe='')}",
                    headers=self._headers(if_match=if_match),
                    max_response_bytes=response_limit,
                    json_body=properties,
                    expected_status=200,
                    expected_status_error_factory=lambda status: GNS3NodeUpdateResponseError(
                        "unexpected_success_status", status
                    ),
                    expected_content_type="application/json",
                    timeout=timeout,
                )
            except GNS3NodeUpdateResponseError:
                raise
            except GNS3ResponseTooLargeError as exc:
                raise GNS3NodeUpdateResponseError("response_too_large", 200) from exc
            except (json.JSONDecodeError, UnicodeError) as exc:
                raise GNS3NodeUpdateResponseError("response_parse_error", 200) from exc
            except ValueError as exc:
                raise GNS3NodeUpdateResponseError("response_representation_invalid", 200) from exc
            if not isinstance(payload, dict):
                raise GNS3NodeUpdateResponseError("response_schema_mismatch", 200)
            raw_node_id = payload.get("node_id")
            if not isinstance(raw_node_id, str):
                raise GNS3NodeUpdateResponseError("resource_identity_invalid", 200)
            try:
                response_node_id = str(UUID(raw_node_id))
            except ValueError as exc:
                raise GNS3NodeUpdateResponseError("resource_identity_invalid", 200) from exc
            if response_node_id != expected_node_id:
                raise GNS3NodeUpdateResponseError("response_identity_mismatch", 200)
            payload["node_id"] = response_node_id
            return payload

        if max_response_bytes is not None or timeout is not None:
            raise ValueError("Bounded node updates require an expected_node_id")
        response = await self.client.put(
            f"{self.base_url}/v3/projects/{project_id}/nodes/{node_id}",
            headers=self._headers(if_match=if_match),
            json=properties,
        )
        response.raise_for_status()
        return response.json()

    @guard_controller_mutation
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
            max_response_bytes: Decoded response limit; defaults to 512 KiB

        Successful responses require HTTP 201, a JSON object, and a valid link_id UUID.
        """
        endpoints = link_spec.get("nodes") if isinstance(link_spec, dict) else None
        if isinstance(endpoints, list) and any(
            isinstance(endpoint, dict) and endpoint.get("port") == "auto"
            for endpoint in endpoints
        ):
            await self.require_controller_release_feature("link_port_auto")
        response_limit = (
            _LINK_CREATE_RESPONSE_MAX_BYTES
            if max_response_bytes is None
            else max_response_bytes
        )
        try:
            payload, _etag = await self._request_bounded_json_with_etag(
                "POST",
                f"{self.base_url}/v3/projects/{project_id}/links",
                headers=self._headers(),
                max_response_bytes=response_limit,
                json_body=link_spec,
                expected_status=201,
                expected_status_error_factory=lambda status: GNS3LinkCreateResponseError(
                    "unexpected_success_status", status
                ),
                expected_content_type="application/json",
                timeout=timeout,
            )
            if not isinstance(payload, dict):
                raise GNS3LinkCreateResponseError("response_schema_mismatch", 201)
            raw_link_id = payload.get("link_id")
            if not isinstance(raw_link_id, str):
                raise GNS3LinkCreateResponseError("resource_identity_invalid", 201)
            try:
                payload["link_id"] = str(UUID(raw_link_id))
            except ValueError as exc:
                raise GNS3LinkCreateResponseError("resource_identity_invalid", 201) from exc
            return payload
        except GNS3LinkCreateResponseError:
            raise
        except GNS3ResponseTooLargeError as exc:
            raise GNS3LinkCreateResponseError("response_too_large", 201) from exc
        except (json.JSONDecodeError, UnicodeError) as exc:
            raise GNS3LinkCreateResponseError("response_parse_error", 201) from exc
        except ValueError as exc:
            raise GNS3LinkCreateResponseError("response_representation_invalid", 201) from exc
        except Exception as e:
            raise RuntimeError(f"Failed to create link: {self._extract_error(e)}") from e

    @guard_controller_mutation
    async def delete_link(self, project_id: str, link_id: str, timeout: float = 10.0) -> None:
        """DELETE /v3/projects/{id}/links/{link_id} - delete a link

        Args:
            project_id: Project ID
            link_id: Link ID to delete
            timeout: Operation timeout in seconds
        """
        try:
            response = await self.client.delete(
                f"{self.base_url}/v3/projects/{project_id}/links/{link_id}",
                headers=self._headers(),
                timeout=timeout,
            )
            response.raise_for_status()
        except Exception as e:
            raise RuntimeError(f"Failed to delete link {link_id}: {self._extract_error(e)}") from e

    @guard_controller_mutation
    async def delete_node(self, project_id: str, node_id: str) -> None:
        """DELETE /v3/projects/{id}/nodes/{node_id} - delete a node"""
        response = await self.client.delete(
            f"{self.base_url}/v3/projects/{project_id}/nodes/{node_id}", headers=self._headers()
        )
        response.raise_for_status()

    async def get_image(
        self,
        image_path: str,
        *,
        max_response_bytes: int = 512 * 1024,
        timeout: float = 10.0,
    ) -> Dict[str, Any]:
        """Read one exact controller image path with bounded JSON and timeout."""
        image_path = self._validate_controller_image_path(image_path)
        if (
            type(max_response_bytes) is not int
            or not 1 <= max_response_bytes <= 1024 * 1024
        ):
            raise ValueError("GNS3 image detail response limit must be from 1 byte to 1 MiB")
        if (
            not isinstance(timeout, int | float)
            or isinstance(timeout, bool)
            or not 1 <= timeout <= 30
        ):
            raise ValueError("GNS3 image detail timeout must be from 1 to 30 seconds")
        await self._ensure_authenticated()
        encoded_path = quote(image_path, safe="/")
        try:
            payload, _etag = await self._request_bounded_json_with_etag(
                "GET",
                f"{self.base_url}/v3/images/{encoded_path}",
                headers=self._headers(),
                max_response_bytes=max_response_bytes,
                expected_status=200,
                expected_content_type="application/json",
                timeout=float(timeout),
            )
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 404:
                raise GNS3ImageNotFoundError() from None
            raise RuntimeError(self._extract_error(exc)) from None
        except Exception as exc:
            raise RuntimeError(self._extract_error(exc)) from None
        if not isinstance(payload, dict):
            raise ValueError("GNS3 image detail response must be a JSON object")
        if payload.get("path") != image_path:
            raise ValueError("GNS3 image detail response path did not match the requested path")
        return payload

    @guard_controller_mutation
    async def delete_image(self, image_path: str, *, timeout: float = 15.0) -> None:
        """Delete one exact controller image path with a single bodyless 204 request."""
        image_path = self._validate_controller_image_path(image_path)
        if image_path.strip("/") == "prune":
            raise ValueError("GNS3 image path collides with the global image-prune route")
        if (
            not isinstance(timeout, int | float)
            or isinstance(timeout, bool)
            or not 1 <= timeout <= 30
        ):
            raise ValueError("GNS3 image delete timeout must be from 1 to 30 seconds")
        await self._ensure_authenticated()
        encoded_path = quote(image_path, safe="/")
        result = await self._request_bodyless_204(
            "DELETE",
            f"{self.base_url}/v3/images/{encoded_path}",
            max_response_bytes=4 * 1024,
            timeout=float(timeout),
        )
        if result is not None:
            category, status = result
            status_suffix = f" with HTTP {status}" if status is not None else ""
            raise RuntimeError(
                f"GNS3 image delete was not acknowledged ({category}{status_suffix})"
            )

    async def get_images(
        self,
        image_type: str | None = None,
        availability: str | None = None,
        name: str | None = None,
        *,
        max_response_bytes: int | None = None,
    ) -> List[Dict[str, Any]]:
        """GET /v3/images - list images indexed by the GNS3 controller.

        This API inventory is not scoped to an individual compute. The current
        public Image schema does not include a compute_id. Responses are bounded
        to 8 MiB by default; callers may request a smaller limit.
        """
        params = {
            key: value
            for key, value in {
                "image_type": image_type,
                "availability": availability,
                "name": name,
            }.items()
            if value is not None
        }
        if max_response_bytes is None:
            max_response_bytes = _MAX_BOUNDED_JSON_RESPONSE_BYTES
        return await self._get_json(
            f"{self.base_url}/v3/images",
            headers=self._headers(),
            params=params,
            max_response_bytes=max_response_bytes,
        )

    @guard_controller_mutation
    async def start_image_sync_job(
        self,
        *,
        dry_run: bool,
        force_checksum: bool,
        timeout: float = 35.0,
    ) -> Dict[str, Any]:
        """Queue one controller-wide image catalog reconciliation job."""
        if type(dry_run) is not bool or type(force_checksum) is not bool:
            raise ValueError("Image sync flags must be booleans")
        if not isinstance(timeout, int | float) or isinstance(timeout, bool) or not 1 <= timeout <= 60:
            raise ValueError("Image sync dispatch timeout must be between 1 and 60 seconds")
        payload, _etag = await self._request_bounded_json_with_etag(
            "POST",
            f"{self.base_url}/v3/images/sync",
            headers=self._headers(),
            max_response_bytes=128 * 1024,
            json_body={"dry_run": dry_run, "force_checksum": force_checksum},
            expected_status=202,
            expected_content_type="application/json",
            timeout=float(timeout),
        )
        if not isinstance(payload, dict):
            raise ValueError("GNS3 image sync response must be a JSON object")
        return payload

    async def get_image_sync_job(
        self,
        job_id: str,
        *,
        offset: int = 0,
        limit: int = 100,
        max_response_bytes: int = 768 * 1024,
    ) -> Dict[str, Any]:
        """Read one controller image sync job and a bounded page of error details."""
        if not isinstance(job_id, str) or not job_id:
            raise ValueError("Image sync job ID must be a non-empty string")
        if type(offset) is not int or not 0 <= offset <= 100_000:
            raise ValueError("Image sync offset must be an integer from 0 to 100000")
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("Image sync page size must be an integer from 1 to 100")
        if (
            type(max_response_bytes) is not int
            or not 1 <= max_response_bytes <= 1024 * 1024
        ):
            raise ValueError("Image sync response limit must be between 1 byte and 1 MiB")
        encoded_job_id = quote(job_id, safe="")
        payload = await self._get_json(
            f"{self.base_url}/v3/images/sync/jobs/{encoded_job_id}",
            headers=self._headers(),
            params={"offset": str(offset), "limit": str(limit)},
            max_response_bytes=max_response_bytes,
        )
        if not isinstance(payload, dict):
            raise ValueError("GNS3 image sync job response must be a JSON object")
        return payload

    @guard_controller_mutation
    async def create_qemu_image(self, image_path: str, options: Dict[str, Any]) -> Dict[str, Any]:
        """POST /v3/images/qemu/{image_path} - create a blank QEMU catalog image."""
        encoded_path = quote(image_path, safe="")
        result = await self._request_bounded_json_response(
            "POST",
            f"{self.base_url}/v3/images/qemu/{encoded_path}",
            headers=self._headers(),
            json_body=options,
            max_response_bytes=_MAX_MUTATION_JSON_RESPONSE_BYTES,
            allow_empty=True,
        )
        if result is None:
            return {}
        if not isinstance(result, dict):
            raise ValueError("GNS3 QEMU image create response must be a JSON object")
        return result

    @guard_controller_mutation
    async def create_qemu_node_disk_image(
        self, project_id: str, node_id: str, disk_name: str, options: Dict[str, Any]
    ) -> None:
        """POST /v3/projects/{id}/nodes/{node_id}/qemu/disk_image/{disk_name}."""
        encoded_project_id, encoded_node_id, encoded_disk_name = (
            quote(segment, safe="") for segment in (project_id, node_id, disk_name)
        )
        await self._request_bounded_response_bytes(
            "POST",
            f"{self.base_url}/v3/projects/{encoded_project_id}/nodes/{encoded_node_id}/qemu/disk_image/{encoded_disk_name}",
            headers=self._headers(),
            json_body=options,
            max_response_bytes=_MAX_MUTATION_ACK_RESPONSE_BYTES,
        )

    @guard_controller_mutation
    async def resize_qemu_node_disk_image(
        self, project_id: str, node_id: str, disk_name: str, extend_mb: int
    ) -> None:
        """PUT /v3/projects/{id}/nodes/{node_id}/qemu/disk_image/{disk_name}."""
        encoded_project_id, encoded_node_id, encoded_disk_name = (
            quote(segment, safe="") for segment in (project_id, node_id, disk_name)
        )
        await self._request_bounded_response_bytes(
            "PUT",
            f"{self.base_url}/v3/projects/{encoded_project_id}/nodes/{encoded_node_id}/qemu/disk_image/{encoded_disk_name}",
            headers=self._headers(),
            json_body={"extend": extend_mb},
            max_response_bytes=_MAX_MUTATION_ACK_RESPONSE_BYTES,
        )

    @guard_controller_mutation
    async def delete_qemu_node_disk_image(self, project_id: str, node_id: str, disk_name: str) -> None:
        """DELETE /v3/projects/{id}/nodes/{node_id}/qemu/disk_image/{disk_name}."""
        encoded_project_id, encoded_node_id, encoded_disk_name = (
            quote(segment, safe="") for segment in (project_id, node_id, disk_name)
        )
        await self._request_bounded_response_bytes(
            "DELETE",
            f"{self.base_url}/v3/projects/{encoded_project_id}/nodes/{encoded_node_id}/qemu/disk_image/{encoded_disk_name}",
            headers=self._headers(),
            max_response_bytes=_MAX_MUTATION_ACK_RESPONSE_BYTES,
        )

    async def get_node_files(
        self,
        project_id: str,
        node_id: str,
        recursive: bool = False,
        *,
        max_response_bytes: int = 4 * 1024 * 1024,
        max_entries: int = 10_000,
    ) -> List[Dict[str, Any]]:
        """GET node working-directory files with byte and entry caps."""
        if max_response_bytes is None:
            raise ValueError("node file inventory requires an explicit response byte limit")
        if type(max_entries) is not int or not 1 <= max_entries <= 100_000:
            raise ValueError("max_entries must be an integer from 1 to 100000")
        result = await self._get_json(
            f"{self.base_url}/v3/projects/{quote(project_id, safe='')}/nodes/{quote(node_id, safe='')}/files",
            headers=self._headers(),
            params={"recursive": str(recursive).lower()},
            max_response_bytes=max_response_bytes,
        )
        if not isinstance(result, list) or any(not isinstance(item, dict) for item in result):
            raise ValueError("GNS3 node file inventory response must be a JSON array of objects")
        if len(result) > max_entries:
            raise GNS3ResponseTooLargeError(
                "GNS3 node file inventory exceeded the configured entry limit"
            )
        return result

    async def get_image_compatibility_catalog(
        self,
        *,
        max_response_bytes: int | None = None,
        timeout: float | None = None,
    ) -> Dict[str, Any]:
        """GET the compatibility catalog through the shared bounded JSON reader."""
        if timeout is not None and (
            not isinstance(timeout, int | float)
            or isinstance(timeout, bool)
            or not 1 <= timeout <= 60
        ):
            raise ValueError("Image compatibility request timeout must be between 1 and 60 seconds")
        if max_response_bytes is None:
            max_response_bytes = _MAX_BOUNDED_JSON_RESPONSE_BYTES
        payload = await self._request_bounded_json_response(
            "GET",
            f"{self.base_url}/v3/images/compatibility/catalog",
            headers=self._headers(),
            timeout=float(timeout) if timeout is not None else None,
            max_response_bytes=max_response_bytes,
        )
        if not isinstance(payload, dict):
            raise ValueError("GNS3 image compatibility catalog must be a JSON object")
        return payload

    async def check_image_compatibility(
        self,
        checksums: List[str],
        *,
        max_response_bytes: int | None = None,
        timeout: float | None = None,
    ) -> List[Dict[str, Any]]:
        """POST checksum compatibility lookup through the shared bounded JSON reader."""
        if timeout is not None and (
            not isinstance(timeout, int | float)
            or isinstance(timeout, bool)
            or not 1 <= timeout <= 60
        ):
            raise ValueError("Image compatibility request timeout must be between 1 and 60 seconds")
        if (
            type(checksums) is not list
            or not 1 <= len(checksums) <= 1_000
            or any(
                not isinstance(checksum, str)
                or re.fullmatch(r"[a-fA-F0-9]{32}", checksum) is None
                for checksum in checksums
            )
        ):
            raise ValueError("Image compatibility requires 1 to 1000 MD5 checksums")
        if max_response_bytes is None:
            max_response_bytes = _MAX_BOUNDED_JSON_RESPONSE_BYTES
        payload = await self._request_bounded_json_response(
            "POST",
            f"{self.base_url}/v3/images/compatibility",
            headers=self._headers(),
            json_body={"checksums": checksums},
            timeout=float(timeout) if timeout is not None else None,
            max_response_bytes=max_response_bytes,
        )
        if not isinstance(payload, list) or any(not isinstance(item, dict) for item in payload):
            raise ValueError("GNS3 image compatibility response must be an array of objects")
        return payload

    @guard_controller_mutation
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
        """Stream a local image file to POST /v3/images/upload/{image_path}."""
        if file_size <= 0:
            raise ValueError("Image file is empty")
        if expected_sha256 is not None and re.fullmatch(r"[a-fA-F0-9]{64}", expected_sha256) is None:
            raise ValueError("Expected image SHA-256 must be exactly 64 hexadecimal characters")
        if expected_md5 is not None and re.fullmatch(r"[a-fA-F0-9]{32}", expected_md5) is None:
            raise ValueError("Expected image MD5 must be exactly 32 hexadecimal characters")
        expected_sha256 = expected_sha256.casefold() if expected_sha256 is not None else None
        expected_md5 = expected_md5.casefold() if expected_md5 is not None else None
        await asyncio.to_thread(image_file.seek, 0)

        async def content_stream():
            remaining = file_size
            sha256 = hashlib.sha256()
            md5 = hashlib.md5(usedforsecurity=False) if expected_md5 is not None else None
            while remaining:
                chunk = await asyncio.to_thread(image_file.read, min(1024 * 1024, remaining))
                if not chunk:
                    raise OSError("Image file changed or ended before the upload completed")
                if len(chunk) > remaining:
                    raise OSError("Image file grew while the upload was in progress")
                remaining -= len(chunk)
                sha256.update(chunk)
                if md5 is not None:
                    md5.update(chunk)
                yield chunk
            if await asyncio.to_thread(image_file.read, 1):
                raise OSError("Image file grew while the upload was in progress")
            if expected_sha256 is not None and not hmac.compare_digest(
                sha256.hexdigest(), expected_sha256
            ):
                raise OSError("Image file contents changed while the upload was in progress")
            if md5 is not None:
                assert expected_md5 is not None
                if not hmac.compare_digest(md5.hexdigest(), expected_md5):
                    raise OSError("Image file contents changed while the upload was in progress")

        encoded_filename = quote(filename, safe="")
        headers = {
            **self._headers(),
            "Content-Type": "application/octet-stream",
            "Content-Length": str(file_size),
        }
        if expected_md5 is not None:
            # GNS3 v3.1.0a7 uses this optional header to reject known duplicates before
            # consuming the binary request body; the server still verifies the body MD5.
            headers["X-MD5-Checksum"] = expected_md5
        result = await self._request_bounded_json_response(
            "POST",
            f"{self.base_url}/v3/images/upload/{encoded_filename}",
            headers=headers,
            params={"install_appliances": install_appliances},
            content=content_stream(),
            timeout=timeout,
            max_response_bytes=_MAX_MUTATION_JSON_RESPONSE_BYTES,
        )
        return result

    async def get_appliances(
        self, *, max_response_bytes: int | None = None
    ) -> List[Dict[str, Any]]:
        """GET /v3/appliances?update=false with a bounded local catalog response."""
        if max_response_bytes is None:
            max_response_bytes = _MAX_BOUNDED_JSON_RESPONSE_BYTES
        return await self._get_json(
            f"{self.base_url}/v3/appliances",
            headers=self._headers(),
            params={"update": "false"},
            max_response_bytes=max_response_bytes,
        )

    @guard_controller_mutation
    async def sync_appliance_registry(self) -> List[Dict[str, Any]]:
        """Update the local appliance registry through its audited mutative GET."""
        api_version = self.api_version
        if api_version not in {2, 3}:
            raise GNS3ApiVersionUnsupportedError(api_version, "appliance_registry_sync")
        feature = f"appliance_registry_sync_v{api_version}"
        await self.require_controller_release_feature(feature)
        update_value = "yes" if api_version == 2 else "true"
        result = await self._request_bounded_json_response(
            "GET",
            f"{self.base_url}/v3/appliances",
            headers=self._headers(),
            params={"update": update_value},
            timeout=35.0,
            max_response_bytes=8 * 1024 * 1024,
            expected_statuses=(200,),
        )
        if not isinstance(result, list) or any(not isinstance(item, dict) for item in result):
            raise ValueError("GNS3 appliance registry response must be an array of objects")
        return result

    async def get_appliance(
        self, appliance_id: str, *, max_response_bytes: int | None = None
    ) -> Dict[str, Any]:
        """GET /v3/appliances/{appliance_id} with a bounded definition response."""
        if max_response_bytes is None:
            max_response_bytes = _MAX_BOUNDED_JSON_RESPONSE_BYTES
        encoded_appliance_id = quote(appliance_id, safe="")
        return await self._get_json(
            f"{self.base_url}/v3/appliances/{encoded_appliance_id}",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )

    @guard_controller_mutation
    async def install_appliance(
        self, appliance_id: str, version: str | None = None
    ) -> Dict[str, Any] | None:
        """POST /v3/appliances/{appliance_id}/install - create a template."""
        encoded_appliance_id = quote(appliance_id, safe="")
        params = {"version": version} if version is not None else {}
        result = await self._request_bounded_json_response(
            "POST",
            f"{self.base_url}/v3/appliances/{encoded_appliance_id}/install",
            headers=self._headers(),
            params=params,
            max_response_bytes=_MAX_MUTATION_JSON_RESPONSE_BYTES,
            expected_statuses=(201, 204),
            empty_response_statuses=(204,),
        )
        return result

    @guard_controller_mutation
    async def install_image_templates(self) -> Dict[str, Any] | None:
        """POST /v3/images/install - create templates from matching image checksums."""
        result = await self._request_bounded_json_response(
            "POST",
            f"{self.base_url}/v3/images/install",
            headers=self._headers(),
            max_response_bytes=_MAX_BOUNDED_JSON_RESPONSE_BYTES,
            expected_statuses=(200, 204),
            empty_response_statuses=(204,),
        )
        return result

    async def get_templates(self, *, max_response_bytes: int | None = None) -> List[Dict[str, Any]]:
        """GET /v3/templates - list all templates"""
        await self._ensure_authenticated()
        if max_response_bytes is None:
            max_response_bytes = _MAX_BOUNDED_JSON_RESPONSE_BYTES
        return await self._get_json(
            f"{self.base_url}/v3/templates",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )

    async def get_computes(
        self, name: str | None = None, *, max_response_bytes: int | None = None
    ) -> List[Dict[str, Any]]:
        """GET /v3/computes - list controller-known computes and runtime state."""
        params = {"name": name} if name is not None else None
        if max_response_bytes is None:
            max_response_bytes = _MAX_BOUNDED_JSON_RESPONSE_BYTES
        return await self._get_json(
            f"{self.base_url}/v3/computes",
            headers=self._headers(),
            params=params,
            max_response_bytes=max_response_bytes,
        )

    async def get_compute(
        self, compute_id: str, *, max_response_bytes: int | None = None
    ) -> Dict[str, Any]:
        """GET /v3/computes/{compute_id} - get one compute and its capabilities."""
        encoded_compute_id = quote(compute_id, safe="")
        if max_response_bytes is None:
            max_response_bytes = _MAX_BOUNDED_JSON_RESPONSE_BYTES
        return await self._get_json(
            f"{self.base_url}/v3/computes/{encoded_compute_id}",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )

    async def get_resource_pools(self, *, max_response_bytes: int | None = None) -> List[Dict[str, Any]]:
        """GET /v3/pools - list controller resource pools."""
        return await self._get_json(
            f"{self.base_url}/v3/pools",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )

    async def get_resource_pool(
        self, resource_pool_id: str, *, max_response_bytes: int | None = None
    ) -> Dict[str, Any]:
        """GET /v3/pools/{resource_pool_id} - read one resource pool."""
        encoded_pool_id = quote(resource_pool_id, safe="")
        return await self._get_json(
            f"{self.base_url}/v3/pools/{encoded_pool_id}",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )

    async def get_pool_resources(
        self, resource_pool_id: str, *, max_response_bytes: int | None = None
    ) -> List[Dict[str, Any]]:
        """GET /v3/pools/{resource_pool_id}/resources - list its project members."""
        encoded_pool_id = quote(resource_pool_id, safe="")
        return await self._get_json(
            f"{self.base_url}/v3/pools/{encoded_pool_id}/resources",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )

    async def get_acl_endpoints(
        self, *, max_response_bytes: int | None = None
    ) -> List[Dict[str, Any]]:
        """GET the dynamic, controller-provided ACL endpoint catalog."""
        return await self._get_json(
            f"{self.base_url}/v3/access/acl/endpoints",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )

    async def get_aces(self, *, max_response_bytes: int | None = None) -> List[Dict[str, Any]]:
        """GET /v3/access/acl - list all ACL entries; superadmin bypasses ACE.Audit."""
        return await self._get_json(
            f"{self.base_url}/v3/access/acl",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )

    async def get_ace(
        self, ace_id: str, *, max_response_bytes: int | None = None
    ) -> Dict[str, Any]:
        """GET one ACL entry by exact canonical UUID."""
        canonical_ace_id = self._canonical_access_ace_id(ace_id)
        return await self._get_json(
            f"{self.base_url}/v3/access/acl/{quote(canonical_ace_id, safe='')}",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )

    @guard_controller_mutation
    async def create_ace(self, ace: Dict[str, Any]) -> Dict[str, Any]:
        """POST one strict ACL entry; require exact bounded JSON/201 and never retry."""
        if not isinstance(ace, dict) or set(ace) != {
            "ace_type",
            "path",
            "role_id",
            "user_id",
            "group_id",
            "allowed",
            "propagate",
        }:
            raise ValueError("GNS3 ACL create fields are invalid")
        ace_type = ace.get("ace_type")
        if not isinstance(ace_type, str) or ace_type not in {"user", "group"}:
            raise ValueError("GNS3 ACL entry type is invalid")
        path = ace.get("path")
        if (
            not isinstance(path, str)
            or not path.startswith("/")
            or len(path) > 2048
            or any(ord(char) < 32 or ord(char) == 127 for char in path)
        ):
            raise ValueError("GNS3 ACL path is invalid")
        path.encode("utf-8", errors="strict")
        role_id = self._canonical_access_role_id(ace.get("role_id"))
        user_id = (
            self._canonical_access_group_user_id(ace["user_id"])
            if ace["user_id"] is not None
            else None
        )
        group_id = (
            self._canonical_access_group_id(ace["group_id"])
            if ace["group_id"] is not None
            else None
        )
        if (ace_type == "user" and (user_id is None or group_id is not None)) or (
            ace_type == "group" and (group_id is None or user_id is not None)
        ):
            raise ValueError("GNS3 ACL principal does not match the entry type")
        allowed = ace.get("allowed")
        propagate = ace.get("propagate")
        if type(allowed) is not bool or type(propagate) is not bool:
            raise ValueError("GNS3 ACL policy flags must be explicit booleans")
        body = {
            "ace_type": ace_type,
            "path": path,
            "role_id": role_id,
            "user_id": user_id,
            "group_id": group_id,
            "allowed": allowed,
            "propagate": propagate,
        }
        await self._ensure_authenticated()
        try:
            data, _etag = await self._request_bounded_json_with_etag(
                "POST",
                f"{self.base_url}/v3/access/acl",
                headers=self._headers(),
                max_response_bytes=_ACCESS_ACE_CREATE_RESPONSE_BYTES,
                json_body=body,
                expected_status=201,
                expected_status_error_factory=lambda status: GNS3AccessAceCreateResponseError(
                    "unexpected_status", status
                ),
                expected_content_type="application/json",
                max_request_bytes=_ACCESS_ACE_CREATE_REQUEST_BYTES,
                timeout=httpx.Timeout(connect=5.0, read=15.0, write=5.0, pool=5.0),
            )
        except GNS3AccessAceCreateResponseError:
            raise
        except httpx.HTTPStatusError as exc:
            status = exc.response.status_code
            category = "request_rejected" if 400 <= status < 500 else "unexpected_status"
            raise GNS3AccessAceCreateResponseError(category, status) from None
        except GNS3ResponseTooLargeError:
            raise GNS3AccessAceCreateResponseError("response_too_large", 201) from None
        except (json.JSONDecodeError, UnicodeError):
            raise GNS3AccessAceCreateResponseError("response_parse_error", 201) from None
        except httpx.TimeoutException:
            raise GNS3AccessAceCreateResponseError("timeout") from None
        except Exception:
            raise GNS3AccessAceCreateResponseError("request_error") from None
        if not isinstance(data, dict):
            raise GNS3AccessAceCreateResponseError("response_schema_mismatch", 201)
        return data

    @guard_controller_mutation
    async def update_ace(self, ace_id: str, ace: Dict[str, Any]) -> Dict[str, Any]:
        """PUT one full ACL entry; require bounded JSON/200 and never retry."""
        canonical_ace_id = self._canonical_access_ace_id(ace_id)
        if not isinstance(ace, dict) or set(ace) != {
            "ace_type",
            "path",
            "role_id",
            "user_id",
            "group_id",
            "allowed",
            "propagate",
        }:
            raise ValueError("GNS3 ACL update fields are invalid")
        ace_type = ace.get("ace_type")
        if not isinstance(ace_type, str) or ace_type not in {"user", "group"}:
            raise ValueError("GNS3 ACL entry type is invalid")
        path = ace.get("path")
        if (
            not isinstance(path, str)
            or not path.startswith("/")
            or len(path) > 2048
            or any(ord(char) < 32 or ord(char) == 127 for char in path)
        ):
            raise ValueError("GNS3 ACL path is invalid")
        path.encode("utf-8", errors="strict")
        role_id = self._canonical_access_role_id(ace.get("role_id"))
        user_id = (
            self._canonical_access_group_user_id(ace["user_id"])
            if ace["user_id"] is not None
            else None
        )
        group_id = (
            self._canonical_access_group_id(ace["group_id"])
            if ace["group_id"] is not None
            else None
        )
        if (ace_type == "user" and (user_id is None or group_id is not None)) or (
            ace_type == "group" and (group_id is None or user_id is not None)
        ):
            raise ValueError("GNS3 ACL principal does not match the entry type")
        allowed = ace.get("allowed")
        propagate = ace.get("propagate")
        if (allowed is not None and type(allowed) is not bool) or (
            propagate is not None and type(propagate) is not bool
        ):
            raise ValueError("GNS3 ACL policy flags must be booleans or null")
        body = {
            "ace_type": ace_type,
            "path": path,
            "role_id": role_id,
            "user_id": user_id,
            "group_id": group_id,
            "allowed": allowed,
            "propagate": propagate,
        }
        await self._ensure_authenticated()
        try:
            data, _etag = await self._request_bounded_json_with_etag(
                "PUT",
                f"{self.base_url}/v3/access/acl/{quote(canonical_ace_id, safe='')}",
                headers=self._headers(),
                max_response_bytes=_ACCESS_ACE_CREATE_RESPONSE_BYTES,
                json_body=body,
                expected_status=200,
                expected_status_error_factory=lambda status: GNS3AccessAceUpdateResponseError(
                    "unexpected_status", status
                ),
                expected_content_type="application/json",
                max_request_bytes=_ACCESS_ACE_CREATE_REQUEST_BYTES,
                timeout=httpx.Timeout(connect=5.0, read=15.0, write=5.0, pool=5.0),
            )
        except GNS3AccessAceUpdateResponseError:
            raise
        except httpx.HTTPStatusError as exc:
            status = exc.response.status_code
            category = "request_rejected" if 400 <= status < 500 else "unexpected_status"
            raise GNS3AccessAceUpdateResponseError(category, status) from None
        except GNS3ResponseTooLargeError:
            raise GNS3AccessAceUpdateResponseError("response_too_large", 200) from None
        except (json.JSONDecodeError, UnicodeError):
            raise GNS3AccessAceUpdateResponseError("response_parse_error", 200) from None
        except httpx.TimeoutException:
            raise GNS3AccessAceUpdateResponseError("timeout") from None
        except Exception:
            raise GNS3AccessAceUpdateResponseError("request_error") from None
        if not isinstance(data, dict):
            raise GNS3AccessAceUpdateResponseError("response_schema_mismatch", 200)
        return data

    @guard_controller_mutation
    async def delete_ace(self, ace_id: str) -> None:
        """Delete one ACE by canonical UUID; require exact body-free HTTP 204, never retry."""
        canonical_ace_id = self._canonical_access_ace_id(ace_id)
        await self._ensure_authenticated()
        failure = await self._request_bodyless_204(
            "DELETE",
            f"{self.base_url}/v3/access/acl/{quote(canonical_ace_id, safe='')}",
            max_response_bytes=_ACCESS_ACE_DELETE_RESPONSE_BYTES,
            timeout=httpx.Timeout(connect=5.0, read=15.0, write=5.0, pool=5.0),
        )
        if failure is not None:
            raise GNS3AccessAceDeleteResponseError(*failure)

    @guard_controller_mutation
    async def create_resource_pool(self, name: str) -> Dict[str, Any]:
        """POST /v3/pools - create one resource pool."""
        response = await self.client.post(
            f"{self.base_url}/v3/pools",
            headers=self._headers(),
            json={"name": name},
        )
        response.raise_for_status()
        if response.status_code != 201:
            raise ValueError("GNS3 create resource pool endpoint returned an unexpected status")
        data = response.json()
        if not isinstance(data, dict):
            raise ValueError("GNS3 create resource pool response must be a JSON object")
        return data

    @guard_controller_mutation
    async def update_resource_pool(self, resource_pool_id: str, name: str) -> Dict[str, Any]:
        """PUT /v3/pools/{resource_pool_id} - rename one resource pool."""
        encoded_pool_id = quote(resource_pool_id, safe="")
        response = await self.client.put(
            f"{self.base_url}/v3/pools/{encoded_pool_id}",
            headers=self._headers(),
            json={"name": name},
        )
        response.raise_for_status()
        if response.status_code != 200:
            raise ValueError("GNS3 update resource pool endpoint returned an unexpected status")
        data = response.json()
        if not isinstance(data, dict):
            raise ValueError("GNS3 update resource pool response must be a JSON object")
        return data

    @guard_controller_mutation
    async def delete_resource_pool(self, resource_pool_id: str) -> None:
        """DELETE /v3/pools/{resource_pool_id} - delete one resource pool."""
        encoded_pool_id = quote(resource_pool_id, safe="")
        response = await self.client.delete(
            f"{self.base_url}/v3/pools/{encoded_pool_id}",
            headers=self._headers(),
        )
        response.raise_for_status()
        if response.status_code != 204 or response.content:
            raise ValueError("GNS3 delete resource pool endpoint returned an unexpected response")

    @guard_controller_mutation
    async def add_project_to_resource_pool(self, resource_pool_id: str, project_id: str) -> None:
        """PUT /v3/pools/{resource_pool_id}/resources/{project_id} - add one project."""
        encoded_pool_id = quote(resource_pool_id, safe="")
        encoded_project_id = quote(project_id, safe="")
        response = await self.client.put(
            f"{self.base_url}/v3/pools/{encoded_pool_id}/resources/{encoded_project_id}",
            headers=self._headers(),
        )
        response.raise_for_status()
        if response.status_code != 204 or response.content:
            raise ValueError("GNS3 add project to resource pool endpoint returned an unexpected response")

    @guard_controller_mutation
    async def remove_project_from_resource_pool(self, resource_pool_id: str, project_id: str) -> None:
        """DELETE /v3/pools/{resource_pool_id}/resources/{project_id} - remove one project."""
        encoded_pool_id = quote(resource_pool_id, safe="")
        encoded_project_id = quote(project_id, safe="")
        response = await self.client.delete(
            f"{self.base_url}/v3/pools/{encoded_pool_id}/resources/{encoded_project_id}",
            headers=self._headers(),
        )
        response.raise_for_status()
        if response.status_code != 204 or response.content:
            raise ValueError("GNS3 remove project from resource pool endpoint returned an unexpected response")

    async def get_gns3vm_settings(self, *, max_response_bytes: int | None = None) -> Dict[str, Any]:
        """GET /v3/gns3vm - read controller GNS3 VM settings."""
        return await self._get_json(
            f"{self.base_url}/v3/gns3vm",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )

    async def get_gns3vm_engines(self, *, max_response_bytes: int | None = None) -> List[Dict[str, Any]]:
        """GET /v3/gns3vm/engines - list GNS3 VM engines."""
        return await self._get_json(
            f"{self.base_url}/v3/gns3vm/engines",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )

    async def get_gns3vm_engine_vms(
        self, engine_id: str, *, max_response_bytes: int | None = None
    ) -> List[Dict[str, Any]]:
        """GET /v3/gns3vm/engines/{engine_id}/vms - list VMs for one engine."""
        encoded_engine_id = quote(engine_id, safe="")
        return await self._get_json(
            f"{self.base_url}/v3/gns3vm/engines/{encoded_engine_id}/vms",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )

    @guard_controller_mutation
    async def update_gns3vm_settings(
        self, settings: Dict[str, Any], *, timeout: float | None = None
    ) -> Dict[str, Any]:
        """PUT /v3/gns3vm - replace GNS3 VM settings using a bounded JSON response."""
        if not isinstance(settings, dict):
            raise ValueError("GNS3 VM settings payload must be a JSON object")
        await self._ensure_authenticated()
        data, _etag = await self._request_bounded_json_with_etag(
            "PUT",
            f"{self.base_url}/v3/gns3vm",
            headers=self._headers(),
            max_response_bytes=64 * 1024,
            json_body=settings,
            expected_status=200,
            expected_content_type="application/json",
            timeout=timeout,
        )
        if not isinstance(data, dict):
            raise ValueError("GNS3 VM settings response must be a JSON object")
        return data

    async def get_compute_docker_images(
        self, compute_id: str, *, max_response_bytes: int | None = None
    ) -> List[Dict[str, Any]]:
        """GET /v3/computes/{compute_id}/docker/images - list images on a compute."""
        encoded_compute_id = quote(compute_id, safe="")
        if max_response_bytes is None:
            max_response_bytes = _MAX_BOUNDED_JSON_RESPONSE_BYTES
        return await self._get_json(
            f"{self.base_url}/v3/computes/{encoded_compute_id}/docker/images",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )

    async def get_compute_virtualbox_vms(
        self, compute_id: str, *, max_response_bytes: int | None = None
    ) -> List[Dict[str, Any]]:
        """GET /v3/computes/{compute_id}/virtualbox/vms - list VMs on a compute."""
        encoded_compute_id = quote(compute_id, safe="")
        if max_response_bytes is None:
            max_response_bytes = _MAX_BOUNDED_JSON_RESPONSE_BYTES
        return await self._get_json(
            f"{self.base_url}/v3/computes/{encoded_compute_id}/virtualbox/vms",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )

    async def get_compute_vmware_vms(
        self, compute_id: str, *, max_response_bytes: int | None = None
    ) -> List[Dict[str, Any]]:
        """GET /v3/computes/{compute_id}/vmware/vms - list VMs on a compute."""
        encoded_compute_id = quote(compute_id, safe="")
        if max_response_bytes is None:
            max_response_bytes = _MAX_BOUNDED_JSON_RESPONSE_BYTES
        return await self._get_json(
            f"{self.base_url}/v3/computes/{encoded_compute_id}/vmware/vms",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )

    async def get_compute_network_interfaces(
        self, compute_id: str, *, max_response_bytes: int | None = None
    ) -> List[Dict[str, Any]]:
        """GET the fixed compute network interface endpoint through GNS3's forward route."""
        encoded_compute_id = quote(compute_id, safe="")
        if max_response_bytes is None:
            max_response_bytes = _MAX_BOUNDED_JSON_RESPONSE_BYTES
        return await self._get_json(
            f"{self.base_url}/v3/computes/{encoded_compute_id}/compute/network/interfaces",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )

    async def get_compute_emulator_images(
        self,
        compute_id: str,
        emulator: str,
        *,
        max_response_bytes: int | None = None,
    ) -> List[Dict[str, Any]]:
        """List legacy per-compute image filenames for QEMU, Dynamips, or IOU."""
        if self.api_version != 2:
            raise GNS3ApiVersionUnsupportedError(3, "legacy_compute_image_inventory")
        if emulator not in {"qemu", "dynamips", "iou"}:
            raise ValueError("Unsupported legacy compute image emulator")
        encoded_compute_id = quote(compute_id, safe="")
        if max_response_bytes is None:
            max_response_bytes = _MAX_BOUNDED_JSON_RESPONSE_BYTES
        return await self._get_json(
            f"{self.base_url}/v3/computes/{encoded_compute_id}/{emulator}/images",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )

    @guard_controller_mutation
    async def pull_compute_docker_image(self, compute_id: str, image: str) -> None:
        """POST /v3/computes/{compute_id}/docker/images/pull - start an image pull."""
        encoded_compute_id = quote(compute_id, safe="")
        await self._request_bounded_response_bytes(
            "POST",
            f"{self.base_url}/v3/computes/{encoded_compute_id}/docker/images/pull",
            headers=self._headers(),
            json_body={"image": image},
            max_response_bytes=_MAX_MUTATION_ACK_RESPONSE_BYTES,
        )

    @guard_controller_mutation
    async def load_compute_docker_image(
        self,
        compute_id: str,
        image_file: BinaryIO,
        file_size: int,
        timeout: float,
    ) -> str:
        """Stream a docker save tar archive to one compute and return streamed SHA-256."""
        if file_size <= 0:
            raise ValueError("Docker image archive is empty")
        await asyncio.to_thread(image_file.seek, 0)
        hasher = hashlib.sha256()

        async def content_stream():
            remaining = file_size
            while remaining:
                chunk = await asyncio.to_thread(image_file.read, min(1024 * 1024, remaining))
                if not chunk:
                    raise OSError("Docker archive changed or ended before the load completed")
                remaining -= len(chunk)
                hasher.update(chunk)
                yield chunk
            if await asyncio.to_thread(image_file.read, 1):
                raise OSError("Docker archive grew while the load was in progress")

        encoded_compute_id = quote(compute_id, safe="")
        await self._request_bounded_response_bytes(
            "POST",
            f"{self.base_url}/v3/computes/{encoded_compute_id}/docker/images/load",
            headers={
                **self._headers(),
                "Content-Type": "application/x-tar",
                "Content-Length": str(file_size),
            },
            content=content_stream(),
            timeout=timeout,
            max_response_bytes=_MAX_MUTATION_ACK_RESPONSE_BYTES,
        )
        return hasher.hexdigest()

    @guard_controller_mutation
    async def delete_compute_docker_image(self, compute_id: str, image: str, force: bool = False) -> None:
        """DELETE a Docker image from one compute; force only bypasses template reference guard."""
        encoded_compute_id = quote(compute_id, safe="")
        encoded_image = quote(image, safe="/")
        await self._request_bounded_response_bytes(
            "DELETE",
            f"{self.base_url}/v3/computes/{encoded_compute_id}/docker/images/{encoded_image}",
            headers=self._headers(),
            params={"force": force},
            max_response_bytes=_MAX_MUTATION_ACK_RESPONSE_BYTES,
        )

    @guard_controller_mutation
    async def create_template(self, template: Dict[str, Any]) -> Dict[str, Any]:
        """POST /v3/templates - create a template from validated settings."""
        result = await self._request_bounded_json_response(
            "POST",
            f"{self.base_url}/v3/templates",
            headers=self._headers(),
            json_body=template,
            max_response_bytes=_MAX_MUTATION_JSON_RESPONSE_BYTES,
        )
        return result

    @guard_controller_mutation
    async def update_template(self, template_id: str, changes: Dict[str, Any]) -> Dict[str, Any]:
        """PUT /v3/templates/{template_id} - update template metadata."""
        result = await self._request_bounded_json_response(
            "PUT",
            f"{self.base_url}/v3/templates/{template_id}",
            headers=self._headers(),
            json_body=changes,
            max_response_bytes=_MAX_MUTATION_JSON_RESPONSE_BYTES,
        )
        return result

    @guard_controller_mutation
    async def duplicate_template(self, template_id: str) -> Dict[str, Any]:
        """POST /v3/templates/{template_id}/duplicate - duplicate a template."""
        result = await self._request_bounded_json_response(
            "POST",
            f"{self.base_url}/v3/templates/{template_id}/duplicate",
            headers=self._headers(),
            max_response_bytes=_MAX_MUTATION_JSON_RESPONSE_BYTES,
        )
        return result

    @guard_controller_mutation
    async def delete_template(self, template_id: str, prune_images: bool = False) -> None:
        """DELETE /v3/templates/{template_id}, preserving images by default."""
        await self._request_bounded_response_bytes(
            "DELETE",
            f"{self.base_url}/v3/templates/{template_id}",
            headers=self._headers(),
            params={"prune_images": prune_images},
            max_response_bytes=_MAX_MUTATION_ACK_RESPONSE_BYTES,
        )

    async def get_template_base_configs(
        self, template_id: str, *, max_response_bytes: int | None = None
    ) -> List[Dict[str, Any]]:
        """GET /v3/templates/{template_id}/base-configs - list template base configs."""
        encoded_template_id = quote(template_id, safe="")
        if max_response_bytes is None:
            max_response_bytes = _MAX_MUTATION_JSON_RESPONSE_BYTES
        return await self._get_json(
            f"{self.base_url}/v3/templates/{encoded_template_id}/base-configs",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )

    async def get_template_base_config(
        self, template_id: str, filename: str, *, max_response_bytes: int | None = None
    ) -> Dict[str, Any]:
        """GET /v3/templates/{template_id}/base-config/{filename} - read one config."""
        encoded_template_id = quote(template_id, safe="")
        encoded_filename = quote(filename, safe="")
        if max_response_bytes is None:
            max_response_bytes = _MAX_MUTATION_JSON_RESPONSE_BYTES
        return await self._get_json(
            f"{self.base_url}/v3/templates/{encoded_template_id}/base-config/{encoded_filename}",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )

    @guard_controller_mutation
    async def update_template_base_config(
        self, template_id: str, filename: str, content: str
    ) -> Dict[str, Any]:
        """PUT /v3/templates/{template_id}/base-config/{filename} - write one config."""
        encoded_template_id = quote(template_id, safe="")
        encoded_filename = quote(filename, safe="")
        result = await self._request_bounded_json_response(
            "PUT",
            f"{self.base_url}/v3/templates/{encoded_template_id}/base-config/{encoded_filename}",
            headers=self._headers(),
            json_body={"content": content},
            max_response_bytes=_MAX_MUTATION_JSON_RESPONSE_BYTES,
        )
        return result

    async def get_template(
        self, template_id: str, *, max_response_bytes: int | None = None
    ) -> Dict[str, Any]:
        """GET one exact template with an optional decoded-body cap."""
        template_id = _canonical_snapshot_uuid(template_id, "template_id")
        await self._ensure_authenticated()
        if max_response_bytes is None:
            max_response_bytes = _MAX_BOUNDED_JSON_RESPONSE_BYTES
        return await self._get_json(
            f"{self.base_url}/v3/templates/{quote(template_id, safe='')}",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )

    @guard_controller_mutation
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
        if (
            self.api_version == 2
            and isinstance(payload.get("name"), str)
            and payload["name"]
        ):
            await self.require_controller_release_feature("template_usage_node_name_v2")
        try:
            data, _etag = await self._request_bounded_json_with_etag(
                "POST",
                f"{self.base_url}/v3/projects/{project_id}/templates/{template_id}",
                headers=self._headers(),
                max_response_bytes=_NODE_CREATE_RESPONSE_MAX_BYTES,
                json_body=payload,
                expected_status=201,
                expected_status_error_factory=lambda status: GNS3NodeCreateResponseError(
                    "unexpected_success_status", status
                ),
                expected_content_type="application/json",
                timeout=timeout,
            )
        except GNS3NodeCreateResponseError:
            raise
        except GNS3ResponseTooLargeError as exc:
            raise GNS3NodeCreateResponseError("response_too_large", 201) from exc
        except (json.JSONDecodeError, UnicodeError) as exc:
            raise GNS3NodeCreateResponseError("response_parse_error", 201) from exc
        except ValueError as exc:
            raise GNS3NodeCreateResponseError("response_representation_invalid", 201) from exc
        if not isinstance(data, dict):
            raise GNS3NodeCreateResponseError("response_schema_mismatch", 201)
        raw_node_id = data.get("node_id")
        if not isinstance(raw_node_id, str):
            raise GNS3NodeCreateResponseError("resource_identity_invalid", 201)
        try:
            data["node_id"] = str(UUID(raw_node_id))
        except ValueError as exc:
            raise GNS3NodeCreateResponseError("resource_identity_invalid", 201) from exc
        return data

    async def get_drawings(
        self, project_id: str, *, max_response_bytes: int | None = None
    ) -> List[Dict[str, Any]]:
        """GET /v3/projects/{id}/drawings - list all drawings"""
        project_id = _canonical_snapshot_uuid(project_id, "project_id")
        await self._ensure_authenticated()
        return await self._get_json(
            f"{self.base_url}/v3/projects/{quote(project_id, safe='')}/drawings",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )

    @guard_controller_mutation
    async def create_drawing(
        self,
        project_id: str,
        drawing_data: Dict[str, Any],
        *,
        timeout: float | None = None,
        max_response_bytes: int | None = None,
    ) -> Dict[str, Any]:
        """POST /v3/projects/{id}/drawings - create a drawing"""
        url = f"{self.base_url}/v3/projects/{project_id}/drawings"
        if max_response_bytes is not None:
            result, _etag = await self._request_bounded_json_with_etag(
                "POST",
                url,
                headers=self._headers(),
                max_response_bytes=max_response_bytes,
                json_body=drawing_data,
                timeout=timeout,
            )
            return result
        request_kwargs: Dict[str, Any] = {
            "headers": self._headers(),
            "json": drawing_data,
        }
        if timeout is not None:
            request_kwargs["timeout"] = timeout
        response = await self.client.post(url, **request_kwargs)
        response.raise_for_status()
        return response.json()

    @guard_controller_mutation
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
        url = f"{self.base_url}/v3/projects/{project_id}/drawings/{drawing_id}"
        if max_response_bytes is not None:
            result, _etag = await self._request_bounded_json_with_etag(
                "PUT",
                url,
                headers=self._headers(),
                max_response_bytes=max_response_bytes,
                json_body=drawing_data,
                timeout=timeout,
            )
            return result
        request_kwargs: Dict[str, Any] = {
            "headers": self._headers(),
            "json": drawing_data,
        }
        if timeout is not None:
            request_kwargs["timeout"] = timeout
        response = await self.client.put(url, **request_kwargs)
        response.raise_for_status()
        return response.json()

    @guard_controller_mutation
    async def delete_drawing(
        self, project_id: str, drawing_id: str, *, timeout: float | None = None
    ) -> None:
        """DELETE /v3/projects/{id}/drawings/{drawing_id} - delete a drawing"""
        url = f"{self.base_url}/v3/projects/{project_id}/drawings/{drawing_id}"
        headers = self._headers()
        if timeout is None:
            response = await self.client.delete(url, headers=headers)
            response.raise_for_status()
            return
        async with self.client.stream(
            "DELETE", url, headers=headers, timeout=timeout
        ) as response:
            response.raise_for_status()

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
            file_path: Path relative to container root (e.g., 'etc/network/interfaces')

        Returns:
            File contents as string
        """
        if (
            type(max_response_bytes) is not int
            or not 1 <= max_response_bytes <= _MAX_BOUNDED_JSON_RESPONSE_BYTES
        ):
            raise ValueError("node file response limit is outside the supported range")
        if (
            not isinstance(file_path, str)
            or not file_path
            or len(file_path) > 4_096
            or any(ord(char) < 32 or ord(char) == 127 for char in file_path)
        ):
            raise ValueError("node file path is invalid or exceeds its character limit")

        headers = self._headers()
        headers["Accept-Encoding"] = "identity"
        url = (
            f"{self.base_url}/v3/projects/{quote(project_id, safe='')}/nodes/"
            f"{quote(node_id, safe='')}/files/{quote(file_path, safe='/')}"
        )
        body = bytearray()
        async with self.client.stream("GET", url, headers=headers) as response:
            response.raise_for_status()
            content_encoding = response.headers.get("Content-Encoding", "identity").strip().casefold()
            if content_encoding not in {"", "identity"}:
                raise ValueError("GNS3 returned a compressed node file to a bounded identity request")
            content_length = response.headers.get("Content-Length")
            if content_length is not None:
                try:
                    declared_length = int(content_length)
                except ValueError:
                    declared_length = -1
                if declared_length > max_response_bytes:
                    raise GNS3NodeFileLimitError("node file response exceeded its byte limit")
            async for chunk in response.aiter_bytes(chunk_size=64 * 1024):
                if len(body) + len(chunk) > max_response_bytes:
                    raise GNS3NodeFileLimitError("node file response exceeded its byte limit")
                body.extend(chunk)
            encoding = response.encoding or "utf-8"
        content = bytes(body).decode(encoding, errors="replace")
        if len(content.encode("utf-8", errors="replace")) > max_response_bytes:
            raise GNS3NodeFileLimitError("decoded node file exceeded its UTF-8 byte limit")
        return content

    @guard_controller_mutation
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
            file_path: Path relative to container root (e.g., 'etc/network/interfaces')
            content: File contents to write
        """
        if (
            type(max_content_bytes) is not int
            or not 1 <= max_content_bytes <= _MAX_BOUNDED_JSON_RESPONSE_BYTES
        ):
            raise ValueError("node file content limit is outside the supported range")
        if (
            not isinstance(file_path, str)
            or not file_path
            or len(file_path) > 4_096
            or any(ord(char) < 32 or ord(char) == 127 for char in file_path)
        ):
            raise ValueError("node file path is invalid or exceeds its character limit")
        try:
            content_bytes = content.encode("utf-8", errors="strict")
        except (AttributeError, UnicodeEncodeError) as exc:
            raise ValueError("node file content is not valid UTF-8 text") from exc
        if len(content_bytes) > max_content_bytes:
            raise GNS3NodeFileLimitError("node file content exceeded its byte limit")
        url = (
            f"{self.base_url}/v3/projects/{quote(project_id, safe='')}/nodes/"
            f"{quote(node_id, safe='')}/files/{quote(file_path, safe='/')}"
        )
        response = await self.client.post(
            url,
            headers={**self._headers(), "Content-Type": "text/plain"},
            content=content_bytes,
        )
        response.raise_for_status()

    async def get_version(self, *, max_response_bytes: int | None = None) -> Dict[str, Any]:
        """GET /v3/version - get GNS3 server version"""
        return await self._get_json(
            f"{self.base_url}/v3/version",
            max_response_bytes=max_response_bytes,
        )

    async def get_symbols(
        self, *, max_response_bytes: int | None = None
    ) -> List[Dict[str, Any]]:
        """GET /v3/symbols - list built-in and custom controller symbols."""
        return await self._get_json(
            f"{self.base_url}/v3/symbols",
            headers=self._headers(),
            max_response_bytes=max_response_bytes,
        )

    async def get_symbol_raw(
        self, symbol_id: str, *, max_bytes: int = 8 * 1024 * 1024
    ) -> bytes:
        """GET /v3/symbols/{symbol_id}/raw - get raw symbol file (PNG/SVG)

        Args:
            symbol_id: Symbol filename (e.g., 'mikrotik.png')
            max_bytes: Maximum identity-encoded response body size.

        Returns:
            Raw bytes of the symbol file, or raises if the response exceeds max_bytes.
        """
        if (
            not isinstance(symbol_id, str)
            or not symbol_id
            or len(symbol_id) > 2048
            or any(ord(char) < 32 or ord(char) == 127 for char in symbol_id)
        ):
            raise ValueError("symbol_id must be a nonempty bounded symbol identifier")
        if type(max_bytes) is not int or not 1 <= max_bytes <= _MAX_SYMBOL_RAW_RESPONSE_BYTES:
            raise ValueError(
                f"max_bytes must be an integer from 1 to {_MAX_SYMBOL_RAW_RESPONSE_BYTES}"
            )

        encoded_symbol = quote(symbol_id, safe="")
        url = f"{self.base_url}/v3/symbols/{encoded_symbol}/raw"
        request_headers = {**self._headers(), "Accept-Encoding": "identity"}

        async def read_bounded_body() -> bytes:
            body = bytearray()
            async with self.client.stream("GET", url, headers=request_headers) as response:
                response.raise_for_status()
                if response.status_code != 200:
                    raise ValueError("GNS3 returned an unexpected status for the symbol file")
                content_encoding = response.headers.get("Content-Encoding", "identity").strip().casefold()
                if content_encoding not in {"", "identity"}:
                    raise ValueError("GNS3 returned a compressed response to a bounded symbol request")
                content_length = response.headers.get("Content-Length")
                if content_length is not None:
                    try:
                        declared_length = int(content_length)
                    except ValueError as exc:
                        raise ValueError("GNS3 returned an invalid symbol Content-Length") from exc
                    if declared_length < 0 or declared_length > max_bytes:
                        raise ValueError("GNS3 symbol file exceeded the configured byte limit")
                async for chunk in response.aiter_bytes(
                    chunk_size=min(64 * 1024, max_bytes - len(body) + 1)
                ):
                    if len(body) + len(chunk) > max_bytes:
                        raise ValueError("GNS3 symbol file exceeded the configured byte limit")
                    body.extend(chunk)
            return bytes(body)

        return await asyncio.wait_for(
            read_bounded_body(), timeout=_SYMBOL_RAW_TIMEOUT_SECONDS
        )

    @guard_controller_mutation
    async def delete_symbol(self, symbol_id: str) -> None:
        """DELETE /v3/symbols/{symbol_id} - delete one exact custom symbol."""
        if (
            not isinstance(symbol_id, str)
            or not symbol_id
            or len(symbol_id) > 2048
            or any(ord(char) < 32 or ord(char) == 127 for char in symbol_id)
            or symbol_id.startswith(":/")
        ):
            raise ValueError("symbol_id must be an exact custom symbol identifier")
        await self._ensure_authenticated()
        encoded_symbol = quote(symbol_id, safe="")
        response = await self.client.delete(
            f"{self.base_url}/v3/symbols/{encoded_symbol}", headers=self._headers()
        )
        response.raise_for_status()
        if response.status_code != 204:
            raise ValueError("GNS3 returned an unexpected status for symbol deletion")

    # Project Files API

    async def get_project_readme(self, project_id: str) -> str:
        """Get project README/notes

        GET /v3/projects/{project_id}/files/README.txt

        Args:
            project_id: Project ID

        Returns:
            README content as string, empty string if doesn't exist
        """
        _, content = await self.get_project_readme_state(project_id)
        return content

    async def get_project_readme_state(
        self, project_id: str, *, max_bytes: int | None = None
    ) -> tuple[bool, str]:
        """Get README state, optionally enforcing a byte cap while streaming the response."""
        if max_bytes is not None and (
            type(max_bytes) is not int or not 1 <= max_bytes <= 16 * 1024 * 1024
        ):
            raise ValueError("README max_bytes must be an integer from 1 to 16777216")
        project_id = _canonical_snapshot_uuid(project_id, "project_id")
        await self._ensure_authenticated()
        try:
            url = f"{self.base_url}/v3/projects/{quote(project_id, safe='')}/files/README.txt"
            headers = self._headers()
            if max_bytes is None:
                response = await self.client.get(url, headers=headers)
                if response.status_code == 404:
                    return False, ""
                response.raise_for_status()
                return True, response.text

            headers["Accept-Encoding"] = "identity"
            async with self.client.stream("GET", url, headers=headers) as response:
                if response.status_code == 404:
                    return False, ""
                response.raise_for_status()
                content_encoding = response.headers.get("Content-Encoding", "identity").strip().casefold()
                if content_encoding not in {"", "identity"}:
                    raise ValueError("GNS3 returned an encoded README to an identity request")
                content_length = response.headers.get("Content-Length")
                if content_length is not None:
                    try:
                        declared_length = int(content_length)
                    except ValueError:
                        declared_length = -1
                    if declared_length > max_bytes:
                        raise GNS3ProjectReadmeTooLargeError(
                            "Project README exceeds the requested byte limit"
                        )
                content = bytearray()
                async for chunk in response.aiter_bytes():
                    if max_bytes is not None and len(content) + len(chunk) > max_bytes:
                        raise GNS3ProjectReadmeTooLargeError(
                            "Project README exceeds the requested byte limit"
                        )
                    content.extend(chunk)
                return True, bytes(content).decode(
                    response.encoding or "utf-8", errors="replace"
                )
        except httpx.HTTPStatusError as e:
            if e.response.status_code == 404:
                return False, ""
            logger.error("Failed to get README (HTTP %s)", e.response.status_code)
            raise
        except Exception as e:
            logger.error("Error reading README (%s)", type(e).__name__)
            raise

    @guard_controller_mutation
    async def update_project_readme(self, project_id: str, content: str) -> bool:
        """Update project README/notes

        POST /v3/projects/{project_id}/files/README.txt

        Args:
            project_id: Project ID
            content: README content to save

        Returns:
            True if successful, False otherwise
        """
        try:
            response = await self.client.post(
                f"{self.base_url}/v3/projects/{project_id}/files/README.txt",
                headers=self._headers(),
                content=content.encode("utf-8"),
            )
            return response.status_code == 204
        except Exception as e:
            logger.error("Failed to update README (%s)", type(e).__name__)
            return False

    async def close(self):
        """Close the HTTP client"""
        await self.client.aclose()

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        await self.close()
