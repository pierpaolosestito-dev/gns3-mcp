"""GNS3 MCP server

GNS3 lab automation with AI agent
"""

# Add lib directory to Python path for bundled dependencies (.mcpb package)
# ruff: noqa: E402 - Module imports must come after sys.path setup
import sys
from pathlib import Path

# Get the directory containing this script (server/)
server_dir = Path(__file__).parent.resolve()
# Get the parent directory (mcp-server/)
root_dir = server_dir.parent
# Add lib/ and server/ to path
lib_dir = root_dir / "lib"
if lib_dir.exists():
    sys.path.insert(0, str(lib_dir))
sys.path.insert(0, str(server_dir))

import argparse
import asyncio
import inspect
import json
import logging
import os
import re
import secrets
from functools import wraps
from pathlib import Path
from typing import Annotated, Any, Dict, List, Literal

from pydantic import Field, StrictBool, StrictInt, StrictStr

# Direct module execution still loads the same environment/.env configuration as the console script.
# Do this before importing tools, some of which capture connection settings at module import.
if __name__ == "__main__":
    from gns3_mcp.cli import load_config_env

    load_config_env()

from app import AppContext, app_lifespan, refresh_current_project
from batch_models import (
    MAX_DRAWING_BATCH_OPERATIONS,
    MAX_LINK_BATCH_OPERATIONS,
    MAX_SSH_BATCH_OPERATIONS,
    MAX_TEMPLATE_PORTS,
    CloudPort,
    ConsoleOperation,
    DockerCustomAdapter,
    DockerExtraConfig,
    DynamipsSlotModules,
    DynamipsWics,
    DrawingOperation,
    EthernetHubPort,
    EthernetSwitchPort,
    LinkOperation,
    MAX_DOCKER_CUSTOM_ADAPTERS,
    MAX_DOCKER_EXTRA_CONFIGS,
    MAX_VIRTUALBOX_CUSTOM_ADAPTERS,
    MAX_VMWARE_CUSTOM_ADAPTERS,
    SSHOperation,
    VirtualBoxCustomAdapter,
    VMwareCustomAdapter,
    normalize_cloud_ports,
    normalize_console_operations,
    normalize_dynamips_slot_modules,
    normalize_dynamips_wics,
    normalize_drawing_operations,
    normalize_docker_custom_adapters,
    normalize_docker_extra_configs,
    normalize_ethernet_hub_ports,
    normalize_ethernet_switch_ports,
    normalize_link_operations,
    normalize_ssh_operations,
    normalize_virtualbox_custom_adapters,
    normalize_vmware_custom_adapters,
)
from context import get_app, validate_current_project
from export_tools import (
    export_topology_diagram,
)
from topology_diagram import TopologyDiagramError
from tools.topology_diagram_export_output_models import (
    TopologyDiagramExportOutput,
    structure_topology_diagram_export_output,
)
from fastmcp import Context, FastMCP
from interfaces import IAppContext
from models import (
    ErrorResponse,
    GNS3VMSettingsPatch,
    LinkStylePatch,
    ProjectMetadataChanges,
    TrafficMarkerDefinitionCreateRequest,
    TrafficMarkerDefinitionUpdateRequest,
    TrafficMarkerCreateRequest,
    TrafficMarkerUpdateRequest,
)
from mcp_input_types import MCPFloat
from error_utils import redacted_exception_summary, validation_error
from mutation_policy import policy_status
from notification_manager import NotificationManager
from resources.resource_boundary import (
    bound_resource_output,
    is_bounded_resource_argument,
    resource_error_output,
)
from prompts import (
    render_lab_setup_prompt,
    render_node_setup_prompt,
    render_ssh_setup_prompt,
    render_topology_discovery_prompt,
    render_troubleshooting_prompt,
)
from ssh_proxy_state import cleanup_ssh_sessions_for_project
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from tools.appliance_tools import (
    appliance_impl,
    get_appliance_resource_impl,
    install_image_templates_impl,
    list_appliances_resource_impl,
)
from tools.appliance_read_output_models import (
    ApplianceReadOutput,
    structure_appliance_read_output,
)
from tools.appliance_install_output_models import (
    ApplianceInstallInvalidResponseOutput,
    ApplianceInstallOutput,
    structure_appliance_install_output,
)
from tools.appliance_registry_sync_output_models import (
    ApplianceRegistrySyncOutput,
    structure_appliance_registry_sync_output,
)
from tools.compute_network_tools import compute_network_interface_inventory_impl
from tools.compute_tools import compute_inventory_impl
from tools.compute_inventory_output_models import (
    ComputeInventoryOutput,
    structure_compute_inventory_output,
)
from tools.compute_resource_inventory_output_models import (
    ComputeNetworkInventoryResult,
    ComputeVMInventoryResult,
    DockerImageInventoryResult,
    structure_compute_network_inventory_output,
    structure_compute_vm_inventory_output,
    structure_docker_image_inventory_output,
)
from tools.compute_vm_tools import compute_vm_inventory_impl
from tools.gns3vm_tools import gns3vm_inventory_impl
from tools.gns3vm_inventory_output_models import (
    GNS3VMInventoryResult,
    structure_gns3vm_inventory_output,
)
from tools.gns3vm_settings_tools import gns3vm_settings_update_impl
from tools.gns3vm_settings_update_output_models import (
    GNS3VMSettingsUpdateOutput,
    structure_gns3vm_settings_update_output,
)
from tools.resource_pool_tools import resource_pool_inventory_impl, resource_pool_manage_impl
from tools.resource_pool_manage_output_models import (
    PoolManageStructuredOutput,
    structure_pool_create_rename_output,
    structure_pool_delete_output,
    structure_pool_membership_output,
)
from tools.resource_pool_inventory_output_models import (
    ResourcePoolInventoryOutput,
    structure_resource_pool_inventory_output,
)
from tools.console_tools import (
    console_batch_impl,
)
from tools.console_batch_output_models import (
    ConsoleBatchOutput,
    structure_console_batch_output,
)
from tools.docker_image_tools import (
    docker_image_delete_impl,
    docker_image_inventory_impl,
    docker_image_load_impl,
    docker_image_pull_impl,
    docker_image_pull_status_impl,
)
from tools.docker_image_output_models import (
    DockerImageDeleteOutput,
    DockerImageInvalidResponseOutput,
    DockerImageLoadOutput,
    DockerPullOutput,
    DockerPullStatusOutput,
    structure_docker_image_delete_output,
    structure_docker_image_load_output,
    structure_docker_image_pull_output,
    structure_docker_image_pull_status_output,
)
from tools.docker_template_tools import _build_docker_template_payload, create_docker_template_impl
from tools.docker_template_output_models import (
    DockerTemplateCreateOutput,
    structure_docker_template_create_output,
)
from tools.drawing_plan_tools import drawing_plan_impl
from tools.drawing_output_models import DrawingOutput, structure_drawing_output
from tools.dynamips_template_tools import (
    _build_dynamips_template_payload,
    create_dynamips_template_impl,
)
from tools.http_client_tools import (
    HTTPClientHeaders,
    http_client_impl,
    normalize_http_client_headers,
)
from tools.image_compatibility_tools import image_compatibility_impl
from tools.image_compatibility_output_models import (
    ImageCompatibilityOutput,
    structure_image_compatibility_output,
)
from tools.image_inventory_output_models import (
    ImageInventoryOutput,
    MAX_IMAGE_INVENTORY_RECORDS,
    structure_image_inventory_output,
)
from tools.image_upload_output_models import (
    ImageUploadInvalidResponseOutput,
    ImageUploadResult,
    structure_image_upload_output,
)
from tools.image_sync_output_models import (
    ImageSyncCatalogOutput,
    ImageSyncInvalidResponseOutput,
    structure_image_catalog_sync_output,
)
from tools.image_template_install_output_models import (
    IMAGE_TEMPLATE_INSTALL_PLAN_SHA256_PATTERN,
    ImageTemplateInstallInvalidResponseOutput,
    ImageTemplateInstallOutput,
    structure_image_template_install_output,
)
from tools.appliance_install_output_models import (
    APPLIANCE_INSTALL_PLAN_SHA256_PATTERN,
    APPLIANCE_INSTALL_VERSION_MAX_LENGTH,
    APPLIANCE_UUID_PATTERN,
)
from tools.image_tools import list_images_impl
from tools.image_delete_tools import image_delete_impl
from tools.image_delete_output_models import (
    ImageDeleteToolOutput,
    structure_image_delete_output,
)
from tools.dynamips_idlepc_tools import dynamips_idlepc_calibrate_impl
from tools.dynamips_idlepc_output_models import (
    DynamipsIdlepcToolOutput,
    structure_dynamips_idlepc_output,
)
from tools.image_sync_tools import image_catalog_sync_impl
from tools.image_upload_tools import upload_image_impl
from tools.iou_template_tools import _build_iou_template_payload, create_iou_template_impl
from tools.lab_inventory_tools import lab_inventory_impl
from tools.lab_inventory_output_models import (
    LabInventoryOutput,
    structure_lab_inventory_output,
)
from tools.lab_report_tools import LabReportOutput, lab_report_impl, structure_lab_report_output
from tools.lab_report_export_tools import lab_report_export_impl
from tools.lab_report_export_output_models import (
    LabReportExportOutput,
    structure_lab_report_export_output,
)
from tools.lab_link_preflight_tools import LabLinkCandidate, lab_link_preflight_impl
from tools.lab_link_preflight_output_models import (
    LabLinkPreflightOutput,
    structure_lab_link_preflight_output,
)
from tools.lab_plan_tools import (
    LabPlanV1,
    lab_plan_apply_impl,
    lab_plan_diff_impl,
    lab_plan_validate_impl,
)
from tools.lab_plan_output_models import (
    LabPlanApplyOutput,
    structure_lab_plan_apply_output,
)
from operation_receipts import (
    ActiveOperationReceipt,
    OperationReceiptResult,
    active_operation_receipt,
    operation_receipt_impl,
    record_cancelled_operation,
    reset_active_operation_receipt,
    reset_controller_mutation_dispatch_enabled,
    set_active_operation_receipt,
    set_controller_mutation_dispatch_enabled,
)
from json_property_models import JSONProperties, normalize_json_properties
from tools.lab_preflight_tools import LabNodeCandidate, lab_preflight_impl
from tools.lab_preflight_output_models import (
    LabPreflightOutput,
    structure_lab_preflight_output,
)
from tools.link_batch_output_models import structure_link_batch_output
from tools.link_iface_output_models import structure_link_iface_output
from tools.link_plan_tools import link_batch_plan_impl
from tools.link_reset_output_models import structure_link_reset_output
from tools.link_capture_tools import (
    link_capture_plan_impl,
    link_capture_viewer_restart_impl,
)
from tools.link_capture_export_tools import link_capture_file_export_impl
from tools.link_capture_stream_tools import link_capture_stream_impl
from tools.link_capture_output_models import (
    LinkCaptureToolOutput,
    structure_capture_export_output,
    structure_capture_lifecycle_output,
    structure_capture_stream_output,
    structure_capture_viewer_restart_output,
)
from tools.pcap_analysis_output_models import (
    PcapFrameSearchOutput,
    PcapTimelineOutput,
    structure_pcap_frame_search_output,
    structure_pcap_timeline_output,
)
from tools.pcap_analysis_tools import pcap_frame_search_impl, pcap_timeline_impl
from tools.link_reset_tools import link_reset_plan_impl
from tools.link_tools import (
    get_link_available_filters_impl,
    get_link_detail_impl,
    get_link_iface_impl,
)
from tools.marker_tools import (
    link_markers_create_impl,
    link_markers_delete_impl,
    link_markers_definition_create_impl,
    link_markers_definition_delete_impl,
    link_markers_definition_state_impl,
    link_markers_definition_update_impl,
    link_markers_inventory_impl,
    link_markers_update_impl,
)
from tools.marker_output_models import MarkerToolOutput, structure_marker_output
from tools.link_update_output_models import structure_link_update_output
from tools.link_update_tools import link_update_plan_impl
from tools.network_template_tools import (
    _build_cloud_template_payload,
    _build_hub_template_payload,
    _build_switch_template_payload,
    _build_vpcs_template_payload,
    create_cloud_template_impl,
    create_ethernet_hub_template_impl,
    create_ethernet_switch_template_impl,
    create_vpcs_template_impl,
)
from tools.network_template_output_models import (
    NetworkTemplateCreateOutput,
    structure_network_template_create_output,
)
from tools.node_tools import (
    MAX_NODE_FILE_CONTENT_BYTES,
    MAX_NODE_FILE_PROJECT_LIST_BYTES,
    configure_node_network_impl,
    delete_node_plan_impl,
    get_node_file_impl,
    node_create_plan_impl,
    node_wait_impl,
    duplicate_node_plan_impl,
    reset_node_console_plan_impl,
    set_node_plan_impl,
    write_node_file_impl,
)
from tools.node_file_output_models import (
    NodeFileOutput,
    structure_node_file_output,
)
from tools.node_file_tools import node_file_inventory_impl
from tools.node_file_inventory_output_models import (
    NodeFileInventoryOutput,
    structure_node_file_inventory_output,
)
from tools.ssh_file_upload_tools import ssh_file_upload_impl
from tools.ssh_file_upload_output_models import (
    SshFileUploadOutput,
    structure_ssh_file_upload_output,
)
from tools.ssh_batch_output_models import (
    SSHBatchInvalidResponseOutput,
    SSHBatchOutput,
    structure_ssh_batch_output,
)
from tools.node_connectivity_tools import node_connectivity_plan_impl
from tools.project_archive_export_tools import project_archive_export_impl
from tools.project_archive_import_tools import project_archive_import_impl
from tools.project_archive_tools import project_archive_inspect_impl
from tools.project_archive_output_models import (
    ProjectArchiveExportOutput,
    ProjectArchiveImportOutput,
    ProjectArchiveInspectOutput,
    structure_project_archive_export_output,
    structure_project_archive_import_output,
    structure_project_archive_inspect_output,
)
from tools.project_docs_plan_tools import (
    _MAX_README_BYTES,
    _PROJECT_DOCS_READ_DEADLINE_SECONDS,
    _PROJECTS_MAX_RECORDS,
    _PROJECTS_RESPONSE_BYTES,
    project_docs_plan_impl,
)
from tools.project_docs_output_models import (
    ProjectDocsWriteOutput,
    structure_project_docs_write_output,
)
from tools.project_duplicate_tools import project_duplicate_impl
from tools.project_duplicate_output_models import (
    ProjectDuplicateOutput,
    structure_project_duplicate_output,
)
from tools.project_manifest_tools import project_manifest_impl
from tools.project_manifest_output_models import (
    ProjectManifestOutput,
    structure_project_manifest_output,
)
from tools.project_stats_output_models import (
    MAX_PROJECT_STATS_PROJECT_ID_LENGTH,
    ProjectStatsOutput,
    structure_project_stats_output,
)
from tools.server_statistics_output_models import (
    ServerStatisticsOutput,
    structure_server_statistics_output,
)
from tools.access_output_models import (
    AccessAclOutput,
    AccessApiKeyOutput,
    AccessGroupOutput,
    AccessPrivilegeCatalogOutput,
    AccessRoleOutput,
    AccessUserOutput,
    AccessWhoAmIOutput,
    structure_access_acl_output,
    structure_access_api_key_output,
    structure_access_group_output,
    structure_access_privilege_catalog_output,
    structure_access_role_output,
    structure_access_user_output,
    structure_access_whoami_output,
)
from tools.access_input_models import (
    AccessAclCreateRequest,
    AccessAclUpdatePatch,
    AccessRoleUpdatePatch,
    AccessUserUpdatePatch,
)
from tools.server_settings_output_models import (
    ServerSettingsOutput,
    structure_server_settings_output,
)
from tools.server_settings_update_output_models import (
    ServerSettingsUpdateOutput,
    structure_server_settings_update_output,
)
from tools.iou_license_status_output_models import (
    IOULicenseStatusOutput,
    structure_iou_license_status_output,
)
from tools.iou_license_update_output_models import (
    IOULicenseUpdateOutput,
    structure_iou_license_update_output,
)
from tools.controller_reload_output_models import (
    ControllerReloadOutput,
    structure_controller_reload_output,
)
from tools.controller_shutdown_output_models import (
    ControllerShutdownOutput,
    structure_controller_shutdown_output,
)
from tools.project_lock_tools import project_lock_impl
from tools.project_lock_output_models import (
    ProjectLockMutationOutput,
    structure_project_lock_mutation_output,
)
from tools.project_create_output_models import (
    ProjectCreateOutput,
    structure_project_create_output,
    structure_project_create_pool_output,
)
from tools.project_delete_output_models import (
    ProjectDeleteOutput,
    structure_project_delete_output,
)
from tools.project_lifecycle_output_models import (
    ProjectLifecycleOutput,
    structure_project_lifecycle_output,
)
from tools.snapshot_output_models import SnapshotInvalidResponseOutput, SnapshotOutput, structure_snapshot_output
from tools.project_metadata_tools import project_metadata_impl
from tools.project_metadata_output_models import (
    ProjectMetadataUpdateOutput,
    structure_project_metadata_update_output,
)
from tools.node_create_output_models import (
    NodeCreateOutput,
    structure_node_create_output,
)
from tools.node_delete_output_models import NodeDeleteOutput, structure_node_delete_output
from tools.node_set_output_models import NodeSetOutput, structure_node_set_output
from tools.node_console_reset_output_models import (
    NodeConsoleResetOutput,
    structure_node_console_reset_output,
)
from tools.node_duplicate_output_models import (
    NodeDuplicateOutput,
    structure_node_duplicate_output,
)
from tools.node_connectivity_output_models import (
    NodeConnectivityOutput,
    structure_node_connectivity_output,
)
from tools.project_tools import (
    close_project_impl,
    create_project_impl,
    delete_project_plan_impl,
    open_project_impl,
    project_stats_impl,
)
from tools.server_statistics_tools import server_statistics_impl
from tools.access_tools import (
    access_api_key_impl,
    access_group_impl,
    access_privilege_catalog_impl,
    access_role_impl,
    access_user_impl,
    access_whoami_impl,
)
from tools.access_acl_tools import access_acl_confirmation_is_pending, access_acl_impl
from tools.server_settings_tools import server_settings_impl
from tools.server_settings_update_tools import (
    ServerSettingsPatch,
    server_settings_update_impl,
)
from tools.iou_license_status_tools import iou_license_status_impl
from tools.iou_license_update_tools import iou_license_update_impl
from tools.controller_reload_tools import controller_reload_impl
from tools.controller_shutdown_tools import controller_shutdown_impl
from tools.qemu_disk_tools import (
    qemu_image_create_impl,
    qemu_node_disk_create_impl,
    qemu_node_disk_delete_impl,
    qemu_node_disk_resize_impl,
)
from tools.qemu_disk_output_models import (
    QemuImageCreateOutput,
    QemuNodeDiskCreateOutput,
    QemuNodeDiskDeleteOutput,
    QemuNodeDiskResizeOutput,
    structure_qemu_image_create_output,
    structure_qemu_node_disk_create_output,
    structure_qemu_node_disk_delete_output,
    structure_qemu_node_disk_resize_output,
)
from tools.resource_tools import (
    list_nodes as list_nodes_impl,
)
from tools.resource_tools import (
    list_projects as list_projects_impl,
)
from tools.resource_tools import (
    query_resource as query_resource_impl,
)
from tools.snapshot_tools import snapshot_impl
from tools.symbol_tools import symbol_dimensions_impl, symbol_inventory_impl
from tools.symbol_inventory_output_models import (
    SymbolInventoryOutput,
    structure_symbol_inventory_output,
)
from tools.symbol_export_tools import symbol_export_impl
from tools.symbol_export_output_models import (
    SymbolExportOutput,
    structure_symbol_export_output,
)
from tools.symbol_delete_tools import symbol_delete_impl
from tools.template_base_config_tools import template_base_config_impl
from tools.template_base_config_output_models import (
    TemplateBaseConfigOutput,
    structure_template_base_config_output,
)
from tools.template_management_tools import (
    _build_qemu_template_payload,
    _build_template_manage_changes,
    create_qemu_template_impl,
    manage_template_impl,
)
from tools.template_output_models import (
    QemuTemplateCreateOutput,
    SingleImageTemplateCreateOutput,
    structure_qemu_template_create_output,
    structure_single_image_template_create_output,
)
from tools.template_manage_output_models import (
    TemplateManageOutput,
    structure_template_manage_output,
)
from tools.tftp_tools import (
    tftp_impl,
)
from tools.tftp_output_models import (
    TFTPMutationOutput,
    structure_tftp_mutation_output,
)
from tools.vm_template_tools import (
    _build_vm_template_payload,
    create_virtualbox_template_impl,
    create_vmware_template_impl,
)
from tools.vm_template_output_models import VMTemplateCreateOutput, structure_vm_template_create_output
from tools.workflow_catalog_tools import (
    WorkflowCatalogOutput,
    structure_workflow_catalog_output,
    workflow_catalog_impl,
)
from workflow_run_output_models import WorkflowRunOutput, structure_workflow_run_output

_ImageCompatibilityChecksum = Annotated[
    StrictStr,
    Field(min_length=32, max_length=32, pattern=r"^[a-fA-F0-9]{32}$"),
]
_ImageCompatibilityChecksums = Annotated[
    List[_ImageCompatibilityChecksum], Field(min_length=1, max_length=1_000)
]
_ImageTemplateChecksums = Annotated[
    List[_ImageCompatibilityChecksum],
    Field(max_length=MAX_IMAGE_INVENTORY_RECORDS),
]
from tools.workflow_runner_tools import workflow_run_impl
from tools.ios_ospf_adjacency_tools import (
    IOSOSPFAdjacencyWaitParameters,
    IOSOSPFObserverOutput,
    ios_ospf_adjacency_wait_impl,
    normalize_ios_ospf_adjacency_wait_parameters,
    structure_ios_ospf_adjacency_wait_output,
)
from tools.ios_bgp_adjacency_tools import (
    IOSBGPNeighborWaitParameters,
    IOSBGPObserverOutput,
    ios_bgp_neighbor_wait_impl,
    normalize_ios_bgp_neighbor_wait_parameters,
    structure_ios_bgp_neighbor_wait_output,
)
from update_check import update_notice
from tools.gns3_connection_output_models import (
    GNS3ConnectionOutput,
    structure_gns3_connection_output,
)
from workflow_catalog import (
    WorkflowParameterInput,
    WorkflowPrerequisiteAttestationInput,
    normalize_workflow_attestations,
    normalize_workflow_parameters,
)

# Read version from package __init__.py (single source of truth for PyPI package)
try:
    from gns3_mcp import __version__

    VERSION = __version__
except ImportError:
    # Fallback version if import fails (e.g., running directly without package installation)
    VERSION = f"{0}.{42}.{0}"
    print("Warning: Could not import version from gns3_mcp package, using fallback")

# Read server instructions for AI guidance (v0.39.0)
INSTRUCTIONS_PATH = Path(__file__).parent / "instructions.md"
try:
    SERVER_INSTRUCTIONS = (
        INSTRUCTIONS_PATH.read_text(encoding="utf-8") if INSTRUCTIONS_PATH.exists() else None
    )
except Exception as e:
    SERVER_INSTRUCTIONS = None
    print(f"Warning: Could not read instructions.md ({type(e).__name__})")

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] %(levelname)s: %(message)s",
    datefmt="%H:%M:%S %d.%m.%Y",
)
logger = logging.getLogger(__name__)

# Note: SVG generation helpers moved to export_tools.py for better modularity
# Note: AppContext and lifecycle management moved to app.py (v0.49.0 - GM-45)
# Note: Global context helpers moved to context.py (v0.49.0 - GM-45)


# Create MCP server (v0.39.0: Added instructions for AI guidance)
mcp = FastMCP("GNS3 Lab Controller", lifespan=app_lifespan, instructions=SERVER_INSTRUCTIONS)


async def _run_api_key_mutation_with_receipt(
    action: str,
    confirm: bool,
    fingerprint: str | None,
    operation: Any,
) -> Any:
    """Retain only a redacted receipt when a confirmed API-key action is cancelled."""
    if (
        action not in {"create", "revoke", "restore", "delete"}
        or confirm is not True
        or not isinstance(fingerprint, str)
        or re.fullmatch(r"[a-fA-F0-9]{64}", fingerprint) is None
        or active_operation_receipt() is not None
    ):
        return await operation
    receipt = ActiveOperationReceipt("access_api_key", fingerprint.casefold())
    receipt.begin_api_key_action(action)
    receipt_token = set_active_operation_receipt(receipt)
    dispatch_token = set_controller_mutation_dispatch_enabled(True)
    try:
        return await operation
    except asyncio.CancelledError:
        record_cancelled_operation(receipt)
        raise
    finally:
        reset_controller_mutation_dispatch_enabled(dispatch_token)
        reset_active_operation_receipt(receipt_token)


async def _run_image_delete_with_receipt(
    confirm: bool,
    fingerprint: str | None,
    operation: Any,
) -> Any:
    """Retain one target-free receipt if a confirmed image DELETE is cancelled."""
    if (
        confirm is not True
        or not isinstance(fingerprint, str)
        or re.fullmatch(r"[a-fA-F0-9]{64}", fingerprint) is None
        or active_operation_receipt() is not None
    ):
        return await operation
    receipt = ActiveOperationReceipt("image_delete", fingerprint.casefold())
    receipt.begin("image_delete")
    receipt_token = set_active_operation_receipt(receipt)
    dispatch_token = set_controller_mutation_dispatch_enabled(True)
    try:
        return await operation
    except asyncio.CancelledError:
        record_cancelled_operation(receipt)
        raise
    finally:
        reset_controller_mutation_dispatch_enabled(dispatch_token)
        reset_active_operation_receipt(receipt_token)


async def _run_controller_resource_mutation_with_receipt(
    action: str | None,
    confirmed: bool,
    fingerprint: str | None,
    operation: Any,
) -> Any:
    """Record one exact resource mutation only for an un-nested valid confirmation."""
    if (
        action is None
        or confirmed is not True
        or not isinstance(fingerprint, str)
        or re.fullmatch(r"[a-fA-F0-9]{64}", fingerprint) is None
        or active_operation_receipt() is not None
    ):
        return await operation
    receipt = ActiveOperationReceipt("controller_resource_mutation", fingerprint.casefold())
    receipt.begin_controller_resource_action(action)
    if receipt.current_operation != "controller_resource_mutation":
        return await operation
    receipt_token = set_active_operation_receipt(receipt)
    dispatch_token = set_controller_mutation_dispatch_enabled(True)
    try:
        return await operation
    except asyncio.CancelledError:
        record_cancelled_operation(receipt)
        raise
    finally:
        reset_controller_mutation_dispatch_enabled(dispatch_token)
        reset_active_operation_receipt(receipt_token)


async def _run_dynamips_idlepc_with_receipt(
    confirm: bool,
    fingerprint: str | None,
    operation: Any,
) -> Any:
    """Retain a target-free receipt if a confirmed Idle-PC calibration is cancelled."""
    if (
        confirm is not True
        or not isinstance(fingerprint, str)
        or re.fullmatch(r"[a-fA-F0-9]{64}", fingerprint) is None
        or active_operation_receipt() is not None
    ):
        return await operation
    receipt = ActiveOperationReceipt("dynamips_idlepc", fingerprint.casefold())
    receipt.begin("dynamips_idlepc")
    receipt_token = set_active_operation_receipt(receipt)
    dispatch_token = set_controller_mutation_dispatch_enabled(True)
    try:
        return await operation
    except asyncio.CancelledError:
        record_cancelled_operation(receipt)
        raise
    finally:
        reset_controller_mutation_dispatch_enabled(dispatch_token)
        reset_active_operation_receipt(receipt_token)


async def _run_ssh_file_upload_with_receipt(
    confirm: bool,
    fingerprint: str | None,
    operation: Any,
) -> Any:
    """Retain a target-bound receipt when a confirmed SFTP upload is cancelled."""
    if (
        confirm is not True
        or not isinstance(fingerprint, str)
        or re.fullmatch(r"[a-fA-F0-9]{64}", fingerprint) is None
        or active_operation_receipt() is not None
    ):
        return await operation
    receipt = ActiveOperationReceipt("ssh_file_upload", fingerprint.casefold())
    receipt.begin("ssh_file_upload")
    receipt_token = set_active_operation_receipt(receipt)
    try:
        return await operation
    except asyncio.CancelledError:
        record_cancelled_operation(receipt)
        raise
    finally:
        reset_active_operation_receipt(receipt_token)


async def _run_access_user_mutation_with_receipt(
    action: str,
    confirm: bool,
    fingerprint: str | None,
    operation: Any,
) -> Any:
    """Retain only a target-free receipt when a confirmed user action is cancelled."""
    if (
        action not in {"create", "update", "delete"}
        or confirm is not True
        or not isinstance(fingerprint, str)
        or re.fullmatch(r"[a-fA-F0-9]{64}", fingerprint) is None
        or active_operation_receipt() is not None
    ):
        return await operation
    receipt = ActiveOperationReceipt("access_user", fingerprint.casefold())
    receipt.begin_access_user_action(action)
    receipt_token = set_active_operation_receipt(receipt)
    dispatch_token = set_controller_mutation_dispatch_enabled(True)
    try:
        return await operation
    except asyncio.CancelledError:
        record_cancelled_operation(receipt)
        raise
    finally:
        reset_controller_mutation_dispatch_enabled(dispatch_token)
        reset_active_operation_receipt(receipt_token)


async def _run_access_group_mutation_with_receipt(
    action: str,
    confirm: bool,
    fingerprint: str | None,
    operation: Any,
) -> Any:
    """Retain one redacted receipt when a confirmed group action is cancelled."""
    if (
        action not in {"create", "rename", "delete", "add_member", "remove_member"}
        or confirm is not True
        or not isinstance(fingerprint, str)
        or re.fullmatch(r"[a-fA-F0-9]{64}", fingerprint) is None
        or active_operation_receipt() is not None
    ):
        return await operation
    receipt = ActiveOperationReceipt("access_group", fingerprint.casefold())
    receipt.begin_access_group_action(action)
    receipt_token = set_active_operation_receipt(receipt)
    dispatch_token = set_controller_mutation_dispatch_enabled(True)
    try:
        return await operation
    except asyncio.CancelledError:
        record_cancelled_operation(receipt)
        raise
    finally:
        reset_controller_mutation_dispatch_enabled(dispatch_token)
        reset_active_operation_receipt(receipt_token)


async def _run_access_role_mutation_with_receipt(
    action: str,
    confirm: bool,
    fingerprint: str | None,
    operation: Any,
) -> Any:
    """Retain one target-free receipt when a confirmed role action is cancelled."""
    if (
        action not in {"create", "update", "delete", "grant_privilege", "revoke_privilege"}
        or confirm is not True
        or not isinstance(fingerprint, str)
        or re.fullmatch(r"[a-fA-F0-9]{64}", fingerprint) is None
        or active_operation_receipt() is not None
    ):
        return await operation
    receipt = ActiveOperationReceipt("access_role", fingerprint.casefold())
    receipt.begin_access_role_action(action)
    receipt_token = set_active_operation_receipt(receipt)
    dispatch_token = set_controller_mutation_dispatch_enabled(True)
    try:
        return await operation
    except asyncio.CancelledError:
        record_cancelled_operation(receipt)
        raise
    finally:
        reset_controller_mutation_dispatch_enabled(dispatch_token)
        reset_active_operation_receipt(receipt_token)


async def _run_access_acl_mutation_with_receipt(
    action: str,
    confirm: bool,
    fingerprint: str | None,
    operation: Any,
) -> Any:
    """Retain one target-free receipt for a cached, confirmed ACL action."""
    if (
        action not in {"create", "update", "delete"}
        or confirm is not True
        or not isinstance(fingerprint, str)
        or not access_acl_confirmation_is_pending(action, fingerprint)
        or active_operation_receipt() is not None
    ):
        return await operation
    receipt = ActiveOperationReceipt("access_acl", fingerprint.casefold())
    receipt.begin_access_acl_action(action)
    receipt_token = set_active_operation_receipt(receipt)
    dispatch_token = set_controller_mutation_dispatch_enabled(True)
    try:
        return await operation
    except asyncio.CancelledError:
        record_cancelled_operation(receipt)
        raise
    finally:
        reset_controller_mutation_dispatch_enabled(dispatch_token)
        reset_active_operation_receipt(receipt_token)


async def _run_node_mutation_with_receipt(
    action: str,
    confirm: bool,
    fingerprint: str | None,
    operation: Any,
) -> Any:
    """Retain a bounded receipt when a direct confirmed node action is cancelled."""
    if (
        not confirm
        or not isinstance(fingerprint, str)
        or re.fullmatch(r"[a-fA-F0-9]{64}", fingerprint) is None
        or active_operation_receipt() is not None
    ):
        return await operation
    receipt = ActiveOperationReceipt("node_mutation", fingerprint.casefold())
    receipt.begin_node_target(action, target_index=1)
    receipt_token = set_active_operation_receipt(receipt)
    dispatch_token = set_controller_mutation_dispatch_enabled(True)
    try:
        return await operation
    except asyncio.CancelledError:
        record_cancelled_operation(receipt)
        raise
    finally:
        reset_controller_mutation_dispatch_enabled(dispatch_token)
        reset_active_operation_receipt(receipt_token)


async def _run_link_mutation_with_receipt(
    action: str | None,
    target_id: str | None,
    target_index: int | None,
    confirm: bool,
    fingerprint: str | None,
    operation: Any,
) -> Any:
    """Retain a bounded receipt when a confirmed link mutation is cancelled."""
    if (
        not confirm
        or not isinstance(fingerprint, str)
        or re.fullmatch(r"[a-fA-F0-9]{64}", fingerprint) is None
        or active_operation_receipt() is not None
    ):
        return await operation
    receipt = ActiveOperationReceipt("link_mutation", fingerprint.casefold())
    if action is not None:
        receipt.begin_link_target(
            action,
            target_id=target_id,
            target_index=target_index,
        )
    receipt_token = set_active_operation_receipt(receipt)
    dispatch_token = set_controller_mutation_dispatch_enabled(True)
    try:
        return await operation
    except asyncio.CancelledError:
        record_cancelled_operation(receipt)
        raise
    finally:
        reset_controller_mutation_dispatch_enabled(dispatch_token)
        reset_active_operation_receipt(receipt_token)


async def _run_link_capture_mutation_with_receipt(
    action: Literal["start", "stop", "restart_viewer"],
    project_id: str,
    link_id: str,
    confirm: bool,
    fingerprint: str | None,
    operation: Any,
) -> Any:
    """Retain a bounded receipt for a confirmed exact-link capture action."""
    if (
        confirm is not True
        or not isinstance(fingerprint, str)
        or re.fullmatch(r"[a-fA-F0-9]{64}", fingerprint) is None
        or active_operation_receipt() is not None
    ):
        return await operation
    receipt = ActiveOperationReceipt("link_capture_mutation", fingerprint.casefold())
    receipt.begin_link_capture_action(
        action,
        project_id=project_id,
        link_id=link_id,
    )
    if receipt.current_operation != "link_capture_mutation":
        return await operation
    receipt_token = set_active_operation_receipt(receipt)
    dispatch_token = set_controller_mutation_dispatch_enabled(True)
    try:
        return await operation
    except asyncio.CancelledError:
        record_cancelled_operation(receipt)
        raise
    finally:
        reset_controller_mutation_dispatch_enabled(dispatch_token)
        reset_active_operation_receipt(receipt_token)


async def _run_link_capture_export_with_receipt(
    action: Literal["download", "stream"],
    project_id: str,
    link_id: str,
    confirm: bool,
    fingerprint: str | None,
    operation: Any,
) -> Any:
    """Retain local cleanup evidence when a confirmed capture export is cancelled."""
    if (
        confirm is not True
        or not isinstance(fingerprint, str)
        or re.fullmatch(r"[a-fA-F0-9]{64}", fingerprint) is None
        or active_operation_receipt() is not None
    ):
        return await operation
    receipt = ActiveOperationReceipt("link_capture_export", fingerprint.casefold())
    receipt.begin_link_capture_export_action(
        action,
        project_id=project_id,
        link_id=link_id,
    )
    if receipt.current_operation != "link_capture_export":
        return await operation
    receipt_token = set_active_operation_receipt(receipt)
    try:
        return await operation
    except asyncio.CancelledError:
        record_cancelled_operation(receipt)
        raise
    finally:
        reset_active_operation_receipt(receipt_token)


async def _run_local_file_publication_with_receipt(
    action: Literal["lab_report_export", "symbol_export"],
    confirm: bool,
    fingerprint: str | None,
    operation: Any,
) -> Any:
    """Retain only basename and worker outcome for confirmed local file exports."""
    if (
        confirm is not True
        or not isinstance(fingerprint, str)
        or re.fullmatch(r"[a-fA-F0-9]{64}", fingerprint) is None
        or active_operation_receipt() is not None
    ):
        return await operation
    receipt = ActiveOperationReceipt("local_file_publication", fingerprint.casefold())
    receipt.begin_local_file_publication_action(action)
    if receipt.current_operation != "local_file_publication":
        return await operation
    receipt_token = set_active_operation_receipt(receipt)
    try:
        return await operation
    except asyncio.CancelledError:
        record_cancelled_operation(receipt)
        raise
    finally:
        reset_active_operation_receipt(receipt_token)


async def _run_drawing_mutation_with_receipt(
    action: str,
    target_id: str | None,
    confirm: bool,
    fingerprint: str | None,
    operation: Any,
) -> Any:
    """Retain a bounded receipt when a confirmed drawing mutation is cancelled."""
    if (
        not confirm
        or not isinstance(fingerprint, str)
        or re.fullmatch(r"[a-fA-F0-9]{64}", fingerprint) is None
        or active_operation_receipt() is not None
    ):
        return await operation
    receipt = ActiveOperationReceipt("drawing_mutation", fingerprint.casefold())
    receipt.begin_drawing_target(
        "create" if action == "batch" else action,
        target_id=target_id,
        target_index=0 if action == "batch" else None,
    )
    receipt_token = set_active_operation_receipt(receipt)
    dispatch_token = set_controller_mutation_dispatch_enabled(True)
    try:
        return await operation
    except asyncio.CancelledError:
        record_cancelled_operation(receipt)
        raise
    finally:
        reset_controller_mutation_dispatch_enabled(dispatch_token)
        reset_active_operation_receipt(receipt_token)


async def _run_controller_settings_mutation_with_receipt(
    confirm: bool,
    fingerprint: str | None,
    operation: Any,
) -> Any:
    """Retain a redacted receipt when a confirmed global settings update is cancelled."""
    if (
        not confirm
        or not isinstance(fingerprint, str)
        or re.fullmatch(r"[a-fA-F0-9]{64}", fingerprint) is None
        or active_operation_receipt() is not None
    ):
        return await operation
    receipt = ActiveOperationReceipt("controller_settings", fingerprint.casefold())
    receipt.begin("controller_settings")
    receipt_token = set_active_operation_receipt(receipt)
    dispatch_token = set_controller_mutation_dispatch_enabled(True)
    try:
        return await operation
    except asyncio.CancelledError:
        record_cancelled_operation(receipt)
        raise
    finally:
        reset_controller_mutation_dispatch_enabled(dispatch_token)
        reset_active_operation_receipt(receipt_token)


async def _run_iou_license_mutation_with_receipt(
    confirm: bool,
    fingerprint: str | None,
    operation: Any,
) -> Any:
    """Retain a redacted receipt when a confirmed IOU license update is cancelled."""
    if (
        not confirm
        or not isinstance(fingerprint, str)
        or re.fullmatch(r"[a-fA-F0-9]{64}", fingerprint) is None
        or active_operation_receipt() is not None
    ):
        return await operation
    receipt = ActiveOperationReceipt("iou_license", fingerprint.casefold())
    receipt.begin("iou_license")
    receipt_token = set_active_operation_receipt(receipt)
    dispatch_token = set_controller_mutation_dispatch_enabled(True)
    try:
        return await operation
    except asyncio.CancelledError:
        record_cancelled_operation(receipt)
        raise
    finally:
        reset_controller_mutation_dispatch_enabled(dispatch_token)
        reset_active_operation_receipt(receipt_token)


async def _run_controller_reload_with_receipt(
    confirm: bool,
    fingerprint: str | None,
    operation: Any,
) -> Any:
    """Retain a redacted receipt when a confirmed global reload is cancelled."""
    if (
        not confirm
        or not isinstance(fingerprint, str)
        or re.fullmatch(r"[a-fA-F0-9]{64}", fingerprint) is None
        or active_operation_receipt() is not None
    ):
        return await operation
    receipt = ActiveOperationReceipt("controller_reload", fingerprint.casefold())
    receipt.begin("controller_reload")
    receipt_token = set_active_operation_receipt(receipt)
    dispatch_token = set_controller_mutation_dispatch_enabled(True)
    try:
        return await operation
    except asyncio.CancelledError:
        record_cancelled_operation(receipt)
        raise
    finally:
        reset_controller_mutation_dispatch_enabled(dispatch_token)
        reset_active_operation_receipt(receipt_token)


async def _run_controller_shutdown_with_receipt(
    confirm: bool,
    fingerprint: str | None,
    operation: Any,
) -> Any:
    """Retain a redacted receipt when a confirmed global shutdown is cancelled."""
    if (
        not confirm
        or not isinstance(fingerprint, str)
        or re.fullmatch(r"[a-fA-F0-9]{64}", fingerprint) is None
        or active_operation_receipt() is not None
    ):
        return await operation
    receipt = ActiveOperationReceipt("controller_shutdown", fingerprint.casefold())
    receipt.begin("controller_shutdown")
    receipt_token = set_active_operation_receipt(receipt)
    dispatch_token = set_controller_mutation_dispatch_enabled(True)
    try:
        return await operation
    except asyncio.CancelledError:
        record_cancelled_operation(receipt)
        raise
    finally:
        reset_controller_mutation_dispatch_enabled(dispatch_token)
        reset_active_operation_receipt(receipt_token)


async def _run_proxy_action_with_receipt(
    scope: str,
    action: str,
    receipt_key: str | None,
    operation: Any,
) -> Any:
    """Keep a target-free receipt only when a caller supplies a fresh opaque key."""
    allowed_actions = {
        "tftp_mutation": {"upload", "delete"},
        "http_client": {"get", "status"},
    }
    if (
        scope not in {"tftp_mutation", "http_client"}
        or action not in allowed_actions[scope]
        or not isinstance(receipt_key, str)
        or re.fullmatch(r"[a-fA-F0-9]{64}", receipt_key) is None
        or active_operation_receipt() is not None
    ):
        return await operation
    receipt = ActiveOperationReceipt(scope, receipt_key.casefold())
    receipt.begin_proxy_request(action)
    receipt_token = set_active_operation_receipt(receipt)
    try:
        return await operation
    except asyncio.CancelledError:
        record_cancelled_operation(receipt)
        raise
    finally:
        reset_active_operation_receipt(receipt_token)


def _bounded_resource_result(mime_type: str):
    """Apply common path-argument, error-redaction and output limits to an MCP resource."""

    def decorate(function):
        signature = inspect.signature(function)

        @wraps(function)
        async def wrapped(*args, **kwargs):
            try:
                bound = signature.bind(*args, **kwargs)
                for name, value in bound.arguments.items():
                    if name in {"ctx", "context"}:
                        continue
                    if not is_bounded_resource_argument(value):
                        return resource_error_output("invalid_resource_argument", mime_type)
                result = await function(*args, **kwargs)
                return bound_resource_output(result, mime_type)
            except Exception:
                return resource_error_output("resource_read_failed", mime_type)

        return wrapped

    return decorate


# ============================================================================
# MCP Resources - Browsable State
# ============================================================================


# Project resources
@mcp.resource(
    "projects://",
    name="Projects",
    title="GNS3 projects list",
    description="List all GNS3 projects with their statuses and IDs",
    mime_type="text/plain",
)
@_bounded_resource_result(mime_type="text/plain")
async def resource_projects() -> str:
    """List all GNS3 projects with their statuses and IDs"""
    return await get_app().resource_manager.list_projects()


@mcp.resource(
    "images://",
    name="Controller image catalog",
    title="GNS3 controller image catalog",
    description="Bounded controller-indexed image metadata; does not prove an image exists on a specific compute",
    mime_type="application/json",
)
@_bounded_resource_result(mime_type="application/json")
async def resource_images() -> str:
    return await get_app().resource_manager.list_images()


@mcp.resource(
    "appliances://",
    name="Local appliance catalog",
    title="GNS3 local appliance definitions",
    description="Bounded local appliance summaries; registry updates and image downloads are disabled",
    mime_type="application/json",
)
@_bounded_resource_result(mime_type="application/json")
async def resource_appliances() -> str:
    return await get_app().resource_manager.list_appliances()


@mcp.resource(
    "appliances://{appliance_id}",
    name="Local appliance definition",
    title="GNS3 local appliance definition",
    description="Read one exact bounded appliance definition with download URLs removed",
    mime_type="application/json",
)
@_bounded_resource_result(mime_type="application/json")
async def resource_appliance(appliance_id: str) -> str:
    return await get_app().resource_manager.get_appliance_definition(appliance_id)


@mcp.resource(
    "computes://",
    name="Controller compute catalog",
    title="GNS3 controller-known computes",
    description="Bounded compute summaries; host details and capabilities are omitted from the list",
    mime_type="application/json",
)
@_bounded_resource_result(mime_type="application/json")
async def resource_computes() -> str:
    return await get_app().resource_manager.list_computes()


@mcp.resource(
    "computes://{compute_id}",
    name="Controller compute details",
    title="GNS3 controller-known compute details",
    description="Read one exact compute and safe capabilities without connecting to the compute",
    mime_type="application/json",
)
@_bounded_resource_result(mime_type="application/json")
async def resource_compute(compute_id: str) -> str:
    return await get_app().resource_manager.get_compute_details(compute_id)


@mcp.resource(
    "computes://{compute_id}/docker/images",
    name="Compute Docker images",
    title="Docker images on a GNS3 compute",
    description="Bounded read-only Docker image inventory for one explicit compute ID",
    mime_type="application/json",
)
@_bounded_resource_result(mime_type="application/json")
async def resource_compute_docker_images(compute_id: str) -> str:
    return await get_app().resource_manager.get_compute_docker_images(compute_id)


@mcp.resource(
    "computes://{compute_id}/virtualbox/vms",
    name="Compute VirtualBox VMs",
    title="VirtualBox VMs on a GNS3 compute",
    description="Bounded read-only VirtualBox VM inventory for one explicit compute ID",
    mime_type="application/json",
)
@_bounded_resource_result(mime_type="application/json")
async def resource_compute_virtualbox_vms(compute_id: str) -> str:
    return await get_app().resource_manager.get_compute_virtualbox_vms(compute_id)


@mcp.resource(
    "computes://{compute_id}/vmware/vms",
    name="Compute VMware VMs",
    title="VMware VMs on a GNS3 compute",
    description="Bounded read-only VMware VM inventory for one explicit compute ID",
    mime_type="application/json",
)
@_bounded_resource_result(mime_type="application/json")
async def resource_compute_vmware_vms(compute_id: str) -> str:
    return await get_app().resource_manager.get_compute_vmware_vms(compute_id)


@mcp.resource(
    "computes://{compute_id}/network/interfaces",
    name="Compute network interfaces",
    title="Safe host interfaces on a GNS3 compute",
    description="Bounded interface names and safe link metadata; IP, MAC, and netmask are omitted",
    mime_type="application/json",
)
@_bounded_resource_result(mime_type="application/json")
async def resource_compute_network_interfaces(compute_id: str) -> str:
    return await get_app().resource_manager.get_compute_network_interfaces(compute_id)


@mcp.resource(
    "pools://",
    name="Resource pool catalog",
    title="GNS3 resource pools",
    description="Bounded read-only pool catalog; membership is available in the exact pool detail resource",
    mime_type="application/json",
)
@_bounded_resource_result(mime_type="application/json")
async def resource_pools() -> str:
    return await get_app().resource_manager.list_resource_pools()


@mcp.resource(
    "pools://{pool_id}",
    name="Resource pool details",
    title="GNS3 resource pool and project members",
    description="Read one exact pool and its bounded project membership; no ACL or topology data",
    mime_type="application/json",
)
@_bounded_resource_result(mime_type="application/json")
async def resource_pool(pool_id: str) -> str:
    return await get_app().resource_manager.get_resource_pool_details(pool_id)


@mcp.resource(
    "gns3vm://",
    name="GNS3 VM inventory",
    title="Controller GNS3 VM settings and virtual machines",
    description="Bounded read-only settings, engine metadata, and per-engine VM names",
    mime_type="application/json",
)
@_bounded_resource_result(mime_type="application/json")
async def resource_gns3vm_inventory() -> str:
    return await get_app().resource_manager.get_gns3vm_inventory()


@mcp.resource(
    "projects://{project_id}/stats",
    name="Project statistics",
    title="GNS3 project statistics",
    description="Bounded native counts for one exact project UUID; unavailable when the project is closed",
    mime_type="application/json",
)
@_bounded_resource_result(mime_type="application/json")
async def resource_project_stats(ctx: Context, project_id: str) -> str:
    app: AppContext = ctx.request_context.lifespan_context
    return await app.resource_manager.get_project_stats(project_id)


@mcp.resource(
    "projects://{project_id}/manifest",
    name="Project dependency manifest",
    title="GNS3 project dependency manifest",
    description="Redacted, bounded read-only inventory of one exact project's observable dependencies and coverage",
    mime_type="application/json",
)
@_bounded_resource_result(mime_type="application/json")
async def resource_project_manifest(ctx: Context, project_id: str) -> str:
    app: AppContext = ctx.request_context.lifespan_context
    return await app.resource_manager.get_project_manifest(project_id)


@mcp.resource(
    "projects://{project_id}",
    name="Project details",  # human-readable name
    title="GNS3 project details",  # human-readable name
    description="Allowlisted project metadata; server paths and variable values are redacted",
    mime_type="text/plain",
)
@_bounded_resource_result(mime_type="text/plain")
async def resource_project(ctx: Context, project_id: str) -> str:
    app: AppContext = ctx.request_context.lifespan_context
    return await app.resource_manager.get_project(project_id)


@mcp.resource(
    "nodes://{project_id}/",
    name="Project nodes list",
    title="GNS3 project nodes list",
    description="List all nodes (devices) in a specific GNS3 project with status and basic info",
    mime_type="text/plain",
)
@_bounded_resource_result(mime_type="text/plain")
async def resource_nodes(ctx: Context, project_id: str) -> str:
    app: AppContext = ctx.request_context.lifespan_context
    return await app.resource_manager.list_nodes(project_id)


@mcp.resource(
    "nodes://{project_id}/{node_id}",
    name="Node details",
    title="GNS3 node details",
    description="Detailed information about a specific node including status, coordinates, console settings, and properties",
    mime_type="application/json",
)
@_bounded_resource_result(mime_type="application/json")
async def resource_node(ctx: Context, project_id: str, node_id: str) -> str:
    app: AppContext = ctx.request_context.lifespan_context
    return await app.resource_manager.get_node(project_id, node_id)


@mcp.resource(
    "links://{project_id}/",
    name="Project links",
    title="GNS3 project network links",
    description="List all network links (connections) between nodes in a specific project",
    mime_type="text/plain",
)
@_bounded_resource_result(mime_type="text/plain")
async def resource_links(ctx: Context, project_id: str) -> str:
    app: AppContext = ctx.request_context.lifespan_context
    return await app.resource_manager.list_links(project_id)


@mcp.resource(
    "templates://",
    name="Templates",
    title="GNS3 templates list",
    description="List all available GNS3 device templates (routers, switches, Docker containers, VMs)",
    mime_type="text/plain",
)
@_bounded_resource_result(mime_type="text/plain")
async def resource_templates() -> str:
    """List all available GNS3 templates"""
    return await get_app().resource_manager.list_templates()


@mcp.resource(
    "drawings://{project_id}/",
    name="Project drawings",
    title="GNS3 project drawing objects",
    description="List all drawing objects (rectangles, ellipses, lines, text labels) in a specific project",
    mime_type="text/plain",
)
@_bounded_resource_result(mime_type="text/plain")
async def resource_drawings(ctx: Context, project_id: str) -> str:
    app: AppContext = ctx.request_context.lifespan_context
    return await app.resource_manager.list_drawings(project_id)


@mcp.resource(
    "projects://{project_id}/snapshots/",
    name="Project snapshots",
    title="GNS3 project snapshots",
    description="List bounded, allowlisted snapshot metadata for one exact project UUID",
    mime_type="application/json",
)
@_bounded_resource_result(mime_type="application/json")
async def resource_project_snapshots(ctx: Context, project_id: str) -> str:
    app: AppContext = ctx.request_context.lifespan_context
    return await app.resource_manager.list_snapshots(project_id)


@mcp.resource(
    "projects://{project_id}/snapshots/{snapshot_id}",
    name="Project snapshot details",
    title="GNS3 project snapshot details",
    description="Resolve exact snapshot metadata from the project's snapshot list; GNS3 has no item GET endpoint",
    mime_type="application/json",
)
@_bounded_resource_result(mime_type="application/json")
async def resource_project_snapshot(ctx: Context, project_id: str, snapshot_id: str) -> str:
    app: AppContext = ctx.request_context.lifespan_context
    return await app.resource_manager.get_snapshot(project_id, snapshot_id)


@mcp.resource(
    "projects://{project_id}/readme",
    name="Project README",
    title="GNS3 project README/notes",
    description="Project documentation in markdown - non-secret IP schemes, architecture notes, troubleshooting guides; never store guest credentials",
    mime_type="text/markdown",
)
@_bounded_resource_result(mime_type="text/markdown")
async def resource_project_readme(ctx: Context, project_id: str) -> str:
    app: AppContext = ctx.request_context.lifespan_context
    return await app.resource_manager.get_project_readme(project_id)


@mcp.resource(
    "projects://{project_id}/topology_report",
    name="Topology Report",
    title="Unified topology report with nodes and links",
    description="v0.40.0: Comprehensive topology report showing nodes, links, statistics in table format with JSON data. Single call replaces multiple queries.",
    mime_type="text/plain",
)
@_bounded_resource_result(mime_type="text/plain")
async def resource_topology_report(ctx: Context, project_id: str) -> str:
    """Get unified topology report"""
    app: AppContext = ctx.request_context.lifespan_context
    return await app.resource_manager.get_topology_report(project_id)


@mcp.resource(
    "projects://{project_id}/sessions/console/",
    name="Project console sessions",
    title="Active console sessions for project",
    description="List all active console (telnet) sessions for nodes in a specific project",
    mime_type="text/plain",
)
@_bounded_resource_result(mime_type="text/plain")
async def resource_console_sessions(ctx: Context, project_id: str) -> str:
    """List console sessions for project nodes"""
    app: AppContext = ctx.request_context.lifespan_context
    return await app.resource_manager.list_console_sessions(project_id)


@mcp.resource(
    "projects://{project_id}/sessions/ssh/",
    name="Project SSH sessions",
    title="Active SSH sessions for project",
    description="List all active SSH sessions for nodes in a specific project",
    mime_type="text/plain",
)
@_bounded_resource_result(mime_type="text/plain")
async def resource_ssh_sessions(ctx: Context, project_id: str) -> str:
    """List SSH sessions for project nodes"""
    app: AppContext = ctx.request_context.lifespan_context
    return await app.resource_manager.list_ssh_sessions(project_id)


# Template resources
@mcp.resource(
    "templates://{template_id}",
    name="Template details",
    title="GNS3 template details",
    description="Detailed information about a specific template including properties, default settings, and usage notes",
    mime_type="application/json",
)
@_bounded_resource_result(mime_type="application/json")
async def resource_template(ctx: Context, template_id: str) -> str:
    app: AppContext = ctx.request_context.lifespan_context
    return await app.resource_manager.get_template(template_id)


@mcp.resource(
    "nodes://{project_id}/{node_id}/template",
    name="Node template usage",
    title="Template usage notes for node",
    description="Template-specific configuration hints and usage notes for this node instance",
    mime_type="text/markdown",
)
@_bounded_resource_result(mime_type="text/markdown")
async def resource_node_template(ctx: Context, project_id: str, node_id: str) -> str:
    app: AppContext = ctx.request_context.lifespan_context
    return await app.resource_manager.get_node_template_usage(project_id, node_id)


# Session list resources (support query param: ?project_id=xxx)
@mcp.resource(
    "sessions://console/",
    name="Console sessions",
    title="All console sessions",
    description="List all console sessions (optionally filtered by ?project_id=xxx query parameter)",
    mime_type="text/plain",
)
@_bounded_resource_result(mime_type="text/plain")
async def resource_console_sessions_all() -> str:
    return await get_app().resource_manager.list_console_sessions()


@mcp.resource(
    "sessions://ssh/",
    name="SSH sessions",
    title="All SSH sessions",
    description="List all SSH sessions (optionally filtered by ?project_id=xxx query parameter)",
    mime_type="text/plain",
)
@_bounded_resource_result(mime_type="text/plain")
async def resource_ssh_sessions_all() -> str:
    return await get_app().resource_manager.list_ssh_sessions()


# Console session resources (node-specific templates only)
@mcp.resource(
    "sessions://console/{node_name}",
    name="Console session",
    title="Console session for node",
    description="Console session state and buffer for a specific node - connection status and recent output",
    mime_type="application/json",
)
@_bounded_resource_result(mime_type="application/json")
async def resource_console_session(ctx: Context, node_name: str) -> str:
    app: AppContext = ctx.request_context.lifespan_context
    return await app.resource_manager.get_console_session(node_name)


# SSH session resources (node-specific templates only)
@mcp.resource(
    "sessions://ssh/{node_name}",
    name="SSH session",
    title="SSH session for node",
    description="SSH session state for a specific node - connection status, device type, and proxy routing",
    mime_type="application/json",
)
@_bounded_resource_result(mime_type="application/json")
async def resource_ssh_session(ctx: Context, node_name: str) -> str:
    app: AppContext = ctx.request_context.lifespan_context
    return await app.resource_manager.get_ssh_session(node_name)


@mcp.resource(
    "sessions://ssh/{node_name}/history",
    name="SSH command history",
    title="SSH command history for node",
    description="Command history for a specific node's SSH session - chronological list of executed commands",
    mime_type="application/json",
)
@_bounded_resource_result(mime_type="application/json")
async def resource_ssh_history(ctx: Context, node_name: str) -> str:
    app: AppContext = ctx.request_context.lifespan_context
    return await app.resource_manager.get_ssh_history(node_name)


@mcp.resource(
    "sessions://ssh/{node_name}/buffer",
    name="SSH output buffer",
    title="SSH output buffer for node",
    description="Accumulated SSH output buffer for a specific node - recent command outputs and console text",
    mime_type="text/plain",
)
@_bounded_resource_result(mime_type="text/plain")
async def resource_ssh_buffer(ctx: Context, node_name: str) -> str:
    app: AppContext = ctx.request_context.lifespan_context
    return await app.resource_manager.get_ssh_buffer(node_name)


# SSH proxy resources
@mcp.resource(
    "proxies:///status",
    name="Main proxy status",
    title="SSH proxy service status",
    description="Health status and version of the main SSH proxy on GNS3 host (default proxy for ssh_configure)",
    mime_type="application/json",
)
@_bounded_resource_result(mime_type="application/json")
async def resource_proxy_status() -> str:
    """Get SSH proxy service status (main proxy on GNS3 host)

    Returns health status and version of the main SSH proxy running on the GNS3 host.
    This is the default proxy for an ssh `configure` operation without a `proxy` key.
    """
    return await get_app().resource_manager.get_proxy_status()


@mcp.resource(
    "proxies://",
    name="Lab proxy registry",
    title="Discovered lab SSH proxies",
    description="All discovered SSH proxy containers in GNS3 lab projects - use proxy_id for routing through isolated networks",
    mime_type="text/plain",
)
@_bounded_resource_result(mime_type="text/plain")
async def resource_proxy_registry() -> str:
    """Discover lab SSH proxies via Docker API (v0.26.0 Multi-Proxy Support)

    Returns all discovered SSH proxy containers running inside GNS3 lab projects.
    Use the proxy_id from this list to route SSH connections through lab proxies
    for accessing isolated networks not reachable from the GNS3 host.

    Example workflow:
    1. Check this resource to find available lab proxies
    2. Pass it as "proxy" in an ssh `configure` operation for isolated network access
    3. Later `command` operations for that node route through the selected proxy

    Returns: {available, proxies[], count} where each proxy has:
    - proxy_id: Use this as "proxy" in an ssh `configure` operation
    - hostname: Node name in GNS3
    - project_id: Which project this proxy belongs to
    - url: Proxy API endpoint
    - console_port: Port mapped from GNS3 host
    """
    return await get_app().resource_manager.get_proxy_registry()


@mcp.resource(
    "proxies://sessions",
    name="All proxy sessions",
    title="SSH sessions across all proxies",
    description="Aggregated list of ALL active SSH sessions from main proxy and lab proxies - global lab infrastructure view",
    mime_type="text/plain",
)
@_bounded_resource_result(mime_type="text/plain")
async def resource_proxy_sessions() -> str:
    """List all SSH sessions across all proxies (v0.26.0 Multi-Proxy Aggregation)

    Queries the main SSH proxy on GNS3 host plus all discovered lab proxies,
    returning a combined list of ALL active SSH sessions regardless of project.

    Each session includes proxy attribution (proxy_id, proxy_url, proxy_hostname)
    so you can see which proxy manages each session.

    Use this for a global view of all SSH connectivity across the entire lab infrastructure.
    For project-specific sessions, use projects://{id}/sessions/ssh/ instead.
    """
    return await get_app().resource_manager.list_proxy_sessions()


# Proxy resource templates (project-scoped)
@mcp.resource(
    "proxies://project/{project_id}",
    name="Project proxies",
    title="Lab proxies for project",
    description="SSH proxy containers running in a specific GNS3 project - filtered view of proxy registry",
    mime_type="application/json",
)
@_bounded_resource_result(mime_type="application/json")
async def resource_project_proxies(ctx: Context, project_id: str) -> str:
    """List lab proxies for specific project (filtered view of registry)

    Returns only the SSH proxy containers running in the specified GNS3 project.
    Useful for project-specific proxy discovery without seeing proxies from other projects.
    """
    app: AppContext = ctx.request_context.lifespan_context
    return await app.resource_manager.list_project_proxies(project_id)


@mcp.resource(
    "proxies://{proxy_id}",
    name="Proxy details",
    title="Lab proxy details",
    description="Detailed information about a specific lab proxy - container details, network config, connection info",
    mime_type="application/json",
)
@_bounded_resource_result(mime_type="application/json")
async def resource_proxy(ctx: Context, proxy_id: str) -> str:
    """Get detailed information about a specific lab proxy

    Returns full details for a lab proxy identified by its proxy_id (GNS3 node_id).
    Includes container details, network configuration, and connection information.
    """
    app: AppContext = ctx.request_context.lifespan_context
    return await app.resource_manager.get_proxy(proxy_id)


# Diagram resources
@mcp.resource(
    "diagrams://{project_id}/topology",
    name="Topology diagram",
    title="Visual topology diagram (SVG/PNG)",
    description="Generated topology diagram as image - shows nodes, links, status indicators. Only access if agent can process visual information.",
    mime_type="image/svg+xml",
)
@_bounded_resource_result(mime_type="image/svg+xml")
async def resource_topology_diagram(ctx: Context, project_id: str) -> str:
    """Generate topology diagram as SVG image (agent-friendly access)

    Returns visual topology diagram as SVG without saving to disk. Agents can
    access diagrams directly if they can process visual information.

    SVG format is preferred for agents (scalable, smaller, text-based).

    ⚠️ Visual Resource Warning:
    This resource returns image data. Only access if you can process visual
    information and need node physical locations. Text-based resources
    (nodes, links, drawings) provide same data in structured format.

    For humans: export_topology_diagram() previews first, then requires user approval
    and exact plan_hmac_sha256 confirmation to write beneath the configured
    GNS3_TOPOLOGY_DIAGRAM_EXPORT_ALLOWED_DIRS roots.
    """
    app: AppContext = ctx.request_context.lifespan_context

    try:
        return await app.resource_manager.get_topology_diagram(project_id)

    except TopologyDiagramError:
        return resource_error_output("topology_diagram_failed", "image/svg+xml")
    except Exception:
        return resource_error_output("topology_diagram_failed", "image/svg+xml")


# ============================================================================
# MCP Prompts - Guided Workflows
# ============================================================================


@mcp.prompt(
    name="SSH Setup Workflow",
    title="Enable SSH on network devices",
    description="Device-specific SSH service guidance; guest credentials stay out of MCP prompts",
    tags={"workflow", "ssh", "setup", "device-access", "guided"},
)
async def ssh_setup(
    node_name: Annotated[str, "Target node name to configure"],
    device_type: Annotated[
        str,
        "Device type (cisco_ios, cisco_nxos, mikrotik_routeros, juniper_junos, arista_eos, linux)",
    ],
) -> str:
    """SSH Setup Workflow - Enable SSH access on network devices

    Provides device-specific step-by-step instructions for configuring SSH
    on network devices. Covers 6 device types: Cisco IOS, NX-OS, MikroTik
    RouterOS, Juniper Junos, Arista EOS, and Linux.

    Returns:
        Non-secret device-specific SSH service guidance and credential-safety limits
    """
    return await render_ssh_setup_prompt(node_name, device_type)


@mcp.prompt(
    name="Topology Discovery Workflow",
    title="Discover and visualize network topology",
    description="Discover nodes, links, templates, drawings using resources - includes visual diagram guidance for agents",
    tags={"workflow", "discovery", "visualization", "read-only", "guided"},
)
async def topology_discovery(
    project_name: Annotated[
        str | None, "Optional project name to focus on (default: guide user to select)"
    ] = None,
    include_export: Annotated[bool, "Include export/visualization steps (default: True)"] = True,
) -> str:
    """Topology Discovery Workflow - Discover and visualize network topology

    Guides you through discovering nodes, links, and topology structure using
    MCP resources and tools. Includes visualization guidance with warnings
    about agent-appropriate access patterns.

    Returns:
        Complete workflow for topology discovery, visualization, and analysis
    """
    return await render_topology_discovery_prompt(project_name, include_export)


@mcp.prompt(
    name="Troubleshooting Workflow",
    title="Systematic network troubleshooting",
    description="OSI model-based troubleshooting with README checks, diagnostic tools, log collection",
    tags={"workflow", "troubleshooting", "diagnostics", "guided"},
)
async def troubleshooting(
    node_name: Annotated[str | None, "Optional node name to focus troubleshooting on"] = None,
    issue_type: Annotated[
        str | None, "Optional issue category (connectivity, console, ssh, performance)"
    ] = None,
) -> str:
    """Network Troubleshooting Workflow - Systematic network issue diagnosis

    Provides OSI model-based troubleshooting methodology for network labs.
    Covers connectivity, console access, SSH, and performance issues.
    Includes README documentation checks for known configurations.

    Returns:
        Complete troubleshooting workflow with diagnostic steps, common issues,
        and resolution guidance
    """
    return await render_troubleshooting_prompt(node_name, issue_type)


@mcp.prompt(
    name="Lab Setup Workflow",
    title="Automated lab topology creation",
    description=(
        "Guide staged LabPlan project, node, link, lifecycle, and executable guest-configuration "
        "intents with inventory-verified ports, global diff confirmation, and bounded transit IPv4"
    ),
    tags={"workflow", "topology", "automation", "creates-resource", "guided"},
)
async def lab_setup(
    topology_type: Annotated[str, "Topology type (star, mesh, linear, ring, ospf, bgp); OSPF uses 1-16 areas"],
    device_count: Annotated[
        int,
        "Count limits: star 1-64 spokes; mesh 2-11 routers; linear 2-65; ring 3-64; OSPF 1-16 areas; BGP 1-32 AS",
    ],
    template_name: Annotated[str, "GNS3 template to use"] = "Alpine Linux",
    project_name: Annotated[str, "Name for the new project"] = "Lab Topology",
) -> str:
    """Lab Setup Workflow - Automated lab topology creation

    Generates staged LabPlan guidance for project, topology, lifecycle, and supported guest intents.
    Exact ports and guest interface mappings remain pending until observed.

    Topology Types:
        - star: Hub-and-spoke with central hub
        - mesh: Full mesh with all devices interconnected
        - linear: Chain of devices in a line
        - ring: Circular connection of devices
        - ospf: Multi-area OSPF with backbone and areas
        - bgp: Multiple AS with iBGP and eBGP peering

    Returns:
        Guided workflow with node creation, inventory-verified link setup, startup, and
        bounded topology-specific address and configuration guidance
    """
    return render_lab_setup_prompt(topology_type, device_count, template_name, project_name)


@mcp.prompt(
    name="Node Setup Workflow",
    title="Complete node addition workflow",
    description=(
        "Guided node setup with confirmed IOS 15.x data-interface/admin-state/static-route and IPv4 runners, "
        "restricted Alpine SSH enablement, and out-of-band guidance for catalog-only variants"
    ),
    tags={"workflow", "setup", "node", "automation", "guided"},
)
async def node_setup(
    node_name: Annotated[str, "Name for the new node (e.g., 'Router1')"],
    template_name: Annotated[str, "GNS3 template to use (e.g., 'Cisco IOSv', 'Alpine Linux')"],
    ip_address: Annotated[str, "Management IP to assign (e.g., '192.168.1.10')"],
    subnet_mask: Annotated[str, "Subnet mask"] = "255.255.255.0",
    device_type: Annotated[str, "Device type for SSH"] = "cisco_ios",
) -> str:
    """Node Setup Workflow - Complete node addition workflow

    Guides you through adding a node, using mapped management IPv4 runners where
    available, documenting non-secret details, and handling SSH service/account
    setup only within each runner's supported scope. Other variants remain
    catalog-only and require an approved out-of-band path. Credentials are not
    included in the prompt output or README.

    Returns:
        Workflow covering node creation, boot, mapped IP runners, non-secret README
        notes, template usage checks, SSH limits, and network connection guidance
    """
    return render_node_setup_prompt(
        node_name=node_name,
        template_name=template_name,
        ip_address=ip_address,
        subnet_mask=subnet_mask,
        device_type=device_type,
    )


# ============================================================================
# MCP Tools - Connection Management (v0.38.0)
# ============================================================================

_CONNECTION_PROJECTS_RESPONSE_BYTES = 8 * 1024 * 1024
_CONNECTION_PROJECTS_READ_TIMEOUT_SECONDS = 20


def _controller_version_summary(raw: object) -> dict[str, Any]:
    version = raw.get("version") if isinstance(raw, dict) else None
    if (
        isinstance(version, str)
        and 1 <= len(version) <= 128
        and version == version.strip()
        and all(32 <= ord(character) <= 126 for character in version)
    ):
        return {"status": "observed", "version": version}
    return {
        "status": "unknown",
        "version": None,
        "reason": "version_response_unrecognized",
    }


@mcp.tool(
    name="gns3_connection",
    tags={"connection", "management", "diagnostics", "strict-output"},
)
async def gns3_connection(
    ctx: Context,
    action: Annotated[
        Literal["check", "retry", "reconnect"],
        "Action: 'check' (status, selected GNS3 API version, current project, MCP/controller versions, newer release), "
        "'retry' (re-auth only), "
        "'reconnect' (re-auth + clear console and notification sessions; SSH proxy sessions remain); "
        "check also reports mutation policy and admin-profile state",
    ],
) -> GNS3ConnectionOutput:
    """Manage GNS3 server connection

    CRUD-style connection management tool.

    Actions:
        - check: Check connection status (connection state, selected GNS3 API version, error details, last attempt time,
          current project, MCP version, controller version status, and mutation policy; also reports admin-profile state
          and `update_available` with the update command when PyPI has a newer release - looked up within 300 ms,
          omitted otherwise)
        - retry: Force immediate re-authentication (bypasses exponential backoff)
        - reconnect: Full reconnect - re-authenticate and clear console/notification sessions.
          SSH proxy sessions remain open. Use after GNS3 server restart, project switch, or when sessions are stale.

    Args:
        action: Connection action to perform

    Returns:
        Strict action-specific connection status or reconnection result

    Examples:
        # Check connection status
        >>> gns3_connection(action="check")
        {"connected": false, "server": "http://192.168.1.20:80",
         "error": "Connection timeout", "last_attempt": "08:15:42 30.10.2025"}

        # Force re-authentication only
        >>> gns3_connection(action="retry")

        # Full reconnect (clears all sessions)
        >>> gns3_connection(action="reconnect")
        {"success": true, "sessions_cleared": {"console": 3, "notification": true}}
    """
    app: AppContext = ctx.request_context.lifespan_context
    gns3 = app.gns3

    if action == "check":
        # Check connection status
        console_count = len(app.console.list_sessions())
        controller_version: dict[str, Any] = {
            "status": "unknown",
            "version": None,
            "reason": "controller_not_connected",
        }
        if gns3.is_connected:
            try:
                version_response = await asyncio.wait_for(
                    gns3.get_version(max_response_bytes=16 * 1024),
                    timeout=3.0,
                )
                controller_version = _controller_version_summary(version_response)
            except asyncio.TimeoutError:
                controller_version = {
                    "status": "unknown",
                    "version": None,
                    "reason": "version_request_timed_out",
                }
            except Exception as exc:
                logger.debug("Could not read GNS3 controller version (%s)", type(exc).__name__)
                controller_version = {
                    "status": "unknown",
                    "version": None,
                    "reason": "version_endpoint_unavailable",
                }
        current_project = None
        if app.current_project_id:
            current_project = {"id": app.current_project_id}
            if gns3.is_connected:
                try:
                    projects = await asyncio.wait_for(
                        gns3.get_projects(max_response_bytes=_CONNECTION_PROJECTS_RESPONSE_BYTES),
                        timeout=_CONNECTION_PROJECTS_READ_TIMEOUT_SECONDS,
                    )
                    found = next(
                        (p for p in projects if p.get("project_id") == app.current_project_id),
                        None,
                    )
                    current_project["name"] = found.get("name") if found else None
                    current_project["status"] = found.get("status") if found else "not found"
                except Exception as e:
                    logger.debug("Could not look up current project (%s)", type(e).__name__)
        status = {
            "connected": gns3.is_connected,
            "api_version": gns3.api_version,
            "server": gns3.base_url,
            **policy_status(),
            "admin_profile_enabled": app.admin_profile_enabled,
            "error": gns3.connection_error,
            "last_attempt": (
                gns3.last_auth_attempt.strftime("%H:%M:%S %d.%m.%Y")
                if gns3.last_auth_attempt
                else None
            ),
            "current_project": current_project,
            "active_sessions": {
                "console": console_count,
                "notification": app.notification_manager.is_subscribed,
            },
            # Keep the existing field for clients that already consume it.
            "version": VERSION,
            "mcp_version": VERSION,
            "controller_version": controller_version,
        }
        # GM-110: waits at most 300 ms; slow network or errors = no report
        notice = await update_notice(VERSION)
        if notice:
            status["update_available"] = notice
        return structure_gns3_connection_output(action, json.dumps(status, indent=2))

    elif action == "retry":
        # Force immediate reconnection (auth only, no session cleanup)
        logger.info("Manual reconnection attempt triggered")

        success = await gns3.authenticate(retry=False, retry_interval=5, max_retries=1)

        if success:
            current = None
            try:
                # Keeps the selected project; picks one only if none is selected (GM-109)
                current = await asyncio.wait_for(
                    refresh_current_project(
                        gns3,
                        app,
                        max_response_bytes=_CONNECTION_PROJECTS_RESPONSE_BYTES,
                    ),
                    timeout=_CONNECTION_PROJECTS_READ_TIMEOUT_SECONDS,
                )
            except Exception as e:
                logger.warning("Failed to detect opened project (%s)", type(e).__name__)

            result = {
                "success": True,
                "message": "Successfully reconnected to GNS3 server",
                "server": gns3.base_url,
                "error": None,
                "current_project": current.get("name") if current else None,
            }
        else:
            result = {
                "success": False,
                "message": "Failed to reconnect to GNS3 server",
                "server": gns3.base_url,
                "error": gns3.connection_error,
            }

        return structure_gns3_connection_output(action, json.dumps(result, indent=2))

    elif action == "reconnect":
        # Full reconnect: re-auth + clear console and notification sessions
        logger.info("Full reconnect triggered - clearing console and notification sessions")

        # 1. Clear console sessions
        console_sessions = app.console.list_sessions()
        console_count = len(console_sessions)
        await app.console.close_all()
        logger.info(f"Cleared {console_count} console sessions")

        # 2. Clear notification subscription
        notif_was_active = app.notification_manager.is_subscribed
        if notif_was_active:
            await app.notification_manager.unsubscribe()
            logger.info("Cleared notification subscription")

        # 3. Re-authenticate
        success = await gns3.authenticate(retry=False, retry_interval=5, max_retries=1)

        project_name = None
        if success:
            try:
                # Keeps the selected project; picks one only if none is selected (GM-109)
                current = await asyncio.wait_for(
                    refresh_current_project(
                        gns3,
                        app,
                        max_response_bytes=_CONNECTION_PROJECTS_RESPONSE_BYTES,
                    ),
                    timeout=_CONNECTION_PROJECTS_READ_TIMEOUT_SECONDS,
                )
                project_name = current.get("name") if current else None
            except Exception as e:
                logger.warning("Failed to detect opened project (%s)", type(e).__name__)

        result = {
            "success": success,
            "message": "Full reconnect complete" if success else "Reconnect failed",
            "server": gns3.base_url,
            "error": gns3.connection_error,
            "sessions_cleared": {
                "console": console_count,
                "notification": notif_was_active,
            },
            "current_project": project_name,
        }

        return structure_gns3_connection_output(action, json.dumps(result, indent=2))


# ============================================================================
# MCP Tools - GNS3 Notifications (v0.54.0)
# ============================================================================


@mcp.tool(
    name="notification",
    tags={"notification", "monitoring", "events"},
)
async def notification(
    ctx: Context,
    action: Annotated[
        Literal["subscribe", "read", "unsubscribe", "status"],
        "Action: 'subscribe' (start listening), 'read' (get events), "
        "'unsubscribe' (stop), 'status' (check subscription)",
    ],
    project_id: Annotated[
        str | None,
        "Project ID for project-level notifications. Omit for controller-level (all events).",
    ] = None,
    mode: Annotated[
        str,
        "Read mode: 'diff' (new since last read, default), 'all' (entire buffer), "
        "'last' (last N events)",
    ] = "diff",
    filter_action: Annotated[
        str | None,
        "Filter events by action prefix (e.g., 'node.updated', 'log.error', 'link.')",
    ] = None,
    limit: Annotated[StrictInt, "Max events to return (default: 100)"] = 100,
) -> str:
    """Subscribe to GNS3 server event notifications and read buffered events.

    GNS3 streams real-time events: node state changes, link updates, log messages, etc.
    This tool subscribes in background; nested project variables and WebSocket endpoint
    URLs are redacted before MCP buffering and output. The controller's broadcasts to
    other clients are unchanged.

    Actions:
        - subscribe: Start listening to notification stream (controller or project-level)
        - read: Read buffered events (supports diff/all/last modes with optional action filter)
        - unsubscribe: Stop listening and clear buffer
        - status: Check subscription status and buffer stats

    Event types (action field):
        Controller: compute.*, project.*, template.*, docker.image.pull, log.error, log.warning, log.info, ping
        Project: node.created/updated/deleted, link.created/updated/deleted,
                 drawing.created/updated/deleted, snapshot.restored, ping

    Examples:
        # Subscribe to all events
        >>> notification(action="subscribe")

        # Subscribe to specific project events
        >>> notification(action="subscribe", project_id="abc-123")

        # Read new events since last read
        >>> notification(action="read")

        # Read only node events
        >>> notification(action="read", filter_action="node.")

        # Read only log errors
        >>> notification(action="read", filter_action="log.error")

        # Check status
        >>> notification(action="status")
    """
    app: AppContext = ctx.request_context.lifespan_context
    notif: NotificationManager = app.notification_manager

    if action == "subscribe":
        gns3 = app.gns3
        if not gns3.is_connected or not gns3.token:
            return json.dumps(
                {"error": "GNS3 not connected. Use gns3_connection(action='retry') first."},
                indent=2,
            )
        try:
            await gns3.ensure_authenticated()
            authorization_header = gns3.notification_authorization_header
        except Exception:
            return json.dumps(
                {"error": "GNS3 authentication is unavailable for notifications."},
                indent=2,
            )

        async def authorization_header_provider() -> str:
            await gns3.ensure_authenticated()
            return gns3.notification_authorization_header

        result = await notif.subscribe(
            base_url=gns3.base_url,
            token=gns3.token,
            project_id=project_id,
            api_version=gns3.api_version,
            authorization_header=authorization_header,
            authorization_header_provider=authorization_header_provider,
        )
        return json.dumps({"result": result, **notif.status()}, indent=2)

    elif action == "read":
        data = notif.read(mode=mode, filter_action=filter_action, limit=limit)
        return json.dumps(data, indent=2)

    elif action == "unsubscribe":
        result = await notif.unsubscribe()
        return json.dumps({"result": result}, indent=2)

    elif action == "status":
        return json.dumps(notif.status(), indent=2)

    return json.dumps({"error": f"Unknown action: {action}"}, indent=2)


# ============================================================================
# MCP Tools - Actions That Modify State
# ============================================================================


async def _select_current_project(
    app: AppContext,
    project_id: str | None,
    invalidated_project_id: str | None = None,
) -> None:
    """Select a project and discard console/notification state tied to invalid targets."""
    previous_project_id = app.current_project_id
    if previous_project_id != project_id:
        try:
            await app.console.close_all()
        except Exception as exc:
            logger.warning("Could not clear console sessions while changing project: %s", type(exc).__name__)

    notifications = app.notification_manager
    invalidated_ids = {invalidated_project_id}
    if previous_project_id != project_id:
        invalidated_ids.add(previous_project_id)
    if (
        notifications.is_subscribed
        and notifications.scope != "controller"
        and notifications.scope in invalidated_ids
    ):
        try:
            await notifications.unsubscribe()
        except Exception as exc:
            logger.warning("Could not clear project notification stream while changing project: %s", type(exc).__name__)

    app.current_project_id = project_id


@mcp.tool(
    name="project",
    tags={"project", "management", "plan", "mutates-state"},
)
async def project(
    ctx: Context,
    action: Annotated[
        Literal["list", "open", "create", "close", "delete", "duplicate"],
        "Action: 'list', 'open', 'create', 'close', 'delete', or 'duplicate'",
    ],
    name: Annotated[
        str | None, "Exact project name (create/duplicate destination; unique for open/delete when project_id is omitted)"
    ] = None,
    project_id: Annotated[
        str | None, "Exact project UUID for open/close/delete, or the source project for duplicate"
    ] = None,
    path: Annotated[str | None, "Optional project directory path (for 'create')"] = None,
    resource_pool_id: Annotated[
        str | None,
        "For 'create': add to this exact resource pool (requires verified superadmin)",
    ] = None,
    reset_mac_addresses: Annotated[
        StrictBool, "For 'duplicate': reset network adapter MAC addresses in the new project (default false)"
    ] = False,
    format: Annotated[
        str, "Output format: 'table' (default) or 'json' (for 'list' action)"
    ] = "table",
    confirm: Annotated[
        StrictBool,
        "Required for 'create', 'delete', and 'duplicate'. Each action also needs expected_plan_sha256 from its latest preview.",
    ] = False,
    expected_plan_sha256: Annotated[
        str | None,
        "Fingerprint from the latest create/delete/duplicate preview; required with confirm=True",
    ] = None,
) -> ProjectLifecycleOutput | ProjectCreateOutput | ProjectDeleteOutput | ProjectDuplicateOutput | str:
    """Manage GNS3 projects

    CRUD-style project management tool.

    Actions:
        - list: List all projects
        - open: Open a project by exact UUID or unique exact name
        - create: Preview creation/opening and optional pool membership; pool mode is non-atomic and superadmin-only
        - close: Close the selected project or an exact project UUID
        - delete: Delete a project by exact UUID or unique exact name with all its nodes, disks and files
          (WARNING: cannot be undone). Preview first, then confirm with the exact expected_plan_sha256;
          the plan is reread before DELETE and the project list is reconciled afterwards.
        - duplicate: Preview and confirm GNS3's native duplicate for an exact source project UUID. The
          source must already be open, unlocked, and runtime-safe. The duplicate is not opened or selected.

    Args:
        action: Project action to perform
        name: Exact name (create/duplicate destination; unique when used to open/delete)
        project_id: Exact project UUID; duplicate requires the source UUID
        path: Optional project directory path (create only)
        resource_pool_id: Optional pool UUID; create adds membership, then opens (non-atomic)
        reset_mac_addresses: For duplicate, ask GNS3 to reset adapter MAC addresses
        format: Output format for 'list' action; JSON contains allowlisted project metadata and omits server paths
        confirm: Required (True) for 'create', 'delete', and 'duplicate' to apply their mutations
        expected_plan_sha256: Required for confirmed create/delete/duplicate; copy from that action's preview

    Returns:
        JSON project list, preview, or operation result. List JSON and ProjectInfo responses omit
        server paths/filenames. Create and delete previews can include the exact target path for review.
        Partial create, pool membership, or open results preserve the project ID for inspection and recovery.

    Examples:
        # List all projects
        >>> project(action="list")
        >>> project(action="list", format="json")

        # Open existing project
        >>> project(action="open", name="My Lab")
        >>> project(action="open", project_id="a1b2c3d4-e5f6-7890-1234-567890abcdef")

        # Create new project
        >>> project(action="create", name="Production Lab")
        >>> project(action="create", name="Production Lab", confirm=True, expected_plan_sha256="<preview hash>")
        >>> project(action="create", name="Test Lab", path="/opt/gns3/projects")
        >>> project(action="create", name="Pooled Lab", resource_pool_id="a1b2c3d4-e5f6-7890-1234-567890abcdef")

        # Close current project
        >>> project(action="close")
        >>> project(action="close", project_id="a1b2c3d4-e5f6-7890-1234-567890abcdef")

        # Delete a project (preview first, then confirm with its exact fingerprint)
        >>> project(action="delete", name="Test Lab")
        >>> project(action="delete", project_id="a1b2c3d4-e5f6-7890-1234-567890abcdef", confirm=True, expected_plan_sha256="<preview hash>")

        # Duplicate a stopped project with a new name (preview, then confirm)
        >>> project(action="duplicate", project_id="a1b2c3d4-e5f6-7890-1234-567890abcdef", name="Test Lab Copy")
        >>> project(action="duplicate", project_id="a1b2c3d4-e5f6-7890-1234-567890abcdef", name="Test Lab Copy", reset_mac_addresses=True, confirm=True, expected_plan_sha256="<preview hash>")
    """
    app: AppContext = ctx.request_context.lifespan_context

    if action != "create" and resource_pool_id is not None:
        raise ValueError("resource_pool_id is only valid for the 'create' action")

    if action == "list":
        return await list_projects_impl(app, format)

    elif action == "duplicate":
        if path is not None:
            raise ValueError("path is not valid for 'duplicate'; GNS3 chooses the project directory")
        result = await project_duplicate_impl(
            app.gns3,
            project_id=project_id,
            name=name,
            reset_mac_addresses=reset_mac_addresses,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
        )
        return structure_project_duplicate_output(result)

    elif reset_mac_addresses:
        raise ValueError("reset_mac_addresses is only valid for 'duplicate' action")

    elif action == "open":
        result, new_project_id = await open_project_impl(app.gns3, name, project_id)
        if new_project_id:  # Only update if successful (empty string means error)
            await _select_current_project(app, new_project_id)
        return structure_project_lifecycle_output(action, result)

    elif action == "create":
        if not name:
            raise ValueError("name parameter is required for 'create' action")
        if project_id:
            raise ValueError("project_id is not valid for the 'create' action")
        result, new_project_id = await create_project_impl(
            app.gns3,
            name,
            path,
            resource_pool_id=resource_pool_id,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
            current_project_id=app.current_project_id,
        )
        if new_project_id:  # Only update if successful
            await _select_current_project(app, new_project_id)
        if resource_pool_id is None:
            return structure_project_create_output(result)
        return structure_project_create_pool_output(result)

    elif action == "close":
        if name:
            raise ValueError("Use project_id, not name, to close a project explicitly")
        target_project_id = project_id or app.current_project_id
        result, closed_project_id = await close_project_impl(app.gns3, target_project_id)
        if closed_project_id:
            await _select_current_project(
                app,
                None if closed_project_id == app.current_project_id else app.current_project_id,
                invalidated_project_id=closed_project_id,
            )
        return structure_project_lifecycle_output(action, result)

    elif action == "delete":
        result, deleted_id = await delete_project_plan_impl(
            app.gns3,
            name,
            confirm,
            project_id=project_id,
            current_project_id=app.current_project_id,
            expected_plan_sha256=expected_plan_sha256,
        )
        if deleted_id:
            try:
                result_data = json.loads(result)
            except (TypeError, json.JSONDecodeError):
                result_data = None
            if (
                isinstance(result_data, dict)
                and result_data.get("verification") == "project_absent_from_visible_inventory"
            ):
                cleanup_result = await cleanup_ssh_sessions_for_project(app, deleted_id)
                result_data["ssh_session_cleanup"] = cleanup_result
                if cleanup_result.get("status") != "complete":
                    result_data["status"] = "success_with_warning"
                    result_data["message"] = (
                        str(result_data.get("message", "Project deletion was verified."))
                        + " Project-scoped SSH cleanup was incomplete; inspect ssh_session_cleanup "
                        + "before retrying or removing retained session mappings."
                    )
                result = json.dumps(result_data, indent=2, ensure_ascii=False)
            await _select_current_project(
                app,
                None if deleted_id == app.current_project_id else app.current_project_id,
                invalidated_project_id=deleted_id,
            )
        return structure_project_delete_output(result)


@mcp.tool(
    name="project_stats",
    tags={"project", "statistics", "read-only", "strict-output"},
    annotations={"read_only": True},
)
async def project_stats(
    ctx: Context,
    project_id: Annotated[
        str,
        Field(
            max_length=MAX_PROJECT_STATS_PROJECT_ID_LENGTH,
            description="Canonical UUID of the exact GNS3 project to inspect",
        ),
    ],
) -> ProjectStatsOutput:
    """Return bounded native node/link/drawing/snapshot/marker counts for an open project.

    Closed projects return unavailable because GNS3 v3.1.0a7 computes these counts from
    in-memory objects and clears those objects on close. Project state is checked before
    and after the stats request; GNS3 does not provide an atomic stats snapshot.
    """
    app: AppContext = ctx.request_context.lifespan_context
    result = await project_stats_impl(app.gns3, project_id)
    return structure_project_stats_output(result)


@mcp.tool(
    name="server_statistics",
    tags={"controller", "statistics", "read-only", "admin", "strict-output"},
    annotations={"read_only": True},
)
async def server_statistics(ctx: Context) -> ServerStatisticsOutput:
    """Read bounded version-aware controller statistics as a verified superadmin."""
    app: AppContext = ctx.request_context.lifespan_context
    result = await server_statistics_impl(
        app.gns3,
        admin_profile_enabled=app.admin_profile_enabled,
    )
    return structure_server_statistics_output(result)


@mcp.tool(
    name="access_whoami",
    tags={"access", "identity", "read-only", "bounded", "strict-output"},
    annotations={"read_only": True},
)
async def access_whoami(ctx: Context) -> AccessWhoAmIOutput:
    """Show the authenticated GNS3 username, user ID, active state and superadmin flag."""
    app: AppContext = ctx.request_context.lifespan_context
    result = await access_whoami_impl(app.gns3)
    return structure_access_whoami_output(result)


@mcp.tool(
    name="access_user",
    tags={"access", "users", "bounded", "plan", "requires-confirmation", "mutating", "admin", "strict-output"},
)
async def access_user(
    ctx: Context,
    action: Annotated[
        Literal["list", "get", "create", "update", "delete"],
        "Read users or preview/confirm user creation, update, or deletion",
    ],
    user_id: Annotated[StrictStr | None, "Exact canonical user UUID for action=get, update, or delete"] = None,
    username: Annotated[StrictStr | None, "For create only: 3-128 ASCII letters, digits, underscore or hyphen"] = None,
    email: Annotated[StrictStr | None, "For create only: optional email address, up to 320 characters"] = None,
    full_name: Annotated[StrictStr | None, "For create only: optional display name, up to 512 characters"] = None,
    password: Annotated[
        StrictStr | None,
        "For create only: 8-100 characters; re-enter the exact same value when confirming",
    ] = None,
    patch: Annotated[
        AccessUserUpdatePatch | None,
        "For update only: strict partial values; null clears nullable fields; re-enter a requested password to confirm",
    ] = None,
    confirm: Annotated[StrictBool, "Execute create/update/delete only after reviewing its exact preview"] = False,
    expected_plan_sha256: Annotated[
        StrictStr | None,
        "Exact plan_sha256 from the matching preview; expires after five minutes and is single-use",
    ] = None,
) -> AccessUserOutput:
    """Read users or preview/confirm creation/update/deletion; passwords are never returned or logged."""
    app: AppContext = ctx.request_context.lifespan_context
    result = await _run_access_user_mutation_with_receipt(
        action,
        confirm,
        expected_plan_sha256,
        access_user_impl(
            app.gns3,
            action=action,
            user_id=user_id,
            admin_profile_enabled=app.admin_profile_enabled,
            username=username,
            email=email,
            full_name=full_name,
            password=password,
            patch=patch,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
        ),
    )
    return structure_access_user_output(result)


@mcp.tool(
    name="access_group",
    tags={"access", "groups", "bounded", "plan", "requires-confirmation", "mutating", "admin", "strict-output"},
)
async def access_group(
    ctx: Context,
    action: Annotated[
        Literal[
            "list",
            "get",
            "create",
            "rename",
            "delete",
            "members",
            "add_member",
            "remove_member",
        ],
        "Read groups/members or preview/confirm group create, rename, delete, or membership change",
    ],
    group_id: Annotated[
        StrictStr | None,
        "Exact canonical group UUID for get, rename, delete, members, add_member, or remove_member",
    ] = None,
    name: Annotated[
        StrictStr | None,
        "For create/rename: 3-128 ASCII letters, digits, underscore or hyphen",
    ] = None,
    user_id: Annotated[
        StrictStr | None,
        "Exact canonical user UUID for add_member or remove_member",
    ] = None,
    confirm: Annotated[
        StrictBool,
        "Execute a group mutation only after reviewing its exact preview",
    ] = False,
    expected_plan_sha256: Annotated[
        StrictStr | None,
        "Exact plan_sha256 from the matching preview; expires after five minutes and is single-use",
    ] = None,
) -> AccessGroupOutput:
    """Read groups/members or preview and confirm a group mutation as verified superadmin."""
    app: AppContext = ctx.request_context.lifespan_context
    result = await _run_access_group_mutation_with_receipt(
        action,
        confirm,
        expected_plan_sha256,
        access_group_impl(
            app.gns3,
            action=action,
            group_id=group_id,
            admin_profile_enabled=app.admin_profile_enabled,
            name=name,
            user_id=user_id,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
        ),
    )
    return structure_access_group_output(result)


@mcp.tool(
    name="access_acl",
    tags={
        "access",
        "acl",
        "endpoints",
        "bounded",
        "plan",
        "requires-confirmation",
        "mutating",
        "admin",
        "redacted",
        "cancellation-receipt",
        "strict-output",
    },
)
async def access_acl(
    ctx: Context,
    action: Annotated[
        Literal["endpoints", "list", "get", "create", "update", "delete"],
        "Read ACL endpoints/entries or preview and confirm one ACE create/update/delete",
    ],
    ace_id: Annotated[
        StrictStr | None,
        "Exact ACE UUID for get/update/delete",
    ] = None,
    ace: Annotated[
        AccessAclCreateRequest | None,
        "For create only: exact principal, catalog endpoint path, role, allowed and propagate flags",
    ] = None,
    patch: Annotated[
        AccessAclUpdatePatch | None,
        "Strict update patch; null is allowed for principal IDs and allowed/propagate, not required fields",
    ] = None,
    confirm: Annotated[
        StrictBool,
        "Execute create/update/delete only after reviewing the exact preview",
    ] = False,
    expected_plan_sha256: Annotated[
        StrictStr | None,
        "Exact plan_sha256 from the matching preview; expires after five minutes and is single-use",
    ] = None,
) -> AccessAclOutput:
    """Read ACL endpoints/entries or preview and confirm one ACE create/update/delete as verified superadmin."""
    app: AppContext = ctx.request_context.lifespan_context
    result = await _run_access_acl_mutation_with_receipt(
        action,
        confirm,
        expected_plan_sha256,
        access_acl_impl(
            app.gns3,
            action=action,
            ace_id=ace_id,
            admin_profile_enabled=app.admin_profile_enabled,
            ace=ace.model_dump() if ace is not None else None,
            patch=patch.model_dump(exclude_unset=True) if patch is not None else None,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
        ),
    )
    return structure_access_acl_output(result)


@mcp.tool(
    name="access_role",
    tags={
        "access",
        "roles",
        "bounded",
        "plan",
        "requires-confirmation",
        "mutating",
        "admin",
        "redacted",
        "cancellation-receipt",
        "strict-output",
    },
)
async def access_role(
    ctx: Context,
    action: Annotated[
        Literal[
            "list",
            "get",
            "create",
            "update",
            "delete",
            "grant_privilege",
            "revoke_privilege",
        ],
        "Read roles or preview/confirm role create/update/delete or privilege assignment changes",
    ],
    role_id: Annotated[
        StrictStr | None,
        "Exact canonical role UUID for get, update, delete, grant_privilege, or revoke_privilege",
    ] = None,
    privilege_id: Annotated[
        StrictStr | None,
        "For grant_privilege/revoke_privilege only: exact canonical UUID from access_privilege_catalog",
    ] = None,
    name: Annotated[
        StrictStr | None,
        "For create only: non-empty role name up to 256 characters",
    ] = None,
    description: Annotated[
        StrictStr | None,
        "For create only: optional description up to 2,048 characters",
    ] = None,
    patch: Annotated[
        AccessRoleUpdatePatch | None,
        "For update only: strict name/description fields; name cannot be null; description null clears it",
    ] = None,
    confirm: Annotated[
        StrictBool,
        "Execute a mutation only after reviewing the exact preview",
    ] = False,
    expected_plan_sha256: Annotated[
        StrictStr | None,
        "Exact plan_sha256 from the matching preview; expires after five minutes and is single-use",
    ] = None,
) -> AccessRoleOutput:
    """Read roles or preview/confirm role mutations as verified superadmin."""
    app: AppContext = ctx.request_context.lifespan_context
    result = await _run_access_role_mutation_with_receipt(
        action,
        confirm,
        expected_plan_sha256,
        access_role_impl(
            app.gns3,
            action=action,
            role_id=role_id,
            privilege_id=privilege_id,
            name=name,
            description=description,
            patch=patch.model_dump(exclude_unset=True) if patch is not None else None,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
            admin_profile_enabled=app.admin_profile_enabled,
        ),
    )
    return structure_access_role_output(result)


@mcp.tool(
    name="access_privilege_catalog",
    tags={"access", "privileges", "read-only", "bounded", "strict-output"},
    annotations={"read_only": True},
)
async def access_privilege_catalog(ctx: Context) -> AccessPrivilegeCatalogOutput:
    """List controller privilege definitions; this is not the authenticated user's effective grants."""
    app: AppContext = ctx.request_context.lifespan_context
    result = await access_privilege_catalog_impl(app.gns3)
    return structure_access_privilege_catalog_output(result)


@mcp.tool(
    name="access_api_key",
    tags={"access", "api-key", "bounded", "plan", "requires-confirmation", "mutating", "strict-output"},
)
async def access_api_key(
    ctx: Context,
    action: Annotated[
        Literal["list", "create", "revoke", "restore", "delete"],
        "List owned keys, create one, or preview/confirm revoke, restore, or permanent delete",
    ] = "list",
    name: Annotated[
        StrictStr | None,
        "For create only: a safe display name up to 128 characters; token-like names are rejected",
    ] = None,
    api_key_id: Annotated[
        StrictStr | None,
        "For revoke/restore/delete only: the exact UUID from the current user's API key inventory",
    ] = None,
    confirm: Annotated[StrictBool, "Execute the selected mutation only after reviewing its exact preview"] = False,
    expected_plan_sha256: Annotated[
        StrictStr | None,
        "Exact plan_sha256 from the latest selected-action preview; "
        "create fingerprints expire after five minutes and are single-use",
    ] = None,
) -> AccessApiKeyOutput:
    """List owned keys or preview/confirm an action; validated creation returns its bearer once."""
    app: AppContext = ctx.request_context.lifespan_context
    result = await _run_api_key_mutation_with_receipt(
        action,
        confirm,
        expected_plan_sha256,
        access_api_key_impl(
            app.gns3,
            action=action,
            name=name,
            api_key_id=api_key_id,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
        ),
    )
    return structure_access_api_key_output(result)


@mcp.tool(
    name="server_settings",
    tags={"controller", "settings", "read-only", "admin", "strict-output"},
    annotations={"read_only": True},
)
async def server_settings(ctx: Context) -> ServerSettingsOutput:
    """Read bounded, redacted controller settings as a verified superadmin."""
    app: AppContext = ctx.request_context.lifespan_context
    result = await server_settings_impl(
        app.gns3,
        admin_profile_enabled=app.admin_profile_enabled,
    )
    return structure_server_settings_output(result)


@mcp.tool(
    name="iou_license_status",
    tags={"controller", "iou-license", "read-only", "admin", "strict-output"},
    annotations={"read_only": True},
)
async def iou_license_status(ctx: Context) -> IOULicenseStatusOutput:
    """Read IOU license presence and controller check flag without exposing license content."""
    app: AppContext = ctx.request_context.lifespan_context
    result = await iou_license_status_impl(
        app.gns3,
        admin_profile_enabled=app.admin_profile_enabled,
    )
    return structure_iou_license_status_output(result)


@mcp.tool(
    name="iou_license_update",
    tags={"controller", "iou-license", "admin", "plan", "mutating", "requires-confirmation", "strict-output"},
)
async def iou_license_update(
    ctx: Context,
    secret_ref: Annotated[
        StrictStr,
        Field(description="Safe basename of a non-empty UTF-8 IOU license file in the mounted secret directory"),
    ],
    license_check: Annotated[
        StrictBool,
        Field(description="Target controller-side IOU license_check flag; separate from server-wide IOU settings"),
    ],
    confirm: Annotated[StrictBool, "Apply only after reviewing the exact IOU license preview"] = False,
    expected_plan_sha256: Annotated[
        StrictStr | None,
        "Exact process-local HMAC plan_sha256 returned by the latest preview",
    ] = None,
) -> IOULicenseUpdateOutput:
    """Preview and confirm one redacted mounted-secret license update; disk persistence is unverified."""
    app: AppContext = ctx.request_context.lifespan_context
    result = await _run_iou_license_mutation_with_receipt(
        confirm,
        expected_plan_sha256,
        iou_license_update_impl(
            app.gns3,
            secret_ref=secret_ref,
            license_check=license_check,
            admin_profile_enabled=app.admin_profile_enabled,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
        ),
    )
    return structure_iou_license_update_output(result)


@mcp.tool(
    name="controller_reload",
    tags={"controller", "admin", "reload", "plan", "mutating", "requires-confirmation", "strict-output"},
)
async def controller_reload(
    ctx: Context,
    confirm: Annotated[StrictBool, "Reload only after reviewing the exact global impact preview"] = False,
    expected_plan_sha256: Annotated[
        StrictStr | None,
        "Exact plan_sha256 returned by the latest preview; required with confirm=True",
    ] = None,
) -> ControllerReloadOutput:
    """Preview and confirm one global controller reload; a 204 does not prove readiness."""
    app: AppContext = ctx.request_context.lifespan_context
    result = await _run_controller_reload_with_receipt(
        confirm,
        expected_plan_sha256,
        controller_reload_impl(
            app.gns3,
            admin_profile_enabled=app.admin_profile_enabled,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
        ),
    )
    return structure_controller_reload_output(result)


@mcp.tool(
    name="controller_shutdown",
    tags={"controller", "admin", "shutdown", "plan", "mutating", "requires-confirmation", "strict-output"},
)
async def controller_shutdown(
    ctx: Context,
    confirm: Annotated[StrictBool, "Shut down only after reviewing the exact global impact preview"] = False,
    expected_plan_sha256: Annotated[
        StrictStr | None,
        "Exact plan_sha256 returned by the latest preview; required with confirm=True",
    ] = None,
) -> ControllerShutdownOutput:
    """Preview and confirm a local controller shutdown; neither project close nor process exit is verified."""
    app: AppContext = ctx.request_context.lifespan_context
    result = await _run_controller_shutdown_with_receipt(
        confirm,
        expected_plan_sha256,
        controller_shutdown_impl(
            app.gns3,
            admin_profile_enabled=app.admin_profile_enabled,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
        ),
    )
    return structure_controller_shutdown_output(result)


@mcp.tool(
    name="server_settings_update",
    tags={"controller", "settings", "admin", "plan", "mutating", "requires-confirmation", "strict-output"},
)
async def server_settings_update(
    ctx: Context,
    settings_patch: Annotated[
        ServerSettingsPatch,
        Field(description="Non-empty strict patch of four no-restart Server settings; null is rejected"),
    ],
    confirm: Annotated[StrictBool, "Apply only after reviewing the exact settings preview"] = False,
    expected_plan_sha256: Annotated[
        str | None,
        "Exact plan_sha256 returned by the latest preview; required with confirm=True",
    ] = None,
) -> ServerSettingsUpdateOutput:
    """Preview and confirm a narrow, redacted, bounded controller settings update."""
    app: AppContext = ctx.request_context.lifespan_context
    result = await _run_controller_settings_mutation_with_receipt(
        confirm,
        expected_plan_sha256,
        server_settings_update_impl(
            app.gns3,
            settings_patch=settings_patch,
            admin_profile_enabled=app.admin_profile_enabled,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
        ),
    )
    return structure_server_settings_update_output(result)


@mcp.tool(
    name="project_metadata",
    tags={"project", "metadata", "plan", "mutates-state"},
)
async def project_metadata(
    ctx: Context,
    action: Annotated[Literal["get", "update"], "Read metadata or preview/apply a metadata update"],
    project_id: Annotated[str, "Canonical UUID of the exact GNS3 project to inspect or update"],
    changes: Annotated[
        ProjectMetadataChanges | None,
        (
            "For update: non-empty allowlisted fields; fields cannot be cleared with null; "
            "project names must be safe; excludes variables, supplier and paths"
        ),
    ] = None,
    confirm: Annotated[StrictBool, "For update: apply only after reviewing the latest preview"] = False,
    expected_plan_sha256: Annotated[
        str | None, "Exact process-local fingerprint returned by the latest update preview"
    ] = None,
) -> ProjectMetadataUpdateOutput | str:
    """Read redacted project metadata or conditionally update safe metadata fields.

    Updates require an exact preview fingerprint and the current project ETag. They are
    blocked if project variable values are present or their state cannot be inspected,
    because GNS3 broadcasts the full project representation on metadata changes. A name
    change also preflights project-name uniqueness and the .gns3 file rename, then verifies
    the resulting filename state without returning server paths. The update action returns
    strict structured content; the get action keeps its legacy JSON string.
    """
    app: AppContext = ctx.request_context.lifespan_context
    result = await project_metadata_impl(
        app.gns3,
        action,
        project_id,
        changes,
        confirm=confirm,
        expected_plan_sha256=expected_plan_sha256,
    )
    if action == "update":
        return structure_project_metadata_update_output(result)
    return result


@mcp.tool(
    name="project_lock",
    tags={"project", "lock", "plan", "mutates-state"},
)
async def project_lock(
    ctx: Context,
    action: Annotated[
        Literal["get", "lock", "unlock"],
        "Read lock state or preview/apply a bulk lock or unlock for every node and drawing",
    ],
    project_id: Annotated[str, "Canonical UUID of the exact open GNS3 project"],
    confirm: Annotated[StrictBool, "For lock/unlock: apply only after reviewing the latest preview"] = False,
    expected_plan_sha256: Annotated[
        str | None, "Exact process-local fingerprint returned by the latest lock/unlock preview"
    ] = None,
) -> ProjectLockMutationOutput | str:
    """Read project lock state or preview and apply a lock/unlock to all nodes and drawings.

    Mutations require an exact preview fingerprint and a bounded recheck. GNS3 reports
    the aggregate as locked only when a non-empty project has every node and drawing
    locked; the owner/lease is unavailable and the write route has no conditional token.
    Lock/unlock return strict structured content; get keeps its legacy JSON string.
    """
    app: AppContext = ctx.request_context.lifespan_context
    result = await project_lock_impl(
        app.gns3,
        action,
        project_id,
        confirm=confirm,
        expected_plan_sha256=expected_plan_sha256,
    )
    if action in {"lock", "unlock"}:
        return structure_project_lock_mutation_output(result)
    return result


@mcp.tool(
    name="node",
    tags={"node", "topology", "mutates-state", "bulk", "plan"},
)
async def node(
    ctx: Context,
    action: Annotated[
        Literal[
            "list",
            "create",
            "delete",
            "set",
            "reset_console",
            "duplicate",
            "isolate",
            "restore_connectivity",
        ],
        (
            "Action: 'list' (list nodes), 'create' (new node), 'delete' (remove node), "
            "'set' (configure/control node), 'reset_console' (reset one exact node console), "
            "'duplicate' (duplicate one exact stopped node), 'isolate' (conditionally suspend "
            "active incident links), or 'restore_connectivity' (resume only links suspended "
            "by a valid isolation_id)"
        ),
    ],
    project_id: Annotated[
        str | None,
        (
            "Project ID (required for 'list', 'isolate' and 'restore_connectivity'; "
            "reset_console and duplicate use the selected project unless supplied explicitly)"
        ),
    ] = None,
    node_id: Annotated[
        str | None,
        "Exact canonical node UUID (required for 'isolate' and 'restore_connectivity')",
    ] = None,
    isolation_id: Annotated[
        str | None,
        (
            "Opaque process-local handle returned in the 'isolate' preview/result; "
            "required for selective 'restore_connectivity'"
        ),
    ] = None,
    node_name: Annotated[
        str | None,
        "Node name, wildcard pattern ('*', 'Router*', 'R[123]'), or JSON array ('[\"R1\",\"R2\"]'). Required for 'delete' and 'set'; reset_console and duplicate require one exact name",
    ] = None,
    template_name: Annotated[
        str | None, "Exact template name for 'create'; must be unique unless template_id is supplied"
    ] = None,
    template_id: Annotated[
        str | None,
        "Exact template ID for 'create'; use lab_inventory to resolve a specific template version",
    ] = None,
    state_action: Annotated[
        str | None,
        "State control action for 'set': 'start' (boot), 'stop' (shutdown), 'suspend' (pause), 'reload' (reboot), 'restart' (stop then start)",
    ] = None,
    x: Annotated[StrictInt | None, "X coordinate (top-left corner of node icon)"] = None,
    y: Annotated[StrictInt | None, "Y coordinate (top-left corner of node icon)"] = None,
    z: Annotated[StrictInt | None, "Z-order layer for overlapping nodes"] = None,
    locked: Annotated[StrictBool | None, "Lock position to prevent GUI moves"] = None,
    ports: Annotated[StrictInt | None, "Number of ports (ethernet_switch nodes only)"] = None,
    name: Annotated[str | None, "New name; node must be stopped except for stateless built-in types"] = None,
    ram: Annotated[StrictInt | None, "RAM in MB (QEMU nodes only)"] = None,
    cpus: Annotated[StrictInt | None, "Number of CPUs (QEMU nodes only)"] = None,
    hda_disk_image: Annotated[
        str | None, "Primary (boot) disk image, QEMU 'hda' slot (QEMU only)"
    ] = None,
    hdb_disk_image: Annotated[str | None, "Second disk image, QEMU 'hdb' slot (QEMU only)"] = None,
    hdd_disk_image: Annotated[
        str | None, "FOURTH disk image, QEMU 'hdd' slot - not the boot disk (QEMU only)"
    ] = None,
    cdrom_image: Annotated[str | None, "CD-ROM ISO image, e.g. cloud-init seed (QEMU only)"] = None,
    options: Annotated[str | None, "Extra QEMU command-line options, e.g. '-cpu host'"] = None,
    adapters: Annotated[
        StrictInt | None, "Network adapters (QEMU: adapters, IOU: ethernet_adapters)"
    ] = None,
    console_type: Annotated[str | None, "Console type: telnet/vnc/spice"] = None,
    format: Annotated[
        str, "Output format: 'table' (default) or 'json' (for 'list' action)"
    ] = "table",
    compute_id: Annotated[
        str,
        (
            "Explicit target compute ID for 'create'; template, capabilities, and supported assets "
            "are preflighted on this target"
        ),
    ] = "local",
    properties: Annotated[
        JSONProperties | None,
        "Raw GNS3 node properties for 'create' and 'set' (e.g. {'ram': 4096, 'hdc_disk_image': "
        "'x.qcow2', 'adapter_type': 'virtio-net-pci'}). Keys GNS3 does not apply are reported back; "
        "property names remain open and values must be bounded JSON. Top-level null or an empty object "
        "adds no property overrides; nested null remains a JSON value, not an MCP clear instruction",
    ] = None,
    parallel: Annotated[
        StrictBool, "Execute operations concurrently (default: True for start/stop/suspend)"
    ] = True,
    confirm: Annotated[
        StrictBool,
        (
            "Required for 'create', every 'delete' and 'set', 'reset_console', 'duplicate', "
            "'isolate', and 'restore_connectivity'. Copy expected_plan_sha256 from the "
            "latest preview."
        ),
    ] = False,
    expected_plan_sha256: Annotated[
        str | None,
        (
            "Fingerprint from the latest mutating node action preview, including 'isolate' "
            "and 'restore_connectivity'; required with confirm=True"
        ),
    ] = None,
) -> (
    NodeCreateOutput
    | NodeDeleteOutput
    | NodeSetOutput
    | NodeConsoleResetOutput
    | NodeDuplicateOutput
    | NodeConnectivityOutput
    | str
):
    """Manage GNS3 nodes (CRUD operations)

    v0.47.0: CRUD-style consolidation of create_node, delete_node, and set_node.
    v0.40.0: Enhanced with wildcard and bulk operation support.

    Actions:
        - list: List nodes in a project
        - create: Preflight and preview an exact template/compute target, then create on that compute
        - delete: Delete node(s) from project (WARNING: destructive, cannot be undone)
        - set: Configure node properties and/or control state (supports wildcards/bulk)
        - reset_console: Preview and reset one exact node console; any active MCP console session is disconnected
        - duplicate: Preview and duplicate one exact stopped node on its source compute; links are not copied
        - isolate: Preview, confirm and conditionally suspend only active links incident to one exact node
        - restore_connectivity: Preview, confirm and selectively resume only links recorded by an active isolation_id

    Wildcard Patterns (for 'set' and 'delete'):
        - Single node: "Router1"
        - All nodes: "*"
        - Prefix match: "Router*" (matches Router1, Router2, RouterCore)
        - Suffix match: "*-Core" (matches Router-Core, Switch-Core)
        - Character class: "R[123]" (matches R1, R2, R3)
        - JSON array: '["Router1", "Router2", "Switch1"]'

    Delete safety:
        - Every delete (exact name, JSON array, or pattern) first returns a plan and requires
          confirm=True with the exact expected_plan_sha256 from that preview
        - The plan lists exact node IDs/states and all attached links; locked nodes or a closed
          project block the deletion
        - After each delete, the tool rereads nodes and links; it stops on an uncertain/partial result

    Set safety:
        - Every set request first previews exact node IDs, safe change fields, and the state action
        - Applying configuration/state changes requires confirm=True and the exact expected_plan_sha256
        - Node configuration uses GNS3 ETag/If-Match when available; state actions remain non-conditional
        - Property values are fingerprinted but redacted from the preview and execution result
        - Changing Ethernet switch ports is blocked while links are attached; link state is rechecked before PUT

    Validation Rules:
        - Name changes require a stopped node except for stateless built-in devices
        - Hardware properties (ram, cpus, adapters, hd*_disk_image, cdrom_image, options) apply
          to both 'create' and 'set'; disk/cdrom/options are QEMU-only
        - Disk slots: hda = boot disk, hdb = 2nd, hdc = 3rd (via properties), hdd = 4th
        - Values GNS3 did not apply are reported by field name; arbitrary property values stay redacted
        - For IOU nodes, 'adapters' maps to 'ethernet_adapters' automatically
        - ports parameter applies to ethernet_switch nodes only
        - state_action values: start, stop, suspend, reload, restart

    Returns:
        Create/delete/set: Plan preview or JSON with per-node results and reconciliation status.
        List: Existing node list for the selected project.

    Examples:
        # List nodes in project
        >>> node(action="list", project_id="abc-123")
        >>> node(action="list", project_id="abc-123", format="json")

        # Create new node
        >>> node(action="create", template_name="Alpine Linux", x=100, y=200)
        >>> node(action="create", template_id="<template-id>", x=300, y=400, node_name="R1")
        >>> node(action="create", template_name="Cisco IOSv", x=300, y=400, node_name="R1", properties={"ram": 1024}, confirm=True, expected_plan_sha256="<preview hash>")
        >>> node(action="create", template_name="Ubuntu Cloud Guest", x=0, y=0, node_name="ops1",
        ...      ram=12288, cpus=6, adapters=2, hda_disk_image="ops1.qcow2", cdrom_image="seed.iso")

        # Delete nodes
        >>> node(action="delete", node_name="Router1")
        >>> node(action="delete", node_name="Router1", confirm=True, expected_plan_sha256="<preview hash>")
        >>> node(action="delete", node_name='["R1", "R2"]')
        >>> node(action="delete", node_name="*", confirm=True, expected_plan_sha256="<preview hash>")

        # Preview, then confirm starting all nodes with the returned hash
        >>> node(action="set", node_name="*", state_action="start")
        >>> node(action="set", node_name="*", state_action="start", confirm=True, expected_plan_sha256="<preview hash>")

        # Preview, then confirm stopping all routers with the returned hash
        >>> node(action="set", node_name="Router*", state_action="stop")
        >>> node(action="set", node_name="Router*", state_action="stop", confirm=True, expected_plan_sha256="<preview hash>")

        # Preview, then confirm node configuration with the returned hash
        >>> node(action="set", node_name="R1", x=100, y=200, ram=2048)
        >>> node(action="set", node_name="R1", x=100, y=200, ram=2048, confirm=True, expected_plan_sha256="<preview hash>")
        >>> node(action="set", node_name="ops1", properties={"hda_disk_image": "ops1-60G.qcow2", "options": "-cpu host"})
        >>> node(action="set", node_name="ops1", properties={"hda_disk_image": "ops1-60G.qcow2", "options": "-cpu host"}, confirm=True, expected_plan_sha256="<preview hash>")

        # Reset one exact node console after reviewing the plan
        >>> node(action="reset_console", node_name="R1")
        >>> node(action="reset_console", node_name="R1", confirm=True, expected_plan_sha256="<preview hash>")

        # Duplicate one stopped node at the previewed position (defaults to x+100, same y, z+1)
        >>> node(action="duplicate", node_name="R1")
        >>> node(action="duplicate", node_name="R1", confirm=True, expected_plan_sha256="<preview hash>")

        # Selectively suspend and then restore a node's incident links
        >>> node(action="isolate", project_id="<project UUID>", node_id="<node UUID>")
        >>> node(action="isolate", project_id="<project UUID>", node_id="<node UUID>",
        ...      confirm=True, expected_plan_sha256="<preview hash>")
        >>> node(action="restore_connectivity", project_id="<project UUID>", node_id="<node UUID>",
        ...      isolation_id="<isolation_id>")
        >>> node(action="restore_connectivity", project_id="<project UUID>", node_id="<node UUID>",
        ...      isolation_id="<isolation_id>", confirm=True, expected_plan_sha256="<preview hash>")
    """
    app: IAppContext = ctx.request_context.lifespan_context
    try:
        properties = normalize_json_properties(properties)
    except ValueError:
        invalid_request = json.dumps(
            {"status": "invalid_request", "message": "Properties must be a bounded JSON object."}
        )
        if action == "create":
            return structure_node_create_output(invalid_request)
        if action == "set":
            return structure_node_set_output(invalid_request)
        if action == "delete":
            return structure_node_delete_output(invalid_request)
        if action == "reset_console":
            return structure_node_console_reset_output(invalid_request)
        if action == "duplicate":
            return structure_node_duplicate_output(invalid_request)
        if action in {"isolate", "restore_connectivity"}:
            return structure_node_connectivity_output(invalid_request)
        return invalid_request

    if action in {"isolate", "restore_connectivity"}:
        if not project_id:
            raise ValueError(f"project_id is required for '{action}' action")
        if not node_id:
            raise ValueError(f"node_id is required for '{action}' action")
        result = await _run_node_mutation_with_receipt(
            action,
            confirm,
            expected_plan_sha256,
            node_connectivity_plan_impl(
                app.gns3,
                project_id,
                node_id,
                action=action,
                isolation_id=isolation_id,
                confirm=confirm,
                expected_plan_sha256=expected_plan_sha256,
            ),
        )
        return structure_node_connectivity_output(result)

    # QEMU disk/cdrom/options travel as raw properties (explicit params win)
    qemu_props = {
        k: v
        for k, v in {
            "hda_disk_image": hda_disk_image,
            "hdb_disk_image": hdb_disk_image,
            "cdrom_image": cdrom_image,
            "options": options,
        }.items()
        if v is not None
    }
    raw_properties = {**(properties or {}), **qemu_props} or None

    if action == "list":
        if not project_id:
            raise ValueError("project_id is required for 'list' action")
        return await list_nodes_impl(app, project_id, format)

    elif action == "duplicate":
        if not node_name:
            raise ValueError("node_name is required for 'duplicate' action")
        result = await _run_node_mutation_with_receipt(
            action,
            confirm,
            expected_plan_sha256,
            duplicate_node_plan_impl(
                app,
                node_name,
                project_id=project_id,
                x=x,
                y=y,
                z=z,
                confirm=confirm,
                expected_plan_sha256=expected_plan_sha256,
            ),
        )
        return structure_node_duplicate_output(result)

    elif action == "reset_console":
        if not node_name:
            raise ValueError("node_name is required for 'reset_console' action")
        result = await _run_node_mutation_with_receipt(
            action,
            confirm,
            expected_plan_sha256,
            reset_node_console_plan_impl(
                app,
                node_name,
                project_id=project_id,
                confirm=confirm,
                expected_plan_sha256=expected_plan_sha256,
            ),
        )
        return structure_node_console_reset_output(result)

    elif action == "create":
        # Create new node from template
        if not template_name and not template_id:
            raise ValueError("template_name or template_id is required for 'create' action")
        if template_name and not template_name.strip():
            raise ValueError("template_name cannot be empty")
        if template_id and not template_id.strip():
            raise ValueError("template_id cannot be empty")
        if x is None or y is None:
            raise ValueError("x and y coordinates are required for 'create' action")

        error = await _run_node_mutation_with_receipt(
            action,
            confirm,
            expected_plan_sha256,
            validate_current_project(app),
        )
        if error:
            return error

        # Explicit hardware params were silently ignored on create before v0.55.0
        create_props = {
            k: v
            for k, v in {
                "ram": ram,
                "cpus": cpus,
                "adapters": adapters,
                "hdd_disk_image": hdd_disk_image,
                "console_type": console_type,
            }.items()
            if v is not None
        }
        create_props = {**(raw_properties or {}), **create_props} or None

        result = await _run_node_mutation_with_receipt(
            action,
            confirm,
            expected_plan_sha256,
            node_create_plan_impl(
                app.gns3,
                app.current_project_id,
                template_name,
                x,
                y,
                node_name,
                compute_id,
                create_props,
                template_id=template_id,
                confirm=confirm,
                expected_plan_sha256=expected_plan_sha256,
            ),
        )
        return structure_node_create_output(result)

    elif action == "delete":
        # Delete node
        if not node_name:
            raise ValueError("node_name is required for 'delete' action")

        error = await _run_node_mutation_with_receipt(
            action,
            confirm,
            expected_plan_sha256,
            validate_current_project(app),
        )
        if error:
            return structure_node_delete_output(error)

        result = await _run_node_mutation_with_receipt(
            action,
            confirm,
            expected_plan_sha256,
            delete_node_plan_impl(
                app.gns3,
                app.current_project_id,
                app.ssh_proxy_mapping,
                node_name,
                confirm=confirm,
                expected_plan_sha256=expected_plan_sha256,
            ),
        )
        return structure_node_delete_output(result)

    elif action == "set":
        # Configure node properties and/or control state
        if not node_name:
            raise ValueError("node_name is required for 'set' action")

        error = await _run_node_mutation_with_receipt(
            action,
            confirm,
            expected_plan_sha256,
            validate_current_project(app),
        )
        if error:
            return structure_node_set_output(error)

        result = await _run_node_mutation_with_receipt(
            action,
            confirm,
            expected_plan_sha256,
            set_node_plan_impl(
                app.gns3,
                app.current_project_id,
                node_name,
                action=state_action,
                x=x,
                y=y,
                z=z,
                locked=locked,
                ports=ports,
                name=name,
                ram=ram,
                cpus=cpus,
                hdd_disk_image=hdd_disk_image,
                adapters=adapters,
                console_type=console_type,
                ctx=ctx,
                parallel=parallel,
                properties=raw_properties,
                confirm=confirm,
                expected_plan_sha256=expected_plan_sha256,
            ),
        )
        return structure_node_set_output(result)


@mcp.tool(
    name="node_wait",
    tags={"node", "monitoring", "read-only"},
    annotations={"read_only": True},
)
async def node_wait(
    ctx: Context,
    project_id: Annotated[str, "Exact GNS3 project UUID; this call does not change project selection"],
    node_id: Annotated[str, "Exact GNS3 node UUID inside project_id"],
    target_status: Annotated[
        Literal["started", "stopped", "suspended", "starting", "stopping"],
        "Exact controller-reported NodeStatus to observe",
    ],
    timeout_seconds: Annotated[MCPFloat, "Maximum polling wait in seconds (0-300); a bounded final read follows"] = 60,
) -> str:
    """Wait read-only for an exact node state without sending a lifecycle request."""
    app: AppContext = ctx.request_context.lifespan_context
    return await node_wait_impl(
        app.gns3, project_id, node_id, target_status, timeout_seconds
    )


@mcp.tool(
    name="console",
    tags={
        "console", "device-access", "bulk", "automation", "mutating", "bounded", "strict-output",
    },
)
async def console(
    ctx: Context,
    operations: Annotated[
        List[ConsoleOperation],
        Field(
            description=(
                "List of typed console operations (send/send_and_wait/read/keystroke); "
                "maximum 32 items and 256 KiB of UTF-8 text"
            ),
            max_length=32,
        ),
    ],
) -> ConsoleBatchOutput:
    """Execute console operations (BATCH-ONLY)

    v0.47.0: Batch-only console tool. Individual console tools removed (aggressive consolidation).

    IMPORTANT: Prefer SSH tools when available! Console tools are primarily for:
    - Initial device configuration (enabling SSH, creating users)
    - Troubleshooting when SSH is unavailable
    - Devices without SSH support (VPCS, simple switches)

    Two-phase execution:
    1. VALIDATE ALL operations (check nodes exist, required params present)
    2. EXECUTE ALL operations (only if all valid, sequential execution)

    A send reports `not_sent`, `sent`, or `uncertain`. `sent` means the local
    writer drain completed; it does not confirm guest receipt or configuration.
    Payloads are never replayed after `writer.write` is invoked. On `uncertain`,
    the batch stops and marks every remaining operation `not_attempted`; inspect
    the guest before issuing a new request. A missing expected prompt after a send
    is also an uncertain operation outcome.

    Bounds: maximum 32 operations, 256 KiB aggregate UTF-8 text, 16 KiB per
    send/command, 256-character patterns, 1-100 pages/context lines, and 300 seconds
    of aggregate send_and_wait timeout. All operation objects are validated before
    console access or writes; extra fields are rejected.

    Each operation supports all parameters from the underlying console tool:

    - "send": Send data to console
        {
            "type": "send",
            "node_name": "R1",
            "data": "show version\\n",
            "raw": false  // optional
        }

    - "send_and_wait": Send command and wait for pattern
        {
            "type": "send_and_wait",
            "node_name": "R1",
            "command": "show ip interface brief\\n",  // optional (v0.49.0: omit for wait-only mode)
            "wait_pattern": "Router#",  // optional
            "timeout": 30,  // optional
            "raw": false,  // optional
            "handle_pagination": true,  // optional (v0.53.4: auto-handle --More--)
            "pagination_patterns": ["--More--", "---(more)---"],  // optional (custom patterns)
            "pagination_key": " "  // optional (default: space, can use "\\n" for enter)
        }
        Wait-only mode (v0.49.0): Omit "command" to just wait for pattern without sending anything.
        Useful for monitoring boot sequences or waiting for specific output to appear.

    - "read": Read console output (NOTE: returns empty if nothing sent yet - this is normal)
        {
            "type": "read",
            "node_name": "R1",
            "mode": "diff",  // optional: diff/last_page/num_pages/all
            "pages": 1,  // optional, only with mode="num_pages"
            "pattern": "error",  // optional grep pattern
            "case_insensitive": true,  // optional
            "invert": false,  // optional
            "before": 0,  // optional context lines
            "after": 0,  // optional context lines
            "context": 0  // optional context lines (overrides before/after)
        }
        IMPORTANT: Console buffer may be empty on first read (QEMU nodes don't output until prompted).
        Use 'send_and_wait' to explicitly send a command and read the response, or send commands first with 'send'.

    - "keystroke": Send special keystroke
        {
            "type": "keystroke",
            "node_name": "R1",
            "key": "enter"  // up/down/enter/ctrl_c/etc
        }

    Args:
        operations: List of operation dictionaries (see examples above)

    Returns:
        JSON with execution results:
        {
            "status": "completed" | "partial" | "uncertain",
            "completed": [0, 1, 2],  // Indices of successful operations
            "failed": [3],  // Confirmed failures
            "uncertain": [4],  // Possible delivery; no later operation is attempted
            "skipped": [5],  // Includes not_attempted operations after uncertainty
            "results": [
                {
                    "operation_index": 0,
                    "success": true,
                    "operation_type": "send_and_wait",
                    "node_name": "R1",
                    "result": {...}  // Operation-specific result
                },
                ...
            ],
            "total_operations": 4,
            "execution_time": 5.3
        }

    Examples:
        # Multiple commands on one node:
        >>> console(operations=[
        ...     {"type": "send_and_wait", "node_name": "R1", "command": "show version\\n", "wait_pattern": "Router#"},
        ...     {"type": "send_and_wait", "node_name": "R1", "command": "show ip route\\n", "wait_pattern": "Router#"},
        ...     {"type": "read", "node_name": "R1", "mode": "diff"}
        ... ])

        # Same command on multiple nodes:
        >>> console(operations=[
        ...     {"type": "send_and_wait", "node_name": "R1", "command": "show ip int brief\\n", "wait_pattern": "#"},
        ...     {"type": "send_and_wait", "node_name": "R2", "command": "show ip int brief\\n", "wait_pattern": "#"},
        ...     {"type": "send_and_wait", "node_name": "R3", "command": "show ip int brief\\n", "wait_pattern": "#"}
        ... ])

        # Mixed operations:
        >>> console(operations=[
        ...     {"type": "send", "node_name": "R1", "data": "\\n"},  # Wake console
        ...     {"type": "read", "node_name": "R1", "mode": "last_page"},  # Check prompt
        ...     {"type": "send_and_wait", "node_name": "R1", "command": "show version\\n", "wait_pattern": "#"},
        ...     {"type": "keystroke", "node_name": "R1", "key": "ctrl_c"}  # Cancel if needed
        ... ])
    """
    app: IAppContext = ctx.request_context.lifespan_context
    try:
        validated_operations = normalize_console_operations(operations)
    except ValueError as exc:
        return structure_console_batch_output(
            json.dumps(
                {
                    "status": "invalid_request",
                    "error": "invalid_console_batch",
                    "message": str(exc),
                },
                indent=2,
            )
        )
    result_text = await console_batch_impl(app, validated_operations)
    return structure_console_batch_output(result_text)


@mcp.tool(
    name="link",
    tags={"network", "topology", "bulk", "plan", "requires-confirmation", "modifies-state"},
)
async def link(
    ctx: Context,
    action: Annotated[
        Literal["list", "detail", "filters", "iface", "batch", "update", "reset"],
        (
            "Actions: list links; read exact-link detail, filters, or effective Cloud/NAT interface "
            "(iface on audited v3.0.5/.6 and v3.1.0a1-a7; partial fallback on a5-a7); "
            "preview/confirm connect-disconnect batches (one standalone connect may request "
            "port_a or port_b='auto' on exact GNS3 v3.1.0a7); one conditional "
            "link update, or one non-conditional exact-link reset."
        ),
    ],
    project_id: Annotated[
        str | None,
        (
            "Project ID for list/detail/filters/iface/update/reset; explicit batch target "
            "(batch defaults to the selected project)"
        ),
    ] = None,
    link_id: Annotated[
        str | None,
        "Exact link UUID required for detail/filters/iface/update/reset",
    ] = None,
    connections: Annotated[
        List[LinkOperation] | None,
        Field(
            description=(
                "One to 64 ordered connect/disconnect operations for 'batch'. A single standalone "
                "connect may set port_a or port_b to 'auto' on exact GNS3 v3.1.0a7; omit the "
                "matching adapter field. The preview shows the selector and the result reports "
                "the assigned coordinates after read-back."
            ),
            min_length=1,
            max_length=MAX_LINK_BATCH_OPERATIONS,
        ),
    ] = None,
    suspend: Annotated[
        StrictBool | None,
        "For 'update', set whether this link is suspended; provide exactly one update field",
    ] = None,
    filters: Annotated[
        dict[str, list[StrictInt | StrictStr]] | None,
        (
            "For 'update', replace the complete packet-filter map; use 'filters' first to discover "
            "compatible types and parameters. Null leaves filters unchanged; an empty object clears them."
        ),
    ] = None,
    link_style: Annotated[
        LinkStylePatch | None,
        (
            "For 'update', merge these bounded display-style fields with the observed link style; "
            "provide at least one field and no other update field. Omitted fields stay unchanged; "
            "explicit null removes that style key."
        ),
    ] = None,
    show_filters_icon: Annotated[
        StrictBool | None,
        "For 'update', set whether filter icons are shown; provide exactly one update field.",
    ] = None,
    format: Annotated[str, "Output format: 'table' (default) or 'json' (for 'list')"] = "table",
    confirm: Annotated[StrictBool, "Apply the exact link batch, update, or reset returned by preview"] = False,
    expected_plan_sha256: Annotated[
        str | None, "Exact process-local fingerprint returned by the latest 'batch', 'update', or 'reset' preview"
    ] = None,
):
    """Manage network connections (links)

    v0.47.0: Renamed from set_network_connections to link (CRUD consolidation).

    Actions:
        - list: List all links in a project
        - detail: Read one link by exact project and link UUID; output omits capture filesystem paths
        - filters: List the filter capabilities available on one exact link
        - iface: Read effective Cloud/NAT interface details for one exact link on audited tags
          v3.0.5/.6 and v3.1.0a1-a7; the a5-a7 node-detail fallback is partial with uncertain freshness.
        - batch: Preview an ordered batch, then apply only with its exact fingerprint
        - update: Preview and apply one conditional per-link update branch (suspend, filters, link_style, show_filters_icon)
        - reset: Preview and reset one exact link once; GNS3 does not accept If-Match on this route

    Batch behavior: first call without confirmation to see the resolved nodes, ports,
    impact, and plan_sha256. Repeat with confirm=True and expected_plan_sha256 copied
    exactly from that preview. The plan simulates port occupancy in operation order,
    rereads state before each request, and verifies each link change afterward. GNS3
    create/delete calls are separate and non-conditional: no rollback is available,
    and an uncertain result stops the remaining operations.

    Connection Operations (for 'batch' action):
        Connect: {action: "connect", node_a, node_b, port_a, port_b, adapter_a, adapter_b}
        One standalone connect may use port_a="auto" or port_b="auto" on exact v3.1.0a7;
        omit adapter_a/adapter_b for the endpoint using auto. The preview cannot know its
        concrete coordinates; the completed result returns assigned_endpoints from read-back.
        Disconnect: {action: "disconnect", link_id}

    Port addressing:
        - adapter_* as number: link uses (adapter_*, port_*). Switches/hubs have all ports
          on adapter 0, so port_b=2 selects Ethernet2.
        - adapter_* as port name ("eth1", "Ethernet2", "Gi0/1"): the name fixes both adapter
          and port; port_* is ignored.

    Examples:
        # Read an exact link and see the filter capabilities reported for it
        >>> link(action="detail", project_id="<canonical-project-uuid>", link_id="<canonical-link-uuid>")
        >>> link(action="filters", project_id="<canonical-project-uuid>", link_id="<canonical-link-uuid>")
        >>> link(action="iface", project_id="<canonical-project-uuid>", link_id="<canonical-link-uuid>")
        >>> link(action="update", project_id="<canonical-project-uuid>", link_id="<canonical-link-uuid>", suspend=True)
        >>> link(action="update", project_id="<canonical-project-uuid>", link_id="<canonical-link-uuid>",
        ...      filters={"delay": [25, 5]}, confirm=True, expected_plan_sha256="<hash-from-preview>")
        >>> link(action="reset", project_id="<canonical-project-uuid>", link_id="<canonical-link-uuid>")
        # Confirm reset with confirm=True and the exact expected_plan_sha256 from preview.

        # List links
        >>> link(action="list", project_id="abc-123")
        >>> link(action="list", project_id="abc-123", format="json")

        # Connect two nodes (batch)
        >>> link(action="batch", connections=[{
        ...     "action": "connect",
        ...     "node_a": "Router1",
        ...     "node_b": "Router2",
        ...     "port_a": 0,
        ...     "port_b": 0,
        ...     "adapter_a": 0,
        ...     "adapter_b": 0
        ... }])
        # Repeat with confirm=True and expected_plan_sha256 from the preview.

        # One exact v3.1.0a7 controller-selected free compatible port
        >>> link(action="batch", connections=[{
        ...     "action": "connect",
        ...     "node_a": "Router1",
        ...     "node_b": "Router2",
        ...     "port_a": "auto",
        ...     "port_b": 0
        ... }])

        # Disconnect link (batch)
        >>> link(action="batch", connections=[{"action": "disconnect", "link_id": "abc123"}])

    Detail and filter reads require canonical project_id/link_id UUIDs and use bounded,
    strict response models. The detail result omits capture_file_path. Updates require
    exactly one typed branch, a project that is open and unlocked, an observed ETag,
    an exact process-local confirmation, and a final recheck before one conditional PUT.
    Filter updates replace the complete filter map; style updates merge with observed
    style. A bounded read-back follows every dispatched update and uncertain outcomes
    are never retried automatically.

    Reset requires an explicit project and link UUID, an open unlocked project, and a
    strong ETag observed at preview and rechecked before one POST. The reset route has
    no If-Match, so the final recheck is not atomic; bounded read-back follows every
    possible POST, and uncertain outcomes must not be retried blindly.

    Mutating 'batch', 'update', and 'reset' actions return strict action-specific
    structured content with their bounded JSON text. The list/detail/filters formats
    remain unchanged; iface returns strict structured content.

    Returns: detail/filter data for their read actions, preview/confirmed per-operation
    results for 'batch', a preview/reconciled result for 'update' or 'reset', or a list of links
    """
    app: IAppContext = ctx.request_context.lifespan_context

    if action == "list":
        if not project_id:
            raise ValueError("project_id is required for 'list' action")
        # Use query_resource to get links
        return await query_resource_impl(app.resource_manager, f"links://{project_id}/", format)

    elif action == "detail":
        if not project_id or not link_id:
            raise ValueError("project_id and link_id are required for 'detail' action")
        return await get_link_detail_impl(app.gns3, project_id, link_id)

    elif action == "filters":
        if not project_id or not link_id:
            raise ValueError("project_id and link_id are required for 'filters' action")
        return await get_link_available_filters_impl(app.gns3, project_id, link_id)

    elif action == "iface":
        if not project_id or not link_id:
            raise ValueError("project_id and link_id are required for 'iface' action")
        result = await get_link_iface_impl(app.gns3, project_id, link_id)
        return structure_link_iface_output(result)

    elif action == "update":
        if not project_id or not link_id:
            raise ValueError("project_id and link_id are required for 'update' action")
        result = await _run_link_mutation_with_receipt(
            "update",
            link_id,
            None,
            confirm,
            expected_plan_sha256,
            link_update_plan_impl(
                app.gns3,
                project_id,
                link_id,
                suspend=suspend,
                filters=filters,
                link_style=link_style,
                show_filters_icon=show_filters_icon,
                confirm=confirm,
                expected_plan_sha256=expected_plan_sha256,
            ),
        )
        return structure_link_update_output(result)

    elif action == "reset":
        if not project_id or not link_id:
            raise ValueError("project_id and link_id are required for 'reset' action")
        if (
            connections is not None
            or suspend is not None
            or filters is not None
            or link_style is not None
            or show_filters_icon is not None
        ):
            raise ValueError("reset does not accept batch or update fields")
        result = await _run_link_mutation_with_receipt(
            "reset",
            link_id,
            None,
            confirm,
            expected_plan_sha256,
            link_reset_plan_impl(
                app.gns3,
                project_id,
                link_id,
                confirm=confirm,
                expected_plan_sha256=expected_plan_sha256,
            ),
        )
        return structure_link_reset_output(result)

    elif action == "batch":
        if connections is None:
            raise ValueError("connections parameter is required for 'batch' action")
        target_project_id = project_id or app.current_project_id
        if not target_project_id:
            raise ValueError("Select or provide a project_id before planning link changes")
        try:
            normalized_connections = normalize_link_operations(connections)
        except ValueError:
            invalid_request = json.dumps(
                {
                    "status": "invalid_request",
                    "message": "One or more connection operations do not match the supported schema.",
                },
                indent=2,
            )
            return structure_link_batch_output(invalid_request)
        result = await _run_link_mutation_with_receipt(
            None,
            None,
            None,
            confirm,
            expected_plan_sha256,
            link_batch_plan_impl(
                app.gns3,
                target_project_id,
                normalized_connections,
                confirm=confirm,
                expected_plan_sha256=expected_plan_sha256,
            ),
        )
        return structure_link_batch_output(result)


@mcp.tool(
    name="link_markers",
    tags={
        "network", "packet-inspection", "bounded", "strict-output", "plan",
        "requires-confirmation", "mutating",
    },
)
async def link_markers(
    ctx: Context,
    action: Annotated[
        Literal[
            "link",
            "project",
            "definitions",
            "create",
            "update",
            "delete",
            "definition_create",
            "definition_update",
            "definition_pause",
            "definition_resume",
            "definition_delete",
        ],
        "Read marker records or preview and confirm private per-link or global project-definition mutations",
    ],
    project_id: Annotated[str, "Canonical UUID of the project to inspect"],
    link_id: Annotated[
        str | None,
        "Canonical link UUID required for link/create/update/delete; omit for project or definitions",
    ] = None,
    marker_name: Annotated[
        str | None, "For create/update/delete, exact private marker name (1-32 safe ASCII characters)"
    ] = None,
    definition_name: Annotated[
        str | None,
        "For definition_* actions, exact project-wide definition name (1-32 safe ASCII characters)",
    ] = None,
    bpf: Annotated[
        str | None,
        "For create/definition_create, required BPF; for update actions, an optional new non-empty printable BPF up to 4096 characters",
    ] = None,
    capture_node_id: Annotated[
        str | None, "For create, exact UUID of the marker-capable observer endpoint"
    ] = None,
    tag: Annotated[
        StrictInt | None, "Optional non-negative correlation tag for packet inspection"
    ] = None,
    color: Annotated[str | None, "Optional six-digit UI color such as #ff5722"] = None,
    highlight_duration: Annotated[
        StrictInt | None, "Optional UI highlight duration in milliseconds, 1-86400000"
    ] = None,
    enabled: Annotated[
        StrictBool | None, "For update, enable or disable a marker without closing its current PCAP"
    ] = None,
    direction: Annotated[
        Literal["tx", "rx", "both"] | None,
        "Create uses observer-relative direction; update accepts tx/rx or both to clear the filter",
    ] = None,
    data_link_type: Annotated[
        Literal[
            "DLT_EN10MB",
            "DLT_C_HDLC",
            "DLT_PPP_SERIAL",
            "DLT_FRELAY",
            "DLT_ATM_RFC1483",
        ]
        | None,
        "For create/definition_create, packet link-layer format; definition_update may change it and re-fan-out links",
    ] = None,
    confirm: Annotated[
        StrictBool, "Apply marker or project definition changes only after reviewing the exact preview"
    ] = False,
    expected_plan_sha256: Annotated[
        str | None, "Exact process-local HMAC fingerprint returned by the marker mutation preview"
    ] = None,
) -> MarkerToolOutput:
    """Read marker inventory or preview/confirm a private per-link marker mutation.

    `link(action="detail")` intentionally reports only whether marker data exists.
    Use this tool for the separate marker payloads; marker capture file paths and
    raw PCAP data are never returned. Create requires explicit project, link,
    private marker name, BPF and observer-node UUID. Update accepts a partial
    patch of BPF, tag, direction, enabled, color and highlight; inherited markers
    must be changed through project definitions. Both mutations use preview,
    exact `expected_plan_sha256` confirmation and a final re-read. Delete is
    irreversible: GNS3 removes controller state and asks the compute to delete
    the marker PCAP, but the controller may swallow compute errors, so read-back
    cannot verify PCAP deletion. GNS3 marker routes have no `If-Match`; update
    read-back proves controller state only. Changing BPF, tag or direction may
    flush/reopen that marker's PCAP. `definition_create` previews eligible
    existing links (up to 64) and reconciles controller marker records after
    one global POST; GNS3 has no atomic fan-out or compute convergence proof.
    `definition_update` previews current and target fan-out, sends the full
    BPF required by the upstream update schema, and sends DLT only when it
    changes because DLT updates rebuild the inherited link set.
    `definition_pause` and `definition_resume` reconcile the definition's
    paused flag and each inherited controller marker's enabled flag;
    compute convergence remains unverified. `definition_delete` is
    irreversible and reconciles definition/controller-copy removal, while
    compute and PCAP cleanup remain unverified.
    All inventory and mutation branches validate their exact action/status
    output before returning structured content; malformed payloads are not echoed.
    The mutation policy must allow writes.
    """
    app: IAppContext = ctx.request_context.lifespan_context
    if action == "definition_create":
        if (
            link_id is not None
            or marker_name is not None
            or capture_node_id is not None
            or enabled is not None
        ):
            raise ValueError(
                "definition_create does not accept link, private marker, observer, or enabled fields"
            )
        if direction not in {None, "both"}:
            raise ValueError("project marker definitions support only direction='both'")
        if definition_name is None or bpf is None:
            raise ValueError("definition_create requires definition_name and bpf")
        request = TrafficMarkerDefinitionCreateRequest(
            definition_name=definition_name,
            bpf=bpf,
            tag=tag,
            color=color,
            highlight_duration=highlight_duration,
            direction="both",
            data_link_type=data_link_type or "DLT_EN10MB",
        )
        return structure_marker_output(
            await link_markers_definition_create_impl(
                app.gns3,
                project_id,
                request,
                confirm=confirm,
                expected_plan_sha256=expected_plan_sha256,
            ),
            action,
        )
    if action == "definition_update":
        if (
            link_id is not None
            or marker_name is not None
            or capture_node_id is not None
            or enabled is not None
        ):
            raise ValueError(
                "definition_update does not accept link, private marker, observer, or enabled fields"
            )
        if direction not in {None, "both"}:
            raise ValueError("project marker definitions support only direction='both'")
        if definition_name is None:
            raise ValueError("definition_update requires definition_name")
        changes = {
            field: value
            for field, value in {
                "bpf": bpf,
                "tag": tag,
                "direction": direction,
                "color": color,
                "highlight_duration": highlight_duration,
                "data_link_type": data_link_type,
            }.items()
            if value is not None
        }
        request = TrafficMarkerDefinitionUpdateRequest.model_validate(changes)
        return structure_marker_output(
            await link_markers_definition_update_impl(
                app.gns3,
                project_id,
                definition_name,
                request,
                confirm=confirm,
                expected_plan_sha256=expected_plan_sha256,
            ),
            action,
        )
    if action in {"definition_pause", "definition_resume"}:
        if definition_name is None:
            raise ValueError(f"{action} requires definition_name")
        if any(
            value is not None
            for value in (
                link_id,
                marker_name,
                bpf,
                capture_node_id,
                tag,
                color,
                highlight_duration,
                enabled,
                direction,
                data_link_type,
            )
        ):
            raise ValueError(f"{action} does not accept link or marker configuration fields")
        return structure_marker_output(
            await link_markers_definition_state_impl(
                app.gns3,
                project_id,
                definition_name,
                action=action,
                confirm=confirm,
                expected_plan_sha256=expected_plan_sha256,
            ),
            action,
        )
    if action == "definition_delete":
        if definition_name is None:
            raise ValueError("definition_delete requires definition_name")
        if any(
            value is not None
            for value in (
                link_id,
                marker_name,
                bpf,
                capture_node_id,
                tag,
                color,
                highlight_duration,
                enabled,
                direction,
                data_link_type,
            )
        ):
            raise ValueError("definition_delete does not accept link or marker configuration fields")
        return structure_marker_output(
            await link_markers_definition_delete_impl(
                app.gns3,
                project_id,
                definition_name,
                confirm=confirm,
                expected_plan_sha256=expected_plan_sha256,
            ),
            action,
        )
    if action == "create":
        if definition_name is not None:
            raise ValueError("definition_name is accepted only for action='definition_create'")
        if enabled is not None:
            raise ValueError("enabled is accepted only for action='update'")
        if not link_id or not marker_name or not bpf or not capture_node_id:
            raise ValueError("create requires link_id, marker_name, bpf, and capture_node_id")
        request = TrafficMarkerCreateRequest(
            marker_name=marker_name,
            bpf=bpf,
            capture_node_id=capture_node_id,
            tag=tag,
            color=color,
            highlight_duration=highlight_duration,
            direction=direction or "both",
            data_link_type=data_link_type or "DLT_EN10MB",
        )
        return structure_marker_output(
            await link_markers_create_impl(
                app.gns3,
                project_id,
                link_id,
                request,
                confirm=confirm,
                expected_plan_sha256=expected_plan_sha256,
            ),
            action,
        )
    if action == "update":
        if definition_name is not None:
            raise ValueError("definition_name is accepted only for action='definition_create'")
        if not link_id or not marker_name:
            raise ValueError("update requires link_id and marker_name")
        if capture_node_id is not None or data_link_type is not None:
            raise ValueError("capture_node_id and data_link_type are create-only fields")
        changes = {
            field: value
            for field, value in {
                "bpf": bpf,
                "tag": tag,
                "enabled": enabled,
                "color": color,
                "highlight_duration": highlight_duration,
                "direction": direction,
            }.items()
            if value is not None
        }
        request = TrafficMarkerUpdateRequest.model_validate(changes)
        return structure_marker_output(
            await link_markers_update_impl(
                app.gns3,
                project_id,
                link_id,
                marker_name,
                request,
                confirm=confirm,
                expected_plan_sha256=expected_plan_sha256,
            ),
            action,
        )
    if action == "delete":
        if definition_name is not None:
            raise ValueError("definition_name is accepted only for action='definition_create'")
        if not link_id or not marker_name:
            raise ValueError("delete requires link_id and marker_name")
        if any(
            value is not None
            for value in (
                bpf,
                capture_node_id,
                tag,
                color,
                highlight_duration,
                enabled,
                direction,
                data_link_type,
            )
        ):
            raise ValueError("marker configuration fields are not accepted for action='delete'")
        return structure_marker_output(
            await link_markers_delete_impl(
                app.gns3,
                project_id,
                link_id,
                marker_name,
                confirm=confirm,
                expected_plan_sha256=expected_plan_sha256,
            ),
            action,
        )
    if any(
        value is not None
        for value in (
            marker_name,
            bpf,
            capture_node_id,
            tag,
            color,
            highlight_duration,
            enabled,
            direction,
            data_link_type,
            definition_name,
        )
    ) or confirm or expected_plan_sha256 is not None:
        raise ValueError("marker mutation fields and confirmation are accepted only for marker mutations")
    if action not in {"link", "project", "definitions"}:
        raise ValueError("unsupported marker action")
    return structure_marker_output(
        await link_markers_inventory_impl(app.gns3, action, project_id, link_id), action
    )


@mcp.tool(
    name="link_capture",
    tags={
        "network", "packet-capture", "plan", "requires-confirmation", "mutating",
        "strict-output", "local-file-export", "reconciliation", "cancellation-receipt", "viewer-restart",
        "live-partial-stream",
    },
)
async def link_capture(
    ctx: Context,
    action: Annotated[
        Literal["start", "stop", "download", "restart_viewer", "stream"],
        "Start/stop capture, restart Web Wireshark, download a stopped PCAP, or save a bounded partial stream from one active link capture. Use link(action='detail') to read capture state.",
    ],
    project_id: Annotated[str, "Canonical UUID of the project containing the link"],
    link_id: Annotated[str, "Canonical UUID of the exact link"],
    capture_file_name: Annotated[
        str | None,
        "For start only, a new safe ASCII basename ending in .pcap; the controller cannot verify remote filename uniqueness",
    ] = None,
    output_path: Annotated[
        str | None,
        "For download or stream, new local .pcap path beneath GNS3_PCAP_EXPORT_ALLOWED_DIRS; existing files are never overwritten",
    ] = None,
    confirm: Annotated[StrictBool, "Apply the exact preview only when true"] = False,
    expected_plan_sha256: Annotated[
        str | None, "Exact process-local fingerprint returned by the latest preview"
    ] = None,
) -> LinkCaptureToolOutput:
    """Manage one exact GNS3 link capture, restart its viewer, or export its stopped PCAP locally.

    Start uses the bounded native Link.Capture route with DLT_EN10MB and leaves
    Web Wireshark disabled. The project and link are explicit, the project must
    be open and unlocked, and a safe new capture basename is required. The
    controller cannot check whether that remote filename already exists.
    Stop requires an observed active capture. Both mutations are previewed,
    fingerprinted, rechecked, dispatched once, and reconciled from bounded link
    detail. The native routes have no If-Match, so a final TOCTOU window remains.
    Read current state with link(action="detail"); no server filesystem path,
    raw viewer notification, or PCAP bytes are returned.

    restart_viewer requires an active capture and preview/confirmation. GNS3
    acknowledges the session restart, but MCP cannot control or verify a browser
    window or WebSocket connection. Any notification WebSocket URL is redacted
    before it enters the shared notification buffer.

    After cancellation of a confirmed download or stream, query the process-local
    operation_receipt with scope link_capture_export and the confirmed preview hash.
    It reports whether staging cleanup succeeded; unresolved cleanup includes
    only the generated staging basename for deliberate manual cleanup.

    Download requires a stopped capture, an observed safe remote basename, and
    an allowlisted new local path. It uses bounded identity-encoded PCAP
    streaming, verifies media type and content length, stages beside the
    destination, hashes and publishes without overwriting. The local path is
    not returned; confirm the exact preview.

    stream requires an active capture, a known capture compute, an allowlisted
    new local path, and the same exact preview confirmation. Its byte and time
    caps use the PCAP export settings. The result is always marked partial and
    completeness is never verified; reaching either cap closes the HTTP stream
    but does not stop GNS3 capture.

    All five actions return strict action/status-specific structured content
    while preserving bounded JSON in the text content. Download and stream
    parser inputs are capped at 32 KiB. No local full path or PCAP bytes are
    returned; stream preview partial=true describes the intended artifact, not
    a file already published.
    """
    app: IAppContext = ctx.request_context.lifespan_context
    if action == "download":
        if capture_file_name is not None:
            raise ValueError("capture_file_name is accepted only for start")
        if not isinstance(output_path, str) or not output_path:
            raise ValueError("output_path is required for capture download")
        result = await _run_link_capture_export_with_receipt(
            "download",
            project_id,
            link_id,
            confirm,
            expected_plan_sha256,
            link_capture_file_export_impl(
                app.gns3,
                project_id=project_id,
                link_id=link_id,
                output_path=output_path,
                confirm=confirm,
                expected_plan_sha256=expected_plan_sha256,
            ),
        )
        return structure_capture_export_output(result)
    if action == "stream":
        if capture_file_name is not None:
            raise ValueError("capture_file_name is accepted only for start")
        if not isinstance(output_path, str) or not output_path:
            raise ValueError("output_path is required for live capture stream export")
        result = await _run_link_capture_export_with_receipt(
            "stream",
            project_id,
            link_id,
            confirm,
            expected_plan_sha256,
            link_capture_stream_impl(
                app.gns3,
                project_id=project_id,
                link_id=link_id,
                output_path=output_path,
                confirm=confirm,
                expected_plan_sha256=expected_plan_sha256,
            ),
        )
        return structure_capture_stream_output(result)
    if action == "restart_viewer":
        if capture_file_name is not None or output_path is not None:
            raise ValueError("capture_file_name and output_path are not accepted for restart_viewer")
        result = await _run_link_capture_mutation_with_receipt(
            action="restart_viewer",
            project_id=project_id,
            link_id=link_id,
            confirm=confirm,
            fingerprint=expected_plan_sha256,
            operation=link_capture_viewer_restart_impl(
                app.gns3,
                project_id,
                link_id,
                confirm=confirm,
                expected_plan_sha256=expected_plan_sha256,
            ),
        )
        return structure_capture_viewer_restart_output(result)
    if action not in {"start", "stop"}:
        raise ValueError("action must be start, stop, download, restart_viewer, or stream")
    if output_path is not None:
        raise ValueError("output_path is accepted only for download")
    result = await _run_link_capture_mutation_with_receipt(
        action=action,
        project_id=project_id,
        link_id=link_id,
        confirm=confirm,
        fingerprint=expected_plan_sha256,
        operation=link_capture_plan_impl(
            app.gns3,
            action,
            project_id,
            link_id,
            capture_file_name=capture_file_name,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
        ),
    )
    return structure_capture_lifecycle_output(result, action)


@mcp.tool(
    name="pcap_timeline",
    tags={"packet-capture", "local-file", "read-only", "bounded", "metadata-only", "strict-output"},
    annotations={"read_only": True},
)
async def pcap_timeline(
    file_path: Annotated[
        str,
        "Local .pcap path beneath GNS3_PCAP_EXPORT_ALLOWED_DIRS; symlink/reparse paths and PCAPNG are rejected",
    ],
    bucket_seconds: Annotated[
        StrictInt,
        "Timeline bucket width in whole seconds, from 1 to 3600",
    ] = 1,
) -> PcapTimelineOutput:
    """Summarize packet counts and captured/original bytes from an allowlisted local PCAP.

    The parser accepts classic PCAP 2.4 only, streams without retaining frame
    payloads, and caps file bytes, frame count, timeline buckets, output, and
    scan time. PCAPNG and packet/protocol decoding are not supported. Results
    contain no local full path, packet bytes, addresses, or protocol contents.
    """
    result = await pcap_timeline_impl(file_path, bucket_seconds)
    return structure_pcap_timeline_output(result)


@mcp.tool(
    name="pcap_frame_search",
    tags={
        "packet-capture", "local-file", "read-only", "bounded", "metadata-only", "strict-output",
    },
    annotations={"read_only": True},
)
async def pcap_frame_search(
    file_path: Annotated[
        str,
        "Local .pcap path beneath GNS3_PCAP_EXPORT_ALLOWED_DIRS; symlink/reparse paths and PCAPNG are rejected",
    ],
    start_timestamp_unix_ns: Annotated[
        StrictInt | None,
        "Inclusive lower PCAP timestamp bound in Unix nanoseconds; pair with an upper bound when needed",
    ] = None,
    end_timestamp_unix_ns: Annotated[
        StrictInt | None,
        "Inclusive upper PCAP timestamp bound in Unix nanoseconds",
    ] = None,
    min_captured_bytes: Annotated[
        StrictInt | None,
        "Inclusive minimum captured frame length in bytes",
    ] = None,
    max_captured_bytes: Annotated[
        StrictInt | None,
        "Inclusive maximum captured frame length in bytes",
    ] = None,
    result_limit: Annotated[StrictInt, "Maximum metadata rows to return, from 1 to 100"] = 50,
) -> PcapFrameSearchOutput:
    """Search classic PCAP frame metadata by timestamp and captured length.

    At least one filter bound is required. The entire scan remains subject to
    the same local allowlist, byte/frame/deadline limits as pcap_timeline; the
    response never includes frame bytes, addresses, or protocol contents.
    """
    result = await pcap_frame_search_impl(
        file_path,
        start_timestamp_unix_ns=start_timestamp_unix_ns,
        end_timestamp_unix_ns=end_timestamp_unix_ns,
        min_captured_bytes=min_captured_bytes,
        max_captured_bytes=max_captured_bytes,
        result_limit=result_limit,
    )
    return structure_pcap_frame_search_output(result)


@mcp.tool(
    name="compute_inventory",
    tags={"compute", "inventory", "read-only", "strict-output"},
    annotations={"read_only": True},
)
async def compute_inventory(
    ctx: Context,
    action: Annotated[
        Literal["list", "get"],
        "List controller-known computes or get one compute's runtime state and capabilities",
    ],
    compute_id: Annotated[
        str | None,
        "For action='get', an ID returned by action='list' (including 'local' when present)",
    ] = None,
    name: Annotated[
        str | None,
        "For action='list', optional exact case-sensitive compute name filter",
    ] = None,
) -> ComputeInventoryOutput:
    """Read compute status, usage, and reported capabilities without changing compute state."""
    app: IAppContext = ctx.request_context.lifespan_context
    result_text = await compute_inventory_impl(
        app.gns3, action=action, compute_id=compute_id, name=name
    )
    return structure_compute_inventory_output(result_text)


@mcp.tool(
    name="resource_pool_inventory",
    tags={"resource-pool", "project", "inventory", "read-only", "strict-output"},
    annotations={"read_only": True},
)
async def resource_pool_inventory(
    ctx: Context,
    action: Annotated[
        Literal["list", "get"],
        "List resource pools or inspect one exact pool and its project memberships",
    ],
    resource_pool_id: Annotated[
        str | None,
        "For action='get', a canonical pool UUID returned by action='list'",
    ] = None,
) -> ResourcePoolInventoryOutput:
    """Read controller resource pools and project memberships without changing them."""
    app: IAppContext = ctx.request_context.lifespan_context
    result_text = await resource_pool_inventory_impl(
        app.gns3, action=action, resource_pool_id=resource_pool_id
    )
    return structure_resource_pool_inventory_output(result_text)


@mcp.tool(
    name="resource_pool_manage",
    tags={
        "resource-pool",
        "project",
        "admin",
        "modifies-state",
        "requires-confirmation",
        "strict-output",
        "cancellation-receipt",
    },
    annotations={"read_only": False, "destructiveHint": True},
)
async def resource_pool_manage(
    ctx: Context,
    action: Annotated[
        Literal["create", "rename", "add_project", "remove_project", "delete"],
        "Create, rename or delete a pool; add/remove one exact project membership",
    ],
    name: Annotated[
        str | None,
        "Required for create/rename; omit for delete and membership actions",
    ] = None,
    resource_pool_id: Annotated[
        str | None,
        "Required for rename/delete/membership actions: exact pool UUID from resource_pool_inventory",
    ] = None,
    project_id: Annotated[
        str | None,
        "For membership actions, exact existing project UUID from the controller project inventory",
    ] = None,
    confirm: Annotated[StrictBool, "Apply only after reviewing the preview and exact plan hash"] = False,
    expected_plan_sha256: Annotated[
        str | None,
        "Exact plan_sha256 from the latest preview; required with confirm=True",
    ] = None,
) -> PoolManageStructuredOutput:
    """Preview/confirm pool changes; cancellation receipts retain only route evidence."""
    app: IAppContext = ctx.request_context.lifespan_context
    result_text = await _run_controller_resource_mutation_with_receipt(
        f"resource_pool_{action}",
        confirm,
        expected_plan_sha256,
        resource_pool_manage_impl(
            app.gns3,
            action=action,
            name=name,
            resource_pool_id=resource_pool_id,
            project_id=project_id,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
        ),
    )
    if action in {"create", "rename"}:
        return structure_pool_create_rename_output(
            action,
            result_text,
            name=name,
            resource_pool_id=resource_pool_id,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
        )
    if action in {"add_project", "remove_project"}:
        return structure_pool_membership_output(
            action,
            result_text,
            resource_pool_id=resource_pool_id,
            project_id=project_id,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
        )
    return structure_pool_delete_output(
        action,
        result_text,
        resource_pool_id=resource_pool_id,
        confirm=confirm,
        expected_plan_sha256=expected_plan_sha256,
    )


@mcp.tool(
    name="compute_vm_inventory",
    tags={"compute", "virtualbox", "vmware", "inventory", "read-only", "strict-output"},
    annotations={"read_only": True},
)
async def compute_vm_inventory(
    ctx: Context,
    compute_id: Annotated[str, "Explicit compute ID returned by compute_inventory(action='list')"],
    vm_type: Annotated[Literal["virtualbox", "vmware"], "VM inventory type to query on that compute"],
) -> ComputeVMInventoryResult:
    """List VirtualBox or VMware VMs reported by one explicit GNS3 compute."""
    app: IAppContext = ctx.request_context.lifespan_context
    result_text = await compute_vm_inventory_impl(app.gns3, compute_id=compute_id, vm_type=vm_type)
    return structure_compute_vm_inventory_output(result_text)


@mcp.tool(
    name="gns3vm_inventory",
    tags={"gns3vm", "virtualization", "inventory", "read-only", "strict-output"},
    annotations={"read_only": True},
)
async def gns3vm_inventory(ctx: Context) -> GNS3VMInventoryResult:
    """Read GNS3 VM settings, supported engines, and available VMs for each engine."""
    app: IAppContext = ctx.request_context.lifespan_context
    result_text = await gns3vm_inventory_impl(app.gns3)
    return structure_gns3vm_inventory_output(result_text)


@mcp.tool(
    name="gns3vm_settings_update",
    tags={
        "gns3vm",
        "settings",
        "admin",
        "plan",
        "mutating",
        "requires-confirmation",
        "strict-output",
        "cancellation-receipt",
    },
)
async def gns3vm_settings_update(
    ctx: Context,
    settings_patch: Annotated[
        GNS3VMSettingsPatch,
        Field(description="Non-empty strict GNS3 VM settings patch; only vmname accepts null"),
    ],
    confirm: Annotated[StrictBool, "Apply only after reviewing the complete settings preview"] = False,
    expected_plan_sha256: Annotated[
        str | None,
        "Exact plan_sha256 returned by the latest preview; required with confirm=True",
    ] = None,
) -> GNS3VMSettingsUpdateOutput:
    """Preview/confirm a safe GNS3 VM update with target-free cancellation receipts."""
    app: IAppContext = ctx.request_context.lifespan_context
    normalized_patch = settings_patch.model_dump(mode="json", exclude_unset=True)
    result = await _run_controller_resource_mutation_with_receipt(
        "gns3vm_settings_update",
        confirm,
        expected_plan_sha256,
        gns3vm_settings_update_impl(
            app.gns3,
            settings_patch=normalized_patch,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
        ),
    )
    return structure_gns3vm_settings_update_output(
        result,
        settings_patch=normalized_patch,
        confirm=confirm,
        expected_plan_sha256=expected_plan_sha256,
    )


@mcp.tool(
    name="compute_network_interface_inventory",
    tags={"compute", "network", "inventory", "read-only", "strict-output"},
    annotations={"read_only": True},
)
async def compute_network_interface_inventory(
    ctx: Context,
    compute_id: Annotated[str, "Exact compute ID returned by compute_inventory(action='list')"],
) -> ComputeNetworkInventoryResult:
    """Read host network interface names and safe metadata on one GNS3 compute."""
    app: IAppContext = ctx.request_context.lifespan_context
    result_text = await compute_network_interface_inventory_impl(app.gns3, compute_id=compute_id)
    return structure_compute_network_inventory_output(result_text)


@mcp.tool(
    name="lab_inventory",
    tags={"lab", "project", "compute", "image", "template", "inventory", "read-only", "strict-output"},
    annotations={"read_only": True},
)
async def lab_inventory(
    ctx: Context,
    project_id: Annotated[
        str | None,
        "Optional exact project ID; omitted uses the currently selected project, if any",
    ] = None,
    compute_id: Annotated[
        str | None,
        "Optional explicit compute ID; when provided, also queries Docker, VM, and safe interface inventories on that compute",
    ] = None,
) -> LabInventoryOutput:
    """Aggregate project, topology, template, image, and compute inventories without mutations."""
    app: IAppContext = ctx.request_context.lifespan_context
    result_text = await lab_inventory_impl(app, project_id=project_id, compute_id=compute_id)
    return structure_lab_inventory_output(result_text)


@mcp.tool(
    name="project_manifest",
    tags={"project", "lab", "dependency", "manifest", "inventory", "read-only", "strict-output"},
    annotations={"read_only": True},
)
async def project_manifest(
    ctx: Context,
    project_id: Annotated[
        str,
        Field(
            max_length=36,
            description="Exact canonical project UUID; required, never inferred from current selection",
        ),
    ],
) -> ProjectManifestOutput:
    """Build a redacted read-only manifest of one project's observable dependencies and coverage."""
    app: IAppContext = ctx.request_context.lifespan_context
    result = await project_manifest_impl(app, project_id=project_id)
    return structure_project_manifest_output(result)


@mcp.tool(
    name="lab_report",
    tags={"lab", "project", "report", "audit", "read-only", "bounded", "strict-output"},
    annotations={"read_only": True},
)
async def lab_report(
    ctx: Context,
    project_id: Annotated[str, "Exact canonical project UUID; required, never inferred from current selection"],
) -> LabReportOutput:
    """Build a bounded, redacted operational report from observed project dependencies and coverage."""
    app: IAppContext = ctx.request_context.lifespan_context
    report_text = await lab_report_impl(app, project_id=project_id)
    return structure_lab_report_output(report_text)


@mcp.tool(
    name="lab_report_export",
    tags={
        "lab", "project", "report", "export", "mutating", "requires-confirmation",
        "strict-output", "cancellation-receipt",
    },
)
async def lab_report_export(
    ctx: Context,
    project_id: Annotated[str, "Exact canonical project UUID; required, never inferred from current selection"],
    output_path: Annotated[
        str,
        "New local .json filename under GNS3_LAB_REPORT_EXPORT_ALLOWED_DIRS; the full path is never returned",
    ],
    confirm: Annotated[StrictBool, "Set true only after reviewing the preview"] = False,
    expected_plan_hmac_sha256: Annotated[
        str | None,
        "Exact plan_hmac_sha256 from the preview; required when confirm=true",
    ] = None,
) -> LabReportExportOutput:
    """Preview and confirm a bounded, redacted report export to one new local JSON file."""
    app: IAppContext = ctx.request_context.lifespan_context
    result = await _run_local_file_publication_with_receipt(
        "lab_report_export",
        confirm,
        expected_plan_hmac_sha256,
        lab_report_export_impl(
            app,
            project_id=project_id,
            output_path=output_path,
            confirm=confirm,
            expected_plan_hmac_sha256=expected_plan_hmac_sha256,
        ),
    )
    return structure_lab_report_export_output(
        result,
        project_id=project_id,
        output_path=output_path,
        confirm=confirm,
        expected_plan_hmac_sha256=expected_plan_hmac_sha256,
    )


@mcp.tool(
    name="project_archive",
    tags={
        "project", "archive", "backup", "inventory", "mutating", "requires-confirmation",
        "strict-output", "structured-inspect", "structured-export", "structured-import",
    },
)
async def project_archive(
    ctx: Context,
    action: Annotated[Literal["inspect", "export", "import"], "Inspect a local archive, export a project, or preview/confirm import as a new project"],
    file_path: Annotated[
        str | None,
        "For inspect/import, local .gns3project under GNS3_PROJECT_ARCHIVE_ALLOWED_DIRS",
    ] = None,
    project_id: Annotated[
        str | None,
        "For export, exact canonical project UUID; never inferred from current selection",
    ] = None,
    output_path: Annotated[
        str | None,
        "For export, new .gns3project path under GNS3_PROJECT_EXPORT_ALLOWED_DIRS; existing files are never overwritten",
    ] = None,
    include_images: Annotated[StrictBool, "For export, include base images; false by default"] = False,
    include_snapshots: Annotated[StrictBool, "For export, include snapshots; false by default"] = False,
    name: Annotated[str | None, "For import, requested new project name; defaults to the archive name"] = None,
    new_project_id: Annotated[str | None, "For import, repeat the exact new UUID v4 returned by preview"] = None,
    allow_image_import: Annotated[
        StrictBool, "For import, explicitly accept possible controller-wide image catalog changes"
    ] = False,
    confirm: Annotated[StrictBool, "Repeat the reviewed export/import preview with true to apply it"] = False,
    expected_plan_hmac_sha256: Annotated[
        str | None,
        "Exact process-local confirmation HMAC returned by the latest export/import preview",
    ] = None,
) -> ProjectArchiveInspectOutput | ProjectArchiveExportOutput | ProjectArchiveImportOutput:
    """Inspect, export or import an archive with bounded structured output."""
    if action == "inspect":
        if file_path is None:
            return structure_project_archive_inspect_output(
                json.dumps({"error": "file_path is required for action='inspect'"})
            )
        result = await project_archive_inspect_impl(file_path)
        return structure_project_archive_inspect_output(result)
    if action == "import":
        if file_path is None:
            result = json.dumps({"error": "file_path is required for action='import'"})
            return structure_project_archive_import_output(
                result,
                new_project_id=new_project_id,
                name=name,
                allow_image_import=allow_image_import,
                confirm=confirm,
                expected_plan_hmac_sha256=expected_plan_hmac_sha256,
            )
        app: IAppContext = ctx.request_context.lifespan_context
        result = await project_archive_import_impl(
            app.gns3,
            file_path=file_path,
            name=name,
            new_project_id=new_project_id,
            allow_image_import=allow_image_import,
            confirm=confirm,
            expected_plan_hmac_sha256=expected_plan_hmac_sha256,
        )
        return structure_project_archive_import_output(
            result,
            new_project_id=new_project_id,
            name=name,
            allow_image_import=allow_image_import,
            confirm=confirm,
            expected_plan_hmac_sha256=expected_plan_hmac_sha256,
        )
    if project_id is None or output_path is None:
        return structure_project_archive_export_output(
            json.dumps({"error": "project_id and output_path are required for action='export'"}),
            project_id=project_id,
            confirm=confirm,
            expected_plan_hmac_sha256=expected_plan_hmac_sha256,
        )
    app: IAppContext = ctx.request_context.lifespan_context
    result = await project_archive_export_impl(
        app.gns3,
        project_id=project_id,
        output_path=output_path,
        include_images=include_images,
        include_snapshots=include_snapshots,
        confirm=confirm,
        expected_plan_hmac_sha256=expected_plan_hmac_sha256,
    )
    return structure_project_archive_export_output(
        result,
        project_id=project_id,
        confirm=confirm,
        expected_plan_hmac_sha256=expected_plan_hmac_sha256,
    )


@mcp.tool(
    name="snapshot",
    tags={
        "project",
        "snapshot",
        "inventory",
        "mutating",
        "requires-confirmation",
        "strict-output",
        "cancellation-receipt",
    },
)
async def snapshot(
    ctx: Context,
    action: Annotated[Literal["list", "get", "create", "delete", "restore"], "List/get snapshots or preview and confirm create/delete/restore"],
    project_id: Annotated[str, "Exact canonical project UUID; required for every snapshot operation"],
    snapshot_id: Annotated[str | None, "Exact canonical snapshot UUID; required for get/delete/restore"] = None,
    name: Annotated[str | None, "Safe ASCII snapshot name; required for create"] = None,
    confirm: Annotated[StrictBool, "Repeat a reviewed create/delete/restore preview with true to apply"] = False,
    expected_plan_sha256: Annotated[str | None, "Exact process-local plan fingerprint returned by the preview"] = None,
    allow_without_checkpoint: Annotated[
        StrictBool,
        "Explicitly accept restore without a checkpoint when running nodes prevent checkpoint creation",
    ] = False,
    checkpoint_name: Annotated[str | None, "Optional safe name for the automatic pre-restore checkpoint"] = None,
) -> SnapshotOutput | SnapshotInvalidResponseOutput:
    """List/read snapshots or confirm lifecycle changes with separate checkpoint/restore receipts."""
    app: IAppContext = ctx.request_context.lifespan_context
    receipt_action = {
        "create": "snapshot_create",
        "delete": "snapshot_delete",
        "restore": "snapshot_restore",
    }.get(action)
    result = await _run_controller_resource_mutation_with_receipt(
        receipt_action,
        confirm,
        expected_plan_sha256,
        snapshot_impl(
            app,
            action=action,
            project_id=project_id,
            snapshot_id=snapshot_id,
            name=name,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
            allow_without_checkpoint=allow_without_checkpoint,
            checkpoint_name=checkpoint_name,
        ),
    )
    return structure_snapshot_output(
        action,
        result,
        project_id=project_id,
        snapshot_id=snapshot_id,
        name=name,
        confirm=confirm,
        expected_plan_sha256=expected_plan_sha256,
        checkpoint_name=checkpoint_name,
        allow_without_checkpoint=allow_without_checkpoint,
    )


@mcp.tool(
    name="lab_plan",
    tags={
        "lab",
        "plan",
        "declarative",
        "runtime-state",
        "dependencies",
        "guest-workflow",
        "evidence",
        "mutating",
        "requires-confirmation",
        "versioned-schema",
        "structured-apply",
    },
)
async def lab_plan(
    ctx: Context,
    action: Annotated[
        Literal["validate", "diff", "apply"],
        "Validate a plan, compare topology/runtime/workflow readiness, or apply "
        "confirmed structural, lifecycle, and supported guest-workflow intents",
    ],
    plan: Annotated[
        LabPlanV1,
        "Version 1.0 declarative GNS3 lab plan; nodes may declare runtime "
        "dependencies and E1 configuration/verification intents",
    ],
    confirm: Annotated[
        StrictBool,
        "Required as true to apply changes after reviewing the latest global diff",
    ] = False,
    expected_diff_sha256: Annotated[
        str | None,
        "Exact process-local fingerprint returned by the latest lab_plan diff",
    ] = None,
) -> str | LabPlanApplyOutput:
    """Validate and diff as JSON text; apply with structured output and redacted evidence."""
    if action == "validate":
        return lab_plan_validate_impl(plan)
    if action == "diff":
        app: IAppContext = ctx.request_context.lifespan_context
        return await lab_plan_diff_impl(app, plan)
    if action == "apply":
        app: IAppContext = ctx.request_context.lifespan_context
        result = await lab_plan_apply_impl(
            app,
            plan,
            confirm=confirm,
            expected_diff_sha256=expected_diff_sha256,
            select_current_project=_select_current_project,
        )
        return structure_lab_plan_apply_output(
            result,
            plan=plan,
            confirm=confirm,
            expected_diff_sha256=expected_diff_sha256,
        )
    raise ValueError("Unsupported lab_plan action")


@mcp.tool(
    name="operation_receipt",
    tags={"operation", "receipt", "cancellation", "read-only", "process-local", "strict-output"},
    annotations={"read_only": True},
)
def operation_receipt(
    scope: Annotated[
        Literal[
            "lab_plan",
            "workflow_run",
            "image_upload",
            "ssh_file_upload",
            "image_delete",
            "controller_resource_mutation",
            "dynamips_idlepc",
            "node_mutation",
            "link_mutation",
            "link_capture_mutation",
            "link_capture_export",
            "local_file_publication",
            "drawing_mutation",
            "controller_settings",
            "iou_license",
            "controller_reload",
            "controller_shutdown",
            "access_api_key",
            "access_user",
            "access_group",
            "access_role",
            "access_acl",
            "tftp_mutation",
            "http_client",
        ],
        "Confirmed operation family whose cancellation receipt should be queried",
    ],
    fingerprint: Annotated[
        str,
        "Exact confirmed plan hash, or the same fresh 64-hex receipt_key supplied to TFTP/HTTP",
    ],
) -> OperationReceiptResult:
    """Read a bounded process-local receipt for a cancelled confirmed operation.

    Controller resource receipts cover confirmed image sync/install, Docker, QEMU,
    template/base-config, snapshot, pool, GNS3 VM, and project-doc writes. Local-file
    receipts cover report/symbol publication and disclose only a safe basename plus worker
    outcome. TFTP/HTTP proxy receipts use caller-generated receipt_key values and disclose
    only action and transport evidence.
    The query only reads process-local state.
    """
    return operation_receipt_impl(scope, fingerprint)


@mcp.tool(
    name="lab_preflight",
    tags={"lab", "project", "compute", "image", "template", "preflight", "read-only", "strict-output"},
    annotations={"read_only": True},
)
async def lab_preflight(
    ctx: Context,
    candidates: Annotated[
        list[LabNodeCandidate],
        Field(min_length=1, max_length=32),
        (
            "One to 32 candidates; each needs node_name, exact template_id, and explicit compute_id. "
            "Optional properties accept only readiness-relevant resource, image, VM, or Cloud mapping overrides."
        ),
    ],
) -> LabPreflightOutput:
    """Check candidate node templates, compute support, assets, and evidence limits without mutations."""
    app: IAppContext = ctx.request_context.lifespan_context
    result_text = await lab_preflight_impl(app, candidates)
    return structure_lab_preflight_output(result_text)


@mcp.tool(
    name="workflow_catalog",
    tags={"workflow", "setup", "catalog", "read-only", "strict-output"},
    annotations={"read_only": True},
)
def workflow_catalog(
    action: Annotated[
        Literal["list", "detail", "validate"],
        "List registered workflow definitions, inspect one exact workflow ID, or validate its typed parameters",
    ],
    workflow_id: Annotated[
        str | None,
        "Exact registered workflow ID, required for detail and validate",
    ] = None,
    platform: Annotated[
        str | None,
        "Optional exact platform ID: cisco_ios, cisco_nxos, arista_eos, juniper_junos, mikrotik_routeros, linux_alpine_openrc, or linux_debian_ubuntu_systemd",
    ] = None,
    parameters: Annotated[
        WorkflowParameterInput | None,
        "Optional bounded union of server-registered workflow parameter models; "
        "workflow_id selects the exact runtime schema",
    ] = None,
) -> WorkflowCatalogOutput:
    """Read workflow definitions and validate parameters without contacting GNS3 or a guest."""
    try:
        validated_parameters = normalize_workflow_parameters(parameters)
    except ValueError:
        return structure_workflow_catalog_output(
            json.dumps(
                {
                    "status": "invalid_request",
                    "message": "Workflow parameters do not match a registered schema.",
                }
            )
        )
    return structure_workflow_catalog_output(
        workflow_catalog_impl(
            action,
            workflow_id=workflow_id,
            platform=platform,
            parameters=validated_parameters,
        )
    )


@mcp.tool(
    name="workflow_run",
    tags={"workflow", "setup", "guest", "plan", "mutating", "requires-confirmation", "strict-output"},
)
async def workflow_run(
    ctx: Context,
    workflow_id: Annotated[
        str,
        "Exact server-owned workflow ID; only catalog entries marked executable have a runner mapping",
    ],
    project_id: Annotated[str, "Exact canonical UUID of the opened and selected GNS3 project"],
    node_id: Annotated[str, "Exact canonical UUID of the started GNS3 node"],
    parameters: Annotated[
        WorkflowParameterInput,
        "Strict parameters for the selected workflow; never accepts CLI commands or scripts",
    ],
    prerequisite_attestations: Annotated[
        WorkflowPrerequisiteAttestationInput,
        "One of the server-registered strict prerequisite attestation shapes for management, IOS, or Alpine SSH "
        "workflows. "
        "IOS static route, data-interface IPv4/admin-state, and OSPF require cisco_ios and the exact IOS 15.x release "
        "checked against show version. "
        "The data-interface, admin-state, and OSPF runners also require an exact Ethernet port/interface name match. "
        "Alpine SSH also requires package_repository_reachable=true and ssh_account_provisioned=true",
    ],
    confirm: Annotated[StrictBool, "Apply only after reviewing the exact preview and its plan_sha256"] = False,
    expected_plan_sha256: Annotated[
        str | None,
        "Exact process-local HMAC fingerprint returned by the latest preview; required with confirm=True",
    ] = None,
) -> WorkflowRunOutput:
    """Preview or run mapped IOS, RouterOS, and restricted Alpine workflows."""
    app: IAppContext = ctx.request_context.lifespan_context
    try:
        validated_parameters = normalize_workflow_parameters(parameters)
        validated_attestations = normalize_workflow_attestations(prerequisite_attestations)
    except ValueError:
        return structure_workflow_run_output(
            json.dumps(
                {
                    "status": "invalid_request",
                    "message": "Workflow inputs do not match the registered schemas.",
                }
            )
        )
    if validated_parameters is None:
        return structure_workflow_run_output(
            json.dumps(
                {"status": "invalid_request", "message": "Workflow parameters are required."}
            )
        )
    return structure_workflow_run_output(
        await workflow_run_impl(
            app,
            workflow_id=workflow_id,
            project_id=project_id,
            node_id=node_id,
            parameters=validated_parameters,
            prerequisite_attestations=validated_attestations,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
        ),
        workflow_id=workflow_id,
    )


@mcp.tool(
    name="ios_ospf_adjacency_wait",
    tags={"routing", "ospf", "readiness", "read-only", "bounded", "strict-output"},
    annotations={"read_only": True},
)
async def ios_ospf_adjacency_wait(
    ctx: Context,
    project_id: Annotated[str, "Exact canonical UUID of the opened and selected GNS3 project"],
    node_id: Annotated[str, "Exact canonical UUID of the started Cisco IOS node"],
    parameters: Annotated[
        IOSOSPFAdjacencyWaitParameters,
        "Strict IOS OSPF peer/interface plan: release, process/area/local router ID, exact interface and "
        "local/neighbor /30 addresses, optional timeout_seconds (5-120)",
    ],
) -> IOSOSPFObserverOutput:
    """Wait read-only for one planned IOS OSPF neighbor to reach FULL on an exact interface."""
    app: IAppContext = ctx.request_context.lifespan_context
    try:
        validated_parameters = normalize_ios_ospf_adjacency_wait_parameters(parameters)
    except ValueError:
        return structure_ios_ospf_adjacency_wait_output(
            json.dumps(
                {
                    "status": "invalid_request",
                    "message": "Parameters do not match the supported IOS OSPF observer schema.",
                }
            )
        )
    result_text = await ios_ospf_adjacency_wait_impl(
        app,
        project_id=project_id,
        node_id=node_id,
        parameters_raw=validated_parameters,
    )
    return structure_ios_ospf_adjacency_wait_output(result_text)


@mcp.tool(
    name="ios_bgp_neighbor_wait",
    tags={"routing", "bgp", "readiness", "read-only", "bounded", "strict-output"},
    annotations={"read_only": True},
)
async def ios_bgp_neighbor_wait(
    ctx: Context,
    project_id: Annotated[str, "Exact canonical UUID of the opened and selected GNS3 project"],
    node_id: Annotated[str, "Exact canonical UUID of the started Cisco IOS node"],
    parameters: Annotated[
        IOSBGPNeighborWaitParameters,
        "Strict IOS BGP observer input: exact release, peer IPv4, local/remote ASN and timeout_seconds (5-120)",
    ],
) -> IOSBGPObserverOutput:
    """Wait read-only for one planned Cisco IOS BGP peer session to become Established."""
    app: IAppContext = ctx.request_context.lifespan_context
    try:
        validated_parameters = normalize_ios_bgp_neighbor_wait_parameters(parameters)
    except ValueError:
        return structure_ios_bgp_neighbor_wait_output(
            json.dumps(
                {
                    "status": "invalid_request",
                    "message": "Parameters do not match the supported IOS BGP observer schema.",
                }
            )
        )
    result_text = await ios_bgp_neighbor_wait_impl(
        app,
        project_id=project_id,
        node_id=node_id,
        parameters_raw=validated_parameters,
    )
    return structure_ios_bgp_neighbor_wait_output(result_text)


@mcp.tool(
    name="lab_link_preflight",
    tags={"lab", "project", "link", "network", "preflight", "read-only", "strict-output"},
    annotations={"read_only": True},
)
async def lab_link_preflight(
    ctx: Context,
    project_id: Annotated[
        str,
        Field(max_length=64),
        "Exact GNS3 project UUID. This tool does not use or change the selected project.",
    ],
    links: Annotated[
        list[LabLinkCandidate],
        Field(min_length=1, max_length=64),
        (
            "One to 64 links between exact node IDs. Endpoints need port_name or numeric "
            "adapter/port; optional expected_link_type is rechecked."
        ),
    ],
) -> LabLinkPreflightOutput:
    """Preflight explicit link endpoints, optional types, and batch port conflicts without mutations."""
    app: IAppContext = ctx.request_context.lifespan_context
    result_text = await lab_link_preflight_impl(app, project_id=project_id, links=links)
    return structure_lab_link_preflight_output(result_text)


@mcp.tool(
    name="docker_image_inventory",
    tags={"docker", "image", "compute", "inventory", "read-only", "strict-output"},
    annotations={"read_only": True},
)
async def docker_image_inventory(
    ctx: Context,
    compute_id: Annotated[
        str,
        "Explicit GNS3 compute ID from compute_inventory(action='list'); use 'local' only when listed",
    ],
) -> DockerImageInventoryResult:
    """List Docker images installed on one explicitly selected GNS3 compute."""
    app: IAppContext = ctx.request_context.lifespan_context
    result_text = await docker_image_inventory_impl(app.gns3, compute_id)
    return structure_docker_image_inventory_output(result_text)


@mcp.tool(
    name="docker_image_pull",
    tags={
        "docker",
        "image",
        "compute",
        "modifies-state",
        "requires-confirmation",
        "strict-output",
        "cancellation-receipt",
    },
    annotations={"read_only": False},
)
async def docker_image_pull(
    ctx: Context,
    compute_id: Annotated[str, "Explicit compute ID from compute_inventory(action='list')"],
    image: Annotated[str, "Exact Docker image reference, preferably pinned by digest for reproducibility"],
    confirm: Annotated[StrictBool, "Set true only after reviewing the preview"] = False,
    update_existing: Annotated[
        StrictBool, "Required true to explicitly update this exact reference when already installed"
    ] = False,
    expected_plan_sha256: Annotated[
        str | None,
        "Exact plan_sha256 from the latest preview, required with confirm=true",
    ] = None,
) -> DockerPullOutput | DockerImageInvalidResponseOutput:
    """Preview and submit a Docker image pull; later inventory observations are not causal proof."""
    app: AppContext = ctx.request_context.lifespan_context
    result_text = await _run_controller_resource_mutation_with_receipt(
        "docker_image_pull",
        confirm,
        expected_plan_sha256,
        docker_image_pull_impl(
            app.gns3,
            app.docker_pull_tracker,
            compute_id=compute_id,
            image=image,
            confirm=confirm,
            update_existing=update_existing,
            expected_plan_sha256=expected_plan_sha256,
        ),
    )
    return structure_docker_image_pull_output(
        result_text,
        compute_id=compute_id,
        image=image,
        confirm=confirm,
        update_existing=update_existing,
        expected_plan_sha256=expected_plan_sha256,
    )


@mcp.tool(
    name="docker_image_pull_status",
    tags={"docker", "image", "compute", "monitoring", "read-only", "strict-output"},
    annotations={"read_only": True},
)
async def docker_image_pull_status(
    ctx: Context,
    compute_id: Annotated[str, "Same explicit compute ID used by docker_image_pull"],
    image: Annotated[str, "Exact Docker image reference supplied to docker_image_pull"],
    operation_id: Annotated[str, "Local operation ID returned by docker_image_pull"],
    wait_seconds: Annotated[MCPFloat, "Optional bounded wait while polling inventory, from 0 to 30 seconds"] = 0,
) -> DockerPullStatusOutput | DockerImageInvalidResponseOutput:
    """Compare compute inventory with the pre-pull snapshot; no causal completion claim is made."""
    app: AppContext = ctx.request_context.lifespan_context
    result_text = await docker_image_pull_status_impl(
        app.gns3,
        app.docker_pull_tracker,
        app.notification_manager,
        compute_id=compute_id,
        image=image,
        operation_id=operation_id,
        wait_seconds=wait_seconds,
    )
    return structure_docker_image_pull_status_output(
        result_text,
        compute_id=compute_id,
        image=image,
        operation_id=operation_id,
        wait_seconds=wait_seconds,
    )


@mcp.tool(
    name="docker_image_load",
    tags={
        "docker",
        "image",
        "compute",
        "modifies-state",
        "requires-confirmation",
        "strict-output",
        "cancellation-receipt",
    },
    annotations={"read_only": False},
)
async def docker_image_load(
    ctx: Context,
    compute_id: Annotated[str, "Explicit compute ID from compute_inventory(action='list')"],
    file_path: Annotated[
        str,
        "Local docker save tar/tar.gz archive under GNS3_IMAGE_UPLOAD_ALLOWED_DIRS",
    ],
    confirm: Annotated[
        StrictBool, "Set true only after reviewing the file, compute, size, and checksum preview"
    ] = False,
    allow_replace: Annotated[
        StrictBool,
        "Set true only after reviewing manifest tag collisions; requires a fresh preview",
    ] = False,
    expected_plan_sha256: Annotated[
        str | None,
        "Exact plan_sha256 from the latest preview, required with confirm=true",
    ] = None,
) -> DockerImageLoadOutput | DockerImageInvalidResponseOutput:
    """Preview and stream an allowlisted Docker save archive to a selected compute."""
    app: AppContext = ctx.request_context.lifespan_context
    result_text = await _run_controller_resource_mutation_with_receipt(
        "docker_image_load",
        confirm,
        expected_plan_sha256,
        docker_image_load_impl(
            app.gns3,
            compute_id=compute_id,
            file_path=file_path,
            confirm=confirm,
            allow_replace=allow_replace,
            expected_plan_sha256=expected_plan_sha256,
        ),
    )
    return structure_docker_image_load_output(
        result_text,
        compute_id=compute_id,
        confirm=confirm,
        allow_replace=allow_replace,
        expected_plan_sha256=expected_plan_sha256,
    )


@mcp.tool(
    name="docker_image_delete",
    tags={
        "docker",
        "image",
        "compute",
        "modifies-state",
        "requires-confirmation",
        "strict-output",
        "cancellation-receipt",
    },
    annotations={"read_only": False},
)
async def docker_image_delete(
    ctx: Context,
    compute_id: Annotated[str, "Explicit compute ID from compute_inventory(action='list')"],
    image: Annotated[str, "Exact Docker image reference returned by docker_image_inventory"],
    confirm: Annotated[StrictBool, "Set true only after reviewing the image and template references"] = False,
    force: Annotated[
        StrictBool,
        "Set true only to bypass GNS3's template-reference guard; it cannot bypass container usage",
    ] = False,
    expected_plan_sha256: Annotated[
        str | None,
        "Exact plan_sha256 from the latest preview, required with confirm=true",
    ] = None,
) -> DockerImageDeleteOutput | DockerImageInvalidResponseOutput:
    """Preview and delete one Docker image reference from an explicit compute."""
    app: AppContext = ctx.request_context.lifespan_context
    result_text = await _run_controller_resource_mutation_with_receipt(
        "docker_image_delete",
        confirm,
        expected_plan_sha256,
        docker_image_delete_impl(
            app.gns3,
            compute_id=compute_id,
            image=image,
            confirm=confirm,
            force=force,
            expected_plan_sha256=expected_plan_sha256,
        ),
    )
    return structure_docker_image_delete_output(
        result_text,
        compute_id=compute_id,
        image=image,
        confirm=confirm,
        force=force,
        expected_plan_sha256=expected_plan_sha256,
    )


@mcp.tool(
    name="image_inventory",
    tags={"image", "inventory", "read-only", "strict-output"},
    annotations={"read_only": True},
)
async def image_inventory(
    ctx: Context,
    image_type: Annotated[
        Literal["qemu", "ios", "iou"] | None,
        "Optional image type filter: qemu, ios, or iou",
    ] = None,
    availability: Annotated[
        Literal["unknown", "available", "missing", "unavailable", "invalid"] | None,
        "Optional availability filter returned by the GNS3 controller",
    ] = None,
    name: Annotated[
        str | None,
        Field(
            max_length=1_024,
            description="Optional exact, case-sensitive image filename filter",
        ),
    ] = None,
) -> ImageInventoryOutput:
    """List images indexed by the GNS3 controller.

    This is a read-only inventory. The public API response does not include a
    compute_id, so results do not prove that an image is present on a specific
    compute.
    """
    app: IAppContext = ctx.request_context.lifespan_context
    result_text = await list_images_impl(
        app.gns3, image_type=image_type, availability=availability, name=name
    )
    return structure_image_inventory_output(result_text)


@mcp.tool(
    name="image_delete",
    tags={
        "image",
        "delete",
        "destructive",
        "requires-confirmation",
        "bounded",
        "cancellation-receipt",
        "strict-output",
    },
    annotations={"read_only": False},
)
async def image_delete(
    ctx: Context,
    image_path: Annotated[
        StrictStr,
        Field(
            min_length=1,
            max_length=4096,
            description="Exact controller image path returned by image_inventory; filename fallback is not accepted",
        ),
    ],
    confirm: Annotated[
        StrictBool,
        "False previews the exact image; true deletes only after the current preview hash is supplied",
    ] = False,
    expected_plan_sha256: Annotated[
        StrictStr | None,
        Field(
            pattern=r"^[0-9a-fA-F]{64}$",
            description="Exact plan_sha256 from the owner-bound preview; required with confirm=true",
        ),
    ] = None,
) -> ImageDeleteToolOutput:
    """Preview or delete one exact controller-indexed image, never global prune."""
    app: IAppContext = ctx.request_context.lifespan_context
    result_text = await _run_image_delete_with_receipt(
        confirm,
        expected_plan_sha256,
        image_delete_impl(
            app.gns3,
            image_path,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
        ),
    )
    return structure_image_delete_output(result_text)


@mcp.tool(
    name="dynamips_idlepc_calibrate",
    tags={
        "dynamips",
        "idlepc",
        "mutating",
        "requires-confirmation",
        "bounded",
        "cancellation-receipt",
        "strict-output",
    },
    annotations={"read_only": False},
)
async def dynamips_idlepc_calibrate(
    ctx: Context,
    project_id: Annotated[
        StrictStr,
        Field(pattern=r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"),
    ],
    node_id: Annotated[
        StrictStr,
        Field(pattern=r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"),
    ],
    confirm: Annotated[
        StrictBool,
        "False previews the exact node; true runs calibration after matching the current plan hash",
    ] = False,
    expected_plan_sha256: Annotated[
        StrictStr | None,
        Field(
            pattern=r"^[0-9a-fA-F]{64}$",
            description="Exact plan_sha256 from the owner-bound preview; required with confirm=true",
        ),
    ] = None,
) -> DynamipsIdlepcToolOutput:
    """Preview or explicitly calibrate one existing Dynamips node's runtime Idle-PC."""
    app: IAppContext = ctx.request_context.lifespan_context
    result_text = await _run_dynamips_idlepc_with_receipt(
        confirm,
        expected_plan_sha256,
        dynamips_idlepc_calibrate_impl(
            app.gns3,
            project_id,
            node_id,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
        ),
    )
    return structure_dynamips_idlepc_output(result_text)


@mcp.tool(
    name="image_catalog_sync",
    tags={
        "image",
        "catalog",
        "reconciliation",
        "bounded",
        "mutating",
        "requires-confirmation",
        "strict-output",
        "cancellation-receipt",
    },
    annotations={"read_only": False},
)
async def image_catalog_sync(
    ctx: Context,
    action: Annotated[
        Literal["preview", "status", "start"],
        "Use preview for a global dry-run, status to poll one exact job, or start to confirm a clean preview",
    ],
    force_checksum: Annotated[
        StrictBool,
        "For preview only; true can re-read and checksum every image file under all controller roots",
    ] = False,
    job_id: Annotated[str | None, "Exact job UUID from preview or a previous status response"] = None,
    offset: Annotated[StrictInt, "Error-page offset for status, from 0 through 100000"] = 0,
    limit: Annotated[StrictInt, "Error-page size for status, from 1 through 100; default 100"] = 100,
    preview_job_id: Annotated[str | None, "Exact completed dry-run job UUID to confirm with action='start'"] = None,
    expected_plan_sha256: Annotated[
        str | None,
        "Exact plan_sha256 returned by status for the completed, error-free dry-run",
    ] = None,
) -> ImageSyncCatalogOutput | ImageSyncInvalidResponseOutput:
    """Reconcile all configured controller image roots with dry-run and exact confirmation."""
    app: IAppContext = ctx.request_context.lifespan_context
    result_text = await _run_controller_resource_mutation_with_receipt(
        "image_catalog_sync_start" if action == "start" else None,
        action == "start",
        expected_plan_sha256,
        image_catalog_sync_impl(
            app.gns3,
            action=action,
            force_checksum=force_checksum,
            job_id=job_id,
            offset=offset,
            limit=limit,
            preview_job_id=preview_job_id,
            expected_plan_sha256=expected_plan_sha256,
        ),
    )
    return structure_image_catalog_sync_output(
        result_text,
        action=action,
        force_checksum=force_checksum,
        job_id=job_id,
        offset=offset,
        limit=limit,
        preview_job_id=preview_job_id,
        expected_plan_sha256=expected_plan_sha256,
    )


@mcp.tool(
    name="symbol_inventory",
    tags={"symbol", "image", "inventory", "read-only", "bounded", "strict-output"},
    annotations={"read_only": True},
)
async def symbol_inventory(
    ctx: Context,
    include_builtin: Annotated[StrictBool, "Include GNS3 built-in symbols"] = True,
    include_custom: Annotated[StrictBool, "Include controller custom symbols"] = True,
) -> SymbolInventoryOutput:
    """List bounded metadata for built-in and custom controller symbols."""
    app: IAppContext = ctx.request_context.lifespan_context
    result_text = await symbol_inventory_impl(
        app.gns3,
        include_builtin=include_builtin,
        include_custom=include_custom,
    )
    return structure_symbol_inventory_output(result_text)


@mcp.tool(
    name="symbol_dimensions",
    tags={"symbol", "image", "metadata", "read-only", "bounded"},
    annotations={"read_only": True},
)
async def symbol_dimensions(
    ctx: Context,
    symbol_id: Annotated[str, "Exact symbol_id copied from symbol_inventory"],
) -> str:
    """Read one exact bounded raw symbol and calculate its dimensions locally."""
    app: IAppContext = ctx.request_context.lifespan_context
    return await symbol_dimensions_impl(app.gns3, symbol_id)


@mcp.tool(
    name="symbol_export",
    tags={
        "symbol", "image", "export", "writes-local-files", "requires-confirmation",
        "mutating", "strict-output", "cancellation-receipt",
    },
    annotations={"modifies_state": True},
)
async def symbol_export(
    ctx: Context,
    symbol_id: Annotated[str, "Exact symbol_id copied from symbol_inventory"],
    output_path: Annotated[
        str,
        "New .svg/.png/.gif/.jpg/.jpeg path beneath GNS3_SYMBOL_EXPORT_ALLOWED_DIRS",
    ],
    confirm: Annotated[StrictBool, "Confirm local file creation after reviewing the preview"] = False,
    expected_plan_hmac_sha256: Annotated[
        str | None, "Exact plan_hmac_sha256 returned by the symbol export preview"
    ] = None,
) -> SymbolExportOutput:
    """Preview and confirm one bounded symbol export to a new allowlisted local file."""
    app: IAppContext = ctx.request_context.lifespan_context
    result = await _run_local_file_publication_with_receipt(
        "symbol_export",
        confirm,
        expected_plan_hmac_sha256,
        symbol_export_impl(
            app.gns3,
            symbol_id=symbol_id,
            output_path=output_path,
            confirm=confirm,
            expected_plan_hmac_sha256=expected_plan_hmac_sha256,
        ),
    )
    return structure_symbol_export_output(
        result,
        symbol_id=symbol_id,
        output_path=output_path,
        confirm=confirm,
        expected_plan_hmac_sha256=expected_plan_hmac_sha256,
    )


@mcp.tool(
    name="symbol_delete",
    tags={"symbol", "image", "delete", "destructive", "requires-confirmation", "mutating"},
    annotations={"modifies_state": True},
)
async def symbol_delete(
    ctx: Context,
    symbol_id: Annotated[str, "Exact custom symbol_id copied from symbol_inventory"],
    confirm: Annotated[StrictBool, "Confirm deletion after reviewing the controller-wide impact"] = False,
    expected_plan_hmac_sha256: Annotated[
        str | None, "Exact plan_hmac_sha256 returned by the symbol delete preview"
    ] = None,
) -> str:
    """Preview and confirm deletion of one exact custom controller symbol."""
    app: IAppContext = ctx.request_context.lifespan_context
    return await symbol_delete_impl(
        app.gns3,
        symbol_id=symbol_id,
        confirm=confirm,
        expected_plan_hmac_sha256=expected_plan_hmac_sha256,
    )


@mcp.tool(
    name="qemu_image_create",
    tags={
        "qemu",
        "image",
        "disk",
        "modifies-state",
        "strict-output",
        "cancellation-receipt",
    },
    annotations={"modifies_state": True},
)
async def qemu_image_create(
    ctx: Context,
    image_name: Annotated[
        str,
        "Safe filename-only basename for a new image in GNS3's default QEMU image directory",
    ],
    image_format: Annotated[
        Literal["qcow2", "qcow", "vpc", "vdi", "raw"],
        "Blank disk format. The broken server enum spelling for VMDK is deliberately not exposed.",
    ],
    size_mb: Annotated[StrictInt, "Virtual disk size in MiB; MCP limit is 1048576 MiB"],
    preallocation: Annotated[
        Literal["off", "metadata", "falloc", "full"] | None,
        "Optional format-specific allocation policy; full may consume the entire disk size immediately",
    ] = None,
    cluster_size: Annotated[
        StrictInt | None, "Optional power-of-two cluster size in bytes, from 512 to 2097152"
    ] = None,
    refcount_bits: Annotated[StrictInt | None, "Optional qcow2 refcount bits, from 1 to 64"] = None,
    lazy_refcounts: Annotated[Literal["on", "off"] | None, "Optional format-specific setting"] = None,
    subformat: Annotated[
        Literal[
            "dynamic",
            "fixed",
            "streamOptimized",
            "twoGbMaxExtentSparse",
            "twoGbMaxExtentFlat",
            "monolithicSparse",
            "monolithicFlat",
        ]
        | None,
        "Optional format-specific subformat",
    ] = None,
    static: Annotated[Literal["on", "off"] | None, "Optional format-specific setting"] = None,
    zeroed_grain: Annotated[Literal["on", "off"] | None, "Optional format-specific setting"] = None,
    confirm: Annotated[StrictBool, "Set true only after reviewing the image name, size, format, and warnings"] = False,
    expected_plan_sha256: Annotated[
        str | None,
        "Exact plan_sha256 from the latest preview, required with confirm=true",
    ] = None,
) -> QemuImageCreateOutput:
    """Preview and create a blank QEMU image in the controller image catalog."""
    app: IAppContext = ctx.request_context.lifespan_context
    result_text = await _run_controller_resource_mutation_with_receipt(
        "qemu_image_create",
        confirm,
        expected_plan_sha256,
        qemu_image_create_impl(
            app.gns3,
            image_name=image_name,
            image_format=image_format,
            size_mb=size_mb,
            preallocation=preallocation,
            cluster_size=cluster_size,
            refcount_bits=refcount_bits,
            lazy_refcounts=lazy_refcounts,
            subformat=subformat,
            static=static,
            zeroed_grain=zeroed_grain,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
        ),
    )
    return structure_qemu_image_create_output(
        result_text,
        image_name=image_name,
        image_format=image_format,
        size_mb=size_mb,
        preallocation=preallocation,
        cluster_size=cluster_size,
        refcount_bits=refcount_bits,
        lazy_refcounts=lazy_refcounts,
        subformat=subformat,
        static=static,
        zeroed_grain=zeroed_grain,
        confirm=confirm,
        expected_plan_sha256=expected_plan_sha256,
    )


@mcp.tool(
    name="qemu_node_disk_create",
    tags={
        "qemu",
        "disk",
        "node",
        "modifies-state",
        "strict-output",
        "cancellation-receipt",
    },
    annotations={"modifies_state": True},
)
async def qemu_node_disk_create(
    ctx: Context,
    node_name: Annotated[str, "Exact name of a stopped QEMU node in the current project"],
    disk_name: Annotated[
        str,
        "Safe filename-only basename for a new disk in the selected node's working directory",
    ],
    image_format: Annotated[
        Literal["qcow2", "qcow", "vpc", "vdi", "raw"],
        "Blank disk format. VMDK is omitted because the server passes its broken 'vdmk' enum to qemu-img.",
    ],
    size_mb: Annotated[StrictInt, "Virtual disk size in MiB; MCP limit is 1048576 MiB"],
    preallocation: Annotated[
        Literal["off", "metadata", "falloc", "full"] | None,
        "Optional format-specific allocation policy; full may consume the entire disk size immediately",
    ] = None,
    cluster_size: Annotated[
        StrictInt | None, "Optional power-of-two cluster size in bytes, from 512 to 2097152"
    ] = None,
    refcount_bits: Annotated[StrictInt | None, "Optional qcow2 refcount bits, from 1 to 64"] = None,
    lazy_refcounts: Annotated[Literal["on", "off"] | None, "Optional format-specific setting"] = None,
    subformat: Annotated[
        Literal[
            "dynamic",
            "fixed",
            "streamOptimized",
            "twoGbMaxExtentSparse",
            "twoGbMaxExtentFlat",
            "monolithicSparse",
            "monolithicFlat",
        ]
        | None,
        "Optional format-specific subformat",
    ] = None,
    static: Annotated[Literal["on", "off"] | None, "Optional format-specific setting"] = None,
    zeroed_grain: Annotated[Literal["on", "off"] | None, "Optional format-specific setting"] = None,
    confirm: Annotated[
        StrictBool, "Set true only after reviewing the stopped node, filename, size, and warnings"
    ] = False,
    expected_plan_sha256: Annotated[
        str | None,
        "Exact plan_sha256 from the latest preview, required with confirm=true",
    ] = None,
) -> QemuNodeDiskCreateOutput:
    """Preview and create a blank QEMU disk inside one node's working directory."""
    app: IAppContext = ctx.request_context.lifespan_context
    result_text = await _run_controller_resource_mutation_with_receipt(
        "qemu_node_disk_create",
        confirm,
        expected_plan_sha256,
        qemu_node_disk_create_impl(
            app.gns3,
            app.current_project_id,
            node_name=node_name,
            disk_name=disk_name,
            image_format=image_format,
            size_mb=size_mb,
            preallocation=preallocation,
            cluster_size=cluster_size,
            refcount_bits=refcount_bits,
            lazy_refcounts=lazy_refcounts,
            subformat=subformat,
            static=static,
            zeroed_grain=zeroed_grain,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
        ),
    )
    return structure_qemu_node_disk_create_output(
        result_text,
        current_project_id=app.current_project_id,
        node_name=node_name,
        disk_name=disk_name,
        image_format=image_format,
        size_mb=size_mb,
        preallocation=preallocation,
        cluster_size=cluster_size,
        refcount_bits=refcount_bits,
        lazy_refcounts=lazy_refcounts,
        subformat=subformat,
        static=static,
        zeroed_grain=zeroed_grain,
        confirm=confirm,
        expected_plan_sha256=expected_plan_sha256,
    )


@mcp.tool(
    name="qemu_node_disk_resize",
    tags={
        "qemu",
        "disk",
        "node",
        "modifies-state",
        "admin-only",
        "strict-output",
        "cancellation-receipt",
    },
    annotations={"modifies_state": True},
)
async def qemu_node_disk_resize(
    ctx: Context,
    node_name: Annotated[str, "Exact name of a stopped QEMU node in the current project; operation requires a GNS3 superadmin identity"],
    disk_name: Annotated[str, "Safe filename-only basename of an existing disk in that node's working directory"],
    extend_mb: Annotated[StrictInt, "Positive additive extension in MiB; the MCP limit is 1048576 MiB per operation"],
    confirm: Annotated[
        StrictBool,
        "Set true only after reviewing the superadmin-wide reference scan, file, and extension preview",
    ] = False,
    expected_plan_sha256: Annotated[
        str | None,
        "Exact plan_sha256 from the latest preview; required with confirm=true",
    ] = None,
) -> QemuNodeDiskResizeOutput:
    """Superadmin-only preview and extension of a QEMU node-local disk after controller-wide reference and stopped-node checks."""
    app: IAppContext = ctx.request_context.lifespan_context
    result_text = await _run_controller_resource_mutation_with_receipt(
        "qemu_node_disk_resize",
        confirm,
        expected_plan_sha256,
        qemu_node_disk_resize_impl(
            app.gns3,
            app.current_project_id,
            node_name=node_name,
            disk_name=disk_name,
            extend_mb=extend_mb,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
        ),
    )
    return structure_qemu_node_disk_resize_output(
        result_text,
        current_project_id=app.current_project_id,
        node_name=node_name,
        disk_name=disk_name,
        extend_mb=extend_mb,
        confirm=confirm,
        expected_plan_sha256=expected_plan_sha256,
    )


@mcp.tool(
    name="qemu_node_disk_delete",
    tags={
        "qemu",
        "disk",
        "node",
        "modifies-state",
        "destructive",
        "admin-only",
        "strict-output",
        "cancellation-receipt",
    },
    annotations={"modifies_state": True},
)
async def qemu_node_disk_delete(
    ctx: Context,
    node_name: Annotated[str, "Exact name of a stopped QEMU node in the current project; operation requires a GNS3 superadmin identity"],
    disk_name: Annotated[str, "Safe filename-only basename of an existing disk in that node's working directory"],
    confirm: Annotated[
        StrictBool,
        "Set true only after reviewing the superadmin-wide reference scan, file, and sidecar",
    ] = False,
    expected_plan_sha256: Annotated[
        str | None,
        "Exact plan_sha256 from the latest preview; required with confirm=true",
    ] = None,
) -> QemuNodeDiskDeleteOutput:
    """Superadmin-only preview and deletion of a QEMU node-local disk after a controller-wide reference scan."""
    app: IAppContext = ctx.request_context.lifespan_context
    result_text = await _run_controller_resource_mutation_with_receipt(
        "qemu_node_disk_delete",
        confirm,
        expected_plan_sha256,
        qemu_node_disk_delete_impl(
            app.gns3,
            app.current_project_id,
            node_name=node_name,
            disk_name=disk_name,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
        ),
    )
    return structure_qemu_node_disk_delete_output(
        result_text,
        current_project_id=app.current_project_id,
        node_name=node_name,
        disk_name=disk_name,
        confirm=confirm,
        expected_plan_sha256=expected_plan_sha256,
    )


@mcp.tool(
    name="image_compatibility",
    tags={"image", "compatibility", "read-only", "strict-output"},
    annotations={"read_only": True},
)
async def image_compatibility(
    ctx: Context,
    action: Annotated[
        Literal["catalog", "check"],
        "Use 'catalog' for known appliance image sizes or 'check' for MD5 checksum matches",
    ],
    checksums: Annotated[
        _ImageCompatibilityChecksums | None,
        "For 'check', 1 to 1000 MD5 checksums, each exactly 32 hexadecimal characters",
    ] = None,
) -> ImageCompatibilityOutput:
    """Read GNS3 appliance image size/compatibility data without transferring files."""
    app: IAppContext = ctx.request_context.lifespan_context
    result_text = await image_compatibility_impl(
        app.gns3, action=action, checksums=checksums
    )
    return structure_image_compatibility_output(result_text)


@mcp.tool(
    name="image_upload",
    tags={"image", "upload", "file-transfer", "modifies-state", "strict-output"},
    annotations={"modifies_state": True},
)
async def image_upload(
    ctx: Context,
    file_path: Annotated[
        str,
        "Local path readable by the MCP process and inside GNS3_IMAGE_UPLOAD_ALLOWED_DIRS",
    ],
    confirm: Annotated[
        StrictBool,
        "False returns a preflight preview; True performs the image upload",
    ] = False,
    overwrite: Annotated[
        StrictBool,
        "Compatibility flag only; GNS3 cannot overwrite an existing image through this API",
    ] = False,
    install_appliances: Annotated[
        StrictBool,
        "Ask GNS3 to install matching appliance templates during upload; requires confirm=True",
    ] = False,
    expected_plan_sha256: Annotated[
        str | None,
        "Exact plan_sha256 returned by the preview; required with confirm=True",
    ] = None,
    expected_file_sha256: Annotated[
        str | None,
        "Exact file_sha256 returned by the preview; required with confirm=True",
    ] = None,
) -> ImageUploadResult | ImageUploadInvalidResponseOutput:
    """Preview or upload one allowlisted local image file to the configured GNS3 controller."""
    app: IAppContext = ctx.request_context.lifespan_context
    result_text = await upload_image_impl(
        app.gns3,
        file_path=file_path,
        confirm=confirm,
        overwrite=overwrite,
        install_appliances=install_appliances,
        expected_plan_sha256=expected_plan_sha256,
        expected_file_sha256=expected_file_sha256,
    )
    return structure_image_upload_output(result_text)


@mcp.tool(
    name="appliance",
    tags={
        "appliance",
        "template",
        "inventory",
        "modifies-state",
        "strict-output",
        "cancellation-receipt",
    },
    annotations={"modifies_state": True},
)
async def appliance(
    ctx: Context,
    action: Annotated[
        Literal["list", "get", "install", "sync"],
        "List/read local definitions, install a template, or preview/confirm a registry refresh",
    ],
    appliance_id: Annotated[
        StrictStr | None,
        Field(
            max_length=36,
            pattern=APPLIANCE_UUID_PATTERN,
            description="Appliance UUID (required for 'get' and 'install')",
        ),
    ] = None,
    version: Annotated[
        StrictStr | None,
        Field(
            max_length=APPLIANCE_INSTALL_VERSION_MAX_LENGTH,
            description=(
                "Exact appliance version to install; required when multiple versions "
                "exist (maximum 16 KiB)"
            ),
        ),
    ] = None,
    search: Annotated[
        StrictStr | None,
        Field(
            max_length=512,
            description=(
                "Optional case-insensitive search across name, description, vendor, product, and category"
            ),
        ),
    ] = None,
    limit: Annotated[
        StrictInt, Field(ge=1, le=200, description="Maximum results for 'list' (1 to 200)")
    ] = 50,
    confirm: Annotated[
        StrictBool,
        "False previews install/sync; True proceeds only after matching plan confirmation",
    ] = False,
    expected_plan_sha256: Annotated[
        StrictStr | None,
        Field(
            max_length=64,
            pattern=APPLIANCE_INSTALL_PLAN_SHA256_PATTERN,
            description="Exact plan_sha256 returned by the current install or registry-sync preview",
        ),
    ] = None,
) -> (
    ApplianceReadOutput
    | ApplianceInstallOutput
    | ApplianceInstallInvalidResponseOutput
    | ApplianceRegistrySyncOutput
):
    """Inspect appliance definitions, create a template, or refresh the appliance registry."""
    app: IAppContext = ctx.request_context.lifespan_context
    result_text = await _run_controller_resource_mutation_with_receipt(
        (
            "appliance_install"
            if action == "install"
            else f"appliance_registry_sync_v{app.gns3.api_version}"
            if action == "sync" and app.gns3.api_version in {2, 3}
            else None
        ),
        confirm,
        expected_plan_sha256,
        appliance_impl(
            app.gns3,
            action=action,
            appliance_id=appliance_id,
            version=version,
            search=search,
            limit=limit,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
        ),
    )
    if action == "sync":
        return structure_appliance_registry_sync_output(
            result_text,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
        )
    if action in {"list", "get"}:
        return structure_appliance_read_output(
            result_text,
            action=action,
            appliance_id=appliance_id,
            limit=limit,
            search=search,
        )
    return structure_appliance_install_output(
        result_text,
        appliance_id=appliance_id,
        version=version,
        confirm=confirm,
        expected_plan_sha256=expected_plan_sha256,
    )


@mcp.tool(
    name="image_template_install",
    tags={
        "image",
        "template",
        "install",
        "modifies-state",
        "strict-output",
        "cancellation-receipt",
    },
    annotations={"modifies_state": True},
)
async def image_template_install(
    ctx: Context,
    confirm: Annotated[
        StrictBool,
        "False previews matching images; True creates templates for the confirmed checksum set and plan",
    ] = False,
    expected_checksums: Annotated[
        _ImageTemplateChecksums | None,
        (
            "On confirmation, repeat the candidate_checksums returned by the preview "
            "unchanged; at most 20,000 strict 32-character MD5 values"
        ),
    ] = None,
    expected_plan_sha256: Annotated[
        StrictStr | None,
        Field(
            max_length=64,
            pattern=IMAGE_TEMPLATE_INSTALL_PLAN_SHA256_PATTERN,
            description="Exact plan_sha256 returned by the current candidate preview",
        ),
    ] = None,
) -> ImageTemplateInstallOutput | ImageTemplateInstallInvalidResponseOutput:
    """Preview or create templates from appliance definitions matching existing images."""
    app: IAppContext = ctx.request_context.lifespan_context
    result_text = await _run_controller_resource_mutation_with_receipt(
        "image_template_install",
        confirm,
        expected_plan_sha256,
        install_image_templates_impl(
            app.gns3,
            confirm=confirm,
            expected_checksums=expected_checksums,
            expected_plan_sha256=expected_plan_sha256,
        ),
    )
    return structure_image_template_install_output(
        result_text,
        confirm=confirm,
        expected_checksums=expected_checksums,
        expected_plan_sha256=expected_plan_sha256,
    )


@mcp.tool(
    name="qemu_template_create",
    tags={
        "template",
        "qemu",
        "image",
        "modifies-state",
        "strict-output",
        "cancellation-receipt",
    },
    annotations={"modifies_state": True},
)
async def qemu_template_create(
    ctx: Context,
    name: Annotated[str, "Name for the new QEMU template"],
    hda_disk_image_path: Annotated[
        str | None,
        "Optional exact QEMU image path for the HDA disk; use a path from image_inventory",
    ] = None,
    hdb_disk_image_path: Annotated[
        str | None, "Optional exact QEMU image path for the HDB disk from image_inventory"
    ] = None,
    hdc_disk_image_path: Annotated[
        str | None, "Optional exact QEMU image path for the HDC disk from image_inventory"
    ] = None,
    hdd_disk_image_path: Annotated[
        str | None, "Optional exact QEMU image path for the HDD disk from image_inventory"
    ] = None,
    cdrom_image_path: Annotated[
        str | None, "Optional exact QEMU image path for the first CD-ROM from image_inventory"
    ] = None,
    cdrom2_image_path: Annotated[
        str | None, "Optional exact QEMU image path for the second CD-ROM from image_inventory"
    ] = None,
    kernel_image_path: Annotated[
        str | None, "Optional exact QEMU kernel image path from image_inventory"
    ] = None,
    initrd_path: Annotated[str | None, "Optional exact QEMU initrd path from image_inventory"] = None,
    bios_image_path: Annotated[
        str | None, "Optional exact QEMU BIOS image path from image_inventory"
    ] = None,
    version: Annotated[str | None, "Optional template version"] = None,
    ram: Annotated[StrictInt, "Template RAM in MB (1 to 1048576)"] = 1024,
    cpus: Annotated[StrictInt, "Number of virtual CPUs (1 to 255)"] = 1,
    adapters: Annotated[StrictInt, "Number of network adapters (0 to 275)"] = 2,
    adapter_type: Annotated[str, "GNS3 QEMU adapter type, for example e1000 or virtio"] = "e1000",
    platform: Annotated[str, "QEMU platform from the GNS3 API platform enum"] = "x86_64",
    console_type: Annotated[
        Literal["telnet", "ssh", "vnc", "spice", "spice+agent", "none"],
        "QEMU console type",
    ] = "telnet",
    hda_disk_interface: Annotated[
        Literal["ide", "sata", "nvme", "scsi", "sd", "mtd", "floppy", "pflash", "virtio", "none"],
        "Interface for the primary HDA disk",
    ] = "ide",
    hdb_disk_interface: Annotated[
        Literal["ide", "sata", "nvme", "scsi", "sd", "mtd", "floppy", "pflash", "virtio", "none"]
        | None,
        "Optional interface for the HDB disk",
    ] = None,
    hdc_disk_interface: Annotated[
        Literal["ide", "sata", "nvme", "scsi", "sd", "mtd", "floppy", "pflash", "virtio", "none"]
        | None,
        "Optional interface for the HDC disk",
    ] = None,
    hdd_disk_interface: Annotated[
        Literal["ide", "sata", "nvme", "scsi", "sd", "mtd", "floppy", "pflash", "virtio", "none"]
        | None,
        "Optional interface for the HDD disk",
    ] = None,
    cdrom_interface: Annotated[Literal["ide", "sata"] | None, "Optional first CD-ROM interface"] = None,
    cdrom2_interface: Annotated[Literal["ide", "sata"] | None, "Optional second CD-ROM interface"] = None,
    boot_priority: Annotated[
        Literal["c", "d", "n", "cn", "cd", "dn", "dc", "nc", "nd"],
        "QEMU boot priority sequence",
    ] = "c",
    kernel_command_line: Annotated[str, "Optional QEMU kernel command line"] = "",
    uefi: Annotated[StrictBool | None, "Enable UEFI boot, when needed"] = None,
    tpm: Annotated[StrictBool | None, "Enable a TPM device, when needed"] = None,
    linked_clone: Annotated[StrictBool, "Whether nodes should use linked clones of the disk"] = True,
    category: Annotated[
        Literal["router", "switch", "guest", "firewall"], "GNS3 template category"
    ] = "guest",
    usage: Annotated[str, "Optional setup or usage notes for this template"] = "",
    tags: Annotated[List[str] | None, "Optional template metadata tags"] = None,
    confirm: Annotated[
        StrictBool, "False previews; True creates the template after a matching preview"
    ] = False,
    expected_plan_sha256: Annotated[
        str | None,
        "On confirmation, copy plan_sha256 from the preview to bind this call to the same plan",
    ] = None,
) -> QemuTemplateCreateOutput:
    """Preview or create a QEMU template from images already in GNS3."""
    app: IAppContext = ctx.request_context.lifespan_context
    template_receipt_operation = create_qemu_template_impl(
        app.gns3,
        name=name,
        hda_disk_image_path=hda_disk_image_path,
        hdb_disk_image_path=hdb_disk_image_path,
        hdc_disk_image_path=hdc_disk_image_path,
        hdd_disk_image_path=hdd_disk_image_path,
        cdrom_image_path=cdrom_image_path,
        cdrom2_image_path=cdrom2_image_path,
        kernel_image_path=kernel_image_path,
        initrd_path=initrd_path,
        bios_image_path=bios_image_path,
        version=version,
        ram=ram,
        cpus=cpus,
        adapters=adapters,
        adapter_type=adapter_type,
        platform=platform,
        console_type=console_type,
        hda_disk_interface=hda_disk_interface,
        hdb_disk_interface=hdb_disk_interface,
        hdc_disk_interface=hdc_disk_interface,
        hdd_disk_interface=hdd_disk_interface,
        cdrom_interface=cdrom_interface,
        cdrom2_interface=cdrom2_interface,
        boot_priority=boot_priority,
        kernel_command_line=kernel_command_line,
        uefi=uefi,
        tpm=tpm,
        linked_clone=linked_clone,
        category=category,
        usage=usage,
        tags=tags,
        confirm=confirm,
        expected_plan_sha256=expected_plan_sha256,
    )
    result_text = await _run_controller_resource_mutation_with_receipt(
        "template_create",
        confirm,
        expected_plan_sha256,
        template_receipt_operation,
    )
    image_paths = {
        "hda_disk_image": hda_disk_image_path,
        "hdb_disk_image": hdb_disk_image_path,
        "hdc_disk_image": hdc_disk_image_path,
        "hdd_disk_image": hdd_disk_image_path,
        "cdrom_image": cdrom_image_path,
        "cdrom2_image": cdrom2_image_path,
        "kernel_image": kernel_image_path,
        "initrd": initrd_path,
        "bios_image": bios_image_path,
    }
    disk_interfaces = {
        "hda_disk_interface": hda_disk_interface,
        "hdb_disk_interface": hdb_disk_interface,
        "hdc_disk_interface": hdc_disk_interface,
        "hdd_disk_interface": hdd_disk_interface,
    }
    cdrom_interfaces = {
        "cdrom_interface": cdrom_interface,
        "cdrom2_interface": cdrom2_interface,
    }
    expected_payload = _build_qemu_template_payload(
        name=name,
        image_paths=image_paths,
        version=version,
        ram=ram,
        cpus=cpus,
        adapters=adapters,
        adapter_type=adapter_type,
        platform=platform,
        console_type=console_type,
        disk_interfaces=disk_interfaces,
        cdrom_interfaces=cdrom_interfaces,
        boot_priority=boot_priority,
        kernel_command_line=kernel_command_line,
        uefi=uefi,
        tpm=tpm,
        linked_clone=linked_clone,
        category=category,
        usage=usage,
        tags=tags,
    )
    return structure_qemu_template_create_output(
        result_text,
        expected_payload=expected_payload,
        confirm=confirm,
        expected_plan_sha256=expected_plan_sha256,
    )


@mcp.tool(
    name="dynamips_template_create",
    tags={
        "template",
        "dynamips",
        "image",
        "modifies-state",
        "strict-output",
        "cancellation-receipt",
    },
    annotations={"modifies_state": True},
)
async def dynamips_template_create(
    ctx: Context,
    name: Annotated[str, "New GNS3 template name"],
    image_path: Annotated[str, "Exact IOS image path from image_inventory(image_type='ios')"],
    platform: Annotated[
        Literal["c7200", "c3725", "c3745", "c3600", "c2691", "c2600", "c1700"],
        "Dynamips router platform; platform-specific options are validated",
    ],
    version: Annotated[str | None, "Optional template version"] = None,
    compute_id: Annotated[
        str | None,
        "Optional default compute ID; omit to select the compute when creating each node",
    ] = None,
    ram: Annotated[StrictInt | None, "Optional RAM in MB; GNS3 defaults depend on platform"] = None,
    nvram: Annotated[StrictInt | None, "Optional NVRAM in KB; GNS3 defaults depend on platform"] = None,
    iomem: Annotated[StrictInt | None, "Optional I/O memory percentage (not applicable to c7200)"] = None,
    chassis: Annotated[str | None, "Optional chassis for c3600, c2600, or c1700"] = None,
    npe: Annotated[
        Literal["npe-100", "npe-150", "npe-175", "npe-200", "npe-225", "npe-300", "npe-400", "npe-g2"]
        | None,
        "Optional c7200 NPE model",
    ] = None,
    midplane: Annotated[Literal["std", "vxr"] | None, "Optional c7200 midplane"] = None,
    slot_modules: Annotated[
        DynamipsSlotModules | None,
        "Optional strict map with keys slot0..slot6 and supported Dynamips module names",
    ] = None,
    wics: Annotated[
        DynamipsWics | None,
        "Optional strict map with keys wic0..wic2 and values WIC-1ENET, WIC-1T, WIC-2T, or empty",
    ] = None,
    console_type: Annotated[Literal["telnet", "ssh", "none"] | None, "Optional console type"] = None,
    aux_type: Annotated[Literal["telnet", "ssh", "none"] | None, "Optional AUX console type"] = None,
    mmap: Annotated[StrictBool | None, "Optional MMAP setting"] = None,
    sparsemem: Annotated[StrictBool | None, "Optional sparse memory setting"] = None,
    exec_area: Annotated[StrictInt | None, "Optional exec area size in MB"] = None,
    idlepc: Annotated[str | None, "Optional Dynamips Idle-PC value, e.g. 0x60000000"] = None,
    idlemax: Annotated[StrictInt | None, "Optional Dynamips idlemax setting"] = None,
    idlesleep: Annotated[StrictInt | None, "Optional Dynamips idlesleep setting"] = None,
    disk0: Annotated[StrictInt | None, "Optional disk0 size in MB"] = None,
    disk1: Annotated[StrictInt | None, "Optional disk1 size in MB"] = None,
    auto_delete_disks: Annotated[StrictBool | None, "Optional automatic deletion of node disks"] = None,
    mac_addr: Annotated[str | None, "Optional base MAC in Cisco dotted format"] = None,
    system_id: Annotated[str | None, "Optional Dynamips system ID"] = None,
    console_auto_start: Annotated[StrictBool | None, "Whether to auto-start the console"] = None,
    startup_config: Annotated[str | None, "Optional safe basename of the template startup config file"] = None,
    private_config: Annotated[str | None, "Optional safe basename of the template private config file"] = None,
    default_name_format: Annotated[str | None, "Optional default node-name format"] = None,
    category: Annotated[
        Literal["router", "switch", "guest", "firewall"], "GNS3 template category"
    ] = "router",
    usage: Annotated[str, "Optional setup or usage notes"] = "",
    tags: Annotated[List[str] | None, "Optional template metadata tags"] = None,
    confirm: Annotated[StrictBool, "False previews; True creates after a matching preview"] = False,
    expected_plan_sha256: Annotated[
        str | None,
        "On confirmation, copy plan_sha256 from the preview to bind this call to the same plan",
    ] = None,
) -> SingleImageTemplateCreateOutput:
    """Preview or create a Dynamips template from an IOS image in GNS3."""
    app: IAppContext = ctx.request_context.lifespan_context
    try:
        validated_slot_modules = normalize_dynamips_slot_modules(slot_modules)
        validated_wics = normalize_dynamips_wics(wics)
    except ValueError:
        return structure_single_image_template_create_output(
            json.dumps(
                {
                    "status": "invalid_request",
                    "message": "Dynamips slot mappings do not match the supported schema.",
                }
            ),
            template_type="dynamips",
            expected_payload={},
            image_path=image_path,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
        )
    settings = {
        "ram": ram,
        "nvram": nvram,
        "iomem": iomem,
        "chassis": chassis,
        "npe": npe,
        "midplane": midplane,
        "console_type": console_type,
        "aux_type": aux_type,
        "mmap": mmap,
        "sparsemem": sparsemem,
        "exec_area": exec_area,
        "idlepc": idlepc,
        "idlemax": idlemax,
        "idlesleep": idlesleep,
        "disk0": disk0,
        "disk1": disk1,
        "auto_delete_disks": auto_delete_disks,
        "mac_addr": mac_addr,
        "system_id": system_id,
        "console_auto_start": console_auto_start,
        "startup_config": startup_config,
        "private_config": private_config,
    }
    template_receipt_operation = create_dynamips_template_impl(
        app.gns3,
        name=name,
        image_path=image_path,
        platform=platform,
        version=version,
        compute_id=compute_id,
        ram=ram,
        nvram=nvram,
        iomem=iomem,
        chassis=chassis,
        npe=npe,
        midplane=midplane,
        slot_modules=validated_slot_modules,
        wics=validated_wics,
        console_type=console_type,
        aux_type=aux_type,
        mmap=mmap,
        sparsemem=sparsemem,
        exec_area=exec_area,
        idlepc=idlepc,
        idlemax=idlemax,
        idlesleep=idlesleep,
        disk0=disk0,
        disk1=disk1,
        auto_delete_disks=auto_delete_disks,
        mac_addr=mac_addr,
        system_id=system_id,
        console_auto_start=console_auto_start,
        startup_config=startup_config,
        private_config=private_config,
        default_name_format=default_name_format,
        category=category,
        usage=usage,
        tags=tags,
        confirm=confirm,
        expected_plan_sha256=expected_plan_sha256,
    )
    result_text = await _run_controller_resource_mutation_with_receipt(
        "template_create",
        confirm,
        expected_plan_sha256,
        template_receipt_operation,
    )
    expected_payload = _build_dynamips_template_payload(
        name=name,
        image_path=image_path,
        platform=platform,
        version=version,
        compute_id=compute_id,
        category=category,
        usage=usage,
        default_name_format=default_name_format,
        tags=tags,
        settings=settings,
        slot_modules=validated_slot_modules,
        wics=validated_wics,
    )
    return structure_single_image_template_create_output(
        result_text,
        template_type="dynamips",
        expected_payload=expected_payload,
        image_path=image_path,
        confirm=confirm,
        expected_plan_sha256=expected_plan_sha256,
    )


@mcp.tool(
    name="iou_template_create",
    tags={
        "template",
        "iou",
        "image",
        "modifies-state",
        "strict-output",
        "cancellation-receipt",
    },
    annotations={"modifies_state": True},
)
async def iou_template_create(
    ctx: Context,
    name: Annotated[str, "New GNS3 template name"],
    image_path: Annotated[str, "Exact IOL image path from image_inventory(image_type='iou')"],
    version: Annotated[str | None, "Optional template version"] = None,
    compute_id: Annotated[
        str | None,
        "Optional default compute ID; omit to select the compute when creating each node",
    ] = None,
    ram: Annotated[StrictInt | None, "Optional RAM in MB; preview reports an audited controller default"] = None,
    nvram: Annotated[StrictInt | None, "Optional NVRAM in KB; preview reports an audited controller default"] = None,
    ethernet_adapters: Annotated[StrictInt | None, "Optional Ethernet adapter count"] = None,
    serial_adapters: Annotated[StrictInt | None, "Optional serial adapter count"] = None,
    use_default_iou_values: Annotated[StrictBool | None, "Use GNS3's default IOU values"] = None,
    startup_config: Annotated[str | None, "Optional safe basename of the startup config file"] = None,
    private_config: Annotated[str | None, "Optional safe basename of the private config file"] = None,
    l1_keepalives: Annotated[StrictBool | None, "Enable IOU Layer 1 keepalives"] = None,
    console_type: Annotated[Literal["telnet", "ssh", "none"] | None, "Optional console type"] = None,
    console_auto_start: Annotated[StrictBool | None, "Whether to auto-start the console"] = None,
    category: Annotated[
        Literal["router", "switch", "guest", "firewall"], "GNS3 template category"
    ] = "router",
    usage: Annotated[str, "Optional setup or usage notes"] = "",
    default_name_format: Annotated[str | None, "Optional default node-name format"] = None,
    tags: Annotated[List[str] | None, "Optional template metadata tags"] = None,
    confirm: Annotated[StrictBool, "False previews; True creates after a matching preview"] = False,
    expected_plan_sha256: Annotated[
        str | None,
        "On confirmation, copy plan_sha256 from the preview to bind this call to the same plan",
    ] = None,
) -> SingleImageTemplateCreateOutput:
    """Preview or create an IOU template with source-audited defaults bound to the plan."""
    app: IAppContext = ctx.request_context.lifespan_context
    template_receipt_operation = create_iou_template_impl(
        app.gns3,
        name=name,
        image_path=image_path,
        version=version,
        compute_id=compute_id,
        ram=ram,
        nvram=nvram,
        ethernet_adapters=ethernet_adapters,
        serial_adapters=serial_adapters,
        use_default_iou_values=use_default_iou_values,
        startup_config=startup_config,
        private_config=private_config,
        l1_keepalives=l1_keepalives,
        console_type=console_type,
        console_auto_start=console_auto_start,
        category=category,
        usage=usage,
        default_name_format=default_name_format,
        tags=tags,
        confirm=confirm,
        expected_plan_sha256=expected_plan_sha256,
    )
    result_text = await _run_controller_resource_mutation_with_receipt(
        "template_create",
        confirm,
        expected_plan_sha256,
        template_receipt_operation,
    )
    expected_payload = _build_iou_template_payload(
        name=name,
        image_path=image_path,
        version=version,
        compute_id=compute_id,
        category=category,
        usage=usage,
        default_name_format=default_name_format,
        tags=tags,
        settings={
            "ram": ram,
            "nvram": nvram,
            "ethernet_adapters": ethernet_adapters,
            "serial_adapters": serial_adapters,
            "use_default_iou_values": use_default_iou_values,
            "startup_config": startup_config,
            "private_config": private_config,
            "l1_keepalives": l1_keepalives,
            "console_type": console_type,
            "console_auto_start": console_auto_start,
        },
    )
    return structure_single_image_template_create_output(
        result_text,
        template_type="iou",
        expected_payload=expected_payload,
        image_path=image_path,
        confirm=confirm,
        expected_plan_sha256=expected_plan_sha256,
    )


@mcp.tool(
    name="vpcs_template_create",
    tags={
        "template",
        "vpcs",
        "modifies-state",
        "requires-confirmation",
        "strict-output",
        "cancellation-receipt",
    },
    annotations={"modifies_state": True},
)
async def vpcs_template_create(
    ctx: Context,
    name: Annotated[str, "New GNS3 VPCS template name"],
    version: Annotated[str | None, "Optional template version"] = None,
    compute_id: Annotated[str | None, "Optional default compute ID; omit to choose when creating a node"] = None,
    base_script_file: Annotated[
        str | None,
        "Optional safe basename for this template's startup script; manage the content with template_base_config",
    ] = None,
    console_type: Annotated[Literal["telnet", "ssh", "none"] | None, "Optional VPCS console type"] = None,
    console_auto_start: Annotated[StrictBool | None, "Automatically start the console when the node starts"] = None,
    category: Annotated[Literal["router", "switch", "guest", "firewall"], "GNS3 template category"] = "guest",
    usage: Annotated[str, "Optional setup or usage notes"] = "",
    default_name_format: Annotated[str | None, "Optional default node-name format"] = None,
    tags: Annotated[List[str] | None, "Optional template metadata tags"] = None,
    confirm: Annotated[StrictBool, "False previews; True creates after matching preview"] = False,
    expected_plan_sha256: Annotated[
        str | None,
        "On confirmation, copy plan_sha256 from the preview to bind this call to the same plan",
    ] = None,
) -> NetworkTemplateCreateOutput:
    """Preview or create a typed VPCS template with an optional base startup script."""
    app: IAppContext = ctx.request_context.lifespan_context
    template_receipt_operation = create_vpcs_template_impl(
        app.gns3,
        name=name,
        version=version,
        compute_id=compute_id,
        base_script_file=base_script_file,
        console_type=console_type,
        console_auto_start=console_auto_start,
        category=category,
        usage=usage,
        default_name_format=default_name_format,
        tags=tags,
        confirm=confirm,
        expected_plan_sha256=expected_plan_sha256,
    )
    result_text = await _run_controller_resource_mutation_with_receipt(
        "template_create",
        confirm,
        expected_plan_sha256,
        template_receipt_operation,
    )
    try:
        expected_payload = _build_vpcs_template_payload(
            name=name,
            version=version,
            compute_id=compute_id,
            base_script_file=base_script_file,
            console_type=console_type,
            console_auto_start=console_auto_start,
            category=category,
            usage=usage,
            default_name_format=default_name_format,
            tags=tags,
        )
    except (TypeError, ValueError):
        expected_payload = {}
    return structure_network_template_create_output(
        result_text,
        expected_payload=expected_payload,
        confirm=confirm,
        expected_plan_sha256=expected_plan_sha256,
    )


@mcp.tool(
    name="ethernet_hub_template_create",
    tags={
        "template",
        "ethernet",
        "hub",
        "modifies-state",
        "requires-confirmation",
        "strict-output",
        "cancellation-receipt",
    },
    annotations={"modifies_state": True},
)
async def ethernet_hub_template_create(
    ctx: Context,
    name: Annotated[str, "New GNS3 Ethernet hub template name"],
    ports_mapping: Annotated[
        List[EthernetHubPort],
        Field(
            min_length=1,
            max_length=MAX_TEMPLATE_PORTS,
            description="Ordered port objects with only port_number and name; 1 to 64 contiguous ports",
        ),
    ],
    version: Annotated[str | None, "Optional template version"] = None,
    compute_id: Annotated[str | None, "Optional default compute ID"] = None,
    category: Annotated[Literal["router", "switch", "guest", "firewall"], "GNS3 template category"] = "switch",
    usage: Annotated[str, "Optional setup or usage notes"] = "",
    default_name_format: Annotated[str | None, "Optional default node-name format"] = None,
    tags: Annotated[List[str] | None, "Optional template metadata tags"] = None,
    confirm: Annotated[StrictBool, "False previews; True creates after matching preview"] = False,
    expected_plan_sha256: Annotated[str | None, "Copy the preview plan_sha256 when confirming"] = None,
) -> NetworkTemplateCreateOutput:
    """Preview or create an Ethernet hub template with a custom port layout."""
    app: IAppContext = ctx.request_context.lifespan_context
    try:
        validated_ports = normalize_ethernet_hub_ports(ports_mapping)
    except ValueError:
        return structure_network_template_create_output(
            json.dumps(
                {"status": "invalid_request", "message": "Hub ports do not match the supported schema."}
            ),
            expected_payload={},
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
        )
    template_receipt_operation = create_ethernet_hub_template_impl(
        app.gns3,
        name=name,
        ports_mapping=validated_ports,
        version=version,
        compute_id=compute_id,
        category=category,
        usage=usage,
        default_name_format=default_name_format,
        tags=tags,
        confirm=confirm,
        expected_plan_sha256=expected_plan_sha256,
    )
    result_text = await _run_controller_resource_mutation_with_receipt(
        "template_create",
        confirm,
        expected_plan_sha256,
        template_receipt_operation,
    )
    try:
        expected_payload = _build_hub_template_payload(
            name=name,
            ports_mapping=validated_ports,
            version=version,
            compute_id=compute_id,
            category=category,
            usage=usage,
            default_name_format=default_name_format,
            tags=tags,
        )
    except (TypeError, ValueError):
        expected_payload = {}
    return structure_network_template_create_output(
        result_text,
        expected_payload=expected_payload,
        confirm=confirm,
        expected_plan_sha256=expected_plan_sha256,
    )


@mcp.tool(
    name="ethernet_switch_template_create",
    tags={
        "template",
        "ethernet",
        "switch",
        "modifies-state",
        "requires-confirmation",
        "strict-output",
        "cancellation-receipt",
    },
    annotations={"modifies_state": True},
)
async def ethernet_switch_template_create(
    ctx: Context,
    name: Annotated[str, "New GNS3 Ethernet switch template name"],
    ports_mapping: Annotated[
        List[EthernetSwitchPort],
        Field(
            min_length=1,
            max_length=MAX_TEMPLATE_PORTS,
            description=(
                "Port objects with port_number, name, type (access/dot1q/qinq), vlan, "
                "and optional ethertype; 1 to 64 contiguous ports"
            ),
        ),
    ],
    version: Annotated[str | None, "Optional template version"] = None,
    compute_id: Annotated[str | None, "Optional default compute ID"] = None,
    console_type: Annotated[Literal["none", "telnet"] | None, "Optional switch console type"] = None,
    category: Annotated[Literal["router", "switch", "guest", "firewall"], "GNS3 template category"] = "switch",
    usage: Annotated[str, "Optional setup or usage notes"] = "",
    default_name_format: Annotated[str | None, "Optional default node-name format"] = None,
    tags: Annotated[List[str] | None, "Optional template metadata tags"] = None,
    confirm: Annotated[StrictBool, "False previews; True creates after matching preview"] = False,
    expected_plan_sha256: Annotated[str | None, "Copy the preview plan_sha256 when confirming"] = None,
) -> NetworkTemplateCreateOutput:
    """Preview or create an Ethernet switch template with VLAN and QinQ port settings."""
    app: IAppContext = ctx.request_context.lifespan_context
    try:
        validated_ports = normalize_ethernet_switch_ports(ports_mapping)
    except ValueError:
        return structure_network_template_create_output(
            json.dumps(
                {
                    "status": "invalid_request",
                    "message": "Switch ports do not match the supported schema.",
                }
            ),
            expected_payload={},
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
        )
    template_receipt_operation = create_ethernet_switch_template_impl(
        app.gns3,
        name=name,
        ports_mapping=validated_ports,
        version=version,
        compute_id=compute_id,
        console_type=console_type,
        category=category,
        usage=usage,
        default_name_format=default_name_format,
        tags=tags,
        confirm=confirm,
        expected_plan_sha256=expected_plan_sha256,
    )
    result_text = await _run_controller_resource_mutation_with_receipt(
        "template_create",
        confirm,
        expected_plan_sha256,
        template_receipt_operation,
    )
    try:
        expected_payload = _build_switch_template_payload(
            name=name,
            ports_mapping=validated_ports,
            version=version,
            compute_id=compute_id,
            console_type=console_type,
            category=category,
            usage=usage,
            default_name_format=default_name_format,
            tags=tags,
        )
    except (TypeError, ValueError):
        expected_payload = {}
    return structure_network_template_create_output(
        result_text,
        expected_payload=expected_payload,
        confirm=confirm,
        expected_plan_sha256=expected_plan_sha256,
    )


@mcp.tool(
    name="cloud_template_create",
    tags={
        "template",
        "cloud",
        "compute",
        "network",
        "modifies-state",
        "requires-confirmation",
        "strict-output",
        "cancellation-receipt",
    },
    annotations={"modifies_state": True},
)
async def cloud_template_create(
    ctx: Context,
    name: Annotated[str, "New GNS3 Cloud template name"],
    compute_id: Annotated[str, "Explicit compute ID whose host interfaces are checked before creation"],
    ports_mapping: Annotated[
        List[CloudPort],
        Field(
            min_length=1,
            max_length=MAX_TEMPLATE_PORTS,
            description=(
                "Ethernet, TAP, or UDP port objects with type-specific fields; "
                "indexes must be unique and contiguous"
            ),
        ),
    ],
    version: Annotated[str | None, "Optional template version"] = None,
    remote_console_host: Annotated[str | None, "Optional remote console host name or IP"] = None,
    remote_console_port: Annotated[StrictInt | None, "Optional remote console TCP port, 1 to 65535"] = None,
    remote_console_type: Annotated[
        Literal["telnet", "ssh", "vnc", "spice", "http", "https", "none"] | None,
        "Optional Cloud remote console type",
    ] = None,
    remote_console_http_path: Annotated[str | None, "Optional remote web console path"] = None,
    category: Annotated[Literal["router", "switch", "guest", "firewall"], "GNS3 template category"] = "guest",
    usage: Annotated[str, "Optional setup or usage notes"] = "",
    default_name_format: Annotated[str | None, "Optional default node-name format"] = None,
    tags: Annotated[List[str] | None, "Optional template metadata tags"] = None,
    confirm: Annotated[StrictBool, "False previews; True creates after matching compute/interface preview"] = False,
    expected_plan_sha256: Annotated[str | None, "Copy the preview plan_sha256 when confirming"] = None,
) -> NetworkTemplateCreateOutput:
    """Preview or create a Cloud template after checking mappings on its target compute."""
    app: IAppContext = ctx.request_context.lifespan_context
    try:
        validated_ports = normalize_cloud_ports(ports_mapping)
    except ValueError:
        return structure_network_template_create_output(
            json.dumps(
                {"status": "invalid_request", "message": "Cloud ports do not match the supported schema."}
            ),
            expected_payload={},
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
        )
    template_receipt_operation = create_cloud_template_impl(
        app.gns3,
        name=name,
        compute_id=compute_id,
        ports_mapping=validated_ports,
        version=version,
        remote_console_host=remote_console_host,
        remote_console_port=remote_console_port,
        remote_console_type=remote_console_type,
        remote_console_http_path=remote_console_http_path,
        category=category,
        usage=usage,
        default_name_format=default_name_format,
        tags=tags,
        confirm=confirm,
        expected_plan_sha256=expected_plan_sha256,
    )
    result_text = await _run_controller_resource_mutation_with_receipt(
        "template_create",
        confirm,
        expected_plan_sha256,
        template_receipt_operation,
    )
    try:
        expected_payload = _build_cloud_template_payload(
            name=name,
            compute_id=compute_id,
            ports_mapping=validated_ports,
            version=version,
            remote_console_host=remote_console_host,
            remote_console_port=remote_console_port,
            remote_console_type=remote_console_type,
            remote_console_http_path=remote_console_http_path,
            category=category,
            usage=usage,
            default_name_format=default_name_format,
            tags=tags,
        )
    except (TypeError, ValueError):
        expected_payload = {}
    return structure_network_template_create_output(
        result_text,
        expected_payload=expected_payload,
        confirm=confirm,
        expected_plan_sha256=expected_plan_sha256,
    )


@mcp.tool(
    name="docker_template_create",
    tags={
        "template",
        "docker",
        "image",
        "compute",
        "modifies-state",
        "requires-confirmation",
        "strict-output",
        "cancellation-receipt",
    },
    annotations={"modifies_state": True},
)
async def docker_template_create(
    ctx: Context,
    name: Annotated[str, "New GNS3 Docker template name"],
    image: Annotated[str, "Exact Docker image reference from docker_image_inventory(compute_id=...)"],
    compute_id: Annotated[str, "Explicit target compute ID; its Docker inventory is checked before creation"],
    version: Annotated[str | None, "Optional template version"] = None,
    category: Annotated[
        Literal["router", "switch", "guest", "firewall"], "GNS3 template category"
    ] = "guest",
    usage: Annotated[str, "Optional setup or usage notes"] = "",
    default_name_format: Annotated[str | None, "Optional default node-name format"] = None,
    tags: Annotated[List[str] | None, "Optional template metadata tags"] = None,
    adapters: Annotated[StrictInt | None, "Optional Docker network adapter count (0 to 100)"] = None,
    memory: Annotated[StrictInt | None, "Optional Docker memory limit in MB (0 means unlimited)"] = None,
    cpus: Annotated[MCPFloat | None, "Optional Docker CPU limit (0 means unlimited)"] = None,
    mac_address: Annotated[str | None, "Optional base MAC address, colon-separated"] = None,
    start_command: Annotated[
        str | None,
        "Optional Docker CMD override; included in the plan digest and stored, but redacted from results",
    ] = None,
    environment: Annotated[
        str | None,
        "Optional Docker environment lines; values are included in the plan hash and stored, but redacted from output",
    ] = None,
    console_type: Annotated[
        Literal["telnet", "vnc", "http", "https", "none"] | None, "Optional Docker console type"
    ] = None,
    console_auto_start: Annotated[StrictBool | None, "Whether to auto-start the Docker console"] = None,
    console_http_port: Annotated[StrictInt | None, "Internal HTTP/HTTPS console port, 1 to 65535"] = None,
    console_http_path: Annotated[str | None, "Optional path for an HTTP/HTTPS console"] = None,
    console_resolution: Annotated[str | None, "Optional VNC resolution, for example 1024x768"] = None,
    aux_type: Annotated[Literal["telnet", "ssh", "none"] | None, "Optional auxiliary console type"] = None,
    extra_hosts: Annotated[str | None, "Optional hostname:IP mapping per line; only real IPv4/IPv6 addresses"] = None,
    extra_volumes: Annotated[
        List[str] | None,
        "Optional persistent absolute container paths; no host paths, '..', or NUL are accepted",
    ] = None,
    extra_configs: Annotated[
        List[DockerExtraConfig] | None,
        Field(
            max_length=MAX_DOCKER_EXTRA_CONFIGS,
            description=(
                "Optional strict injected-file objects with target and optional content; "
                "content is redacted in output and limited to 1 MiB UTF-8 in total"
            ),
        ),
    ] = None,
    custom_adapters: Annotated[
        List[DockerCustomAdapter] | None,
        Field(
            max_length=MAX_DOCKER_CUSTOM_ADAPTERS,
            description=(
                "Optional strict Docker adapter objects with adapter_number, port_name, adapter_type, "
                "and mac_address"
            ),
        ),
    ] = None,
    confirm: Annotated[StrictBool, "False previews; True creates after rechecking compute and image"] = False,
    expected_plan_sha256: Annotated[
        str | None,
        "On confirmation, copy plan_sha256 from the preview to bind this call to the same plan",
    ] = None,
) -> DockerTemplateCreateOutput:
    """Preview or create a Docker template from an image present on its selected compute."""
    app: IAppContext = ctx.request_context.lifespan_context
    try:
        validated_extra_configs = normalize_docker_extra_configs(extra_configs)
        validated_custom_adapters = normalize_docker_custom_adapters(custom_adapters)
    except ValueError:
        return structure_docker_template_create_output(
            json.dumps(
                {
                    "status": "invalid_request",
                    "message": "Docker nested settings do not match the supported schema.",
                }
            ),
            expected_payload=None,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
        )
    template_receipt_operation = create_docker_template_impl(
        app.gns3,
        name=name,
        image=image,
        compute_id=compute_id,
        version=version,
        category=category,
        usage=usage,
        default_name_format=default_name_format,
        tags=tags,
        adapters=adapters,
        memory=memory,
        cpus=cpus,
        mac_address=mac_address,
        start_command=start_command,
        environment=environment,
        console_type=console_type,
        console_auto_start=console_auto_start,
        console_http_port=console_http_port,
        console_http_path=console_http_path,
        console_resolution=console_resolution,
        aux_type=aux_type,
        extra_hosts=extra_hosts,
        extra_volumes=extra_volumes,
        extra_configs=validated_extra_configs,
        custom_adapters=validated_custom_adapters,
        confirm=confirm,
        expected_plan_sha256=expected_plan_sha256,
    )
    result_text = await _run_controller_resource_mutation_with_receipt(
        "template_create",
        confirm,
        expected_plan_sha256,
        template_receipt_operation,
    )
    expected_payload = _build_docker_template_payload(
        name=name,
        image=image,
        compute_id=compute_id,
        version=version,
        category=category,
        usage=usage,
        settings={
            "default_name_format": default_name_format,
            "tags": tags,
            "adapters": adapters,
            "memory": memory,
            "cpus": cpus,
            "mac_address": mac_address,
            "start_command": start_command,
            "environment": environment,
            "console_type": console_type,
            "console_auto_start": console_auto_start,
            "console_http_port": console_http_port,
            "console_http_path": console_http_path,
            "console_resolution": console_resolution,
            "aux_type": aux_type,
            "extra_hosts": extra_hosts,
            "extra_volumes": extra_volumes,
            "extra_configs": validated_extra_configs,
            "custom_adapters": validated_custom_adapters,
        },
    )
    return structure_docker_template_create_output(
        result_text,
        expected_payload=expected_payload,
        confirm=confirm,
        expected_plan_sha256=expected_plan_sha256,
    )


@mcp.tool(
    name="virtualbox_template_create",
    tags={
        "template",
        "virtualbox",
        "compute",
        "vm",
        "modifies-state",
        "requires-confirmation",
        "strict-output",
        "cancellation-receipt",
    },
    annotations={"modifies_state": True},
)
async def virtualbox_template_create(
    ctx: Context,
    name: Annotated[str, "New GNS3 VirtualBox template name"],
    vmname: Annotated[str, "Exact VM name returned by compute_vm_inventory(vm_type='virtualbox')"],
    compute_id: Annotated[str, "Explicit compute ID where that VM is inventoried"],
    version: Annotated[str | None, "Optional template version"] = None,
    ram: Annotated[StrictInt | None, "Optional template RAM in MB; omitted values use the GNS3 schema default"] = None,
    linked_clone: Annotated[
        StrictBool | None, "Whether nodes use linked clones; omitted value uses the GNS3 default"
    ] = None,
    adapters: Annotated[StrictInt | None, "VirtualBox network adapters, 0 to 36"] = None,
    use_any_adapter: Annotated[StrictBool | None, "Allow GNS3 to use any VirtualBox adapter"] = None,
    adapter_type: Annotated[
        Literal[
            "PCnet-PCI II (Am79C970A)",
            "PCNet-FAST III (Am79C973)",
            "Intel PRO/1000 MT Desktop (82540EM)",
            "Intel PRO/1000 T Server (82543GC)",
            "Intel PRO/1000 MT Server (82545EM)",
            "Paravirtualized Network (virtio-net)",
        ] | None,
        "Optional VirtualBox adapter type from GNS3 3.1 schema",
    ] = None,
    first_port_name: Annotated[str | None, "Optional first port label"] = None,
    port_name_format: Annotated[str | None, "Optional network port naming format"] = None,
    port_segment_size: Annotated[StrictInt | None, "Optional adapter port segment size, 0 to 65535"] = None,
    headless: Annotated[StrictBool | None, "Run the VirtualBox VM headless"] = None,
    on_close: Annotated[
        Literal["power_off", "shutdown_signal", "save_vm_state"] | None,
        "Action when the VM is closed",
    ] = None,
    console_type: Annotated[Literal["telnet", "ssh", "none"] | None, "VirtualBox console type"] = None,
    console_auto_start: Annotated[StrictBool | None, "Automatically start the console"] = None,
    custom_adapters: Annotated[
        List[VirtualBoxCustomAdapter] | None,
        Field(
            max_length=MAX_VIRTUALBOX_CUSTOM_ADAPTERS,
            description=(
                "Optional strict adapter objects with adapter_number 0-35, optional port_name/adapter_type, "
                "and optional colon-separated six-byte mac_address"
            ),
        ),
    ] = None,
    category: Annotated[Literal["router", "switch", "guest", "firewall"], "GNS3 template category"] = "guest",
    usage: Annotated[str, "Optional setup or usage notes"] = "",
    default_name_format: Annotated[str | None, "Optional default node-name format"] = None,
    tags: Annotated[List[str] | None, "Optional template metadata tags"] = None,
    confirm: Annotated[StrictBool, "False previews; True creates after rechecking compute and VM inventory"] = False,
    expected_plan_sha256: Annotated[
        str | None,
        "On confirmation, copy plan_sha256 from the preview to bind this call to the same plan",
    ] = None,
) -> VMTemplateCreateOutput:
    """Preview or create a VirtualBox template from a VM verified on its compute."""
    app: IAppContext = ctx.request_context.lifespan_context
    try:
        validated_custom_adapters = normalize_virtualbox_custom_adapters(custom_adapters)
    except ValueError:
        return structure_vm_template_create_output(
            json.dumps(
                {
                    "status": "invalid_request",
                    "message": "VirtualBox adapters do not match the supported schema.",
                }
            ),
            vm_type="virtualbox",
            expected_payload={},
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
        )
    template_receipt_operation = create_virtualbox_template_impl(
        app.gns3,
        name=name,
        vmname=vmname,
        compute_id=compute_id,
        version=version,
        ram=ram,
        linked_clone=linked_clone,
        adapters=adapters,
        use_any_adapter=use_any_adapter,
        adapter_type=adapter_type,
        first_port_name=first_port_name,
        port_name_format=port_name_format,
        port_segment_size=port_segment_size,
        headless=headless,
        on_close=on_close,
        console_type=console_type,
        console_auto_start=console_auto_start,
        custom_adapters=validated_custom_adapters,
        category=category,
        usage=usage,
        default_name_format=default_name_format,
        tags=tags,
        confirm=confirm,
        expected_plan_sha256=expected_plan_sha256,
    )
    result_text = await _run_controller_resource_mutation_with_receipt(
        "template_create",
        confirm,
        expected_plan_sha256,
        template_receipt_operation,
    )
    try:
        expected_payload = _build_vm_template_payload(
            vm_type="virtualbox",
            name=name,
            vm_reference=vmname,
            compute_id=compute_id,
            version=version,
            category=category,
            usage=usage,
            custom_adapters=validated_custom_adapters,
            settings={
                "ram": ram,
                "linked_clone": linked_clone,
                "adapters": adapters,
                "use_any_adapter": use_any_adapter,
                "adapter_type": adapter_type,
                "first_port_name": first_port_name,
                "port_name_format": port_name_format,
                "port_segment_size": port_segment_size,
                "headless": headless,
                "on_close": on_close,
                "console_type": console_type,
                "console_auto_start": console_auto_start,
                "default_name_format": default_name_format,
                "tags": tags,
            },
        )
    except (TypeError, ValueError):
        expected_payload = {}
    return structure_vm_template_create_output(
        result_text,
        vm_type="virtualbox",
        expected_payload=expected_payload,
        confirm=confirm,
        expected_plan_sha256=expected_plan_sha256,
    )


@mcp.tool(
    name="vmware_template_create",
    tags={
        "template",
        "vmware",
        "compute",
        "vm",
        "modifies-state",
        "requires-confirmation",
        "strict-output",
        "cancellation-receipt",
    },
    annotations={"modifies_state": True},
)
async def vmware_template_create(
    ctx: Context,
    name: Annotated[str, "New GNS3 VMware template name"],
    vmx_path: Annotated[str, "Exact compute-side VMX path returned by compute_vm_inventory(vm_type='vmware')"],
    compute_id: Annotated[str, "Explicit compute ID where that VMX path is inventoried"],
    version: Annotated[str | None, "Optional template version"] = None,
    linked_clone: Annotated[
        StrictBool | None, "Whether nodes use linked clones; omitted value uses the GNS3 default"
    ] = None,
    adapters: Annotated[StrictInt | None, "VMware network adapters, 0 to 10"] = None,
    adapter_type: Annotated[
        Literal["default", "e1000", "e1000e", "flexible", "vlance", "vmxnet", "vmxnet2", "vmxnet3"] | None,
        "Optional VMware adapter type from GNS3 3.1 schema",
    ] = None,
    use_any_adapter: Annotated[StrictBool | None, "Allow GNS3 to use any VMware adapter"] = None,
    first_port_name: Annotated[str | None, "Optional first port label"] = None,
    port_name_format: Annotated[str | None, "Optional network port naming format"] = None,
    port_segment_size: Annotated[StrictInt | None, "Optional adapter port segment size, 0 to 65535"] = None,
    headless: Annotated[StrictBool | None, "Run the VMware VM headless"] = None,
    on_close: Annotated[
        Literal["power_off", "shutdown_signal", "save_vm_state"] | None,
        "Action when the VM is closed",
    ] = None,
    console_type: Annotated[Literal["telnet", "ssh", "none"] | None, "VMware console type"] = None,
    console_auto_start: Annotated[StrictBool | None, "Automatically start the console"] = None,
    custom_adapters: Annotated[
        List[VMwareCustomAdapter] | None,
        Field(
            max_length=MAX_VMWARE_CUSTOM_ADAPTERS,
            description=(
                "Optional strict adapter objects with adapter_number 0-9, optional port_name/adapter_type, "
                "and optional colon-separated six-byte mac_address"
            ),
        ),
    ] = None,
    category: Annotated[Literal["router", "switch", "guest", "firewall"], "GNS3 template category"] = "guest",
    usage: Annotated[str, "Optional setup or usage notes"] = "",
    default_name_format: Annotated[str | None, "Optional default node-name format"] = None,
    tags: Annotated[List[str] | None, "Optional template metadata tags"] = None,
    confirm: Annotated[StrictBool, "False previews; True creates after rechecking compute and VM inventory"] = False,
    expected_plan_sha256: Annotated[
        str | None,
        "On confirmation, copy plan_sha256 from the preview to bind this call to the same plan",
    ] = None,
) -> VMTemplateCreateOutput:
    """Preview or create a VMware template from a VMX file verified on its compute."""
    app: IAppContext = ctx.request_context.lifespan_context
    try:
        validated_custom_adapters = normalize_vmware_custom_adapters(custom_adapters)
    except ValueError:
        return structure_vm_template_create_output(
            json.dumps(
                {"status": "invalid_request", "message": "VMware adapters do not match the supported schema."}
            ),
            vm_type="vmware",
            expected_payload={},
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
        )
    template_receipt_operation = create_vmware_template_impl(
        app.gns3,
        name=name,
        vmx_path=vmx_path,
        compute_id=compute_id,
        version=version,
        linked_clone=linked_clone,
        adapters=adapters,
        adapter_type=adapter_type,
        use_any_adapter=use_any_adapter,
        first_port_name=first_port_name,
        port_name_format=port_name_format,
        port_segment_size=port_segment_size,
        headless=headless,
        on_close=on_close,
        console_type=console_type,
        console_auto_start=console_auto_start,
        custom_adapters=validated_custom_adapters,
        category=category,
        usage=usage,
        default_name_format=default_name_format,
        tags=tags,
        confirm=confirm,
        expected_plan_sha256=expected_plan_sha256,
    )
    result_text = await _run_controller_resource_mutation_with_receipt(
        "template_create",
        confirm,
        expected_plan_sha256,
        template_receipt_operation,
    )
    try:
        expected_payload = _build_vm_template_payload(
            vm_type="vmware",
            name=name,
            vm_reference=vmx_path,
            compute_id=compute_id,
            version=version,
            category=category,
            usage=usage,
            custom_adapters=validated_custom_adapters,
            settings={
                "linked_clone": linked_clone,
                "adapters": adapters,
                "adapter_type": adapter_type,
                "use_any_adapter": use_any_adapter,
                "first_port_name": first_port_name,
                "port_name_format": port_name_format,
                "port_segment_size": port_segment_size,
                "headless": headless,
                "on_close": on_close,
                "console_type": console_type,
                "console_auto_start": console_auto_start,
                "default_name_format": default_name_format,
                "tags": tags,
            },
        )
    except (TypeError, ValueError):
        expected_payload = {}
    return structure_vm_template_create_output(
        result_text,
        vm_type="vmware",
        expected_payload=expected_payload,
        confirm=confirm,
        expected_plan_sha256=expected_plan_sha256,
    )


@mcp.tool(
    name="template_manage",
    tags={
        "template",
        "metadata",
        "duplicate",
        "delete",
        "modifies-state",
        "strict-output",
        "cancellation-receipt",
    },
    annotations={"modifies_state": True},
)
async def template_manage(
    ctx: Context,
    action: Annotated[
        Literal["update", "duplicate", "delete"],
        "Update metadata, duplicate, or delete a non-built-in GNS3 template",
    ],
    template_id: Annotated[str, "UUID of a template from the GNS3 template inventory"],
    name: Annotated[str | None, "Optional new template name (action='update')"] = None,
    version: Annotated[str | None, "Optional new template version (action='update')"] = None,
    category: Annotated[
        Literal["router", "switch", "guest", "firewall"] | None,
        "Optional template category (action='update')",
    ] = None,
    usage: Annotated[str | None, "Optional usage notes; pass an empty string to clear"] = None,
    netmiko_device_type: Annotated[
        str | None,
        "Optional lowercase Netmiko device type (action='update')",
    ] = None,
    tags: Annotated[
        List[str] | None, "Optional replacement list of template tags (action='update')"
    ] = None,
    confirm: Annotated[StrictBool, "False previews; True applies the matching plan"] = False,
    expected_plan_sha256: Annotated[
        str | None,
        "On confirmation, copy plan_sha256 from the preview to bind this call to the same plan",
    ] = None,
) -> TemplateManageOutput:
    """Preview or manage a template; image files are preserved on deletion."""
    app: IAppContext = ctx.request_context.lifespan_context
    template_receipt_operation = manage_template_impl(
        app.gns3,
        action=action,
        template_id=template_id,
        name=name,
        version=version,
        category=category,
        usage=usage,
        netmiko_device_type=netmiko_device_type,
        tags=tags,
        confirm=confirm,
        expected_plan_sha256=expected_plan_sha256,
    )
    template_resource_action = {
        "update": "template_update",
        "duplicate": "template_duplicate",
        "delete": "template_delete",
    }.get(action)
    result_text = await _run_controller_resource_mutation_with_receipt(
        template_resource_action,
        confirm,
        expected_plan_sha256,
        template_receipt_operation,
    )
    expected_changes = _build_template_manage_changes(
        name=name,
        version=version,
        category=category,
        usage=usage,
        netmiko_device_type=netmiko_device_type,
        tags=tags,
    )
    return structure_template_manage_output(
        result_text,
        action=action,
        template_id=template_id,
        expected_changes=expected_changes,
        confirm=confirm,
        expected_plan_sha256=expected_plan_sha256,
    )


@mcp.tool(
    name="template_base_config",
    tags={
        "template",
        "base-config",
        "configuration",
        "modifies-state",
        "strict-output",
        "cancellation-receipt",
    },
    annotations={"modifies_state": True},
)
async def template_base_config(
    ctx: Context,
    action: Annotated[
        Literal["list", "get", "update"],
        "List or read base configs, or preview and update/create one safe basename",
    ],
    template_id: Annotated[str, "UUID of a GNS3 template"],
    filename: Annotated[
        str | None,
        "Listed filename for get/update, or a new safe basename when creating a config",
    ] = None,
    content: Annotated[
        str | None,
        "New UTF-8 text for update (up to 256 KiB); may contain credentials",
    ] = None,
    confirm: Annotated[StrictBool, "False previews writes; True applies the same plan"] = False,
    expected_plan_sha256: Annotated[
        str | None,
        "On confirmation, copy plan_sha256 from the preview to bind this call to the same plan",
    ] = None,
) -> TemplateBaseConfigOutput:
    """List, read, or preview/update a template's base configuration files."""
    app: IAppContext = ctx.request_context.lifespan_context
    template_receipt_operation = template_base_config_impl(
        app.gns3,
        action=action,
        template_id=template_id,
        filename=filename,
        content=content,
        confirm=confirm,
        expected_plan_sha256=expected_plan_sha256,
    )
    result_text = await _run_controller_resource_mutation_with_receipt(
        "template_base_config_update" if action == "update" else None,
        confirm,
        expected_plan_sha256,
        template_receipt_operation,
    )
    return structure_template_base_config_output(
        result_text,
        action=action,
        template_id=template_id,
        filename=filename,
        content=content,
        confirm=confirm,
        expected_plan_sha256=expected_plan_sha256,
    )


@mcp.tool(
    name="node_file",
    tags={"node", "docker", "modifies-state", "bounded", "strict-output"},
)
async def node_file(
    ctx: Context,
    action: Annotated[
        Literal["read", "write", "configure_network"],
        "Action: 'read'/'write' (Docker/VPCS files) or 'configure_network' (Docker network config only)",
    ],
    node_name: Annotated[str, Field(max_length=128, description="Name of the target node")],
    file_path: Annotated[
        str | None,
        Field(max_length=4_096, description="Path relative to container root (read/write)"),
    ] = None,
    content: Annotated[
        str | None,
        Field(max_length=MAX_NODE_FILE_CONTENT_BYTES, description="File contents for write"),
    ] = None,
    interfaces: Annotated[
        list | None,
        Field(max_length=64, description="Up to 64 interface configs for configure_network"),
    ] = None,
) -> NodeFileOutput:
    """Manage bounded Docker/VPCS node files and Docker network configuration.

    v0.47.0: CRUD-style consolidation of get_node_file, write_node_file, and configure_node_network.

    Actions:
        - read: Read files from Docker/VPCS node filesystems where supported upstream
        - write: Write files to Docker/VPCS node filesystems where supported upstream (does not restart)
        - configure_network: Configure Docker interfaces (full workflow: write + restart)

    IMPORTANT: Use 'configure_network' for Docker interfaces; it writes /etc/network/interfaces
    and restarts Docker nodes. Use a registered VPCS guest workflow for VPCS IPv4 configuration.

    Output is structured by action. Project/node inventories are capped at 4 MiB,
    file reads and writes at 1 MiB UTF-8 bytes, and file paths at 4,096 characters.
    The GNS3 file route is not guaranteed to confine symlinks to the node directory.

    Examples:
        # Read file
        >>> node_file(action="read", node_name="A-PROXY", file_path="etc/network/interfaces")

        # Write file
        >>> node_file(action="write", node_name="A-PROXY",
        ...           file_path="etc/network/interfaces",
        ...           content="auto eth0\\niface eth0 inet dhcp")

        # Configure network (recommended)
        >>> node_file(action="configure_network", node_name="A-PROXY", interfaces=[{
        ...     "name": "eth0",
        ...     "mode": "static",
        ...     "address": "10.199.0.254",
        ...     "netmask": "255.255.255.0",
        ...     "gateway": "10.199.0.1"
        ... }])
    """
    app: IAppContext = ctx.request_context.lifespan_context

    error = await validate_current_project(
        app, max_response_bytes=MAX_NODE_FILE_PROJECT_LIST_BYTES
    )
    if error:
        return structure_node_file_output(action, error)

    if action == "read":
        # Read file from Docker node
        if not file_path:
            return structure_node_file_output(
                action,
                validation_error(
                    message="file_path is required for 'read' action",
                    parameter="file_path",
                ),
            )

        return structure_node_file_output(
            action,
            await get_node_file_impl(app.gns3, app.current_project_id, node_name, file_path),
        )

    elif action == "write":
        # Write file to Docker node
        if not file_path:
            return structure_node_file_output(
                action,
                validation_error(
                    message="file_path is required for 'write' action",
                    parameter="file_path",
                ),
            )
        if not content:
            return structure_node_file_output(
                action,
                validation_error(
                    message="non-empty content is required for 'write' action",
                    parameter="content",
                ),
            )

        return structure_node_file_output(
            action,
            await write_node_file_impl(
                app.gns3, app.current_project_id, node_name, file_path, content
            ),
        )

    elif action == "configure_network":
        # Configure network interfaces (full workflow)
        if not interfaces:
            return structure_node_file_output(
                action,
                validation_error(
                    message="interfaces list is required for 'configure_network' action",
                    parameter="interfaces",
                ),
            )

        return structure_node_file_output(
            action,
            await configure_node_network_impl(
                app.gns3, app.current_project_id, node_name, interfaces
            ),
        )

    return structure_node_file_output(
        action,
        validation_error(message="Unsupported node_file action", parameter="action"),
    )


@mcp.tool(
    name="node_file_inventory",
    tags={"node", "file", "read-only", "strict-output"},
)
async def node_file_inventory(
    ctx: Context,
    project_id: Annotated[
        StrictStr, Field(max_length=36, description="Exact GNS3 project UUID")
    ],
    node_id: Annotated[
        StrictStr,
        Field(max_length=36, description="Exact GNS3 node UUID from the selected project"),
    ],
) -> NodeFileInventoryOutput:
    """List bounded top-level metadata from a supported node's GNS3 working directory.

    This endpoint is not a mount of the guest filesystem and does not read virtual disks.
    Use the explicit project and node UUIDs so the result is not tied to mutable context.
    """
    app: IAppContext = ctx.request_context.lifespan_context
    result_text = await node_file_inventory_impl(app.gns3, project_id, node_id)
    return structure_node_file_inventory_output(result_text)


@mcp.tool(
    name="ssh_file_upload",
    tags={
        "ssh", "file", "plan", "mutating", "requires-confirmation", "bounded",
        "metadata-only", "strict-output", "cancellation-receipt",
    },
)
async def ssh_file_upload(
    ctx: Context,
    project_id: Annotated[str, "Exact GNS3 project UUID; must be the selected open project"],
    node_id: Annotated[str, "Exact GNS3 node UUID from the selected project"],
    filename: Annotated[str, "New safe basename; remote directories and overwrite are unsupported"],
    content_base64: Annotated[str, "Base64-encoded file bytes, up to 4 MiB before encoding"],
    confirm: Annotated[StrictBool, "Set true only after reviewing the upload preview"] = False,
    expected_plan_sha256: Annotated[
        str | None, "Exact plan_sha256 returned by the latest preview"
    ] = None,
) -> SshFileUploadOutput:
    """Upload a file over SFTP into a confirmed Linux guest SSH session directory.

    Requires an existing connected SSH session whose Netmiko device_type is exactly
    'linux' and whose guest offers the SFTP subsystem. This label does not independently
    verify the guest OS. The proxy writes only a new basename in the server-normalized
    initial SFTP directory; use TFTP staging for guest-initiated pulls when SFTP is absent.
    After cancellation, query operation_receipt with scope ssh_file_upload and the exact
    confirmed plan_sha256; uncertain outcomes require guest inspection before retrying.
    """
    app: IAppContext = ctx.request_context.lifespan_context
    result_text = await _run_ssh_file_upload_with_receipt(
        confirm,
        expected_plan_sha256,
        ssh_file_upload_impl(
            app,
            project_id,
            node_id,
            filename,
            content_base64,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
        ),
    )
    return structure_ssh_file_upload_output(result_text)


@mcp.tool(
    name="project_docs",
    tags={
        "documentation",
        "project",
        "plan",
        "mutating",
        "requires-confirmation",
        "structured-write",
        "cancellation-receipt",
    },
)
async def project_docs(
    ctx: Context,
    action: Annotated[
        Literal["get", "update", "append"],
        "Action: 'get' (read README), 'update' (replace README), or 'append' (add a Markdown block without returning existing text)",
    ],
    content: Annotated[str | None, "Markdown content or block (required for 'update' and 'append')"] = None,
    project_id: Annotated[str | None, "Project ID (uses current project if not specified)"] = None,
    confirm: Annotated[StrictBool, "Set true only after reviewing the write preview"] = False,
    expected_plan_sha256: Annotated[
        str | None, "Exact plan_sha256 from the latest update or append preview"
    ] = None,
) -> str | ProjectDocsWriteOutput:
    """Read or safely update project README documentation.

    Update and append return strict structured output, a redacted plan first, and require
    its exact hash for confirmation. Content fingerprints are process-local HMAC-SHA-256
    values; raw README text and unkeyed content hashes are not included in write results.
    Append composes the block with the existing README on the server and does not return
    the existing text. The get action returns the requested README text verbatim. Confirmed
    update/append cancellations have a target-free controller-route receipt.

    Actions:
        - get: Read project README/notes (markdown format)
        - update: Preview, confirm and verify a README overwrite
        - append: Preview, confirm and verify a Markdown block append; an identical block is a no-op

    Project documentation typically includes:
        - IP addressing schemes and VLANs
        - Architecture diagrams (text-based)
        - Configuration templates and snippets
        - Troubleshooting notes and runbooks
        - Non-secret node-management notes

    Returns:
        JSON text with README content for 'get'; strict structured, path-redacted output for writes

    Examples:
        # Get README
        >>> project_docs(action="get")
        >>> project_docs(action="get", project_id="a920c77d-6e9b-41b8-9311-b4b866a2fbb0")

        # Preview and confirm an overwrite with the same content
        >>> project_docs(action="update", content="# HA PowerDNS\\n\\n## IPs\\n- B-Rec1: 10.2.0.1/24")
        >>> project_docs(action="update", content="# HA PowerDNS\\n\\n## IPs\\n- B-Rec1: 10.2.0.1/24", confirm=True,
        ...              expected_plan_sha256="<hash from preview>")

        # Append a block without reading the existing README
        >>> project_docs(action="append", content="## Switch 1\\n- Role: distribution")
        >>> project_docs(action="append", content="## Switch 1\\n- Role: distribution", confirm=True,
        ...              expected_plan_sha256="<hash from preview>")
    """
    app: IAppContext = ctx.request_context.lifespan_context

    if not project_id:
        try:
            error = await asyncio.wait_for(
                validate_current_project(
                    app,
                    max_response_bytes=_PROJECTS_RESPONSE_BYTES,
                    max_records=_PROJECTS_MAX_RECORDS,
                ),
                timeout=_PROJECT_DOCS_READ_DEADLINE_SECONDS,
            )
        except asyncio.TimeoutError:
            error = json.dumps(
                ErrorResponse(
                    error="Failed to validate project",
                    details="The bounded project inventory read exceeded its deadline.",
                    suggested_action="Check GNS3 server responsiveness and select an exact project.",
                ).model_dump(),
                indent=2,
            )
        if error:
            if action in {"update", "append"}:
                return structure_project_docs_write_output(
                    error,
                    action=action,
                    project_id=project_id,
                    content=content,
                    confirm=confirm,
                    expected_plan_sha256=expected_plan_sha256,
                )
            return error
        project_id = app.current_project_id

    if action == "get":
        # Get project README
        try:
            _, readme_content = await asyncio.wait_for(
                app.gns3.get_project_readme_state(
                    project_id,
                    max_bytes=_MAX_README_BYTES,
                ),
                timeout=_PROJECT_DOCS_READ_DEADLINE_SECONDS,
            )
            return json.dumps(
                {
                    "project_id": project_id,
                    "content": (
                        readme_content if readme_content else "# Project Notes\n\n(No notes yet)"
                    ),
                    "format": "markdown",
                },
                indent=2,
            )
        except Exception as e:
            return json.dumps(
                {
                    "error": "Failed to get project README",
                    "project_id": project_id,
                    "details": redacted_exception_summary(e, label="Project README request"),
                },
                indent=2,
            )

    elif action in {"update", "append"}:
        receipt_action = f"project_docs_{action}"
        result = await _run_controller_resource_mutation_with_receipt(
            receipt_action,
            confirm,
            expected_plan_sha256,
            project_docs_plan_impl(
                app.gns3,
                project_id,
                content,
                action=action,
                confirm=confirm,
                expected_plan_sha256=expected_plan_sha256,
            ),
        )
        return structure_project_docs_write_output(
            result,
            action=action,
            project_id=project_id,
            content=content,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
        )


# export_topology_diagram uses an explicit wrapper to retain its single registration
# while validating the result returned by the shared renderer/export implementation.
async def _export_topology_diagram_tool(
    ctx: Context,
    output_path: Annotated[
        StrictStr,
        "Extensionless path beneath GNS3_TOPOLOGY_DIAGRAM_EXPORT_ALLOWED_DIRS; full paths are never returned",
    ],
    format: Annotated[
        Literal["svg", "png", "both"],
        "Output format; both may be partial if PNG rendering is unavailable",
    ] = "both",
    crop_x: Annotated[StrictInt | None, "Optional crop origin x; set all four crop fields together"] = None,
    crop_y: Annotated[StrictInt | None, "Optional crop origin y; set all four crop fields together"] = None,
    crop_width: Annotated[StrictInt | None, "Optional crop width; set all four crop fields together"] = None,
    crop_height: Annotated[StrictInt | None, "Optional crop height; set all four crop fields together"] = None,
    confirm: Annotated[StrictBool, "Confirm file creation after reviewing the preview"] = False,
    expected_plan_hmac_sha256: Annotated[
        StrictStr | None, "Exact plan_hmac_sha256 from the latest preview"
    ] = None,
) -> TopologyDiagramExportOutput:
    """Preview and confirm a bounded topology diagram export to a new local file."""
    app: IAppContext = ctx.request_context.lifespan_context
    result = await export_topology_diagram(
        ctx,
        output_path=output_path,
        format=format,
        crop_x=crop_x,
        crop_y=crop_y,
        crop_width=crop_width,
        crop_height=crop_height,
        confirm=confirm,
        expected_plan_hmac_sha256=expected_plan_hmac_sha256,
    )
    return structure_topology_diagram_export_output(
        result,
        selected_project_id=app.current_project_id,
        output_path=output_path,
        format=format,
        confirm=confirm,
        expected_plan_hmac_sha256=expected_plan_hmac_sha256,
    )


mcp.tool(
    name="export_topology_diagram",
    description=(
        "Preview and confirm a bounded SVG/PNG export beneath "
        "GNS3_TOPOLOGY_DIAGRAM_EXPORT_ALLOWED_DIRS; for agent vision, use "
        "diagrams://{project_id}/topology without writing a file."
    ),
    tags={
        "topology", "visualization", "export", "file-io", "mutating",
        "writes-local-files", "requires-confirmation", "strict-output",
    },
    annotations={"read_only": False, "creates_resource": True},
)(_export_topology_diagram_tool)


# ============================================================================
# Drawing Tools
# ============================================================================


@mcp.tool(
    name="drawing",
    tags={"drawing", "topology", "visualization", "bulk", "plan", "mutating", "requires-confirmation"},
)
async def drawing(
    ctx: Context,
    action: Annotated[
        Literal["list", "create", "update", "delete", "batch"],
        "Action: list drawings, or preview/confirm create, update, delete, or ordered create batch",
    ],
    project_id: Annotated[str | None, "Exact target project ID; required for 'list', otherwise defaults to the selected project"] = None,
    drawing_id: Annotated[str | None, "Drawing UUID (required for 'update' and 'delete')"] = None,
    drawing_type: Annotated[
        str | None,
        "Shape type for 'create': 'rectangle' (box), 'ellipse' (circle/oval), 'line' (connector), 'text' (label)",
    ] = None,
    x: Annotated[StrictInt | None, "X coordinate (start point for line, top-left for others)"] = None,
    y: Annotated[StrictInt | None, "Y coordinate (start point for line, top-left for others)"] = None,
    z: Annotated[StrictInt | None, "Z-order/layer (default: 0 for shapes, 1 for text)"] = None,
    width: Annotated[StrictInt | None, "Width in pixels (rectangle/ellipse only)"] = None,
    height: Annotated[StrictInt | None, "Height in pixels (rectangle/ellipse only)"] = None,
    rx: Annotated[StrictInt | None, "Horizontal radius (ellipse only)"] = None,
    ry: Annotated[StrictInt | None, "Vertical radius (ellipse only)"] = None,
    fill_color: Annotated[str, "Fill color hex code"] = "#ffffff",
    border_color: Annotated[str, "Border color hex code"] = "#000000",
    border_width: Annotated[StrictInt, "Border width in pixels"] = 2,
    x2: Annotated[StrictInt | None, "End X coordinate (line only)"] = None,
    y2: Annotated[StrictInt | None, "End Y coordinate (line only)"] = None,
    text: Annotated[str | None, "Text content (text only)"] = None,
    font_size: Annotated[StrictInt, "Font size in points (text only)"] = 10,
    font_weight: Annotated[str, "Font weight: 'normal' or 'bold' (text only)"] = "normal",
    font_family: Annotated[str, "Font family name (text only)"] = "TypeWriter",
    color: Annotated[str, "Text color hex code (text only)"] = "#000000",
    rotation: Annotated[StrictInt | None, "Rotation angle in degrees (for 'update')"] = None,
    svg: Annotated[str | None, "Safe-subset SVG content (for 'update'); validated and redacted from output"] = None,
    locked: Annotated[StrictBool | None, "Lock/unlock drawing (for 'update')"] = None,
    format: Annotated[str, "Output format: 'table' (default) or 'json' (for 'list')"] = "table",
    drawings: Annotated[
        List[DrawingOperation] | None,
        Field(
            description="List of 1-64 typed drawing definitions (required for 'batch')",
            min_length=1,
            max_length=MAX_DRAWING_BATCH_OPERATIONS,
        ),
    ] = None,
    confirm: Annotated[StrictBool, "Apply the mutation only after reviewing its preview (default: false)"] = False,
    expected_plan_sha256: Annotated[
        str | None, "Exact plan_sha256 returned by the latest drawing preview"
    ] = None,
) -> DrawingOutput | str:
    """List drawings or preview and confirm drawing mutations.

    Mutations require confirm=True with the exact expected_plan_sha256 from a
    fresh preview. SVG and text are validated and redacted from mutation output.

    Actions:
        - list: List all drawings in a project
        - create/update/delete: Return a preview; apply only with confirm=True and its plan hash
        - batch: Preview and sequentially apply up to 64 creates; no rollback is available

    Returns:
        JSON with drawing info or batch operation results

    Examples:
        # List drawings
        >>> drawing(action="list", project_id="abc-123")
        >>> drawing(action="list", project_id="abc-123", format="json")

        # Create rectangle
        >>> drawing(action="create", drawing_type="rectangle", x=100, y=100, width=200, height=100)

        # Create text label
        >>> drawing(action="create", drawing_type="text", x=175, y=140, text="Router1", z=1)

        # Update drawing position
        >>> drawing(action="update", drawing_id="abc123", x=200, y=200)

        # Delete drawing
        >>> drawing(action="delete", drawing_id="abc123")

        # Create multiple drawings
        >>> drawing(action="batch", drawings=[
        ...     {"drawing_type": "rectangle", "x": 100, "y": 100, "width": 200, "height": 100},
        ...     {"drawing_type": "text", "x": 175, "y": 140, "text": "Router1", "z": 1}
        ... ])
    """
    app: IAppContext = ctx.request_context.lifespan_context

    if action == "list":
        if not project_id:
            raise ValueError("project_id is required for 'list' action")
        # Use query_resource to get drawings
        return await query_resource_impl(app.resource_manager, f"drawings://{project_id}/", format)

    target_project_id = project_id or app.current_project_id
    if action == "create":
        create_spec: dict[str, Any] = {
            "drawing_type": drawing_type, "x": x, "y": y,
            "z": z if z is not None else 0,
        }
        kind = drawing_type.lower() if isinstance(drawing_type, str) else ""
        if kind == "rectangle":
            create_spec.update(
                width=width, height=height, fill_color=fill_color,
                border_color=border_color, border_width=border_width,
            )
        elif kind == "ellipse":
            create_spec.update(
                rx=rx, ry=ry, fill_color=fill_color,
                border_color=border_color, border_width=border_width,
            )
        elif kind == "line":
            create_spec.update(x2=x2, y2=y2, color=color, border_width=border_width)
        elif kind == "text":
            create_spec.update(
                text=text, font_size=font_size, font_weight=font_weight,
                font_family=font_family, color=color,
            )
        return structure_drawing_output(
            await _run_drawing_mutation_with_receipt(
                action,
                None,
                confirm,
                expected_plan_sha256,
                drawing_plan_impl(
                    app.gns3, target_project_id, action, create_spec,
                    confirm=confirm, expected_plan_sha256=expected_plan_sha256,
                ),
            )
        )

    if action == "update":
        update_fields = {
            key: value
            for key, value in {
                "x": x, "y": y, "z": z, "rotation": rotation, "svg": svg, "locked": locked,
            }.items()
            if value is not None
        }
        return structure_drawing_output(
            await _run_drawing_mutation_with_receipt(
                action,
                drawing_id,
                confirm,
                expected_plan_sha256,
                drawing_plan_impl(
                    app.gns3, target_project_id, action,
                    {"drawing_id": drawing_id, "update": update_fields},
                    confirm=confirm, expected_plan_sha256=expected_plan_sha256,
                ),
            )
        )

    if action == "delete":
        return structure_drawing_output(
            await _run_drawing_mutation_with_receipt(
                action,
                drawing_id,
                confirm,
                expected_plan_sha256,
                drawing_plan_impl(
                    app.gns3, target_project_id, action, {"drawing_id": drawing_id},
                    confirm=confirm, expected_plan_sha256=expected_plan_sha256,
                ),
            )
        )

    if action == "batch":
        try:
            normalized_drawings = normalize_drawing_operations(drawings)
        except ValueError:
            return structure_drawing_output(
                json.dumps(
                    {
                        "status": "invalid_request",
                        "message": "One or more drawing definitions do not match the supported schema.",
                    },
                    indent=2,
                )
            )
        return structure_drawing_output(
            await _run_drawing_mutation_with_receipt(
                action,
                None,
                confirm,
                expected_plan_sha256,
                drawing_plan_impl(
                    app.gns3, target_project_id, action, {"drawings": normalized_drawings},
                    confirm=confirm, expected_plan_sha256=expected_plan_sha256,
                ),
            )
        )


# ============================================================================
# SSH Proxy Tools
# ============================================================================

from tools.ssh_tools import (
    proxy_ping_impl,
    ssh_batch_impl,
)


@mcp.tool(name="proxy_ping", tags={"ssh", "diagnostics", "network", "read-only"})
async def proxy_ping(
    target: Annotated[str, "Literal IPv4 or IPv6 address; hostnames and URLs are rejected"],
    count: Annotated[StrictInt, "ICMP echo count, from 1 to 5"] = 2,
    timeout_seconds: Annotated[StrictInt, "Per-packet timeout in seconds, from 1 to 5"] = 1,
    proxy: Annotated[str, "'host' or a proxy_id from query_resource('proxies://')"] = "host",
) -> str:
    """Test reachability from an authenticated SSH proxy using bounded ICMP."""
    return await proxy_ping_impl(target, count, timeout_seconds, proxy)


@mcp.tool(
    name="ssh",
    tags={
        "ssh", "device-access", "bulk", "automation", "mutating", "bounded", "strict-output",
    },
)
async def ssh(
    ctx: Context,
    operations: Annotated[
        List[SSHOperation],
        Field(
            description=(
                "Typed ordered operations: configure, command, read, job_status, job_wait, or disconnect. "
                "Configure accepts only non-secret device_dict fields and server-mounted secret references; "
                "raw passwords/secrets are rejected. Max 32 operations and 256 KiB text; 300-second wall "
                "deadline and 512 KiB aggregate output cap. The batch stops after failed, pending, or "
                "uncertain outcomes and does not roll back earlier effects."
            ),
            max_length=MAX_SSH_BATCH_OPERATIONS,
        ),
    ],
) -> SSHBatchOutput | SSHBatchInvalidResponseOutput:
    """Execute SSH operations (BATCH-ONLY)

    v0.47.0: Batch-only SSH tool. Individual SSH tools removed (aggressive consolidation).
    The reserved node target "@" is rejected before any batch operation runs.
    Use the separate proxy_ping tool for bounded ICMP diagnostics from a proxy.

    SSH Proxy Services (v0.3.0):
    - **TFTP Files**: Bounded authenticated HTTP management via the tftp tool; UDP is disabled by default and read-only when enabled
    - **HTTP/HTTPS Reverse Proxy**: Access device web UIs at http://proxy:8022/http-proxy/<ip>:<port>/
    - **HTTP Client Tool**: Make GET requests to device APIs (use http_client tool); read-only policy blocks caller-selected targets

    Two phases: validate the complete request, then execute operations sequentially.
    The batch stops on failed, pending, or uncertain outcomes and marks later items
    not_attempted. A later operation can fail after earlier guest commands have run;
    no transaction or rollback is provided. A completed command response does not
    prove that the intended device configuration is in effect.

    Limits: at most 32 operations, 256 KiB of input text, 300 seconds wall-clock,
    and 512 KiB aggregate guest output. If the deadline interrupts a dispatched
    operation its result is uncertain; remaining operations are not attempted.
    Buffer/job output is capped at 256 KiB. An unfiltered truncated diff advances
    only past the delivered prefix; a truncated filtered diff preserves its cursor
    and reports diff_cursor_advanced=false so it can be retried or narrowed.
    Job status always reports output_truncated, including when output content is omitted.
    expect_string accepts only a conservative regex subset because Netmiko has no
    per-match timeout; read_timeout is bounded but cannot interrupt one regex match.

    The operation list is a strict discriminated union. Extra fields are rejected before
    the existing parser validates aggregate budgets and transport/secret preflight.

    Supported operation types:
    - "configure": Configure SSH using device_dict fields device_type, host, username, and optional
      port, plus password_secret_ref and optional enable_secret_ref mounted for the MCP server.
      Raw password/secret values are rejected. Non-loopback proxies require verified HTTPS;
      a different existing configuration requires force=True and busy jobs block replacement.
    - "command": Execute command (equivalent to old ssh_command) on a configured guest session
    - "read": Read/filter the buffered output; by default uses the proxy mapped to the node
    - "job_status": Poll a pending job by node_name and job_id; output is omitted unless include_output=true
    - "job_wait": Wait for a scoped job to complete/fail using optional wait_timeout (0-120 seconds) plus one final read (max 10 seconds); output is always omitted
    - "disconnect": Disconnect SSH session

    Read operation fields: mode, pages, pattern, case_insensitive, invert, before,
    after, context, and optional proxy override. Job status returns status, timestamps,
    and output size by default. A running job remains pending and stops later items.

    Args:
        operations: List of operation dicts, each with:
            - type (str): Operation type (required)
            - node_name (str): GNS3 node name (required; "@" is reserved and rejected)
            - Additional params specific to operation type

    Returns:
        JSON with execution results including completed/failed indices

    Examples:
        # Run commands on an already configured session (no credentials shown):
        >>> ssh(operations=[
        ...     {"type": "command", "node_name": "R1", "command": "show version"},
        ...     {"type": "command", "node_name": "R1", "command": "show ip route"}
        ... ])

        # Same command on multiple nodes:
        >>> ssh(operations=[
        ...     {"type": "command", "node_name": "R1", "command": "show ip int brief"},
        ...     {"type": "command", "node_name": "R2", "command": "show ip int brief"}
        ... ])

        # Configuration commands:
        >>> ssh(operations=[{
        ...     "type": "command",
        ...     "node_name": "R1",
        ...     "command": [
        ...         "interface GigabitEthernet0/0",
        ...         "ip address 10.1.1.1 255.255.255.0",
        ...         "no shutdown"
        ...     ]
        ... }])

        # Bounded reachability check from the main proxy or a lab proxy:
        >>> proxy_ping(target="10.1.1.1", count=2, timeout_seconds=1, proxy="host")
    """
    app: IAppContext = ctx.request_context.lifespan_context
    try:
        validated_operations = normalize_ssh_operations(operations)
    except ValueError as exc:
        return structure_ssh_batch_output(
            json.dumps(
                {
                    "status": "invalid_request",
                    "error": "invalid_ssh_batch",
                    "message": str(exc),
                },
                indent=2,
            )
        )
    result_text = await ssh_batch_impl(app, validated_operations)
    return structure_ssh_batch_output(result_text)


# ============================================================================
# TFTP Management Tools (v0.3.0 - SSH Proxy Enhancement)
# ============================================================================


@mcp.tool(
    name="tftp",
    tags={
        "tftp",
        "file-transfer",
        "automation",
        "potentially-mutating",
        "structured-write",
        "cancellation-receipt",
    },
)
async def tftp(
    ctx: Context,
    action: Annotated[
        Literal["list", "upload", "download", "delete", "status"],
        "Action: list files, upload raw bytes, download as base64, delete one file, or check UDP status",
    ],
    filename: Annotated[str | None, "Safe single-component ASCII filename for upload/download/delete"] = None,
    content: Annotated[bytes | None, "File content for upload (raw bytes)"] = None,
    overwrite: Annotated[StrictBool, "Set true only when the target file is intended to be replaced"] = False,
    receipt_key: Annotated[
        StrictStr | None,
        Field(min_length=64, max_length=64, pattern=r"^[a-fA-F0-9]{64}$"),
        "Optional fresh random 64-hex key for operation_receipt if this upload/delete is cancelled",
    ] = None,
) -> str | TFTPMutationOutput:
    """Manage TFTP server files (CRUD-style)

    v0.3.0: TFTP server integration for device firmware/config file serving

    HTTP file access is authenticated by the SSH proxy and confined to safe basenames
    under its dedicated TFTP root. Uploads/downloads stream as raw bytes between MCP
    and proxy with configured limits. UDP TFTP has no client authentication, is
    disabled by default, and is read-only when enabled.

    Actions:
        - list: List all files in TFTP root directory
        - upload: Upload file; returns structured action/status output (overwrite defaults false)
        - download: Download file from TFTP server (requires filename; result is base64)
        - delete: Delete file; returns structured action/status output
        - status: Check TFTP server status

    File Content Handling:
        - Upload accepts at most TFTP_MAX_FILE_BYTES (default 16 MiB); existing files need overwrite=True.
        - Download is streamed from the proxy and bounded by the same maximum.
        - Filenames are single ASCII basenames; path separators and traversal names are rejected.
        - TFTP UDP is disabled by default; if enabled, it serves files read-only and needs a trusted host firewall scope.

    Mutation Outcomes:
        - Upload/delete return structured status output; list/download/status retain JSON text.
        - A 200 proxy acknowledgement is not a read-back and does not prove causality.
        - A proxy 5xx or transport failure after dispatch is uncertain; inspect the file before retrying.
        - In read_only policy, upload/delete return a structured blocked outcome before dispatch.
        - Supply an optional fresh random 64-hex receipt_key to query target-free cancellation evidence.

    Returns:
        Structured output for upload/delete; JSON text for list/download/status

    Examples:
        # List TFTP files
        >>> tftp(action="list")
        {
          "success": true,
          "action": "list",
          "files": [
            {"filename": "config.txt", "size": 1024, "modified": "2025-01-15 10:30:00"},
            {"filename": "firmware.bin", "size": 5242880, "modified": "2025-01-14 09:15:00"}
          ]
        }

        # Upload configuration file
        >>> tftp(action="upload", filename="startup-config.txt", content=b"hostname Router1\\n...", overwrite=True)
        {
          "operation": "tftp_mutation",
          "action": "upload",
          "status": "acknowledged",
          "phase": "response",
          "filename": "startup-config.txt",
          "requested_bytes": 20,
          "overwrite": true,
          "response_status_code": 200,
          "remote_state_verified": false,
          "causality_established": false
        }

        # Download file
        >>> tftp(action="download", filename="config.txt")
        {"success": true, "action": "download", "content": "aG9zdG5hbWUgUm91dGVyMQo="}

        # Delete file
        >>> tftp(action="delete", filename="old-config.txt")
        {
          "operation": "tftp_mutation",
          "action": "delete",
          "status": "acknowledged",
          "phase": "response",
          "filename": "old-config.txt",
          "response_status_code": 200,
          "remote_state_verified": false,
          "causality_established": false
        }

        # Check TFTP server status
        >>> tftp(action="status")
        {
          "success": true,
          "action": "status",
          "message": "UDP TFTP status is managed by the Compose tftp-udp profile and is not visible from the API service",
          "udp_enabled": null,
          "max_file_bytes": 16777216,
          "max_total_bytes": 268435456,
          "max_files": 512
        }
    """
    app: IAppContext = ctx.request_context.lifespan_context
    if action in {"upload", "delete"}:
        result = await _run_proxy_action_with_receipt(
            "tftp_mutation",
            action,
            receipt_key,
            tftp_impl(app, action, filename, content, overwrite),
        )
    else:
        result = await tftp_impl(app, action, filename, content, overwrite)
    if action in {"upload", "delete"}:
        return structure_tftp_mutation_output(
            result,
            action=action,
            filename=filename,
            content=content,
            overwrite=overwrite,
        )
    return result


# ============================================================================
# HTTP Client Tools (v0.3.0 - SSH Proxy Enhancement)
# ============================================================================


@mcp.tool(
    name="http_client",
    tags={"http", "https", "web", "automation", "potentially-mutating", "cancellation-receipt"},
)
async def http_client(
    ctx: Context,
    action: Annotated[
        Literal["get", "status"],
        "Action: 'get' (HTTP GET request), 'status' (HEAD reachability check); both can have target-side effects",
    ],
    url: Annotated[str, "http/https URL using a literal IP inside HTTP_EGRESS_ALLOWED_CIDRS and an allowed scheme port"],
    timeout: Annotated[StrictInt, "Request timeout in seconds; server maximum is configurable and capped"] = 10,
    verify_ssl: Annotated[
        StrictBool,
        "Verify the upstream certificate by default; disable only for an explicitly trusted lab device",
    ] = True,
    headers: Annotated[
        HTTPClientHeaders | None,
        "Optional bounded text-to-text HTTP headers; proxy policy applies configured limits and forbidden names",
    ] = None,
    receipt_key: Annotated[
        StrictStr | None,
        Field(min_length=64, max_length=64, pattern=r"^[a-fA-F0-9]{64}$"),
        "Optional fresh random 64-hex key for operation_receipt if this request is cancelled",
    ] = None,
) -> str:
    """HTTP/HTTPS client for lab device web interfaces (CRUD-style)

    v0.3.0: HTTP client integration for accessing device APIs and web UIs

    **Reverse HTTP/HTTPS proxy available** at http://proxy:8022/http-proxy/<device_ip>:<port>/
    for external device web UI access without SSH tunnel.

    Actions:
        - get: Send HTTP GET request to device and return response
        - status: Check if device web interface is reachable (HEAD request)

    The target URL is caller-selected within the proxy's configured egress policy,
    but request side effects cannot be classified reliably. The read-only mutation
    policy returns a fixed pre-dispatch blocked result for both actions. A fresh random
    64-hex receipt_key enables target-free cancellation transport evidence.

    Egress policy:
        - Only literal IP addresses inside HTTP_EGRESS_ALLOWED_CIDRS are accepted.
        - HTTP and HTTPS ports are configured separately on the proxy.
        - DNS hostnames, redirects, environment proxies, loopback, link-local,
          multicast, unspecified, and reserved addresses are rejected.
        - TLS verification defaults to true. Disable it only for a known lab
          device with a self-signed certificate.
        - Timeout, request headers, response headers, and response bytes are bounded.

    Reverse Proxy Alternative:
        Instead of using this tool, you can also access device web UIs through the
        reverse proxy at http://proxy:8022/http-proxy/<device_ip>:<port>/

        Example: http://proxy:8022/http-proxy/10.1.1.1:443/ for HTTPS device

        The reverse proxy handles SSL termination and provides persistent access
        without needing to make API calls.

    Returns:
        JSON response with success status, action, and results; read_only policy blocks before dispatch.

    Examples:
        # Get device web interface
        >>> http_client(action="get", url="http://10.1.1.1")
        {
          "success": true,
          "action": "get",
          "status_code": 200,
          "content": "<!DOCTYPE html>...",
          "headers": {"content-type": "text/html", ...}
        }

        # Check device HTTPS API reachability
        >>> http_client(action="status", url="https://10.1.1.2:443")
        {
          "success": true,
          "action": "status",
          "reachable": true,
          "status_code": 200
        }

        # Get JSON API with custom headers
        >>> http_client(
        ...     action="get",
        ...     url="http://10.1.1.3/api/v1/status",
        ...     headers={"Authorization": "Bearer token123", "Accept": "application/json"}
        ... )
        {
          "success": true,
          "action": "get",
          "status_code": 200,
          "content": "{\\"status\\": \\"online\\", ...}",
          "headers": {"content-type": "application/json"}
        }

        # Alternative: Use reverse proxy (no tool needed)
        # Access: http://proxy:8022/http-proxy/10.1.1.1:443/dashboard
    """
    app: IAppContext = ctx.request_context.lifespan_context
    try:
        validated_headers = normalize_http_client_headers(headers)
    except ValueError:
        return json.dumps(
            {"success": False, "action": action, "error": "HTTP headers do not match the supported schema"}
        )
    return await _run_proxy_action_with_receipt(
        "http_client",
        action,
        receipt_key,
        http_client_impl(app, action, url, timeout, verify_ssl, validated_headers),
    )


# ============================================================================
# MCP Tools - Resource Query (v0.46.0 - Claude Desktop Compatibility)
# ============================================================================


@mcp.tool(
    name="query_resource",
    tags={"resource", "query", "read-only", "claude-desktop"},
)
async def query_resource(
    ctx: Context,
    uri: Annotated[str, "Resource URI to query (see tool description for supported patterns)"],
    format: Annotated[
        str, "Compatibility option; the selected resource returns its native output unchanged"
    ] = "table",
) -> str:
    """Universal resource query tool - access any GNS3 MCP resource.

    See tool implementation docstring for comprehensive URI pattern documentation.
    """
    app: IAppContext = ctx.request_context.lifespan_context
    return await query_resource_impl(app.resource_manager, uri, format)


# ============================================================================
# MCP Tools - Tool Discovery (v0.47.0 - Aggressive Consolidation)
# ============================================================================


# Tool metadata registry for search_tools
TOOL_REGISTRY = {
    "gns3_connection": {
        "categories": ["connection", "management", "diagnostics"],
        "capabilities": ["CRUD", "mutating", "strict-output"],
        "resources": [],
        "description": "Check MCP/controller versions, mutation policy, administrative profile and connection state "
        "with strict output; retry auth or reconnect with session cleanup",
        "actions": ["check", "retry", "reconnect"],
    },
    "project": {
        "categories": ["project", "management"],
        "capabilities": ["CRUD", "plan", "mutating"],
        "resources": ["projects://"],
        "description": "Manage projects by exact ID or unique name; create/delete/duplicate use plan confirmation, while duplicate leaves MCP selection unchanged",
        "actions": ["list", "open", "create", "close", "delete", "duplicate"],
    },
    "project_stats": {
        "categories": ["project", "statistics", "inventory"],
        "capabilities": ["read-only", "bounded", "project-state-aware", "strict-output"],
        "resources": ["projects://{project_id}/stats"],
        "description": "Read native project object counts for an exact open project; closed projects return unavailable rather than misleading zero counts",
        "actions": ["get"],
    },
    "server_statistics": {
        "categories": ["controller", "statistics", "admin"],
        "capabilities": ["read-only", "bounded", "strict-output", "coverage-aware"],
        "resources": [],
        "description": (
            "Read source-audited GNS3 v3 statistics, including explicit partial outputs for legacy releases; "
            "requires the admin profile and verified superadmin identity"
        ),
        "actions": ["get"],
    },
    "access_whoami": {
        "categories": ["access", "identity"],
        "capabilities": ["read-only", "bounded", "strict-output", "redacted"],
        "resources": [],
        "description": "Read only the authenticated GNS3 user ID, username, active flag and superadmin flag",
        "actions": ["get"],
    },
    "access_user": {
        "categories": ["access", "users", "admin"],
        "capabilities": [
            "read-only",
            "bounded",
            "strict-output",
            "redacted",
            "mutating",
            "plan",
            "requires-confirmation",
        ],
        "resources": [],
        "description": (
            "Read allowlisted user inventory/detail or preview and confirm one user create/update/delete; "
            "requires the admin profile and verified superadmin identity; never returns passwords; "
            "supports redacted cancellation receipts"
        ),
        "actions": ["list", "get", "create", "update", "delete"],
    },
    "access_group": {
        "categories": ["access", "groups", "admin"],
        "capabilities": [
            "mutating",
            "bounded",
            "plan",
            "requires-confirmation",
            "strict-output",
            "redacted",
            "cancellation-receipt",
        ],
        "resources": [],
        "description": (
            "Read groups/members or preview/confirm group create/rename/delete/membership; mutation requires "
            "the admin profile and verified superadmin identity; query operation_receipt after cancellation"
        ),
        "actions": [
            "list",
            "get",
            "create",
            "rename",
            "delete",
            "members",
            "add_member",
            "remove_member",
        ],
    },
    "access_role": {
        "categories": ["access", "roles", "admin"],
        "capabilities": [
            "read-only",
            "mutating",
            "bounded",
            "plan",
            "strict-output",
            "redacted",
            "cancellation-receipt",
        ],
        "resources": [],
        "description": (
            "Read roles or preview/confirm role creation, metadata update, deletion and privilege grants/revokes; "
            "requires the admin profile and verified superadmin identity; "
            "confirmed mutations support target-free cancellation receipt lookup"
        ),
        "actions": [
            "list",
            "get",
            "create",
            "update",
            "delete",
            "grant_privilege",
            "revoke_privilege",
        ],
    },
    "access_acl": {
        "categories": ["access", "acl", "endpoints", "cancellation"],
        "capabilities": [
            "read-only",
            "mutating",
            "bounded",
            "plan",
            "requires-confirmation",
            "strict-output",
            "redacted",
            "cancellation-receipt",
        ],
        "resources": [],
        "description": (
            "Read endpoint/ACE inventories or inspect one ACE; preview and confirm ACE create/update/delete using "
            "an exact catalog path, principal, role, allowed, and propagation; group ACE plans bind membership "
            "evidence, and confirmed actions support target-free cancellation receipts; requires the admin profile "
            "and verified superadmin identity"
        ),
        "actions": ["endpoints", "list", "get", "create", "update", "delete"],
    },
    "access_privilege_catalog": {
        "categories": ["access", "privileges"],
        "capabilities": ["read-only", "bounded", "strict-output"],
        "resources": [],
        "description": (
            "Read controller privilege definitions; they do not indicate the authenticated user's grants"
        ),
        "actions": ["list"],
    },
    "access_api_key": {
        "categories": ["access", "api-key", "identity"],
        "capabilities": [
            "read-only",
            "bounded",
            "strict-output",
            "owner-scoped",
            "redacted",
            "mutating",
            "plan",
            "requires-confirmation",
        ],
        "resources": [],
        "description": (
            "List current-user key metadata; preview/confirm create, revoke, restore, or permanent delete; "
            "the bearer is returned once only after validated create success; "
            "query operation_receipt after cancellation"
        ),
        "actions": ["list", "create", "revoke", "restore", "delete"],
    },
    "server_settings": {
        "categories": ["controller", "settings", "admin"],
        "capabilities": ["read-only", "bounded", "strict-output", "redacted"],
        "resources": [],
        "description": (
            "Read allowlisted running controller and emulator settings with paths, credentials, repository URLs, "
            "usernames and interface lists redacted; requires admin profile and verified superadmin identity"
        ),
        "actions": ["get"],
    },
    "iou_license_status": {
        "categories": ["controller", "iou-license", "admin"],
        "capabilities": ["read-only", "bounded", "strict-output", "redacted"],
        "resources": [],
        "description": (
            "Read only IOU license content presence and the controller-side check flag; "
            "never returns license content and requires the admin profile plus verified superadmin"
        ),
        "actions": ["get"],
    },
    "iou_license_update": {
        "categories": ["controller", "iou-license", "admin"],
        "capabilities": [
            "plan",
            "mutating",
            "requires-confirmation",
            "bounded",
            "strict-output",
            "redacted",
            "reconciliation",
        ],
        "resources": [],
        "description": (
            "Preview and confirm a controller IOU license replacement from a non-empty mounted secret reference; "
            "does not expose reference, content, length or non-keyed digest, never claims disk persistence, "
            "and supports cancellation lookup with operation_receipt(scope=iou_license)"
        ),
        "actions": ["preview", "confirm"],
    },
    "controller_reload": {
        "categories": ["controller", "admin", "reload"],
        "capabilities": [
            "plan",
            "mutating",
            "requires-confirmation",
            "bounded",
            "strict-output",
            "redacted",
            "reconciliation",
        ],
        "resources": [],
        "description": (
            "Preview and confirm one global controller reload from a bounded loaded-project inventory; "
            "requires admin profile, verified superadmin and mutation policy allow, never retries, "
            "and supports cancellation lookup with operation_receipt(scope=controller_reload)"
        ),
        "actions": ["preview", "confirm"],
    },
    "controller_shutdown": {
        "categories": ["controller", "admin", "shutdown"],
        "capabilities": [
            "plan",
            "mutating",
            "requires-confirmation",
            "bounded",
            "strict-output",
            "redacted",
        ],
        "resources": [],
        "description": (
            "Preview and confirm one global controller shutdown for Server.local=true from a bounded "
            "loaded-project inventory; requires admin profile, verified superadmin and mutation policy allow, "
            "never retries, does no post-shutdown read-back, and supports cancellation lookup with "
            "operation_receipt(scope=controller_shutdown)"
        ),
        "actions": ["preview", "confirm"],
    },
    "server_settings_update": {
        "categories": ["controller", "settings", "admin"],
        "capabilities": [
            "plan",
            "mutating",
            "requires-confirmation",
            "bounded",
            "strict-output",
            "redacted",
            "reconciliation",
        ],
        "resources": [],
        "description": (
            "Preview and confirm a partial update of four allowlisted non-restart Server settings; "
            "requires the admin profile, verified superadmin and mutation policy allow"
        ),
        "actions": ["preview", "confirm"],
    },
    "project_metadata": {
        "categories": ["project", "metadata", "management"],
        "capabilities": ["read-only", "conditional-write", "plan", "mutating"],
        "resources": ["projects://{project_id}"],
        "description": "Read allowlisted project metadata or preview and ETag-conditionally update safe fields; blocks variable broadcasts and preflights/verifies .gns3 file renames",
        "actions": ["get", "update"],
    },
    "project_lock": {
        "categories": ["project", "lock", "management"],
        "capabilities": ["read-only", "bulk-write", "plan", "mutating", "bounded", "reconciliation"],
        "resources": ["projects://{project_id}"],
        "description": "Read lock state or preview and reconcile lock/unlock of every node and drawing in an open project; GNS3 provides no owner or conditional lock token",
        "actions": ["get", "lock", "unlock"],
    },
    "node": {
        "categories": ["node", "topology"],
        "capabilities": [
            "CRUD",
            "bulk",
            "wildcard",
            "parallel",
            "plan",
            "conditional-link-update",
            "selective-connectivity",
            "reconciliation",
            "mutating",
        ],
        "resources": ["nodes://{project_id}/"],
        "description": (
            "Manage GNS3 nodes; create/delete/set and selective link-based connectivity "
            "isolation/restoration use exact preview fingerprints"
        ),
        "actions": [
            "list",
            "create",
            "delete",
            "set",
            "reset_console",
            "duplicate",
            "isolate",
            "restore_connectivity",
        ],
    },
    "node_wait": {
        "categories": ["node", "monitoring"],
        "capabilities": ["read-only", "wait"],
        "resources": ["nodes://{project_id}/{node_id}"],
        "description": "Wait for an exact controller-reported node state without sending lifecycle requests",
        "actions": ["wait"],
    },
    "link": {
        "categories": ["connection", "topology", "network"],
        "capabilities": [
            "read-only",
            "bounded",
            "detail",
            "filter-discovery",
            "interface-discovery",
            "strict-output",
            "conditional-update",
            "non-conditional-reset",
            "batch",
            "bulk",
            "plan",
            "mutating",
            "requires-confirmation",
            "reconciliation",
        ],
        "resources": ["links://{project_id}/"],
        "description": (
            "List or read links, discover per-link filters and source-audited Cloud/NAT interface mappings, "
            "conditionally update or preview/reset one exact link, or apply a reconciled "
            "ordered connect/disconnect batch"
        ),
        "actions": ["list", "detail", "filters", "iface", "batch", "update", "reset"],
    },
    "link_markers": {
        "categories": ["connection", "packet-inspection", "marker", "inventory", "management", "network"],
        "capabilities": [
            "read-only", "bounded", "typed", "strict-output", "project-inventory",
            "plan", "mutating", "requires-confirmation", "reconciliation",
        ],
        "resources": ["links://{project_id}/"],
        "description": (
            "Return strict action-specific structured output for bounded marker inventories "
            "and preview/reconcile private per-link and project-wide definition mutations; "
            "compute state, PCAP paths, and packet bytes are not exposed"
        ),
        "actions": ["link", "project", "definitions", "create", "update", "delete", "definition_create", "definition_update", "definition_pause", "definition_resume", "definition_delete"],
    },
    "link_capture": {
        "categories": ["connection", "packet-capture", "operations", "network"],
        "capabilities": [
            "bounded",
            "plan",
            "requires-confirmation",
            "mutating",
            "strict-output",
            "cancellation-receipt",
            "local-file-export",
            "reconciliation",
            "viewer-restart",
            "live-partial-stream",
        ],
        "resources": ["links://{project_id}/"],
        "description": (
            "Return strict action-specific structured output for capture lifecycle and viewer restart, "
            "download a stopped PCAP, or save a bounded partial live PCAP stream on one exact link; "
            "confirmed cancellation supports lifecycle/export receipts; use link detail for capture state"
        ),
        "actions": ["start", "stop", "download", "restart_viewer", "stream"],
    },
    "pcap_timeline": {
        "categories": ["packet-capture", "analysis", "local-file"],
        "capabilities": ["read-only", "bounded", "metadata-only", "strict-output"],
        "resources": [],
        "description": (
            "Return strict structured timeline metadata from an allowlisted classic PCAP "
            "without exposing packet payloads or full paths"
        ),
        "actions": ["timeline"],
    },
    "pcap_frame_search": {
        "categories": ["packet-capture", "analysis", "local-file"],
        "capabilities": ["read-only", "bounded", "metadata-only", "strict-output"],
        "resources": [],
        "description": (
            "Return strict structured, bounded frame metadata matches by timestamp or length "
            "without packet bytes"
        ),
        "actions": ["search"],
    },
    "drawing": {
        "categories": ["drawing", "visualization", "topology"],
        "capabilities": ["CRUD", "batch", "bulk", "plan", "mutating", "requires-confirmation"],
        "resources": ["drawings://{project_id}/"],
        "description": "List drawings or preview, confirm, apply, and reconcile validated drawing mutations",
        "actions": ["list", "create", "update", "delete", "batch"],
    },
    "node_file": {
        "categories": ["docker", "vpcs", "node"],
        "capabilities": ["CRUD", "mutating", "bounded", "strict-output"],
        "resources": [],
        "description": "Manage bounded Docker/VPCS node files; configure network on Docker only",
        "actions": ["read", "write", "configure_network"],
    },
    "node_file_inventory": {
        "categories": ["file", "node", "inventory"],
        "capabilities": ["read-only", "bounded", "strict-output"],
        "resources": [],
        "description": "List bounded top-level metadata from an exact supported node's GNS3 working directory",
        "actions": ["list"],
    },
    "ssh_file_upload": {
        "categories": ["ssh", "file", "guest"],
        "capabilities": [
            "bounded", "plan", "mutating", "requires-confirmation", "metadata-only",
            "strict-output", "cancellation-receipt",
        ],
        "resources": [],
        "description": (
            "Preview and confirm a bounded no-overwrite SFTP upload; strict metadata-only output and "
            "a process-local cancellation receipt keyed by the confirmed plan hash"
        ),
        "actions": ["preview", "upload"],
    },
    "docker_image_inventory": {
        "categories": ["docker", "image", "compute", "inventory"],
        "capabilities": ["read-only", "bounded", "partial-results", "strict-output"],
        "resources": ["computes://{compute_id}/docker/images"],
        "description": "List Docker images installed on one explicit GNS3 compute",
        "actions": ["list"],
    },
    "image_inventory": {
        "categories": ["image", "inventory"],
        "capabilities": ["read-only", "strict-output"],
        "resources": ["images://"],
        "description": "List controller-indexed images with optional type, availability, or exact filename filters",
        "actions": ["list"],
    },
    "image_catalog_sync": {
        "categories": ["image", "catalog", "reconciliation"],
        "capabilities": [
            "plan",
            "mutating",
            "requires-confirmation",
            "bounded",
            "asynchronous-job",
            "strict-output",
            "cancellation-receipt",
        ],
        "resources": [],
        "description": (
            "Preview controller-wide image catalog reconciliation, inspect bounded job status, "
            "and confirm one clean dry-run"
        ),
        "actions": ["preview", "status", "start"],
    },
    "image_compatibility": {
        "categories": ["image", "compatibility"],
        "capabilities": ["read-only", "strict-output"],
        "resources": [],
        "description": "Read the appliance image-size catalog or match exact MD5 checksums to appliance definitions",
        "actions": ["catalog", "check"],
    },
    "image_upload": {
        "categories": ["image", "file-transfer"],
        "capabilities": ["plan", "mutating", "requires-confirmation", "streaming", "strict-output"],
        "resources": [],
        "description": (
            "Preview and hash an allowlisted image, then confirm one verified streaming upload; "
            "GNS3 overwrite is unsupported"
        ),
        "actions": ["preview", "upload"],
    },
    "image_delete": {
        "categories": ["image", "delete", "cancellation"],
        "capabilities": [
            "plan",
            "mutating",
            "requires-confirmation",
            "bounded",
            "strict-output",
            "cancellation-receipt",
        ],
        "resources": ["images://"],
        "description": (
            "Preview and confirm deletion of one exact controller image path; GNS3 enforces "
            "template/project references, while the tool never calls global prune; "
            "confirmed cancellation supports operation_receipt(scope=image_delete)"
        ),
        "actions": ["preview", "delete"],
    },
    "dynamips_idlepc_calibrate": {
        "categories": ["dynamips", "idlepc", "node", "calibration"],
        "capabilities": [
            "plan",
            "mutating",
            "requires-confirmation",
            "bounded",
            "strict-output",
            "cancellation-receipt",
        ],
        "resources": ["projects://{project_id}", "nodes://{project_id}/{node_id}"],
        "description": (
            "Preview and confirm one exact-node Dynamips Idle-PC calibration; GNS3 applies values "
            "during runtime measurement and may start or stop the node; confirmed cancellation "
            "supports operation_receipt(scope=dynamips_idlepc)"
        ),
        "actions": ["preview", "calibrate"],
    },
    "appliance": {
        "categories": ["appliance", "template", "inventory"],
        "capabilities": [
            "read-only",
            "plan",
            "mutating",
            "requires-confirmation",
            "strict-output",
            "cancellation-receipt",
        ],
        "resources": ["appliances://", "appliances://{appliance_id}"],
        "description": (
            "Search/read local appliance definitions, install a template, or preview and confirm "
            "controller-wide registry refresh"
        ),
        "actions": ["list", "get", "install", "sync"],
    },
    "image_template_install": {
        "categories": ["image", "template", "install"],
        "capabilities": [
            "plan",
            "mutating",
            "requires-confirmation",
            "strict-output",
            "cancellation-receipt",
        ],
        "resources": [],
        "description": (
            "Preview matching existing images and confirm template creation for the exact "
            "controller-bound plan and checksum set"
        ),
        "actions": ["preview", "create"],
    },
    "symbol_inventory": {
        "categories": ["symbol", "image", "inventory"],
        "capabilities": ["read-only", "bounded", "strict-output"],
        "resources": [],
        "description": "List complete bounded built-in/custom symbol metadata from the controller; the GNS3 endpoint is unpaginated",
        "actions": ["list"],
    },
    "symbol_dimensions": {
        "categories": ["symbol", "image", "metadata"],
        "capabilities": ["read-only", "bounded"],
        "resources": [],
        "description": "Read one exact inventory-verified symbol within byte/time caps and calculate GIF/PNG/JPEG/UTF-8 SVG dimensions locally",
        "actions": ["get"],
    },
    "symbol_export": {
        "categories": ["symbol", "image", "export"],
        "capabilities": [
            "plan", "mutating", "requires-confirmation", "writes-local-files", "bounded",
            "strict-output", "cancellation-receipt",
        ],
        "resources": [],
        "description": "Preview and confirm bounded export of an exact controller symbol to a new file under GNS3_SYMBOL_EXPORT_ALLOWED_DIRS",
        "actions": ["preview", "export"],
    },
    "symbol_delete": {
        "categories": ["symbol", "image", "delete"],
        "capabilities": ["plan", "mutating", "destructive", "requires-confirmation", "reconciliation"],
        "resources": [],
        "description": "Preview and confirm deletion of one exact inventory-listed custom controller symbol; references are not scanned and GNS3 has no conditional delete",
        "actions": ["preview", "delete"],
    },
    "qemu_image_create": {
        "categories": ["qemu", "image", "disk"],
        "capabilities": [
            "plan",
            "mutating",
            "requires-confirmation",
            "strict-output",
            "cancellation-receipt",
        ],
        "resources": [],
        "description": "Preview and create a blank QEMU image in the controller catalog",
        "actions": ["preview", "create"],
    },
    "qemu_node_disk_create": {
        "categories": ["qemu", "disk", "node"],
        "capabilities": [
            "plan",
            "mutating",
            "requires-confirmation",
            "strict-output",
            "cancellation-receipt",
        ],
        "resources": [],
        "description": "Preview and create a blank disk in a stopped QEMU node's working directory",
        "actions": ["preview", "create"],
    },
    "qemu_node_disk_resize": {
        "categories": ["qemu", "disk", "node"],
        "capabilities": [
            "plan",
            "mutating",
            "requires-confirmation",
            "admin",
            "strict-output",
            "cancellation-receipt",
        ],
        "resources": [],
        "description": "Superadmin-only preview and extension of a node-local QEMU disk after controller-wide reference checks",
        "actions": ["preview", "resize"],
    },
    "qemu_node_disk_delete": {
        "categories": ["qemu", "disk", "node"],
        "capabilities": [
            "plan",
            "mutating",
            "requires-confirmation",
            "destructive",
            "admin",
            "strict-output",
            "cancellation-receipt",
        ],
        "resources": [],
        "description": "Superadmin-only preview and deletion of an unreferenced QEMU node-local disk after controller-wide reference checks",
        "actions": ["preview", "delete"],
    },
    "compute_vm_inventory": {
        "categories": ["compute", "virtualbox", "vmware", "inventory"],
        "capabilities": ["read-only", "bounded", "partial-results", "strict-output"],
        "resources": [
            "computes://{compute_id}/virtualbox/vms",
            "computes://{compute_id}/vmware/vms",
        ],
        "description": "List VirtualBox or VMware VMs on one explicit GNS3 compute",
        "actions": ["list"],
    },
    "compute_inventory": {
        "categories": ["compute", "inventory"],
        "capabilities": ["read-only", "strict-output"],
        "resources": ["computes://", "computes://{compute_id}"],
        "description": "List controller-known computes or read one compute's runtime state and reported capabilities",
        "actions": ["list", "get"],
    },
    "gns3vm_inventory": {
        "categories": ["gns3vm", "virtualization", "inventory"],
        "capabilities": ["read-only", "bounded", "partial-results", "strict-output"],
        "resources": ["gns3vm://"],
        "description": "Read GNS3 VM settings, supported engines, and per-engine VM inventories",
        "actions": ["list"],
    },
    "gns3vm_settings_update": {
        "categories": ["gns3vm", "settings", "admin"],
        "capabilities": [
            "plan",
            "mutating",
            "requires-confirmation",
            "admin",
            "restart-impact",
            "strict-output",
            "cancellation-receipt",
        ],
        "resources": [],
        "description": (
            "Preview and confirm GNS3 VM settings with strict output, read-back, and a target-free "
            "cancellation receipt"
        ),
        "actions": ["preview", "update"],
    },
    "resource_pool_inventory": {
        "categories": ["resource-pool", "project", "inventory"],
        "capabilities": ["read-only", "bounded", "strict-output"],
        "resources": ["pools://", "pools://{pool_id}"],
        "description": "List controller resource pools or read exact project memberships for one pool",
        "actions": ["list", "get"],
    },
    "resource_pool_manage": {
        "categories": ["resource-pool", "project", "admin"],
        "capabilities": [
            "CRUD",
            "plan",
            "mutating",
            "requires-confirmation",
            "admin",
            "strict-output",
            "cancellation-receipt",
        ],
        "resources": [],
        "description": (
            "Preview and confirm resource pool create/rename/delete or adding/removing one project "
            "with strict structured output and target-free cancellation receipts"
        ),
        "actions": ["create", "rename", "add_project", "remove_project", "delete"],
    },
    "compute_network_interface_inventory": {
        "categories": ["compute", "network", "inventory"],
        "capabilities": ["read-only", "bounded", "partial-results", "redacted", "strict-output"],
        "resources": ["computes://{compute_id}/network/interfaces"],
        "description": "List safe host-interface properties from one explicit GNS3 compute",
        "actions": ["list"],
    },
    "lab_inventory": {
        "categories": ["lab", "project", "compute", "image", "template", "inventory"],
        "capabilities": ["read-only", "strict-output"],
        "resources": ["projects://{project_id}", "nodes://{project_id}/", "links://{project_id}/"],
        "description": "Aggregate project topology and controller/explicit-compute inventories with evidence scope",
        "actions": ["snapshot"],
    },
    "project_manifest": {
        "categories": ["project", "lab", "dependency", "manifest", "inventory"],
        "capabilities": ["read-only", "evidence", "partial-coverage", "strict-output"],
        "resources": [
            "projects://{project_id}/manifest",
            "projects://{project_id}",
            "nodes://{project_id}/",
            "links://{project_id}/",
        ],
        "description": "Build a redacted read-only dependency manifest with exact project, template, compute and image evidence; generic project files remain unenumerable",
        "actions": ["manifest"],
    },
    "lab_report": {
        "categories": ["lab", "project", "report", "audit"],
        "capabilities": ["read-only", "bounded", "redacted", "partial-coverage", "strict-output"],
        "resources": ["projects://{project_id}", "nodes://{project_id}/", "links://{project_id}/"],
        "description": "Build a bounded operational JSON report from the project manifest, with topology, snapshot references, prerequisite evidence, and explicit coverage limits",
        "actions": ["report"],
    },
    "lab_report_export": {
        "categories": ["lab", "project", "report", "export"],
        "capabilities": [
            "bounded", "redacted", "mutating", "requires-confirmation", "no-overwrite",
            "strict-output", "cancellation-receipt",
        ],
        "resources": ["projects://{project_id}", "nodes://{project_id}/", "links://{project_id}/"],
        "description": "Preview and confirm a bounded operational report export to one new JSON file under GNS3_LAB_REPORT_EXPORT_ALLOWED_DIRS",
        "actions": ["preview", "confirm"],
    },
    "project_archive": {
        "categories": ["project", "archive", "backup", "inventory"],
        "capabilities": [
            "read-only", "archive-validation", "dependency-manifest", "mutating",
            "requires-confirmation", "bounded-streaming-export", "bounded-streaming-import",
            "strict-output", "structured-inspect-output", "structured-export-output",
            "structured-import-output",
        ],
        "resources": [],
        "description": (
            "Inspect, export, and import return bounded strict structured output; import preserves "
            "UUID-correlated created/partial/uncertain outcomes after bounded reconciliation"
        ),
        "actions": ["inspect", "export", "import"],
    },
    "snapshot": {
        "categories": ["project", "snapshot", "inventory"],
        "capabilities": [
            "read-only",
            "plan",
            "mutating",
            "requires-confirmation",
            "strict-output",
            "cancellation-receipt",
        ],
        "resources": [
            "projects://{project_id}/snapshots/",
            "projects://{project_id}/snapshots/{snapshot_id}",
        ],
        "description": (
            "List/read snapshots; preview/confirm create/delete/restore, with separate checkpoint "
            "and restore cancellation stages"
        ),
        "actions": ["list", "get", "create", "delete", "restore"],
    },
    "lab_plan": {
        "categories": ["lab", "plan", "declarative", "lifecycle", "guest", "guest-workflow", "workflow"],
        "capabilities": [
            "validate",
            "diff",
            "apply",
            "structured-apply-output",
            "runtime-state",
            "dependencies",
            "evidence",
            "mutating",
            "requires-confirmation",
            "versioned-schema",
        ],
        "resources": [],
        "description": (
            "Validate and diff version 1.0 plans as JSON text; apply returns bounded structured output "
            "and globally confirms topology, runtime dependencies, and supported guest workflows, "
            "with redacted evidence"
        ),
        "actions": ["validate", "diff", "apply"],
    },
    "operation_receipt": {
        "categories": ["operation", "receipt", "cancellation"],
        "capabilities": ["read-only", "query", "process-local", "bounded", "redacted", "strict-output"],
        "resources": [],
        "description": (
            "Read a bounded redacted cancellation receipt by the exact confirmed fingerprint, "
            "including snapshot/pool/GNS3 VM/project docs, image sync/install, Docker, QEMU, "
            "template/base-config, link capture, image deletion, Dynamips Idle-PC, guest uploads, "
            "local report/symbol publications, API-key, access, and controller actions. TFTP/HTTP "
            "proxy receipts use the same caller-supplied 64-hex receipt_key as fingerprint; "
            "missing, expired, and post-restart receipts are unknown"
        ),
        "actions": ["get"],
    },
    "workflow_catalog": {
        "categories": ["workflow", "setup", "catalog", "guest"],
        "capabilities": ["read-only", "list", "detail", "validate", "versioned-catalog", "strict-output"],
        "resources": [],
        "description": "List or inspect versioned server-owned workflows and validate strict parameters; execution eligibility is reported per workflow",
        "actions": ["list", "detail", "validate"],
    },
    "workflow_run": {
        "categories": ["workflow", "setup", "guest", "configuration"],
        "capabilities": [
            "plan",
            "execute",
            "mutating",
            "requires-confirmation",
            "evidence",
            "versioned-workflow",
            "strict-output",
        ],
        "resources": [],
        "description": (
            "Preview and apply mapped IOS data-interface/admin-state/static-route/management IPv4 and OSPF, "
            "RouterOS IPv4, "
            "and restricted Alpine "
            "workflows with exact target checks, bounded commands, and redacted evidence"
        ),
        "actions": ["preview", "confirm"],
    },
    "ios_ospf_adjacency_wait": {
        "categories": ["workflow", "guest", "routing", "ospf", "readiness"],
        "capabilities": ["read-only", "bounded", "evidence", "readiness", "strict-output"],
        "resources": [],
        "description": (
            "Observe one exact IOS 15.x OSPF peer/interface until FULL or a bounded deadline; "
            "reports only the local adjacency view, not remote configuration or reachability"
        ),
        "actions": ["observe", "wait"],
    },
    "ios_bgp_neighbor_wait": {
        "categories": ["workflow", "guest", "routing", "bgp", "readiness"],
        "capabilities": ["read-only", "bounded", "evidence", "readiness", "strict-output"],
        "resources": [],
        "description": (
            "Observe one exact IOS 15.x BGP peer and local/remote AS until Established or a bounded "
            "deadline; does not verify route policy, advertised prefixes, or reachability"
        ),
        "actions": ["observe", "wait"],
    },
    "lab_preflight": {
        "categories": ["lab", "project", "compute", "image", "template", "preflight"],
        "capabilities": ["read-only", "strict-output"],
        "resources": [],
        "description": (
            "Check exact template, compute, capability, and effective asset prerequisites without creating nodes; "
            "may compare compute targets"
        ),
        "actions": ["check"],
    },
    "lab_link_preflight": {
        "categories": ["lab", "project", "link", "network", "preflight"],
        "capabilities": ["read-only", "strict-output"],
        "resources": ["projects://{project_id}", "nodes://{project_id}/", "links://{project_id}/"],
        "description": "Resolve explicit link endpoint ports and simulate existing/requested occupancy without modifying the project",
        "actions": ["check"],
    },
    "qemu_template_create": {
        "categories": ["template", "qemu", "image"],
        "capabilities": [
            "plan",
            "mutating",
            "requires-confirmation",
            "strict-output",
            "cancellation-receipt",
        ],
        "resources": [],
        "description": "Preview and create a QEMU template from exact controller images and typed disk settings",
        "actions": ["preview", "create"],
    },
    "dynamips_template_create": {
        "categories": ["template", "dynamips", "image"],
        "capabilities": [
            "plan",
            "mutating",
            "requires-confirmation",
            "strict-output",
            "cancellation-receipt",
        ],
        "resources": [],
        "description": "Preview and confirm a Dynamips template from an exact controller-indexed IOS image",
        "actions": ["preview", "create"],
    },
    "iou_template_create": {
        "categories": ["template", "iou", "image"],
        "capabilities": [
            "plan",
            "mutating",
            "requires-confirmation",
            "strict-output",
            "cancellation-receipt",
        ],
        "resources": [],
        "description": "Preview and confirm an IOU template with source-audited controller defaults",
        "actions": ["preview", "create"],
    },
    "vpcs_template_create": {
        "categories": ["template", "vpcs", "network"],
        "capabilities": [
            "plan",
            "mutating",
            "requires-confirmation",
            "strict-output",
            "cancellation-receipt",
        ],
        "resources": [],
        "description": "Preview and create a custom VPCS template with typed startup script and console settings",
        "actions": ["preview", "create"],
    },
    "ethernet_hub_template_create": {
        "categories": ["template", "ethernet", "hub", "network"],
        "capabilities": [
            "plan",
            "mutating",
            "requires-confirmation",
            "strict-output",
            "cancellation-receipt",
        ],
        "resources": [],
        "description": "Preview and create an Ethernet hub template with a typed custom port layout",
        "actions": ["preview", "create"],
    },
    "ethernet_switch_template_create": {
        "categories": ["template", "ethernet", "switch", "network"],
        "capabilities": [
            "plan",
            "mutating",
            "requires-confirmation",
            "strict-output",
            "cancellation-receipt",
        ],
        "resources": [],
        "description": "Preview and create an Ethernet switch template with typed VLAN and QinQ port mappings",
        "actions": ["preview", "create"],
    },
    "cloud_template_create": {
        "categories": ["template", "cloud", "compute", "network"],
        "capabilities": [
            "plan",
            "mutating",
            "requires-confirmation",
            "strict-output",
            "cancellation-receipt",
        ],
        "resources": [],
        "description": "Preview and create a Cloud template after preflighting mappings on an explicit compute",
        "actions": ["preview", "create"],
    },
    "virtualbox_template_create": {
        "categories": ["template", "virtualbox", "compute", "vm"],
        "capabilities": [
            "plan",
            "mutating",
            "requires-confirmation",
            "strict-output",
            "cancellation-receipt",
        ],
        "resources": [],
        "description": "Preview and create a VirtualBox template from an exact inventoried VM on an explicit compute",
        "actions": ["preview", "create"],
    },
    "vmware_template_create": {
        "categories": ["template", "vmware", "compute", "vm"],
        "capabilities": [
            "plan",
            "mutating",
            "requires-confirmation",
            "strict-output",
            "cancellation-receipt",
        ],
        "resources": [],
        "description": "Preview and create a VMware template from an exact inventoried VMX path on an explicit compute",
        "actions": ["preview", "create"],
    },
    "docker_image_pull": {
        "categories": ["docker", "image", "compute"],
        "capabilities": [
            "plan",
            "mutating",
            "requires-confirmation",
            "strict-output",
            "cancellation-receipt",
        ],
        "resources": [],
        "description": "Preview and submit an image pull on an explicit GNS3 compute",
        "actions": ["preview", "pull"],
    },
    "docker_image_pull_status": {
        "categories": ["docker", "image", "compute", "monitoring"],
        "capabilities": ["read-only", "strict-output"],
        "resources": [],
        "description": "Compare Docker inventory with a local pre-pull snapshot; events are advisory and completion is not causally verified",
        "actions": ["status"],
    },
    "docker_image_load": {
        "categories": ["docker", "image", "compute", "file-transfer"],
        "capabilities": [
            "plan",
            "mutating",
            "requires-confirmation",
            "streaming",
            "strict-output",
            "cancellation-receipt",
        ],
        "resources": [],
        "description": "Preview and stream a docker save archive to an explicit GNS3 compute",
        "actions": ["preview", "load"],
    },
    "docker_image_delete": {
        "categories": ["docker", "image", "compute"],
        "capabilities": [
            "plan",
            "mutating",
            "requires-confirmation",
            "strict-output",
            "cancellation-receipt",
        ],
        "resources": [],
        "description": "Preview and remove an exact Docker image reference from an explicit compute",
        "actions": ["preview", "delete"],
    },
    "docker_template_create": {
        "categories": ["template", "docker", "image", "compute"],
        "capabilities": [
            "plan",
            "mutating",
            "requires-confirmation",
            "strict-output",
            "cancellation-receipt",
        ],
        "resources": [],
        "description": "Preview and create a Docker template after verifying an exact image reference on its compute",
        "actions": ["preview", "create"],
    },
    "template_manage": {
        "categories": ["template", "metadata", "management"],
        "capabilities": [
            "plan",
            "mutating",
            "requires-confirmation",
            "destructive",
            "strict-output",
            "cancellation-receipt",
        ],
        "resources": [],
        "description": "Preview metadata changes, duplicate, or delete non-built-in templates; images are preserved",
        "actions": ["update", "duplicate", "delete"],
    },
    "template_base_config": {
        "categories": ["template", "configuration", "base-config"],
        "capabilities": [
            "read-only",
            "plan",
            "mutating",
            "requires-confirmation",
            "strict-output",
            "cancellation-receipt",
        ],
        "resources": [],
        "description": "List or read template base configs, or preview and confirm a safe-basename file update",
        "actions": ["list", "get", "update"],
    },
    "project_docs": {
        "categories": ["docs", "project", "documentation"],
        "capabilities": [
            "plan",
            "mutating",
            "requires-confirmation",
            "structured-write-output",
            "cancellation-receipt",
        ],
        "resources": ["projects://{project_id}/readme"],
        "description": (
            "Read README as text; confirmed update/append return strict redacted output and "
            "cancellation receipts"
        ),
        "actions": ["get", "update", "append"],
    },
    "console": {
        "categories": ["console", "device-access", "automation"],
        "capabilities": ["batch", "bulk", "mutating", "bounded", "strict-output"],
        "resources": ["sessions://console/"],
        "description": "Execute bounded console operations in batch with strict action-specific output",
        "actions": ["batch"],
    },
    "ssh": {
        "categories": ["ssh", "device-access", "automation"],
        "capabilities": ["batch", "bulk", "mutating", "bounded", "strict-output"],
        "resources": ["sessions://ssh/"],
        "description": (
            "Run SSH operations (configure, command, read, job_status, job_wait, disconnect); strict bounded output; "
            "job_wait polls exact project/node/job scope for 120 seconds plus one bounded final read and omits output; "
            "configure resolves server-mounted secret references, rejects raw credentials, "
            "and requires protected proxy/registry transport; busy or mismatched sessions return conflicts; "
            "pending/failed/uncertain outcomes stop later operations without rollback"
        ),
        "actions": ["batch"],
    },
    "proxy_ping": {
        "categories": ["ssh", "network", "diagnostics"],
        "capabilities": ["read-only"],
        "resources": ["proxies://"],
        "description": (
            "Run a bounded ICMP check from an authenticated proxy to a literal IP address"
        ),
        "actions": ["ping"],
    },
    "tftp": {
        "categories": ["tftp", "file-transfer", "automation"],
        "capabilities": [
            "CRUD",
            "mutating",
            "potentially-mutating",
            "structured-write-output",
            "cancellation-receipt",
        ],
        "resources": [],
        "description": (
            "Manage bounded TFTP files through authenticated HTTP; upload/delete return action-specific "
            "structured outcomes; list/download/status remain JSON text; an optional caller key enables "
            "target-free cancellation transport evidence"
        ),
        "actions": ["list", "upload", "download", "delete", "status"],
    },
    "http_client": {
        "categories": ["http", "https", "web", "automation"],
        "capabilities": ["potentially-mutating", "unclassified-target", "cancellation-receipt"],
        "resources": [],
        "description": (
            "HTTP/HTTPS GET/HEAD to literal IP targets inside configured egress CIDRs and scheme ports; "
            "target may have side effects; read-only policy returns a fixed pre-dispatch block; an optional "
            "caller key enables target-free cancellation transport evidence"
        ),
        "actions": ["get", "status"],
    },
    "notification": {
        "categories": ["notification", "monitoring", "events"],
        "capabilities": ["CRUD"],
        "resources": [],
        "description": "Subscribe to GNS3 event stream (node/link/log events), read buffered events",
        "actions": ["subscribe", "read", "unsubscribe", "status"],
    },
    "search_tools": {
        "categories": ["discovery", "search"],
        "capabilities": ["read-only"],
        "resources": [],
        "description": "Search this registry by category, capability, or applicable MCP resource URI",
        "actions": ["search"],
    },
    "query_resource": {
        "categories": ["resource", "query", "claude-desktop"],
        "capabilities": ["read-only"],
        "resources": ["*"],
        "description": (
            "Access any GNS3 resource by URI; format=table|json preserves native output"
        ),
        "actions": [],
    },
    "export_topology_diagram": {
        "categories": ["topology", "visualization", "export"],
        "capabilities": [
            "mutating", "writes-local-files", "requires-confirmation", "no-overwrite",
            "bounded", "strict-output",
        ],
        "resources": ["diagrams://{project_id}/topology"],
        "description": (
            "Preview and confirm a bounded path-free SVG/PNG export beneath "
            "GNS3_TOPOLOGY_DIAGRAM_EXPORT_ALLOWED_DIRS"
        ),
        "actions": ["preview", "confirm"],
    },
}


@mcp.tool(
    name="search_tools",
    tags={"discovery", "search", "read-only"},
)
async def search_tools(
    ctx: Context,
    category: Annotated[
        str | None,
        "Exact registry category label; examples: project, compute, image, template, lab, discovery",
    ] = None,
    capability: Annotated[
        str | None,
        "Exact registry capability label; examples: read-only, plan, mutating, bounded",
    ] = None,
    resource_uri: Annotated[
        str | None,
        "Find tools applicable to resource URI (e.g., 'projects://', 'nodes://{project_id}/')",
    ] = None,
) -> str:
    """Discover GNS3 MCP tools (v0.47.0 - Tool Discovery)

    Search and filter available tools by category, capability, or resource URI.
    Returns tool metadata including description, actions, and applicable resources.

    **Categories and capabilities:**
    Filter values are the labels present in this registry. Call `search_tools()` without filters to
    inspect all descriptors and their current category, capability, action, and resource labels.

    **Resource Mapping:**
    - **projects://**: project, project_metadata, project_lock, query_resource
    - **images://**: image_inventory, query_resource
    - **appliances://**: appliance, query_resource
    - **appliances://{appliance_id}**: appliance, query_resource
    - **computes://**: compute_inventory, query_resource
    - **computes://{compute_id}**: compute_inventory, query_resource
    - **computes://{compute_id}/docker/images**: docker_image_inventory, query_resource
    - **computes://{compute_id}/virtualbox/vms**: compute_vm_inventory, query_resource
    - **computes://{compute_id}/vmware/vms**: compute_vm_inventory, query_resource
    - **computes://{compute_id}/network/interfaces**: compute_network_interface_inventory, query_resource
    - **pools://**: resource_pool_inventory, query_resource
    - **pools://{pool_id}**: resource_pool_inventory, query_resource
    - **gns3vm://**: gns3vm_inventory, query_resource
    - **projects://{project_id}/stats**: project_stats, query_resource
    - **projects://{project_id}/manifest**: project_manifest, query_resource
    - **projects://{project_id}/topology_report**: query_resource
    - **nodes://{project_id}/**: node, query_resource
    - **links://{project_id}/**: link, query_resource
    - **drawings://{project_id}/**: drawing, query_resource
    - **sessions://console/**: console, query_resource
    - **sessions://ssh/**: ssh, query_resource
    - **diagrams://{project_id}/topology**: export_topology_diagram, query_resource

    Returns:
        JSON with matching tools and their metadata

    Examples:
        # Find all CRUD tools
        >>> search_tools(capability="CRUD")

        # Find tools for working with nodes
        >>> search_tools(category="node")

        # Find tools that work with projects:// resources
        >>> search_tools(resource_uri="projects://")

        # Find batch operation tools
        >>> search_tools(capability="batch")

        # Find tools with wildcard support
        >>> search_tools(capability="wildcard")
    """
    results = []

    for tool_name, metadata in TOOL_REGISTRY.items():
        # Filter by category
        if category and category.lower() not in metadata["categories"]:
            continue

        # Filter by capability
        if capability and not any(
            isinstance(item, str) and item.casefold() == capability.casefold()
            for item in metadata["capabilities"]
        ):
            continue

        # Filter by resource URI
        if resource_uri:
            # Match resource URI patterns
            if "*" not in metadata["resources"]:  # "*" means matches all resources
                matched = False
                for resource_pattern in metadata["resources"]:
                    # Simple pattern matching (can be enhanced)
                    if resource_uri.startswith(resource_pattern.split("{")[0]):
                        matched = True
                        break
                if not matched:
                    continue

        # Add to results
        results.append(
            {
                "tool": tool_name,
                "description": metadata["description"],
                "categories": metadata["categories"],
                "capabilities": metadata["capabilities"],
                "actions": metadata["actions"],
                "resources": metadata["resources"],
            }
        )

    return json.dumps(
        {
            "query": {
                "category": category,
                "capability": capability,
                "resource_uri": resource_uri,
            },
            "total_results": len(results),
            "tools": results,
        },
        indent=2,
    )


# ============================================================================
# MCP Completions - Autocomplete Support
# ============================================================================
# NOTE: Completions currently disabled - FastMCP API for completions is different
# from standard MCP spec. Will be re-enabled once correct API is determined.
# See: https://github.com/anthropics/fastmcp/issues

# # Completion for node names
# # @mcp.completion("console_send", "node_name")
# # @mcp.completion("console_read", "node_name")
# # @mcp.completion("console_keystroke", "node_name")
# # @mcp.completion("console_disconnect", "node_name")
# # @mcp.completion("ssh_configure", "node_name")
# # @mcp.completion("ssh_command", "node_name")
# # @mcp.completion("ssh_disconnect", "node_name")
# # @mcp.completion("set_node", "node_name")
# # @mcp.completion("delete_node", "node_name")
# # async def complete_node_names_DISABLED(ctx: Context, prefix: str) -> list[Completion]:
# #     """Autocomplete node names from current project"""
# #     app: AppContext = ctx.request_context.lifespan_context
# #
# #     if not app.current_project_id:
# #         return []
# #
# #     try:
# #         nodes = await app.gns3.get_nodes(app.current_project_id)
# #
# #         # Filter by prefix
# #         matching = [n for n in nodes if n["name"].lower().startswith(prefix.lower())]
# #
# #         # Return completions
# #         return [
# #             Completion(
# #                 value=node["name"],
# #                 label=node["name"],
# #                 description=f"{node['node_type']} ({node['status']})"
# #             )
# #             for node in matching[:10]  # Limit to 10 results
# #         ]
# #
# #     except Exception as e:
# #         logger.warning(f"Failed to fetch nodes for completion: {e}")
# #         return []
# #
# #
# # # Completion for template names
# # @mcp.completion("create_node", "template_name")
# # async def complete_template_names_DISABLED(ctx: Context, prefix: str) -> list[Completion]:
# #     """Autocomplete template names"""
# #     app: AppContext = ctx.request_context.lifespan_context
# #
# #     try:
# #         templates = await app.gns3.get_templates()
# #
# #         matching = [t for t in templates if t["name"].lower().startswith(prefix.lower())]
# #
# #         return [
# #             Completion(
# #                 value=template["name"],
# #                 label=template["name"],
# #                 description=f"{template.get('category', 'Unknown')} - {template.get('node_type', '')}"
# #             )
# #             for template in matching[:10]
# #         ]
# #
# #     except Exception as e:
# #         logger.warning(f"Failed to fetch templates for completion: {e}")
# #         return []
# #
# #
# # # Completion for node actions (enum)
# # @mcp.completion("set_node", "action")
# # async def complete_node_actions_DISABLED(ctx: Context, prefix: str) -> list[Completion]:
# #     """Autocomplete node actions"""
# #     actions = [
# #         ("start", "Start the node"),
# #         ("stop", "Stop the node"),
# #         ("suspend", "Suspend the node"),
# #         ("reload", "Reload the node"),
# #         ("restart", "Restart the node (stop + start)")
# #     ]
# #
# #     matching = [(a, desc) for a, desc in actions if a.startswith(prefix.lower())]
# #
# #     return [
# #         Completion(value=action, label=action, description=desc)
# #         for action, desc in matching
# #     ]
# #
# #
# # # Completion for project names
# # @mcp.completion("open_project", "project_name")
# # async def complete_project_names_DISABLED(ctx: Context, prefix: str) -> list[Completion]:
# #     """Autocomplete project names"""
# #     app: AppContext = ctx.request_context.lifespan_context
# #
# #     try:
# #         projects = await app.gns3.get_projects()
# #
# #         matching = [p for p in projects if p["name"].lower().startswith(prefix.lower())]
# #
# #         return [
# #             Completion(
# #                 value=project["name"],
# #                 label=project["name"],
# #                 description=f"Status: {project['status']}"
# #             )
# #             for project in matching[:10]
# #         ]
# #
# #     except Exception as e:
# #         logger.warning(f"Failed to fetch projects for completion: {e}")
# #         return []
# #
# # # Completion for drawing types (enum)
# # @mcp.completion("create_drawing", "drawing_type")
# # async def complete_drawing_types_DISABLED(ctx: Context, prefix: str) -> list[Completion]:
# #     """Autocomplete drawing types"""
# #     drawing_types = [
# #         ("rectangle", "Create a rectangle shape"),
# #         ("ellipse", "Create an ellipse/circle shape"),
# #         ("line", "Create a line"),
# #         ("text", "Create a text label")
# #     ]
# #
# #     matching = [(dt, desc) for dt, desc in drawing_types if dt.startswith(prefix.lower())]
# #
# #     return [
# #         Completion(value=dtype, label=dtype, description=desc)
# #         for dtype, desc in matching
# #     ]
# #
# #
# # # Completion for topology types (enum)
# # @mcp.completion("lab_setup", "topology_type")
# # async def complete_topology_types_DISABLED(ctx: Context, prefix: str) -> list[Completion]:
# #     """Autocomplete topology types"""
# #     topology_types = [
# #         ("star", "Hub-and-spoke topology (device_count = spokes)"),
# #         ("mesh", "Full mesh topology (all routers interconnected)"),
# #         ("linear", "Chain topology (routers in series)"),
# #         ("ring", "Circular topology (closes the loop)"),
# #         ("ospf", "Multi-area OSPF topology (device_count = areas)"),
# #         ("bgp", "Multiple AS topology (device_count = AS, 2 routers per AS)")
# #     ]
# #
# #     matching = [(tt, desc) for tt, desc in topology_types if tt.startswith(prefix.lower())]
# #
# #     return [
# #         Completion(value=ttype, label=ttype, description=desc)
# #         for ttype, desc in matching
# #     ]


# ============================================================================
# HTTP/SSE transport: health probe + API key auth (GM-90)
# ============================================================================

# Paths reachable without MCP_API_KEY (liveness probes for Docker/monitoring)
PUBLIC_HTTP_PATHS = frozenset({"/health"})


@mcp.custom_route("/health", methods=["GET"])
async def health(request: Request) -> JSONResponse:
    """Liveness probe - answers without touching GNS3 or requiring the API key"""
    return JSONResponse({"status": "ok", "version": VERSION})


def build_http_app(transport: str = "http") -> Any:
    """Create the ASGI app for HTTP or SSE transport with MCP_API_KEY auth.

    Shared by the `gns3-mcp` console script (Docker, uvx, `server.cmd install`) and
    `python -m gns3_mcp.server.main` (`server.cmd dev-install`), so every network
    deployment enforces the same key. Before v0.55.0 only the latter checked it.

    HTTP/SSE uses one server-wide GNS3 context. Every client admitted by the
    process-level MCP_API_KEY shares project selection and session state; this
    transport is for one logical operator/context, not independent tenants.

    Raises:
        SystemExit: MCP_API_KEY is not set. A generated key could not reach clients
            without logging a secret, so the server refuses to start instead.
    """
    api_key = os.getenv("MCP_API_KEY", "").strip()
    if not api_key:
        raise SystemExit(
            "Error: MCP_API_KEY is required for HTTP/SSE transport.\n"
            'Generate one:  python -c "import secrets; print(secrets.token_urlsafe(32))"\n'
            "Set it in .env or the environment; clients send it in the 'MCP_API_KEY' header."
        )

    # sse_app() is gone in FastMCP 3.x; http_app(transport=...) works on 2.13+ and 3.x
    app = mcp.http_app(transport="sse" if transport == "sse" else "http")
    logger.warning(
        "HTTP/SSE clients share this process's GNS3 project, console, notification, "
        "and SSH-proxy state. MCP_API_KEY authenticates access to the process; it "
        "does not isolate clients. Run a separate MCP process, listener, and key "
        "for each independent operator/context."
    )

    async def verify_api_key(request: Request, call_next):
        """Reject requests without the right MCP_API_KEY header (CWE-306)"""
        if request.url.path in PUBLIC_HTTP_PATHS:
            return await call_next(request)

        # Starlette headers are case-insensitive; compare in constant time
        client_key = request.headers.get("MCP_API_KEY", "")
        if not secrets.compare_digest(client_key.encode(), api_key.encode()):
            return JSONResponse(
                status_code=401,
                content={
                    "error": "Unauthorized",
                    "detail": "Invalid or missing MCP_API_KEY header. "
                    "Add header: 'MCP_API_KEY: <your-key-from-env>'",
                },
            )
        return await call_next(request)

    app.add_middleware(BaseHTTPMiddleware, dispatch=verify_api_key)
    return app


if __name__ == "__main__":
    # Parse command line arguments
    parser = argparse.ArgumentParser(description="GNS3 MCP Server")

    # GNS3 connection arguments
    parser.add_argument("--host", default="localhost", help="GNS3 server host")
    parser.add_argument("--port", type=int, default=80, help="GNS3 server port")
    parser.add_argument("--username", default="admin", help="GNS3 username")
    parser.add_argument(
        "--use-https",
        action="store_true",
        help="Use HTTPS for GNS3 connection (or set GNS3_USE_HTTPS=true)",
    )
    parser.add_argument(
        "--verify-ssl",
        default=True,
        type=lambda x: str(x).lower() != "false",
        help="Verify GNS3 SSL certificate (default: true, set to 'false' for self-signed certs)",
    )

    # MCP transport mode arguments
    parser.add_argument(
        "--transport",
        choices=["stdio", "http", "sse"],
        default="stdio",
        help="MCP transport mode: stdio (process-based, default), http (Streamable HTTP, one logical operator per process), sse (legacy SSE, deprecated)",
    )
    parser.add_argument(
        "--http-host",
        default="127.0.0.1",
        help="HTTP server host (only for http/sse transport, default: 127.0.0.1)",
    )
    parser.add_argument(
        "--http-port",
        type=int,
        default=8000,
        help="HTTP server port (only for http/sse transport, default: 8000)",
    )

    args = parser.parse_args()

    # Store args in server for lifespan access
    mcp._args = args
    mcp.get_args = lambda: args

    # Run server with selected transport mode
    if args.transport == "stdio":
        # Process-based communication (default for Claude Desktop/Code)
        mcp.run()
    elif args.transport == "http":
        # Streamable HTTP transport (recommended for network access)
        import uvicorn

        print(
            f"Starting MCP server with HTTP transport at http://{args.http_host}:{args.http_port}/mcp"
        )

        # Create ASGI app with API key auth + /health
        app = build_http_app("http")
        print("[INFO] API key authentication enabled (MCP_API_KEY required)")

        # Run with uvicorn
        uvicorn.run(app, host=args.http_host, port=args.http_port, log_level="info")
    elif args.transport == "sse":
        # Legacy SSE transport (deprecated, use HTTP instead)
        import uvicorn

        print("WARNING: SSE transport is deprecated. Consider using --transport http instead.")
        print(
            f"Starting MCP server with SSE transport at http://{args.http_host}:{args.http_port}/sse"
        )

        # Create ASGI app for SSE transport (same auth as HTTP)
        app = build_http_app("sse")

        # Run with uvicorn
        uvicorn.run(app, host=args.http_host, port=args.http_port, log_level="info")
