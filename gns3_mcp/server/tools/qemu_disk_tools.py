"""Controlled creation of blank QEMU images in the GNS3 image catalog."""

from __future__ import annotations

import asyncio
import hashlib
import json
import ntpath
import posixpath
import re
from typing import TYPE_CHECKING, Any
from uuid import UUID

from pydantic import ValidationError

from models import ErrorCode, ImageInfo

if TYPE_CHECKING:
    from interfaces import IGns3Client


_IMAGE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,126}$")
_SHA256 = re.compile(r"^[a-fA-F0-9]{64}$")
_FORMATS = {"qcow2", "qcow", "vpc", "vdi", "raw"}
_PREALLOCATIONS = {"off", "metadata", "falloc", "full"}
_ON_OFF = {"on", "off"}
_SUBFORMATS = {
    "dynamic",
    "fixed",
    "streamOptimized",
    "twoGbMaxExtentSparse",
    "twoGbMaxExtentFlat",
    "monolithicSparse",
    "monolithicFlat",
}
_MAX_SIZE_MB = 1_048_576
_MAX_NODE_FILES = 10_000
_MAX_REFERENCE_PROJECTS = 1_000
_MAX_REFERENCE_NODES = 20_000
_MAX_REFERENCE_RESPONSE_BYTES = 8 * 1024 * 1024
_QEMU_IMAGE_FIELDS = (
    "hda_disk_image",
    "hda_disk_image_backing_file",
    "hdb_disk_image",
    "hdb_disk_image_backing_file",
    "hdc_disk_image",
    "hdc_disk_image_backing_file",
    "hdd_disk_image",
    "hdd_disk_image_backing_file",
    "cdrom_image",
    "cdrom2_image",
    "kernel_image",
    "initrd",
    "bios_image",
)
_QEMU_DRIVE_FIELDS = {
    "hda_disk_image": "hda",
    "hda_disk_image_backing_file": "hda",
    "hdb_disk_image": "hdb",
    "hdb_disk_image_backing_file": "hdb",
    "hdc_disk_image": "hdc",
    "hdc_disk_image_backing_file": "hdc",
    "hdd_disk_image": "hdd",
    "hdd_disk_image_backing_file": "hdd",
}


def _result(data: dict[str, Any]) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False)


def _error(status: str, message: str, **extra: Any) -> str:
    return _result({"status": status, "error": message, **extra})


def _validate_payload(
    *,
    image_name: str,
    image_format: str,
    size_mb: int,
    preallocation: str | None,
    cluster_size: int | None,
    refcount_bits: int | None,
    lazy_refcounts: str | None,
    subformat: str | None,
    static: str | None,
    zeroed_grain: str | None,
) -> dict[str, Any]:
    if not isinstance(image_name, str) or _IMAGE_NAME.fullmatch(image_name) is None:
        raise ValueError(
            "image_name must be a filename-only ASCII basename (1-127 characters; letters, digits, dot, underscore, plus, or hyphen)"
        )
    if image_name in {".", ".."} or ".." in image_name.split("."):
        raise ValueError("image_name cannot contain a path traversal component")
    if image_format not in _FORMATS:
        raise ValueError("image_format must be qcow2, qcow, vpc, vdi, or raw")
    if type(size_mb) is not int or not 1 <= size_mb <= _MAX_SIZE_MB:
        raise ValueError(f"size_mb must be an integer from 1 to {_MAX_SIZE_MB} MiB")

    options: dict[str, Any] = {"format": image_format, "size": size_mb}
    enum_options = {
        "preallocation": (preallocation, _PREALLOCATIONS),
        "lazy_refcounts": (lazy_refcounts, _ON_OFF),
        "static": (static, _ON_OFF),
        "zeroed_grain": (zeroed_grain, _ON_OFF),
        "subformat": (subformat, _SUBFORMATS),
    }
    for key, (value, allowed) in enum_options.items():
        if value is not None:
            if value not in allowed:
                raise ValueError(f"{key} must be one of: {', '.join(sorted(allowed))}")
            options[key] = value

    if cluster_size is not None:
        if type(cluster_size) is not int or not 512 <= cluster_size <= 2_097_152:
            raise ValueError("cluster_size must be an integer from 512 to 2097152 bytes")
        if cluster_size & (cluster_size - 1):
            raise ValueError("cluster_size must be a power of two")
        options["cluster_size"] = cluster_size
    if refcount_bits is not None:
        if type(refcount_bits) is not int or not 1 <= refcount_bits <= 64:
            raise ValueError("refcount_bits must be an integer from 1 to 64")
        options["refcount_bits"] = refcount_bits
    return options


def _safe_image(image: ImageInfo) -> dict[str, Any]:
    """Return catalog data without the controller's absolute filesystem path."""
    raw = image.model_dump(mode="json", exclude_none=True)
    allowed = {
        "filename",
        "reference",
        "image_type",
        "image_size",
        "checksum",
        "checksum_algorithm",
        "availability",
        "last_seen_at",
        "last_verified_at",
        "created_at",
        "updated_at",
    }
    data = {key: raw[key] for key in allowed if key in raw}
    reference = data.get("reference")
    if isinstance(reference, str) and (
        ntpath.isabs(reference) or posixpath.isabs(reference.replace("\\", "/"))
    ):
        data.pop("reference", None)
    return data


def _safe_node_file(record: Any) -> dict[str, Any]:
    if not isinstance(record, dict):
        raise ValueError("GNS3 node file inventory contains a non-object record")
    path = record.get("path")
    size = record.get("size")
    file_type = record.get("file_type")
    if not isinstance(path, str) or not path:
        raise ValueError("GNS3 node file inventory contains a record without a filename")
    if type(size) is not int or size < 0 or not isinstance(file_type, str):
        raise ValueError("GNS3 node file inventory contains invalid metadata")
    filename = path.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    if not filename:
        raise ValueError("GNS3 node file inventory contains an invalid filename")
    data: dict[str, Any] = {"filename": filename, "size_bytes": size, "file_type": file_type}
    for key in ("created_at", "modified_at"):
        value = record.get(key)
        if isinstance(value, str):
            data[key] = value
    return data


async def _read_node_disk_state(
    gns3: "IGns3Client", project_id: str, node_name: str, disk_name: str, payload: dict[str, Any]
) -> tuple[dict[str, Any], list[dict[str, Any]], str]:
    raw_nodes: Any = await gns3.get_nodes(
        project_id, max_response_bytes=_MAX_REFERENCE_RESPONSE_BYTES
    )
    if not isinstance(raw_nodes, list) or any(not isinstance(node, dict) for node in raw_nodes):
        raise ValueError("GNS3 node inventory response must be a JSON array of objects")
    matching_nodes = [node for node in raw_nodes if node.get("name") == node_name]
    if not matching_nodes:
        raise ValueError("No node with the exact requested name exists in the current project")
    if len(matching_nodes) != 1:
        raise ValueError("The requested node name is ambiguous in the current project")
    node = matching_nodes[0]
    if node.get("node_type") != "qemu":
        raise ValueError("The requested node is not a QEMU node")
    node_id = node.get("node_id")
    if not isinstance(node_id, str):
        raise ValueError("GNS3 node inventory is missing a valid node_id")
    try:
        node_id = str(UUID(node_id))
    except (ValueError, TypeError, AttributeError):
        raise ValueError("GNS3 node inventory is missing a valid node_id") from None
    status = node.get("status")
    if not isinstance(status, str):
        raise ValueError("GNS3 node inventory is missing its runtime status")
    compute_id = node.get("compute_id")
    if not isinstance(compute_id, str) or not compute_id.strip():
        raise ValueError("GNS3 node inventory is missing its compute_id")
    safe_node = {
        "node_id": node_id,
        "name": node_name,
        "node_type": "qemu",
        "status": status,
        "compute_id": compute_id,
    }
    raw_files: Any = await gns3.get_node_files(project_id, node_id, recursive=False)
    if not isinstance(raw_files, list):
        raise ValueError("GNS3 node file inventory response must be a JSON array")
    if len(raw_files) > _MAX_NODE_FILES:
        raise ValueError(f"GNS3 node file inventory exceeds the {_MAX_NODE_FILES}-record safety limit")
    files = [_safe_node_file(record) for record in raw_files]
    matches = [
        record
        for record in files
        if record["filename"].casefold() == disk_name.casefold()
    ]
    plan_data = {
        "project_id": project_id,
        "node": safe_node,
        "disk_name": disk_name,
        "parameters": payload,
        "existing_file_matches": matches,
    }
    plan = json.dumps(plan_data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return safe_node, matches, hashlib.sha256(plan.encode("utf-8")).hexdigest()


def _require_same_node_identity(expected_target: dict[str, Any], observed_target: dict[str, Any]) -> None:
    expected_node_id = expected_target.get("node_id")
    observed_node_id = observed_target.get("node_id")
    if not isinstance(expected_node_id, str) or observed_node_id != expected_node_id:
        raise ValueError("GNS3 QEMU node identity changed after disk mutation")


def _node_properties(node: dict[str, Any]) -> dict[str, Any]:
    properties = node.get("properties")
    if properties is None:
        return node
    if not isinstance(properties, dict):
        raise ValueError("GNS3 QEMU node properties are not an object")
    return properties


def _remote_path_key(path: str) -> tuple[str, str] | None:
    value = path.strip()
    if not value:
        return None
    if ntpath.isabs(value):
        return ("absolute", ntpath.normcase(ntpath.normpath(value)))
    posix_value = value.replace("\\", "/")
    if posixpath.isabs(posix_value):
        return ("absolute", posixpath.normpath(posix_value))
    return None


def _canonical_node_file_path(
    project_id: str,
    project_path: str | None,
    node: dict[str, Any],
    file_path: str,
) -> tuple[str, str] | None:
    """Resolve a QEMU property path within the remote project/node namespace."""
    direct = _remote_path_key(file_path)
    if direct is not None:
        return direct

    node_id = node.get("node_id")
    if not isinstance(node_id, str) or not node_id:
        return None
    node_directory = node.get("node_directory")
    if not isinstance(node_directory, str) or not node_directory.strip():
        node_directory = f"project-files/qemu/{node_id}"
    node_root = node_directory.strip()
    if ntpath.isabs(node_root):
        return ("absolute", ntpath.normcase(ntpath.normpath(ntpath.join(node_root, file_path))))
    node_root = node_root.replace("\\", "/")
    if isinstance(project_path, str) and project_path.strip():
        project_root = project_path.strip()
        if ntpath.isabs(project_root):
            return (
                "absolute",
                ntpath.normcase(ntpath.normpath(ntpath.join(project_root, node_root, file_path))),
            )
        if posixpath.isabs(project_root.replace("\\", "/")):
            return (
                "absolute",
                posixpath.normpath(posixpath.join(project_root.replace("\\", "/"), node_root, file_path.replace("\\", "/"))),
            )
    relative = posixpath.normpath(posixpath.join(project_id, node_root, file_path.replace("\\", "/")))
    return ("project-relative", relative)


def _path_basename(path: str) -> str:
    return path.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]


async def _read_node_disk_reference_state(
    gns3: "IGns3Client",
    project_id: str,
    node_name: str,
    disk_name: str,
    operation_parameters: dict[str, Any],
) -> tuple[
    dict[str, Any],
    dict[str, Any],
    dict[str, Any] | None,
    list[dict[str, Any]],
    list[str],
    bool | None,
    list[str],
    str,
]:
    current_user: Any = await gns3.get_current_user(max_response_bytes=64 * 1024)
    if not isinstance(current_user, dict) or current_user.get("is_superadmin") is not True:
        raise ValueError(
            "A complete cross-project QEMU disk reference scan requires a verified superadmin identity; "
            "the project inventory may be filtered for other API users"
        )

    projects: Any = await gns3.get_projects(
        max_response_bytes=_MAX_REFERENCE_RESPONSE_BYTES
    )
    if not isinstance(projects, list) or any(not isinstance(project, dict) for project in projects):
        raise ValueError("GNS3 project inventory response must be a JSON array of objects")
    if len(projects) > _MAX_REFERENCE_PROJECTS:
        raise ValueError("GNS3 project inventory exceeds the reference-scan safety limit")

    project_by_id: dict[str, dict[str, Any]] = {}
    for project in projects:
        raw_project_id = project.get("project_id", project.get("id"))
        if not isinstance(raw_project_id, str):
            raise ValueError("GNS3 project inventory contains a record without a project ID")
        try:
            normalized_project_id = str(UUID(raw_project_id))
        except (ValueError, TypeError, AttributeError):
            raise ValueError("GNS3 project inventory contains an invalid project ID") from None
        if normalized_project_id in project_by_id:
            raise ValueError("GNS3 project inventory contains duplicate project IDs")
        path = project.get("path")
        if path is not None and not isinstance(path, str):
            raise ValueError("GNS3 project inventory contains a non-string project path")
        project_by_id[normalized_project_id] = {**project, "project_id": normalized_project_id}
    if project_id not in project_by_id:
        raise ValueError("The current project is not visible in the GNS3 project inventory")

    node_lists: dict[str, list[dict[str, Any]]] = {}
    total_nodes = 0
    listed_project_ids = list(project_by_id)
    for offset in range(0, len(listed_project_ids), 8):
        project_batch = listed_project_ids[offset : offset + 8]
        node_batch = await asyncio.gather(
            *(
                gns3.get_nodes(
                    item, max_response_bytes=_MAX_REFERENCE_RESPONSE_BYTES
                )
                for item in project_batch
            )
        )
        for listed_project_id, raw_nodes in zip(project_batch, node_batch):
            if not isinstance(raw_nodes, list) or any(not isinstance(node, dict) for node in raw_nodes):
                raise ValueError("GNS3 node inventory must be a JSON array of objects for every visible project")
            node_lists[listed_project_id] = raw_nodes
            total_nodes += len(raw_nodes)
            if total_nodes > _MAX_REFERENCE_NODES:
                raise ValueError("GNS3 node inventory exceeds the reference-scan safety limit")

    current_nodes = node_lists[project_id]
    matching_nodes = [node for node in current_nodes if node.get("name") == node_name]
    if len(matching_nodes) != 1:
        raise ValueError("The requested QEMU node name is missing or ambiguous in the current project")
    node = matching_nodes[0]
    if node.get("node_type") != "qemu":
        raise ValueError("The requested node is not a QEMU node")
    node_id = node.get("node_id")
    if not isinstance(node_id, str):
        raise ValueError("GNS3 node inventory is missing a valid node_id")
    try:
        node_id = str(UUID(node_id))
    except (ValueError, TypeError, AttributeError):
        raise ValueError("GNS3 node inventory is missing a valid node_id") from None
    status = node.get("status")
    if not isinstance(status, str):
        raise ValueError("GNS3 node inventory is missing its runtime status")
    compute_id = node.get("compute_id")
    if not isinstance(compute_id, str) or not compute_id.strip():
        raise ValueError("GNS3 node inventory is missing its compute_id")

    target = {
        "node_id": node_id,
        "name": node_name,
        "node_type": "qemu",
        "status": status,
        "compute_id": compute_id,
    }
    raw_files: Any = await gns3.get_node_files(project_id, node_id, recursive=False)
    if not isinstance(raw_files, list) or len(raw_files) > _MAX_NODE_FILES:
        raise ValueError("GNS3 target node file inventory is invalid or exceeds its safety limit")
    files = [_safe_node_file(record) for record in raw_files]
    disk_matches = [record for record in files if record["filename"].casefold() == disk_name.casefold()]
    if len(disk_matches) != 1:
        raise ValueError("The requested disk is missing or ambiguous in the node file inventory")
    disk_file = disk_matches[0]
    sidecar_name = f"{disk_name}.md5sum"
    sidecar_matches = [record for record in files if record["filename"].casefold() == sidecar_name.casefold()]
    if len(sidecar_matches) > 1:
        raise ValueError("The disk MD5 sidecar is ambiguous in the node file inventory")
    sidecar_file = sidecar_matches[0] if sidecar_matches else None

    target_project = project_by_id[project_id]
    target_properties = _node_properties(node)
    target_path = _canonical_node_file_path(
        project_id, target_project.get("path"), node, disk_name
    )
    own_disk_slots: list[str] = []
    for field in _QEMU_DRIVE_FIELDS:
        value = target_properties.get(field)
        if value is None or value == "":
            continue
        if not isinstance(value, str):
            raise ValueError("QEMU disk slot properties contain a non-string reference")
        value_path = _canonical_node_file_path(project_id, target_project.get("path"), node, value)
        if value_path == target_path or _path_basename(value).casefold() == disk_name.casefold():
            own_disk_slots.append(field)

    target_options = target_properties.get("options")
    if target_options is not None and not isinstance(target_options, str):
        raise ValueError("The target QEMU options property cannot be interpreted during reference scanning")
    if isinstance(target_options, str) and disk_name.casefold() in target_options.casefold():
        own_disk_slots.append("options")

    linked_clone_value = target_properties.get("linked_clone")
    linked_clone = linked_clone_value if isinstance(linked_clone_value, bool) else None
    existing_filenames = {record["filename"].casefold() for record in files}
    linked_clone_overlays: list[str] = []
    if linked_clone is not False:
        for drive in ("hda", "hdb", "hdc", "hdd"):
            overlay = f"{drive}_disk.qcow2"
            if overlay.casefold() in existing_filenames:
                linked_clone_overlays.append(overlay)

    references: list[dict[str, Any]] = []
    scan_fingerprint: list[dict[str, Any]] = []
    target_compute = compute_id.casefold()
    for scanned_project_id, nodes in node_lists.items():
        scanned_project = project_by_id[scanned_project_id]
        for other in nodes:
            if other.get("node_type") != "qemu":
                continue
            other_id = other.get("node_id")
            if scanned_project_id == project_id and other_id == node_id:
                continue
            other_compute = other.get("compute_id")
            compute_mismatch = (
                isinstance(other_compute, str)
                and bool(other_compute.strip())
                and other_compute.casefold() != target_compute
            )
            properties = _node_properties(other)
            other_project_path = scanned_project.get("path")
            other_name = other.get("name") if isinstance(other.get("name"), str) else "unknown"
            safe_other_id = other_id if isinstance(other_id, str) else "unknown"
            for field in _QEMU_IMAGE_FIELDS:
                value = properties.get(field)
                if value is None or value == "":
                    continue
                if not isinstance(value, str):
                    raise ValueError("A QEMU image property cannot be interpreted during reference scanning")
                candidate_path = _canonical_node_file_path(
                    scanned_project_id, other_project_path, other, value
                )
                matches_target = (
                    candidate_path is not None
                    and target_path is not None
                    and candidate_path == target_path
                    and (not compute_mismatch or candidate_path[0] == "absolute")
                )
                uncertain_same_name = (
                    _path_basename(value).casefold() == disk_name.casefold()
                    and (
                        candidate_path is None
                        or target_path is None
                        or candidate_path[0] != target_path[0]
                        or (scanned_project_id != project_id and ".." in value.replace("\\", "/").split("/"))
                    )
                    and not compute_mismatch
                )
                if matches_target or uncertain_same_name:
                    reference = {
                        "project_id": scanned_project_id,
                        "node_id": safe_other_id,
                        "node_name": other_name,
                        "property": field,
                        "certainty": "exact_path" if matches_target else "possible_path",
                    }
                    references.append(reference)
                    scan_fingerprint.append({**reference, "path_key": candidate_path})
            options = properties.get("options")
            if options is not None and not isinstance(options, str):
                raise ValueError("A QEMU options property cannot be interpreted during reference scanning")
            exact_absolute_path_in_options = (
                target_path is not None
                and target_path[0] == "absolute"
                and target_path[1].casefold() in options.casefold()
                if isinstance(options, str)
                else False
            )
            if isinstance(options, str) and (
                (not compute_mismatch and disk_name.casefold() in options.casefold())
                or exact_absolute_path_in_options
            ):
                reference = {
                    "project_id": scanned_project_id,
                    "node_id": safe_other_id,
                    "node_name": other_name,
                    "property": "options",
                    "certainty": "possible_command_line_reference",
                }
                references.append(reference)
                scan_fingerprint.append({**reference, "options_sha256": hashlib.sha256(options.encode("utf-8")).hexdigest()})

    plan_data = {
        "project_id": project_id,
        "target": target,
        "disk_name": disk_name,
        "parameters": operation_parameters,
        "reference_scan_scope": "all_controller_projects_superadmin",
        "before_file": disk_file,
        "before_md5_sidecar": sidecar_file,
        "target_slots": own_disk_slots,
        "linked_clone": linked_clone,
        "linked_clone_overlays": linked_clone_overlays,
        "references": scan_fingerprint,
    }
    plan = json.dumps(plan_data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return (
        target,
        disk_file,
        sidecar_file,
        references,
        own_disk_slots,
        linked_clone,
        linked_clone_overlays,
        hashlib.sha256(plan.encode("utf-8")).hexdigest(),
    )


def _parse_images(raw: Any) -> list[ImageInfo]:
    if not isinstance(raw, list):
        raise ValueError("GNS3 image inventory response must be a JSON array")
    try:
        return [ImageInfo.model_validate(item) for item in raw]
    except ValidationError as exc:
        errors = [
            {key: value for key, value in item.items() if key in {"loc", "msg", "type"}}
            for item in exc.errors(include_input=False)
        ]
        raise ValueError(f"GNS3 image inventory contains invalid records: {errors}") from None


async def _read_image_state(
    gns3: "IGns3Client", image_name: str, payload: dict[str, Any]
) -> tuple[list[ImageInfo], list[dict[str, Any]], str]:
    raw: Any = await gns3.get_images(image_type="qemu", name=image_name)
    images = _parse_images(raw)
    matches = [
        image
        for image in images
        if image.image_type.casefold() == "qemu"
        and image.filename.casefold() == image_name.casefold()
    ]
    safe_matches = [_safe_image(image) for image in matches]
    plan_data = {
        "image_name": image_name,
        "parameters": payload,
        "existing_image_matches": safe_matches,
    }
    plan = json.dumps(plan_data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return images, safe_matches, hashlib.sha256(plan.encode("utf-8")).hexdigest()


async def qemu_image_create_impl(
    gns3: "IGns3Client",
    *,
    image_name: str,
    image_format: str,
    size_mb: int,
    preallocation: str | None = None,
    cluster_size: int | None = None,
    refcount_bits: int | None = None,
    lazy_refcounts: str | None = None,
    subformat: str | None = None,
    static: str | None = None,
    zeroed_grain: str | None = None,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview or create a blank QEMU image in the controller image catalog."""
    try:
        payload = _validate_payload(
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
        )
    except (TypeError, ValueError) as exc:
        return _error(
            "invalid_parameters",
            "One or more QEMU disk settings are invalid or outside the supported limits.",
            code=ErrorCode.INVALID_PARAMETER.value,
        )

    if not isinstance(confirm, bool):
        return _error("invalid_parameters", "confirm must be boolean", code=ErrorCode.INVALID_PARAMETER.value)
    if expected_plan_sha256 is not None and (
        not isinstance(expected_plan_sha256, str) or _SHA256.fullmatch(expected_plan_sha256) is None
    ):
        return _error(
            "invalid_parameters",
            "expected_plan_sha256 must be a 64-character SHA-256 hexadecimal value",
            code=ErrorCode.INVALID_PARAMETER.value,
        )

    try:
        _, existing, plan_sha256 = await _read_image_state(gns3, image_name, payload)
    except Exception as exc:
        return _error(
            "preflight_failed",
            "Unable to read the controller QEMU image inventory",
            error_type=type(exc).__name__,
            image_name=image_name,
        )

    warnings: list[str] = []
    if image_format == "raw":
        warnings.append("The controller may reject raw images when allow_raw_images is disabled.")
    if preallocation == "full":
        warnings.append("Full preallocation can consume approximately the full virtual disk size; free space is not checked by this API.")
    warnings.append("This creates an image in the controller's default QEMU image directory; it does not prove availability on a specific compute.")

    preview = {
        "status": "name_conflict" if existing else "preview",
        "operation": "create_blank_qemu_catalog_image",
        "target": {"scope": "controller_qemu_image_catalog", "filename": image_name},
        "parameters": payload,
        "virtual_size_mb": size_mb,
        "max_size_mb": _MAX_SIZE_MB,
        "existing_images": existing,
        "warnings": warnings,
        "plan_sha256": plan_sha256,
    }
    if existing:
        preview["message"] = "An image with this filename already exists in the QEMU image inventory. No request was sent."
        return _result(preview)
    if not confirm:
        return _result(preview)
    if expected_plan_sha256 is None:
        return _error(
            "confirmation_required",
            "Repeat with confirm=true and the plan_sha256 returned by the preview.",
            preview=preview,
        )
    if expected_plan_sha256.casefold() != plan_sha256.casefold():
        preview["status"] = "stale_plan"
        preview["message"] = "The QEMU image inventory changed after preview. Review the refreshed plan before confirming."
        return _result(preview)

    try:
        await gns3.create_qemu_image(image_name, payload)
    except Exception as exc:
        try:
            _, observed, _ = await _read_image_state(gns3, image_name, payload)
        except Exception as reconcile_exc:
            return _error(
                "creation_outcome_unknown",
                "The create request failed and the image inventory could not be reread. Inspect GNS3 before retrying.",
                image_name=image_name,
                request_error_type=type(exc).__name__,
                reconcile_error_type=type(reconcile_exc).__name__,
                plan_sha256=plan_sha256,
            )
        return _error(
            "image_present_after_request_error" if observed else "creation_not_observed",
            "The create request failed. The image was observed after the request; its origin is uncertain. Do not retry blindly."
            if observed
            else "The create request failed and no image with this filename was observed. Inspect GNS3 before retrying.",
            image_name=image_name,
            existing_images=observed,
            request_error_type=type(exc).__name__,
            plan_sha256=plan_sha256,
        )

    try:
        _, observed, _ = await _read_image_state(gns3, image_name, payload)
    except Exception as exc:
        return _error(
            "creation_accepted_unverified",
            "GNS3 accepted the create request, but the image inventory could not verify the result. Inspect GNS3 before retrying.",
            image_name=image_name,
            verification_error_type=type(exc).__name__,
            plan_sha256=plan_sha256,
        )
    if not observed:
        return _error(
            "creation_accepted_unverified",
            "GNS3 accepted the create request, but the image is not visible in the reread inventory. Inspect GNS3 before retrying.",
            image_name=image_name,
            plan_sha256=plan_sha256,
        )
    if len(observed) != 1:
        return _error(
            "creation_ambiguous",
            "GNS3 accepted the create request, but multiple matching QEMU catalog entries were observed. Inspect GNS3 before retrying.",
            image_name=image_name,
            observed_images=observed,
            plan_sha256=plan_sha256,
        )

    return _result(
        {
            "status": "created_and_verified",
            "operation": "create_blank_qemu_catalog_image",
            "target": {"scope": "controller_qemu_image_catalog", "filename": image_name},
            "image": observed[0],
            "warnings": warnings,
            "plan_sha256": plan_sha256,
        }
    )


async def qemu_node_disk_create_impl(
    gns3: "IGns3Client",
    current_project_id: str | None,
    *,
    node_name: str,
    disk_name: str,
    image_format: str,
    size_mb: int,
    preallocation: str | None = None,
    cluster_size: int | None = None,
    refcount_bits: int | None = None,
    lazy_refcounts: str | None = None,
    subformat: str | None = None,
    static: str | None = None,
    zeroed_grain: str | None = None,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview or create a blank disk in one QEMU node's working directory."""
    if not isinstance(current_project_id, str) or not current_project_id:
        return _error("project_not_found", "Open a GNS3 project before managing node-local QEMU disks")
    try:
        project_id = str(UUID(current_project_id))
    except (ValueError, TypeError, AttributeError):
        return _error("invalid_project", "The current GNS3 project identifier is invalid")
    try:
        payload = _validate_payload(
            image_name=disk_name,
            image_format=image_format,
            size_mb=size_mb,
            preallocation=preallocation,
            cluster_size=cluster_size,
            refcount_bits=refcount_bits,
            lazy_refcounts=lazy_refcounts,
            subformat=subformat,
            static=static,
            zeroed_grain=zeroed_grain,
        )
    except (TypeError, ValueError) as exc:
        return _error(
            "invalid_parameters",
            "One or more QEMU disk settings are invalid or outside the supported limits.",
            code=ErrorCode.INVALID_PARAMETER.value,
        )

    if not isinstance(node_name, str) or not node_name.strip():
        return _error("invalid_parameters", "node_name must be a non-empty exact node name")
    if not isinstance(confirm, bool):
        return _error("invalid_parameters", "confirm must be boolean", code=ErrorCode.INVALID_PARAMETER.value)
    if expected_plan_sha256 is not None and (
        not isinstance(expected_plan_sha256, str) or _SHA256.fullmatch(expected_plan_sha256) is None
    ):
        return _error(
            "invalid_parameters",
            "expected_plan_sha256 must be a 64-character SHA-256 hexadecimal value",
            code=ErrorCode.INVALID_PARAMETER.value,
        )

    try:
        safe_node, existing, plan_sha256 = await _read_node_disk_state(
            gns3, project_id, node_name, disk_name, payload
        )
    except Exception as exc:
        return _error(
            "preflight_failed",
            "Unable to verify the exact QEMU node and its working-directory file inventory. No request was sent.",
            project_id=project_id,
            node_name=node_name,
            error_type=type(exc).__name__,
        )

    if safe_node["status"] != "stopped":
        return _error(
            "node_not_stopped",
            "Node-local disk creation is allowed by this tool only when the QEMU node is stopped.",
            target={"project_id": project_id, **safe_node},
            observed_status=safe_node["status"],
        )

    warnings = [
        "This disk is created inside the selected node's working directory and is not a controller-catalog image.",
        "The tool requires the node to be stopped; GNS3 itself does not enforce this guard for disk creation.",
        "Disk free space is not checked by the GNS3 API; full preallocation may consume the requested virtual size.",
    ]
    if image_format == "raw":
        warnings.append("The controller may reject raw images when allow_raw_images is disabled.")
    preview = {
        "status": "name_conflict" if existing else "preview",
        "operation": "create_blank_qemu_node_disk",
        "target": {"project_id": project_id, **safe_node, "disk_name": disk_name},
        "parameters": payload,
        "virtual_size_mb": size_mb,
        "max_size_mb": _MAX_SIZE_MB,
        "existing_files": existing,
        "warnings": warnings,
        "plan_sha256": plan_sha256,
    }
    if existing:
        preview["message"] = "A file with this name already exists in the node working directory. No request was sent."
        return _result(preview)
    if not confirm:
        return _result(preview)
    if expected_plan_sha256 is None:
        return _error(
            "confirmation_required",
            "Repeat with confirm=true and the plan_sha256 returned by the preview.",
            preview=preview,
        )

    try:
        current_node, current_existing, current_plan_sha256 = await _read_node_disk_state(
            gns3, project_id, node_name, disk_name, payload
        )
    except Exception as exc:
        return _error(
            "preflight_failed",
            "Unable to repeat the QEMU node/file preflight. No request was sent.",
            project_id=project_id,
            node_name=node_name,
            error_type=type(exc).__name__,
        )
    if current_node["status"] != "stopped":
        return _error(
            "node_not_stopped",
            "The QEMU node is no longer stopped. No request was sent.",
            target={"project_id": project_id, **current_node},
            observed_status=current_node["status"],
        )
    if expected_plan_sha256.casefold() != current_plan_sha256.casefold():
        return _error(
            "stale_plan",
            "The node state or disk filename inventory changed after preview. Review the new plan before confirming.",
            target={"project_id": project_id, **current_node},
            existing_files=current_existing,
            plan_sha256=current_plan_sha256,
        )

    try:
        await gns3.create_qemu_node_disk_image(project_id, current_node["node_id"], disk_name, payload)
    except Exception as exc:
        try:
            _, observed, _ = await _read_node_disk_state(gns3, project_id, node_name, disk_name, payload)
        except Exception as reconcile_exc:
            return _error(
                "creation_outcome_unknown",
                "The create request failed and the node file inventory could not be reread. Inspect GNS3 before retrying.",
                project_id=project_id,
                node_name=node_name,
                disk_name=disk_name,
                request_error_type=type(exc).__name__,
                reconcile_error_type=type(reconcile_exc).__name__,
                plan_sha256=current_plan_sha256,
            )
        return _error(
            "disk_present_after_request_error" if observed else "creation_not_observed",
            "The request failed but the named file is present; its origin is uncertain. Do not retry blindly."
            if observed
            else "The request failed and the named file was not observed. Inspect GNS3 before retrying.",
            project_id=project_id,
            node_name=node_name,
            disk_name=disk_name,
            observed_files=observed,
            request_error_type=type(exc).__name__,
            plan_sha256=current_plan_sha256,
        )

    try:
        _, observed, _ = await _read_node_disk_state(gns3, project_id, node_name, disk_name, payload)
    except Exception as exc:
        return _error(
            "creation_accepted_unverified",
            "GNS3 accepted the create request, but the node file inventory could not verify the disk. Inspect GNS3 before retrying.",
            project_id=project_id,
            node_name=node_name,
            disk_name=disk_name,
            verification_error_type=type(exc).__name__,
            plan_sha256=current_plan_sha256,
        )
    if not observed:
        return _error(
            "creation_accepted_unverified",
            "GNS3 accepted the create request, but the named file is not visible in the reread inventory. Inspect GNS3 before retrying.",
            project_id=project_id,
            node_name=node_name,
            disk_name=disk_name,
            plan_sha256=current_plan_sha256,
        )
    if len(observed) != 1:
        return _error(
            "creation_ambiguous",
            "GNS3 accepted the create request, but multiple matching filenames were observed. Inspect GNS3 before retrying.",
            project_id=project_id,
            node_name=node_name,
            disk_name=disk_name,
            observed_files=observed,
            plan_sha256=current_plan_sha256,
        )
    return _result(
        {
            "status": "created_and_verified",
            "operation": "create_blank_qemu_node_disk",
            "target": {"project_id": project_id, **current_node, "disk_name": disk_name},
            "file": observed[0],
            "warnings": warnings,
            "plan_sha256": current_plan_sha256,
        }
    )


async def qemu_node_disk_resize_impl(
    gns3: "IGns3Client",
    current_project_id: str | None,
    *,
    node_name: str,
    disk_name: str,
    extend_mb: int,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview or extend one unshared QEMU node-local disk by a positive MiB amount."""
    if not isinstance(current_project_id, str) or not current_project_id:
        return _error("project_not_found", "Open a GNS3 project before managing node-local QEMU disks")
    try:
        project_id = str(UUID(current_project_id))
    except (ValueError, TypeError, AttributeError):
        return _error("invalid_project", "The current GNS3 project identifier is invalid")
    if not isinstance(node_name, str) or not node_name.strip():
        return _error("invalid_parameters", "node_name must be a non-empty exact node name")
    if (
        not isinstance(disk_name, str)
        or _IMAGE_NAME.fullmatch(disk_name) is None
        or disk_name in {".", ".."}
    ):
        return _error(
            "invalid_parameters",
            "disk_name must be a safe filename-only ASCII basename",
            code=ErrorCode.INVALID_PARAMETER.value,
        )
    if type(extend_mb) is not int or not 1 <= extend_mb <= _MAX_SIZE_MB:
        return _error(
            "invalid_parameters",
            f"extend_mb must be an integer from 1 to {_MAX_SIZE_MB} MiB",
            code=ErrorCode.INVALID_PARAMETER.value,
        )
    if not isinstance(confirm, bool):
        return _error("invalid_parameters", "confirm must be boolean", code=ErrorCode.INVALID_PARAMETER.value)
    if expected_plan_sha256 is not None and (
        not isinstance(expected_plan_sha256, str) or _SHA256.fullmatch(expected_plan_sha256) is None
    ):
        return _error(
            "invalid_parameters",
            "expected_plan_sha256 must be a 64-character SHA-256 hexadecimal value",
            code=ErrorCode.INVALID_PARAMETER.value,
        )

    async def read_state():
        return await _read_node_disk_reference_state(
            gns3, project_id, node_name, disk_name, {"extend": extend_mb}
        )

    try:
        target, disk_file, _, references, own_slots, linked_clone, overlays, plan_sha256 = await read_state()
    except Exception as exc:
        return _error(
            "preflight_failed",
            "Unable to verify the QEMU node, disk file, or complete controller-wide reference scope. No request was sent.",
            project_id=project_id,
            node_name=node_name,
            disk_name=disk_name,
            error_type=type(exc).__name__,
        )
    if target["status"] != "stopped":
        return _error(
            "node_not_stopped",
            "Node-local disk resize is allowed by this tool only when the QEMU node is stopped.",
            target={"project_id": project_id, **target, "disk_name": disk_name},
            observed_status=target["status"],
        )
    if references:
        return _error(
            "disk_referenced_elsewhere",
            "The disk is referenced by another QEMU node or may be referenced through custom options. No request was sent.",
            target={"project_id": project_id, **target, "disk_name": disk_name},
            references=references,
            scanned_scope="all_controller_projects_verified_superadmin",
        )
    if linked_clone is True and overlays:
        return _error(
            "linked_clone_overlay_present",
            "A linked-clone overlay exists in the selected node. The public file inventory cannot prove its backing relationship, so resize is blocked.",
            target={"project_id": project_id, **target, "disk_name": disk_name},
            reference_fields=own_slots,
            overlay_filenames=overlays,
        )
    if linked_clone is None and overlays:
        return _error(
            "linked_clone_state_unknown",
            "A possible linked-clone overlay exists but the node's linked_clone property is unavailable. No request was sent.",
            target={"project_id": project_id, **target, "disk_name": disk_name},
            possible_overlay_filenames=overlays,
        )

    warnings = [
        "The extension is additive in MiB; this tool does not shrink the disk.",
        "GNS3 lists file size and timestamps, not virtual disk capacity. A successful PUT and file-list reconciliation cannot prove the resulting virtual size.",
        "Reference scanning requires a verified GNS3 superadmin because non-superadmin project listings may be filtered. Filesystem aliases cannot be ruled out.",
    ]
    if own_slots:
        warnings.append("The target node configuration references this disk through the listed QEMU field(s); it must remain stopped during the operation.")
    preview = {
        "status": "preview",
        "operation": "extend_qemu_node_disk",
        "target": {"project_id": project_id, **target, "disk_name": disk_name},
        "current_file": disk_file,
        "current_virtual_capacity_mb": None,
        "extend_mb": extend_mb,
        "max_extension_mb": _MAX_SIZE_MB,
        "references_on_target_node": own_slots,
        "reference_scan": {
            "status": "clear_for_visible_projects",
            "scope": "all_controller_projects_verified_superadmin",
            "other_node_references": references,
        },
        "warnings": warnings,
        "plan_sha256": plan_sha256,
    }
    if not confirm:
        return _result(preview)
    if expected_plan_sha256 is None:
        return _error(
            "confirmation_required",
            "Repeat with confirm=true and the plan_sha256 returned by the preview.",
            preview=preview,
        )

    try:
        current_target, current_file, _, current_references, current_slots, current_linked_clone, current_overlays, current_plan_sha256 = await read_state()
    except Exception as exc:
        return _error(
            "preflight_failed",
            "Unable to repeat the disk/reference preflight. No request was sent.",
            project_id=project_id,
            node_name=node_name,
            disk_name=disk_name,
            error_type=type(exc).__name__,
        )
    if current_target["status"] != "stopped":
        return _error(
            "node_not_stopped",
            "The QEMU node is no longer stopped. No request was sent.",
            target={"project_id": project_id, **current_target, "disk_name": disk_name},
            observed_status=current_target["status"],
        )
    if current_references:
        return _error(
            "disk_referenced_elsewhere",
            "A QEMU disk reference appeared after preview. No request was sent.",
            target={"project_id": project_id, **current_target, "disk_name": disk_name},
            references=current_references,
        )
    if current_linked_clone is True and current_overlays:
        return _error(
            "linked_clone_overlay_present",
            "A linked-clone overlay appeared after preview. No request was sent.",
            target={"project_id": project_id, **current_target, "disk_name": disk_name},
            overlay_filenames=current_overlays,
        )
    if current_linked_clone is None and current_overlays:
        return _error(
            "linked_clone_state_unknown",
            "A possible linked-clone overlay exists but the node's linked_clone property is unavailable. No request was sent.",
            target={"project_id": project_id, **current_target, "disk_name": disk_name},
            possible_overlay_filenames=current_overlays,
        )
    if expected_plan_sha256.casefold() != current_plan_sha256.casefold():
        return _error(
            "stale_plan",
            "The node, file metadata, or reference inventory changed after preview. Review the refreshed plan before confirming.",
            target={"project_id": project_id, **current_target, "disk_name": disk_name},
            current_file=current_file,
            plan_sha256=current_plan_sha256,
        )

    try:
        await gns3.resize_qemu_node_disk_image(
            project_id, current_target["node_id"], disk_name, extend_mb
        )
    except Exception as exc:
        try:
            observed_target, observed_file, _, observed_references, _, _, _, _ = await read_state()
            _require_same_node_identity(current_target, observed_target)
        except Exception as reconcile_exc:
            return _error(
                "resize_outcome_unknown",
                "The resize request failed and the node file inventory could not be reread. Inspect GNS3 before retrying.",
                project_id=project_id,
                node_name=node_name,
                disk_name=disk_name,
                request_error_type=type(exc).__name__,
                reconcile_error_type=type(reconcile_exc).__name__,
                plan_sha256=current_plan_sha256,
            )
        return _error(
            "resize_outcome_unknown",
            "The resize request failed. The named file remains present, but the virtual capacity is not observable; inspect GNS3 before retrying.",
            project_id=project_id,
            node_name=node_name,
            disk_name=disk_name,
            file_after_request=observed_file,
            possible_references_after_request=observed_references,
            request_error_type=type(exc).__name__,
            plan_sha256=current_plan_sha256,
        )

    try:
        after_target, after_file, _, after_references, _, _, _, _ = await read_state()
        _require_same_node_identity(current_target, after_target)
    except Exception as exc:
        return _error(
            "resize_accepted_unverified",
            "GNS3 accepted the resize request, but the node file/reference inventory could not verify the result. Inspect GNS3 before retrying.",
            project_id=project_id,
            node_name=node_name,
            disk_name=disk_name,
            after_status="unknown",
            verification_error_type=type(exc).__name__,
            logical_capacity_verified=False,
            plan_sha256=current_plan_sha256,
        )
    file_metadata_changed = current_file != after_file
    post_resize_warnings: list[str] = []
    if after_target["status"] != "stopped":
        post_resize_warnings.append("The node was no longer stopped during post-operation reconciliation.")
    if after_references:
        post_resize_warnings.append("A possible external QEMU reference was observed after the resize request.")
    return _result(
        {
            "status": "resize_accepted_file_observed" if after_target["status"] == "stopped" else "resize_accepted_state_changed",
            "operation": "extend_qemu_node_disk",
            "target": {"project_id": project_id, **after_target, "disk_name": disk_name},
            "extend_mb": extend_mb,
            "file_before": current_file,
            "file_after": after_file,
            "file_metadata_changed": file_metadata_changed,
            "other_node_references_after_request": after_references,
            "logical_capacity_verified": False,
            "warnings": post_resize_warnings,
            "message": "The GNS3 PUT was accepted and the disk file is present in the node inventory. The public API does not expose its virtual capacity, so inspect the VM/disk before relying on the requested size.",
            "plan_sha256": current_plan_sha256,
        }
    )


async def qemu_node_disk_delete_impl(
    gns3: "IGns3Client",
    current_project_id: str | None,
    *,
    node_name: str,
    disk_name: str,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview or delete an unreferenced QEMU node-local disk."""
    if not isinstance(current_project_id, str) or not current_project_id:
        return _error("project_not_found", "Open a GNS3 project before managing node-local QEMU disks")
    try:
        project_id = str(UUID(current_project_id))
    except (ValueError, TypeError, AttributeError):
        return _error("invalid_project", "The current GNS3 project identifier is invalid")
    if not isinstance(node_name, str) or not node_name.strip():
        return _error("invalid_parameters", "node_name must be a non-empty exact node name")
    if (
        not isinstance(disk_name, str)
        or _IMAGE_NAME.fullmatch(disk_name) is None
        or disk_name in {".", ".."}
    ):
        return _error(
            "invalid_parameters",
            "disk_name must be a safe filename-only ASCII basename",
            code=ErrorCode.INVALID_PARAMETER.value,
        )
    if not isinstance(confirm, bool):
        return _error("invalid_parameters", "confirm must be boolean", code=ErrorCode.INVALID_PARAMETER.value)
    if expected_plan_sha256 is not None and (
        not isinstance(expected_plan_sha256, str) or _SHA256.fullmatch(expected_plan_sha256) is None
    ):
        return _error(
            "invalid_parameters",
            "expected_plan_sha256 must be a 64-character SHA-256 hexadecimal value",
            code=ErrorCode.INVALID_PARAMETER.value,
        )

    async def read_state():
        return await _read_node_disk_reference_state(
            gns3, project_id, node_name, disk_name, {"operation": "delete"}
        )

    def blocking_state(
        target: dict[str, Any], references: list[dict[str, Any]], own_references: list[str],
        linked_clone: bool | None, overlays: list[str],
    ) -> dict[str, Any] | None:
        if target["status"] != "stopped":
            return {
                "status": "node_not_stopped",
                "message": "Node-local disk deletion is allowed only when the QEMU node is stopped.",
                "observed_status": target["status"],
            }
        if references or own_references:
            return {
                "status": "disk_referenced",
                "message": "The disk is referenced by the target QEMU node or another QEMU node in the complete controller-wide scan. No DELETE was sent.",
                "target_references": own_references,
                "other_node_references": references,
            }
        if linked_clone is True and overlays:
            return {
                "status": "linked_clone_overlay_present",
                "message": "A linked-clone overlay exists in the target node; its backing relation cannot be proven safe for deletion.",
                "overlay_filenames": overlays,
            }
        if linked_clone is None and overlays:
            return {
                "status": "linked_clone_state_unknown",
                "message": "A possible linked-clone overlay exists but linked_clone is unavailable. No DELETE was sent.",
                "possible_overlay_filenames": overlays,
            }
        return None

    try:
        target, disk_file, sidecar_file, references, own_references, linked_clone, overlays, plan_sha256 = await read_state()
    except Exception as exc:
        return _error(
            "preflight_failed",
            "Unable to verify the target file or complete controller-wide QEMU reference scope. No request was sent.",
            project_id=project_id,
            node_name=node_name,
            disk_name=disk_name,
            error_type=type(exc).__name__,
        )
    blocker = blocking_state(target, references, own_references, linked_clone, overlays)
    if blocker:
        return _error(
            blocker.pop("status"),
            blocker.pop("message"),
            target={"project_id": project_id, **target, "disk_name": disk_name},
            **blocker,
        )

    warnings = [
        "GNS3 DELETE removes the disk file and its .md5sum sidecar when present.",
        "Reference scanning requires a verified GNS3 superadmin; filesystem aliases cannot be ruled out.",
        "GNS3 exposes no conditional delete token, so another client could add a reference between the final scan and DELETE.",
    ]
    preview = {
        "status": "preview",
        "operation": "delete_qemu_node_disk",
        "target": {"project_id": project_id, **target, "disk_name": disk_name},
        "file": disk_file,
        "md5_sidecar": sidecar_file,
        "reference_scan": {
            "status": "clear_for_visible_projects",
            "scope": "all_controller_projects_verified_superadmin",
            "target_references": own_references,
            "other_node_references": references,
        },
        "warnings": warnings,
        "plan_sha256": plan_sha256,
    }
    if not confirm:
        return _result(preview)
    if expected_plan_sha256 is None:
        return _error(
            "confirmation_required",
            "Repeat with confirm=true and the plan_sha256 returned by the preview.",
            preview=preview,
        )

    try:
        current_target, current_file, current_sidecar, current_references, current_own_references, current_linked_clone, current_overlays, current_plan_sha256 = await read_state()
    except Exception as exc:
        return _error(
            "preflight_failed",
            "Unable to repeat the disk/reference preflight. No request was sent.",
            project_id=project_id,
            node_name=node_name,
            disk_name=disk_name,
            error_type=type(exc).__name__,
        )
    blocker = blocking_state(current_target, current_references, current_own_references, current_linked_clone, current_overlays)
    if blocker:
        return _error(
            blocker.pop("status"),
            blocker.pop("message"),
            target={"project_id": project_id, **current_target, "disk_name": disk_name},
            **blocker,
        )
    if expected_plan_sha256.casefold() != current_plan_sha256.casefold():
        return _error(
            "stale_plan",
            "The node, disk/sidecar metadata, or reference inventory changed after preview. Review the refreshed plan before confirming.",
            target={"project_id": project_id, **current_target, "disk_name": disk_name},
            file=current_file,
            md5_sidecar=current_sidecar,
            plan_sha256=current_plan_sha256,
        )

    try:
        await gns3.delete_qemu_node_disk_image(project_id, current_target["node_id"], disk_name)
    except Exception as exc:
        try:
            post_target, _, _ = await _read_node_disk_state(
                gns3, project_id, node_name, disk_name, {"operation": "delete"}
            )
            _require_same_node_identity(current_target, post_target)
            post_files_raw = await gns3.get_node_files(project_id, post_target["node_id"], recursive=False)
            if not isinstance(post_files_raw, list) or len(post_files_raw) > _MAX_NODE_FILES:
                raise ValueError("GNS3 post-delete file inventory is invalid")
            post_files = [_safe_node_file(record) for record in post_files_raw]
            remaining_disk = [item for item in post_files if item["filename"].casefold() == disk_name.casefold()]
            remaining_sidecar = [item for item in post_files if item["filename"].casefold() == f"{disk_name}.md5sum".casefold()]
        except Exception as reconcile_exc:
            return _error(
                "delete_outcome_unknown",
                "The DELETE request failed and the node file inventory could not be reread. Inspect GNS3 before retrying.",
                project_id=project_id,
                node_name=node_name,
                disk_name=disk_name,
                request_error_type=type(exc).__name__,
                reconcile_error_type=type(reconcile_exc).__name__,
                plan_sha256=current_plan_sha256,
            )
        return _error(
            "absent_after_request_error" if not remaining_disk and not remaining_sidecar else "delete_outcome_unknown",
            "The request failed but the disk and sidecar are absent; their origin is uncertain. Do not retry blindly."
            if not remaining_disk and not remaining_sidecar
            else "The DELETE request failed and the disk or sidecar remains present. Inspect GNS3 before retrying.",
            project_id=project_id,
            node_name=node_name,
            disk_name=disk_name,
            remaining_files=remaining_disk + remaining_sidecar,
            request_error_type=type(exc).__name__,
            plan_sha256=current_plan_sha256,
        )

    try:
        post_target, _, _ = await _read_node_disk_state(
            gns3, project_id, node_name, disk_name, {"operation": "delete"}
        )
        _require_same_node_identity(current_target, post_target)
        post_files_raw = await gns3.get_node_files(project_id, post_target["node_id"], recursive=False)
        if not isinstance(post_files_raw, list) or len(post_files_raw) > _MAX_NODE_FILES:
            raise ValueError("GNS3 post-delete file inventory is invalid")
        post_files = [_safe_node_file(record) for record in post_files_raw]
        remaining_disk = [item for item in post_files if item["filename"].casefold() == disk_name.casefold()]
        remaining_sidecar = [item for item in post_files if item["filename"].casefold() == f"{disk_name}.md5sum".casefold()]
    except Exception as exc:
        return _error(
            "delete_accepted_unverified",
            "GNS3 accepted the DELETE request, but the node file inventory could not verify the result.",
            project_id=project_id,
            node_name=node_name,
            disk_name=disk_name,
            verification_error_type=type(exc).__name__,
            plan_sha256=current_plan_sha256,
        )
    if remaining_disk or remaining_sidecar:
        return _error(
            "delete_accepted_unverified",
            "GNS3 accepted the DELETE request, but the disk or its sidecar remains visible in the node file inventory.",
            target={"project_id": project_id, **post_target, "disk_name": disk_name},
            remaining_files=remaining_disk + remaining_sidecar,
            plan_sha256=current_plan_sha256,
        )
    return _result(
        {
            "status": "deleted_and_verified",
            "operation": "delete_qemu_node_disk",
            "target": {"project_id": project_id, **post_target, "disk_name": disk_name},
            "disk_absent": True,
            "md5_sidecar_absent": True,
            "reference_scan_scope": "all_controller_projects_verified_superadmin",
            "warnings": warnings,
            "plan_sha256": current_plan_sha256,
        }
    )
