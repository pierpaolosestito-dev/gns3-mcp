"""Read-only preflight for candidate GNS3 nodes and their prerequisites."""

import asyncio
import json
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from error_utils import create_error_response, redacted_exception_summary
from models import (
    ComputeDockerImageInfo,
    ComputeNetworkInterfaceInfo,
    ComputeVMwareVMInfo,
    ComputeVirtualBoxVMInfo,
    ErrorCode,
)
from json_property_models import JSONProperties
from tools.lab_inventory_tools import (
    _bounded_object_list,
    _collect,
    _inventory_models,
    _object_list,
    _safe_compute,
    _safe_image,
    _safe_mapping,
    _safe_template,
)
from tools.network_template_tools import _cloud_interface_preflight

if TYPE_CHECKING:
    from interfaces import IAppContext, IGns3Client


_PREFLIGHT_OVERRIDE_KEYS = frozenset(
    {
        "ram",
        "cpus",
        "maxcpus",
        "hda_disk_image",
        "hdb_disk_image",
        "hdc_disk_image",
        "hdd_disk_image",
        "cdrom_image",
        "cdrom2_image",
        "cdrom_image2",
        "kernel_image",
        "initrd",
        "bios_image",
        "path",
        "image",
        "vmname",
        "vmx_path",
        "ports_mapping",
    }
)
_IMAGE_REFERENCE_KEYS = frozenset(
    {
        "hda_disk_image",
        "hdb_disk_image",
        "hdc_disk_image",
        "hdd_disk_image",
        "cdrom_image",
        "cdrom2_image",
        "cdrom_image2",
        "kernel_image",
        "initrd",
        "bios_image",
        "path",
        "image",
        "vmname",
        "vmx_path",
    }
)
_LAB_PREFLIGHT_RESPONSE_BYTES = 4 * 1024 * 1024
_LAB_PREFLIGHT_INPUT_BYTES = 2 * 1024 * 1024
_LAB_PREFLIGHT_OUTPUT_BYTES = 4 * 1024 * 1024
_LAB_PREFLIGHT_RECORDS = 20_000
_LAB_PREFLIGHT_DEADLINE_SECONDS = 120.0
_LAB_PREFLIGHT_LIMITATIONS = (
    "The tool checks current prerequisites and does not create/open projects, nodes, links, or templates.",
    "prerequisites_observed is not a guarantee that a node will start, stay running, or be guest-configured.",
    (
        "On v3, non-Docker image catalogs are controller-scoped and do not prove file presence on a compute; "
        "on v2, per-compute filename inventory does not prove readability or checksum."
    ),
    "Compute usage percentages and raw memory/disk capabilities do not identify reserved or free capacity.",
    "A separate link preflight checks current-project nodes and ports; this tool does not validate topology links.",
)


def preflight_property_overrides(properties: Any) -> dict[str, Any]:
    """Keep only bounded resource, image, and Cloud mapping values relevant to readiness."""
    if not isinstance(properties, dict):
        return {}
    return {
        key: value
        for key, value in properties.items()
        if isinstance(key, str) and key in _PREFLIGHT_OVERRIDE_KEYS
    }


def _effective_template(
    template: dict[str, Any], overrides: dict[str, Any]
) -> dict[str, Any]:
    overrides = {
        key: value for key, value in overrides.items() if value is not None and value != {}
    }
    if not overrides:
        return template
    effective = dict(template)
    properties = dict(template.get("safe_properties") or {})
    properties.update(
        {key: value for key, value in overrides.items() if key != "ports_mapping"}
    )
    effective["safe_properties"] = properties

    references = dict(template.get("asset_references") or {})
    for key in _IMAGE_REFERENCE_KEYS.intersection(overrides):
        value = overrides[key]
        if value in (None, ""):
            references.pop(key, None)
        else:
            references[key] = value
    effective["asset_references"] = references
    if "ports_mapping" in overrides:
        effective["ports_mapping"] = _safe_mapping(overrides["ports_mapping"])
    return effective


class LabNodeCandidate(BaseModel):
    """One desired node identity and its explicit template/compute targets."""

    node_name: str = Field(min_length=1, max_length=128)
    template_id: str = Field(min_length=1, max_length=255)
    compute_id: str = Field(min_length=1, max_length=255)
    properties: JSONProperties = Field(default_factory=JSONProperties)

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True, hide_input_in_errors=True)

    @field_validator("properties")
    @classmethod
    def validate_properties(cls, value: JSONProperties) -> JSONProperties:
        properties = value.model_dump(mode="python")
        if len(properties) > 32 or any(key not in _PREFLIGHT_OVERRIDE_KEYS for key in properties):
            raise ValueError("properties may contain at most 32 supported readiness override keys")
        mapping = properties.get("ports_mapping")
        if mapping is not None and (not isinstance(mapping, list) or len(mapping) > 64):
            raise ValueError("ports_mapping must be a list of at most 64 entries")
        try:
            encoded = json.dumps(
                properties,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            ).encode("utf-8")
        except (TypeError, ValueError, OverflowError) as exc:
            raise ValueError("properties must be JSON-compatible readiness overrides") from exc
        if len(encoded) > 64 * 1024:
            raise ValueError("properties exceeds the 64 KiB preflight input limit")
        return value


def _error(message: str, details: str, code: ErrorCode = ErrorCode.GNS3_API_ERROR) -> str:
    return create_error_response(
        error=message,
        error_code=code.value,
        details=details,
        suggested_action=(
            "Use lab_inventory and the specialized template/compute inventory tools to select exact IDs, "
            "then retry this read-only preflight."
        ),
    )


def _convert_templates(raw: Any) -> list[dict[str, Any]]:
    records = _bounded_object_list(raw, "template inventory", _LAB_PREFLIGHT_RECORDS)
    return [_safe_template(item) for item in records]


def _convert_images(raw: Any) -> list[dict[str, Any]]:
    records = _bounded_object_list(raw, "image inventory", _LAB_PREFLIGHT_RECORDS)
    return [_safe_image(item) for item in records]


def _convert_compute_emulator_images(raw: Any) -> list[dict[str, str]]:
    records = _bounded_object_list(raw, "compute emulator image inventory", _LAB_PREFLIGHT_RECORDS)
    images: list[dict[str, str]] = []
    for record in records:
        filename = record.get("filename")
        if not isinstance(filename, str) or not filename or len(filename) > 4096:
            raise ValueError("Compute emulator image record has no bounded filename")
        images.append({"filename": filename})
    return images


def _legacy_emulator_for_template(template_type: Any) -> str | None:
    return {"qemu": "qemu", "dynamips": "dynamips", "iou": "iou"}.get(
        str(template_type).casefold()
    )


def _legacy_image_match_state(
    expected_path: str, images: list[dict[str, str]]
) -> tuple[str, list[dict[str, str]]]:
    expected = expected_path.replace("\\", "/")
    expected_basename = expected.rsplit("/", 1)[-1]
    exact_matches = [
        image
        for image in images
        if image["filename"].replace("\\", "/") == expected
    ]
    if exact_matches:
        return "exact", exact_matches
    basename_matches = [
        image
        for image in images
        if image["filename"].replace("\\", "/").rsplit("/", 1)[-1]
        == expected_basename
    ]
    if basename_matches:
        return "path_mismatch", basename_matches
    return "missing", []


def _convert_compute(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError("GNS3 compute detail must be an object")
    return _safe_compute(raw)


def _convert_docker(raw: Any) -> list[dict[str, Any]]:
    return _inventory_models(raw, ComputeDockerImageInfo)


def _convert_virtualbox(raw: Any) -> list[dict[str, Any]]:
    return _inventory_models(raw, ComputeVirtualBoxVMInfo)


def _convert_vmware(raw: Any) -> list[dict[str, Any]]:
    return _inventory_models(raw, ComputeVMwareVMInfo)


def _convert_interfaces(raw: Any) -> list[dict[str, Any]]:
    return [
        ComputeNetworkInterfaceInfo.model_validate(item).model_dump(
            mode="json", exclude_none=False
        )
        for item in _bounded_object_list(
            raw, "network interface inventory", _LAB_PREFLIGHT_RECORDS
        )
    ]


def _candidate_check(
    name: str,
    status: Literal["pass", "blocked", "unknown", "not_applicable"],
    evidence: Literal["observed", "estimated", "unknown"],
    message: str,
    **details: Any,
) -> dict[str, Any]:
    return {
        "check": name,
        "status": status,
        "evidence": evidence,
        "message": message,
        **details,
    }


def _candidate_status(checks: list[dict[str, Any]]) -> str:
    if any(check["status"] == "blocked" for check in checks):
        return "blocked"
    if any(check["status"] == "unknown" for check in checks):
        return "unknown"
    return "prerequisites_observed"


def _source_summary(source: dict[str, Any]) -> dict[str, Any]:
    """Keep provenance and result counts without echoing full inventories twice."""
    fields = (
        "status",
        "evidence",
        "observed_at",
        "api",
        "scope",
        "count",
        "error_type",
        "message",
    )
    return {key: source[key] for key in fields if key in source}


def _bounded_preflight_json(payload: dict[str, Any]) -> str | None:
    encoder = json.JSONEncoder(ensure_ascii=False, allow_nan=False, indent=2)
    chunks: list[str] = []
    byte_count = 0
    try:
        for chunk in encoder.iterencode(payload):
            byte_count += len(chunk.encode("utf-8"))
            if byte_count > _LAB_PREFLIGHT_OUTPUT_BYTES:
                return None
            chunks.append(chunk)
    except (TypeError, ValueError, UnicodeError, RecursionError):
        return None
    return "".join(chunks)


def _preflight_output_limit_payload(response: dict[str, Any]) -> dict[str, Any]:
    candidates = []
    for candidate in response["candidates"]:
        checks = candidate["checks"]
        candidates.append(
            {
                "index": candidate["index"],
                "node_name": candidate["node_name"],
                "template_id": candidate["template_id"],
                "compute_id": candidate["compute_id"],
                "status": candidate["status"],
                "check_count": len(checks),
                "check_summaries": [
                    {
                        "check": check["check"],
                        "status": check["status"],
                        "evidence": check["evidence"],
                    }
                    for check in checks
                ],
                "check_details_omitted": True,
            }
        )
    return {
        "status": "partial",
        "read_only": True,
        "collected_at": response["collected_at"],
        "output_truncated": True,
        "output_byte_limit": _LAB_PREFLIGHT_OUTPUT_BYTES,
        "candidates": candidates,
        "sources": response["sources"],
        "interpretation_limits": response["interpretation_limits"],
    }


def _needed_controller_images(template: dict[str, Any]) -> list[dict[str, str]]:
    if not isinstance(template, dict):
        return []
    template_type = template.get("template_type")
    references = template.get("asset_references") or {}
    slots: list[tuple[str, str]] = []
    if template_type == "qemu":
        for key in (
            "hda_disk_image",
            "hdb_disk_image",
            "hdc_disk_image",
            "hdd_disk_image",
            "cdrom_image",
            "cdrom2_image",
            "cdrom_image2",
            "kernel_image",
            "initrd",
            "bios_image",
        ):
            value = references.get(key)
            if isinstance(value, str) and value:
                slots.append((key, value))
        image_type = "qemu"
    elif template_type == "dynamips":
        value = references.get("image")
        if isinstance(value, str) and value:
            slots.append(("image", value))
        image_type = "ios"
    elif template_type == "iou":
        value = references.get("path")
        if isinstance(value, str) and value:
            slots.append(("path", value))
        image_type = "iou"
    else:
        return []
    return [{"slot": slot, "path": path, "image_type": image_type} for slot, path in slots]


def _is_printable(value: str) -> bool:
    return not any(ord(char) < 32 or ord(char) == 127 for char in value)


async def lab_preflight_for_client_impl(
    gns3: "IGns3Client", candidates: list[LabNodeCandidate] | list[dict[str, Any]]
) -> str:
    """Check candidate node template/compute/asset prerequisites without mutations."""
    if not isinstance(candidates, list) or not 1 <= len(candidates) <= 32:
        return _error(
            "Invalid node candidates",
            "candidates must contain between 1 and 32 node objects.",
            ErrorCode.INVALID_PARAMETER,
        )

    try:
        raw_candidates = [
            candidate.model_dump(mode="json", exclude_unset=True)
            if isinstance(candidate, LabNodeCandidate)
            else candidate
            for candidate in candidates
        ]
        input_size = len(
            json.dumps(
                raw_candidates,
                ensure_ascii=False,
                allow_nan=False,
                separators=(",", ":"),
            ).encode("utf-8")
        )
    except (TypeError, ValueError, UnicodeError, RecursionError):
        return _error(
            "Invalid node candidates",
            "Candidates must be a finite, bounded JSON array.",
            ErrorCode.INVALID_PARAMETER,
        )
    if input_size > _LAB_PREFLIGHT_INPUT_BYTES:
        return _error(
            "Candidate input exceeds its limit",
            "Combined candidate JSON exceeds 2 MiB.",
            ErrorCode.INVALID_PARAMETER,
        )

    parsed: list[LabNodeCandidate] = []
    errors: list[dict[str, Any]] = []
    for index, candidate in enumerate(candidates):
        try:
            item = (
                candidate
                if isinstance(candidate, LabNodeCandidate)
                else LabNodeCandidate.model_validate(candidate)
            )
            if not all(_is_printable(value) for value in (item.node_name, item.template_id, item.compute_id)):
                raise ValueError("candidate identifiers must not contain control characters")
            parsed.append(item)
        except (ValidationError, ValueError, TypeError) as exc:
            if isinstance(exc, ValidationError):
                issues = exc.errors(include_input=False)
                safe_errors = [
                    {key: value for key, value in issue.items() if key in {"loc", "msg", "type"}}
                    for issue in issues[:64]
                ]
                omitted_error_count = max(0, len(issues) - len(safe_errors))
            else:
                safe_errors = [
                    {"message": redacted_exception_summary(exc, label="Candidate validation")}
                ]
                omitted_error_count = 0
            errors.append(
                {
                    "index": index,
                    "errors": safe_errors,
                    "omitted_error_count": omitted_error_count,
                }
            )
    if errors:
        return _error(
            "Invalid node candidate fields",
            json.dumps(errors, ensure_ascii=False),
            ErrorCode.INVALID_PARAMETER,
        )
    duplicate_names: set[str] = set()
    names_seen: set[str] = set()
    for item in parsed:
        normalized = item.node_name.casefold()
        if normalized in names_seen:
            duplicate_names.add(item.node_name)
        names_seen.add(normalized)
    if duplicate_names:
        return _error(
            "Duplicate candidate node names",
            f"node_name values must be unique case-insensitively: {', '.join(sorted(duplicate_names))}",
            ErrorCode.INVALID_PARAMETER,
        )

    deadline_at = asyncio.get_running_loop().time() + _LAB_PREFLIGHT_DEADLINE_SECONDS
    template_source = await _collect(
        api="GET /v3/templates",
        scope="controller_templates",
        loader=lambda: gns3.get_templates(
            max_response_bytes=_LAB_PREFLIGHT_RESPONSE_BYTES
        ),
        convert=_convert_templates,
        deadline_at=deadline_at,
    )
    templates = template_source.get("data", []) if template_source["status"] == "observed" else []
    template_by_candidate: dict[int, dict[str, Any] | None] = {}
    for index, item in enumerate(parsed):
        matches = [
            template
            for template in templates
            if template.get("template_id") == item.template_id
        ]
        template_by_candidate[index] = (
            _effective_template(matches[0], item.properties.model_dump(mode="python"))
            if len(matches) == 1
            else None
        )

    compute_ids = sorted({item.compute_id for item in parsed})
    async def read_compute(compute_id: str) -> tuple[str, dict[str, Any]]:
        source = await _collect(
            api=f"GET /v3/computes/{compute_id}",
            scope=f"compute:{compute_id}",
            loader=lambda: gns3.get_compute(
                compute_id, max_response_bytes=_LAB_PREFLIGHT_RESPONSE_BYTES
            ),
            convert=_convert_compute,
            deadline_at=deadline_at,
        )
        if source["status"] == "observed" and source["data"]["compute_id"] != compute_id:
            source = {
                "status": "error",
                "evidence": "unknown",
                "api": f"GET /v3/computes/{compute_id}",
                "scope": f"compute:{compute_id}",
                "error_type": "TargetMismatch",
                "message": "The returned compute ID did not match the requested target.",
            }
        return compute_id, source

    compute_results = await asyncio.gather(*(read_compute(compute_id) for compute_id in compute_ids))
    compute_sources = dict(compute_results)

    def type_asset_kind(template: dict[str, Any] | None) -> str | None:
        if template is None:
            return None
        return {
            "docker": "docker",
            "virtualbox": "virtualbox",
            "vmware": "vmware",
            "cloud": "network_interfaces",
        }.get(str(template.get("template_type", "")).casefold())

    asset_targets = {
        (candidate.compute_id, asset_kind)
        for index, candidate in enumerate(parsed)
        if (asset_kind := type_asset_kind(template_by_candidate[index])) is not None
        and compute_sources.get(candidate.compute_id, {}).get("status") == "observed"
        and compute_sources[candidate.compute_id]["data"].get("connected") is not False
    }

    async def read_compute_asset(
        compute_id: str, kind: str
    ) -> tuple[tuple[str, str], dict[str, Any]]:
        if kind == "docker":
            api = f"GET /v3/computes/{compute_id}/docker/images"
            loader = lambda: gns3.get_compute_docker_images(
                compute_id, max_response_bytes=_LAB_PREFLIGHT_RESPONSE_BYTES
            )
            convert = _convert_docker
            node_type = "docker"
        elif kind == "virtualbox":
            api = f"GET /v3/computes/{compute_id}/virtualbox/vms"
            loader = lambda: gns3.get_compute_virtualbox_vms(
                compute_id, max_response_bytes=_LAB_PREFLIGHT_RESPONSE_BYTES
            )
            convert = _convert_virtualbox
            node_type = "virtualbox"
        elif kind == "vmware":
            api = f"GET /v3/computes/{compute_id}/vmware/vms"
            loader = lambda: gns3.get_compute_vmware_vms(
                compute_id, max_response_bytes=_LAB_PREFLIGHT_RESPONSE_BYTES
            )
            convert = _convert_vmware
            node_type = "vmware"
        else:
            api = f"GET /v3/computes/{compute_id}/compute/network/interfaces"
            loader = lambda: gns3.get_compute_network_interfaces(
                compute_id, max_response_bytes=_LAB_PREFLIGHT_RESPONSE_BYTES
            )
            convert = _convert_interfaces
            node_type = "cloud"

        capabilities = (compute_sources[compute_id]["data"].get("capabilities") or {})
        node_types = capabilities.get("node_types")
        if isinstance(node_types, list) and all(isinstance(value, str) for value in node_types) and node_type not in node_types:
            return (compute_id, kind), {
                "status": "unsupported",
                "evidence": "observed",
                "api": api,
                "scope": f"compute:{compute_id}",
                "message": f"Reported compute capabilities do not include {node_type}.",
            }
        source = await _collect(
            api=api,
            scope=f"compute:{compute_id}",
            loader=loader,
            convert=convert,
            deadline_at=deadline_at,
        )
        return (compute_id, kind), source

    asset_results = await asyncio.gather(
        *(read_compute_asset(compute_id, kind) for compute_id, kind in sorted(asset_targets))
    )
    asset_sources = dict(asset_results)

    needs_image_catalog = any(
        _needed_controller_images(template_by_candidate[index])
        for index in range(len(parsed))
        if template_by_candidate[index] is not None
    )
    api_version = getattr(gns3, "api_version", 3)
    legacy_image_targets: set[tuple[str, str]] = set()
    if api_version == 2:
        for index, template in template_by_candidate.items():
            compute = compute_sources.get(parsed[index].compute_id)
            if (
                template is None
                or not _needed_controller_images(template)
                or compute is None
                or compute.get("status") != "observed"
                or compute["data"].get("connected") is False
            ):
                continue
            emulator = _legacy_emulator_for_template(template.get("template_type"))
            if emulator is not None:
                legacy_image_targets.add((parsed[index].compute_id, emulator))

    async def read_legacy_compute_images(
        compute_id: str, emulator: str
    ) -> tuple[tuple[str, str], dict[str, Any]]:
        source = await _collect(
            api=f"GET /v2/computes/{compute_id}/{emulator}/images",
            scope=f"compute:{compute_id}:{emulator}",
            loader=lambda: gns3.get_compute_emulator_images(
                compute_id,
                emulator,
                max_response_bytes=_LAB_PREFLIGHT_RESPONSE_BYTES,
            ),
            convert=_convert_compute_emulator_images,
            deadline_at=deadline_at,
        )
        return (compute_id, emulator), source

    legacy_image_sources = dict(
        await asyncio.gather(
            *(
                read_legacy_compute_images(compute_id, emulator)
                for compute_id, emulator in sorted(legacy_image_targets)
            )
        )
    )
    if api_version == 2:
        if not needs_image_catalog:
            image_source = {
                "status": "not_requested",
                "evidence": "unknown",
                "message": "No candidate template references an emulator image.",
            }
        else:
            failed_image_sources = [
                source
                for source in legacy_image_sources.values()
                if source["status"] != "observed"
            ]
            image_inventory_failed = not legacy_image_sources or bool(failed_image_sources)
            image_source = {
                "status": "error" if image_inventory_failed else "observed",
                "evidence": "unknown" if image_inventory_failed else "observed",
                "observed_at": datetime.now(timezone.utc).isoformat(),
                "api": "GET /v2/computes/{compute_id}/{emulator}/images",
                "scope": "selected_compute_emulators",
                "count": sum(
                    source.get("count", 0)
                    for source in legacy_image_sources.values()
                    if source["status"] == "observed"
                ),
                **(
                    {
                        "error_type": "ComputeImageInventoryUnavailable",
                        "message": "One or more selected compute image inventories could not be read or validated.",
                    }
                    if image_inventory_failed
                    else {}
                ),
            }
    else:
        image_source = (
            await _collect(
                api="GET /v3/images",
                scope="controller_image_catalog_only",
                loader=lambda: gns3.get_images(
                    max_response_bytes=_LAB_PREFLIGHT_RESPONSE_BYTES
                ),
                convert=_convert_images,
                deadline_at=deadline_at,
            )
            if needs_image_catalog
            else {
                "status": "not_requested",
                "evidence": "unknown",
                "message": "No candidate template references a catalog image slot.",
            }
        )

    candidate_results: list[dict[str, Any]] = []
    for index, candidate in enumerate(parsed):
        template = template_by_candidate[index]
        compute_source = compute_sources[candidate.compute_id]
        checks: list[dict[str, Any]] = []
        if template_source["status"] != "observed":
            checks.append(
                _candidate_check(
                    "template_exists",
                    "unknown",
                    "unknown",
                    "The controller template inventory could not be read or validated.",
                )
            )
        elif template is None:
            matches = [
                item for item in templates if item.get("template_id") == candidate.template_id
            ]
            message = (
                "The template ID is not present in the controller inventory."
                if not matches
                else "The template ID is not unique in the controller inventory."
            )
            checks.append(_candidate_check("template_exists", "blocked", "observed", message))
        else:
            checks.append(
                _candidate_check(
                    "template_exists",
                    "pass",
                    "observed",
                    "The exact template ID exists in the controller inventory.",
                    template_name=template.get("name"),
                    template_type=template.get("template_type"),
                )
            )

        if compute_source["status"] != "observed":
            checks.append(
                _candidate_check(
                    "compute_exists",
                    "unknown",
                    "unknown",
                    "The exact compute target could not be read or validated.",
                    compute_id=candidate.compute_id,
                )
            )
            compute = None
        else:
            compute = compute_source["data"]
            checks.append(
                _candidate_check(
                    "compute_exists",
                    "pass",
                    "observed",
                    "The exact compute ID returned matching compute details.",
                    compute_name=compute.get("name"),
                )
            )
            if compute.get("connected") is False:
                checks.append(
                    _candidate_check(
                        "compute_connected",
                        "blocked",
                        "observed",
                        "The selected compute is disconnected.",
                    )
                )
            elif compute.get("connected") is True:
                checks.append(
                    _candidate_check(
                        "compute_connected",
                        "pass",
                        "observed",
                        "The selected compute reports connected.",
                    )
                )
            else:
                checks.append(
                    _candidate_check(
                        "compute_connected",
                        "unknown",
                        "unknown",
                        "The selected compute did not report a connection state.",
                    )
                )

        properties = template.get("safe_properties", {}) if template else {}
        template_type = template.get("template_type") if template else None
        if template and compute:
            node_types = (compute.get("capabilities") or {}).get("node_types")
            if isinstance(node_types, list) and all(isinstance(value, str) for value in node_types):
                if isinstance(template_type, str) and template_type in node_types:
                    checks.append(
                        _candidate_check(
                            "node_type_capability",
                            "pass",
                            "observed",
                            "The compute reports support for this template type.",
                            template_type=template_type,
                        )
                    )
                elif isinstance(template_type, str):
                    checks.append(
                        _candidate_check(
                            "node_type_capability",
                            "blocked",
                            "observed",
                            "The compute's reported capabilities do not include this template type.",
                            template_type=template_type,
                        )
                    )
                else:
                    checks.append(
                        _candidate_check(
                            "node_type_capability",
                            "unknown",
                            "unknown",
                            "The template type is not reported in a usable form.",
                        )
                    )
            else:
                checks.append(
                    _candidate_check(
                        "node_type_capability",
                        "unknown",
                        "unknown",
                        "The compute did not provide a usable node_types capability list.",
                        template_type=template_type,
                    )
                )

            configured_resources = {
                key: properties[key]
                for key in ("cpus", "maxcpus", "ram")
                if key in properties
            }
            capabilities = compute.get("capabilities") or {}
            declared_cpus = {
                key: configured_resources[key]
                for key in ("cpus", "maxcpus")
                if key in configured_resources
            }
            if declared_cpus:
                total_cpus = capabilities.get("cpus")
                checks.append(
                    _candidate_check(
                        "cpu_resource_context",
                        "unknown",
                        "observed" if type(total_cpus) is int else "unknown",
                        "Template CPU settings and compute CPU count are reported for context only; the API does not document this count as a hard allocatable limit or prove free capacity.",
                        template_cpu_settings=declared_cpus,
                        compute_total_cpus=total_cpus,
                    )
                )
            if "ram" in configured_resources:
                checks.append(
                    _candidate_check(
                        "memory_headroom",
                        "unknown",
                        "observed" if capabilities.get("memory") is not None else "unknown",
                        "Template RAM and raw compute memory/usage are reported for context; the compute API unit and allocatable free memory are not established here.",
                        template_ram=configured_resources["ram"],
                        template_ram_unit="MB" if template_type == "qemu" else "as_reported_by_template",
                        compute_memory_raw=capabilities.get("memory"),
                        compute_memory_usage_percent=compute.get("memory_usage_percent"),
                    )
                )

            template_compute_id = template.get("compute_id")
            if template_compute_id and template_compute_id != candidate.compute_id:
                checks.append(
                    _candidate_check(
                        "template_default_compute",
                        "unknown",
                        "observed",
                        "The template names a different default compute; this preflight checks the explicitly selected target and does not infer whether every GNS3 template type can be relocated.",
                        template_compute_id=template_compute_id,
                        selected_compute_id=candidate.compute_id,
                    )
                )

        asset_checks: list[dict[str, Any]] = []
        if template is not None:
            if template_type in {"qemu", "dynamips", "iou"}:
                required_images = _needed_controller_images(template)
                if not required_images:
                    asset_checks.append(
                        _candidate_check(
                            "controller_image_reference",
                            "unknown",
                            "unknown",
                            "The template type normally references a controller image, but no recognized image path is present.",
                            template_type=template_type,
                        )
                    )
                for requirement in required_images:
                    if api_version == 2:
                        emulator = _legacy_emulator_for_template(template_type)
                        legacy_source = (
                            legacy_image_sources.get((candidate.compute_id, emulator))
                            if emulator is not None
                            else None
                        )
                        if legacy_source is None or legacy_source["status"] != "observed":
                            asset_checks.append(
                                _candidate_check(
                                    "controller_image_available",
                                    "unknown",
                                    "unknown",
                                    "The selected compute's legacy image inventory could not be checked.",
                                    slot=requirement["slot"],
                                    path=requirement["path"],
                                    compute_id=candidate.compute_id,
                                    emulator=emulator,
                                )
                            )
                            continue

                        match_state, matches = _legacy_image_match_state(
                            requirement["path"], legacy_source["data"]
                        )
                        if match_state == "path_mismatch":
                            asset_checks.append(
                                _candidate_check(
                                    "controller_image_available",
                                    "unknown",
                                    "observed",
                                    (
                                        "The legacy inventory reports the same filename but cannot confirm "
                                        "the template's full image path."
                                    ),
                                    slot=requirement["slot"],
                                    path=requirement["path"],
                                    compute_id=candidate.compute_id,
                                    emulator=emulator,
                                )
                            )
                        elif not matches:
                            asset_checks.append(
                                _candidate_check(
                                    "controller_image_available",
                                    "blocked",
                                    "observed",
                                    (
                                        "The exact image filename is absent from the selected compute's "
                                        "emulator inventory."
                                    ),
                                    slot=requirement["slot"],
                                    path=requirement["path"],
                                    image_type=requirement["image_type"],
                                    compute_id=candidate.compute_id,
                                    emulator=emulator,
                                )
                            )
                        elif len(matches) != 1:
                            asset_checks.append(
                                _candidate_check(
                                    "controller_image_available",
                                    "unknown",
                                    "observed",
                                    (
                                        "The selected compute inventory contains duplicate exact image "
                                        "filenames."
                                    ),
                                    slot=requirement["slot"],
                                    path=requirement["path"],
                                    image_type=requirement["image_type"],
                                    match_count=len(matches),
                                    compute_id=candidate.compute_id,
                                    emulator=emulator,
                                )
                            )
                        else:
                            asset_checks.append(
                                _candidate_check(
                                    "controller_image_available",
                                    "pass",
                                    "observed",
                                    (
                                        "The selected compute's emulator inventory lists the exact image "
                                        "filename; v2 provides no checksum or file integrity evidence."
                                    ),
                                    slot=requirement["slot"],
                                    path=requirement["path"],
                                    image_type=requirement["image_type"],
                                    compute_id=candidate.compute_id,
                                    emulator=emulator,
                                )
                            )
                            asset_checks.append(
                                _candidate_check(
                                    "non_docker_image_on_compute",
                                    "pass",
                                    "observed",
                                    (
                                        "The legacy controller inventory reports this image on the exact "
                                        "selected compute; readability and checksum were not reported."
                                    ),
                                    slot=requirement["slot"],
                                    compute_id=candidate.compute_id,
                                )
                            )
                        continue

                    if image_source["status"] != "observed":
                        asset_checks.append(
                            _candidate_check(
                                "controller_image_available",
                                "unknown",
                                "unknown",
                                "The controller image inventory could not be checked.",
                                slot=requirement["slot"],
                                path=requirement["path"],
                            )
                        )
                        continue
                    matches = [
                        image
                        for image in image_source["data"]
                        if image.get("path") == requirement["path"]
                        and str(image.get("image_type", "")).casefold() == requirement["image_type"]
                    ]
                    if not matches:
                        asset_checks.append(
                            _candidate_check(
                                "controller_image_available",
                                "blocked",
                                "observed",
                                "The exact image path and type are absent from the controller catalog.",
                                slot=requirement["slot"],
                                path=requirement["path"],
                                image_type=requirement["image_type"],
                            )
                        )
                    elif len(matches) != 1:
                        asset_checks.append(
                            _candidate_check(
                                "controller_image_available",
                                "unknown",
                                "observed",
                                "The controller catalog contains multiple exact path/type matches, so availability is ambiguous.",
                                slot=requirement["slot"],
                                path=requirement["path"],
                                image_type=requirement["image_type"],
                                match_count=len(matches),
                            )
                        )
                    elif str(matches[0].get("availability", "unknown")).casefold() == "available":
                        asset_checks.append(
                            _candidate_check(
                                "controller_image_available",
                                "pass",
                                "observed",
                                "The exact image path is marked available in the controller catalog.",
                                slot=requirement["slot"],
                                path=requirement["path"],
                                image_type=requirement["image_type"],
                                checksum=matches[0].get("checksum"),
                            )
                        )
                    elif str(matches[0].get("availability", "unknown")).casefold() in {
                        "missing",
                        "unavailable",
                        "invalid",
                    }:
                        asset_checks.append(
                            _candidate_check(
                                "controller_image_available",
                                "blocked",
                                "observed",
                                "The exact controller catalog entry reports an image state that is not usable.",
                                slot=requirement["slot"],
                                path=requirement["path"],
                                image_type=requirement["image_type"],
                                availability=matches[0].get("availability"),
                            )
                        )
                    else:
                        asset_checks.append(
                            _candidate_check(
                                "controller_image_available",
                                "unknown",
                                "observed",
                                "The exact controller catalog entry exists, but its availability is unknown or unrecognized.",
                                slot=requirement["slot"],
                                path=requirement["path"],
                                image_type=requirement["image_type"],
                                availability=matches[0].get("availability"),
                            )
                        )
                    asset_checks.append(
                        _candidate_check(
                            "non_docker_image_on_compute",
                            "unknown",
                            "unknown",
                            "The public controller image catalog does not prove that this file is present or readable on the selected compute.",
                            slot=requirement["slot"],
                            compute_id=candidate.compute_id,
                        )
                    )
            else:
                kind = type_asset_kind(template)
                source = asset_sources.get((candidate.compute_id, kind)) if kind else None
                if kind in {"docker", "virtualbox", "vmware"}:
                    if source is None or source["status"] != "observed":
                        asset_checks.append(
                            _candidate_check(
                                "compute_asset_inventory",
                                "unknown",
                                "unknown",
                                "The compute-specific asset inventory could not be verified.",
                                asset_type=kind,
                                compute_id=candidate.compute_id,
                            )
                        )
                    else:
                        references = template.get("asset_references") or {}
                        field = {"docker": "image", "virtualbox": "vmname", "vmware": "vmx_path"}[kind]
                        requested_reference = references.get(field)
                        inventory = source["data"]
                        matches = [
                            entry
                            for entry in inventory
                            if entry.get(field) == requested_reference
                        ] if isinstance(requested_reference, str) else []
                        if len(matches) == 1:
                            asset_checks.append(
                                _candidate_check(
                                    "compute_asset_present",
                                    "pass",
                                    "observed",
                                    f"The exact {field} reference is present in the selected compute inventory.",
                                    asset_type=kind,
                                    reference=requested_reference,
                                    compute_id=candidate.compute_id,
                                )
                            )
                        elif len(matches) > 1:
                            asset_checks.append(
                                _candidate_check(
                                    "compute_asset_present",
                                    "unknown",
                                    "observed",
                                    f"The selected compute inventory contains multiple exact {field} matches.",
                                    asset_type=kind,
                                    reference=requested_reference,
                                    compute_id=candidate.compute_id,
                                    match_count=len(matches),
                                )
                            )
                        elif isinstance(requested_reference, str) and requested_reference:
                            docker_sync = kind == "docker"
                            asset_checks.append(
                                _candidate_check(
                                    "compute_asset_present",
                                    "unknown" if docker_sync else "blocked",
                                    "observed",
                                    (
                                        "The Docker image is not present in the selected compute inventory. "
                                        "GNS3 may pull or synchronize it during node creation, but registry "
                                        "availability, credentials, and reachability are not verified; use "
                                        "docker_image_pull for an explicit pre-pull."
                                        if docker_sync
                                        else f"The exact {field} reference is not present in the selected compute inventory."
                                    ),
                                    asset_type=kind,
                                    reference=requested_reference,
                                    compute_id=candidate.compute_id,
                                )
                            )
                        else:
                            asset_checks.append(
                                _candidate_check(
                                    "compute_asset_reference",
                                    "unknown",
                                    "unknown",
                                    f"The template does not expose a usable {field} reference.",
                                    asset_type=kind,
                                    compute_id=candidate.compute_id,
                                )
                            )
                elif kind == "network_interfaces":
                    mapping = template.get("ports_mapping")
                    if source is None or source["status"] != "observed":
                        asset_checks.append(
                            _candidate_check(
                                "cloud_interfaces",
                                "unknown",
                                "unknown",
                                "The selected compute's safe interface inventory could not be verified.",
                                compute_id=candidate.compute_id,
                            )
                        )
                    elif not mapping:
                        asset_checks.append(
                            _candidate_check(
                                "cloud_interfaces",
                                "unknown",
                                "unknown",
                                "The Cloud template does not expose a usable port mapping.",
                                compute_id=candidate.compute_id,
                            )
                        )
                    else:
                        try:
                            mapping_result = _cloud_interface_preflight(
                                {"compute_id": candidate.compute_id, "ports_mapping": mapping},
                                source["data"],
                            )
                            warnings = mapping_result.get("warnings", [])
                            asset_checks.append(
                                _candidate_check(
                                    "cloud_interface_mapping",
                                    "unknown" if warnings else "pass",
                                    "unknown" if warnings else "observed",
                                    "Cloud mappings were compared with the selected compute interface inventory.",
                                    verified_interfaces=mapping_result.get("verified_interfaces", []),
                                    warnings=warnings,
                                )
                            )
                            if any(port.get("type") == "udp" for port in mapping):
                                asset_checks.append(
                                    _candidate_check(
                                        "cloud_udp_peer_reachability",
                                        "unknown",
                                        "unknown",
                                        "The remote UDP peer is not probed by the compute interface inventory.",
                                    )
                                )
                        except LookupError as exc:
                            asset_checks.append(
                                _candidate_check(
                                    "cloud_interface_mapping",
                                    "blocked",
                                    "observed",
                                    "A required Cloud Ethernet interface or TAP bridge is absent from the selected compute inventory.",
                                    reason="Required Cloud interface evidence is unavailable.",
                                )
                            )
                        except ValueError as exc:
                            asset_checks.append(
                                _candidate_check(
                                    "cloud_interface_mapping",
                                    "blocked",
                                    "observed",
                                    "A Cloud mapping conflicts with the selected compute interface metadata.",
                                    reason="Cloud interface mapping conflicts with the observed compute metadata.",
                                )
                            )
                        except Exception:
                            asset_checks.append(
                                _candidate_check(
                                    "cloud_interface_mapping",
                                    "unknown",
                                    "unknown",
                                    "The Cloud mapping could not be safely interpreted against the selected compute inventory.",
                                )
                            )

        checks.extend(asset_checks)
        known_builtin_types = {
            "vpcs",
            "ethernet_hub",
            "ethernet_switch",
            "nat",
            "frame_relay_switch",
            "atm_switch",
            "trace_ng",
        }
        handled_asset_types = {"qemu", "dynamips", "iou", "docker", "virtualbox", "vmware", "cloud"}
        if template and template_type not in handled_asset_types:
            if template_type in known_builtin_types:
                checks.append(
                    _candidate_check(
                        "external_asset_requirement",
                        "not_applicable",
                        "observed",
                        "This built-in network template type has no external image/VM asset check in this preflight.",
                        template_type=template_type,
                    )
                )
            else:
                checks.append(
                    _candidate_check(
                        "external_asset_requirement",
                        "unknown",
                        "unknown",
                        "This template type has no implemented asset preflight, so no readiness conclusion is made.",
                        template_type=template_type,
                    )
                )
        if template_type == "iou":
            checks.append(
                _candidate_check(
                    "iou_runtime_license",
                    "unknown",
                    "unknown",
                    "The compute inventory does not prove the IOU license or executable/runtime configuration.",
                )
            )
        candidate_results.append(
            {
                "index": index,
                "node_name": candidate.node_name,
                "template_id": candidate.template_id,
                "compute_id": candidate.compute_id,
                "template": template,
                "configured_resources": {
                    key: properties[key]
                    for key in ("cpus", "maxcpus", "ram")
                    if key in properties
                },
                "compute_reported_resources": (
                    {
                        key: (compute.get("capabilities") or {}).get(key)
                        for key in ("cpus", "memory", "disk_size")
                    }
                    | {"cpu_usage_percent": compute.get("cpu_usage_percent")}
                    | {"memory_usage_percent": compute.get("memory_usage_percent")}
                    if compute
                    else None
                ),
                "checks": checks,
                "status": _candidate_status(checks),
                "runtime_readiness": "not_proven",
            }
        )

    sources: dict[str, Any] = {
        "templates": _source_summary(template_source),
        "images": _source_summary(image_source),
        "compute_details": {
            compute_id: _source_summary(source)
            for compute_id, source in compute_sources.items()
        },
        "compute_assets": {
            f"{compute_id}:{kind}": _source_summary(source)
            for (compute_id, kind), source in asset_sources.items()
        },
    }
    overall_status = (
        "partial"
        if any(
            check["status"] == "unknown"
            for item in candidate_results
            for check in item["checks"]
        )
        else "blocked"
        if any(item["status"] == "blocked" for item in candidate_results)
        else "completed"
    )
    response = {
        "status": overall_status,
        "read_only": True,
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "candidates": candidate_results,
        "sources": sources,
        "interpretation_limits": list(_LAB_PREFLIGHT_LIMITATIONS),
    }
    output = _bounded_preflight_json(response)
    if output is not None:
        return output
    summary_output = _bounded_preflight_json(_preflight_output_limit_payload(response))
    if summary_output is not None:
        return summary_output
    return _error(
        "Preflight output exceeds its limit",
        "The bounded candidate summary did not fit the 4 MiB output budget.",
    )


async def lab_preflight_impl(
    app: "IAppContext", candidates: list[LabNodeCandidate] | list[dict[str, Any]]
) -> str:
    """Application-context wrapper for the shared client-level preflight."""
    return await lab_preflight_for_client_impl(app.gns3, candidates)
