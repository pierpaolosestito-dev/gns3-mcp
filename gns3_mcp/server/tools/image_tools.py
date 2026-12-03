"""Read-only tools for inspecting GNS3 image assets."""

import asyncio
import json
from typing import TYPE_CHECKING, Any

from error_utils import create_error_response
from models import ErrorCode
from tools.image_inventory_output_models import MAX_IMAGE_INVENTORY_RECORDS
from tools.lab_inventory_tools import _safe_image

if TYPE_CHECKING:
    from interfaces import IGns3Client


_MAX_IMAGE_RESPONSE_BYTES = 8 * 1024 * 1024
_MAX_IMAGE_OUTPUT_BYTES = 4 * 1024 * 1024
_IMAGE_INVENTORY_DEADLINE_SECONDS = 45.0
_MAX_IMAGE_FILENAME_FILTER_LENGTH = 1_024


def _bounded_inventory_json(payload: dict[str, Any]) -> str | None:
    encoder = json.JSONEncoder(indent=2, ensure_ascii=True, allow_nan=False)
    chunks: list[str] = []
    size = 0
    for chunk in encoder.iterencode(payload):
        size += len(chunk.encode("utf-8"))
        if size > _MAX_IMAGE_OUTPUT_BYTES:
            return None
        chunks.append(chunk)
    return "".join(chunks)


async def list_images_impl(
    gns3: "IGns3Client",
    image_type: str | None = None,
    availability: str | None = None,
    name: str | None = None,
) -> str:
    """List the controller's image inventory without changing server state.

    The GNS3 image inventory API does not return compute_id. This response must
    not be interpreted as proof that a file is present on a specific compute.
    """
    if name is not None and (
        not isinstance(name, str)
        or not name
        or len(name) > _MAX_IMAGE_FILENAME_FILTER_LENGTH
        or any(ord(char) < 32 for char in name)
    ):
        return create_error_response(
            error="Invalid image filename filter",
            error_code=ErrorCode.INVALID_PARAMETER.value,
            details=(
                "name must be a non-empty exact filename of at most "
                f"{_MAX_IMAGE_FILENAME_FILTER_LENGTH} characters."
            ),
            suggested_action="Pass an exact filename returned by image_inventory without control characters.",
            context={"scope": "controller_image_inventory"},
        )

    filters = {
        key: value
        for key, value in {
            "image_type": image_type,
            "availability": availability,
            "name": name,
        }.items()
        if value is not None
    }

    async def read_inventory() -> str:
        images: Any = await gns3.get_images(
            image_type=image_type,
            availability=availability,
            name=name,
            max_response_bytes=_MAX_IMAGE_RESPONSE_BYTES,
        )
        if not isinstance(images, list) or any(not isinstance(item, dict) for item in images):
            raise ValueError("GNS3 image inventory response must be an array of objects")

        total_count = len(images)
        image_items = [
            _safe_image(item) for item in images[:MAX_IMAGE_INVENTORY_RECORDS]
        ]

        def payload_for(returned_count: int) -> dict[str, Any]:
            omitted_count = total_count - returned_count
            return {
                "status": "partial" if omitted_count else "available",
                "read_only": True,
                "scope": "controller_image_inventory",
                "compute_scope": "not_provided_by_controller_api",
                "filters": filters,
                "count": total_count,
                "returned_count": returned_count,
                "omitted_count": omitted_count,
                "truncated": omitted_count > 0,
                "record_limit_reached": total_count > MAX_IMAGE_INVENTORY_RECORDS,
                "output_limit_reached": returned_count < len(image_items),
                "record_limit": MAX_IMAGE_INVENTORY_RECORDS,
                "output_byte_limit": _MAX_IMAGE_OUTPUT_BYTES,
                "images": image_items[:returned_count],
            }

        complete = _bounded_inventory_json(payload_for(len(image_items)))
        if complete is not None:
            return complete

        low, high = 0, len(image_items)
        best = _bounded_inventory_json(payload_for(0))
        while low <= high:
            middle = (low + high) // 2
            candidate = _bounded_inventory_json(payload_for(middle))
            if candidate is None:
                high = middle - 1
            else:
                best = candidate
                low = middle + 1
        if best is None:
            raise ValueError("Image inventory summary exceeded its output budget")
        return best

    try:
        return await asyncio.wait_for(
            read_inventory(), timeout=_IMAGE_INVENTORY_DEADLINE_SECONDS
        )
    except Exception as exc:
        return create_error_response(
            error="Failed to list GNS3 images",
            error_code=ErrorCode.GNS3_API_ERROR.value,
            details=f"Controller image inventory read failed ({type(exc).__name__}).",
            suggested_action=(
                "Check the GNS3 connection and confirm that GET /v3/images is supported. "
                "If the response exceeds the byte limit, filter the inventory by type or filename."
            ),
            context={"scope": "controller_image_inventory", "filter_fields": sorted(filters)},
        )
