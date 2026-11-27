"""Read-only tools for inspecting GNS3 image assets."""

import json
from typing import TYPE_CHECKING, Any

from error_utils import create_error_response
from models import ErrorCode, ImageInfo

if TYPE_CHECKING:
    from interfaces import IGns3Client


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
    filters = {
        key: value
        for key, value in {
            "image_type": image_type,
            "availability": availability,
            "name": name,
        }.items()
        if value is not None
    }

    try:
        images: Any = await gns3.get_images(
            image_type=image_type,
            availability=availability,
            name=name,
        )
        if not isinstance(images, list):
            raise ValueError("GNS3 image inventory response must be a JSON array")

        image_items = [ImageInfo.model_validate(item) for item in images]
        return json.dumps(
            {
                "scope": "controller_image_inventory",
                "compute_scope": "not_provided_by_controller_api",
                "filters": filters,
                "count": len(image_items),
                "images": [item.model_dump(mode="json") for item in image_items],
            },
            indent=2,
        )
    except Exception as exc:
        return create_error_response(
            error="Failed to list GNS3 images",
            error_code=ErrorCode.GNS3_API_ERROR.value,
            details=str(exc),
            suggested_action=(
                "Check the GNS3 controller version and confirm that GET /v3/images is supported."
            ),
            context={"filters": filters, "exception": str(exc)},
        )
