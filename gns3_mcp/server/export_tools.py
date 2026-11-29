"""Topology Export Tools

SVG/PNG diagram generation for GNS3 network topologies.
Extracted from main.py v0.9.1 for better modularity.
"""

# SVG Generation Helpers


def create_rectangle_svg(
    width: int, height: int, fill: str = "#ffffff", border: str = "#000000", border_width: int = 2
) -> str:
    """Generate SVG for a rectangle"""
    return f"""<svg height="{height}" width="{width}">
  <rect fill="{fill}" fill-opacity="1.0" height="{height}" width="{width}"
        stroke="{border}" stroke-width="{border_width}" />
</svg>"""


def create_text_svg(
    text: str,
    font_size: int = 10,
    font_weight: str = "normal",
    font_family: str = "TypeWriter",
    color: str = "#000000",
) -> str:
    """Generate SVG for text

    Uses GNS3-compatible dimensions for TypeWriter monospace font:
    - Width: ~0.9 * font_size per character (e.g., "test" at size 10 = 35px)
    - Height: ~2.4 * font_size (e.g., size 10 = 24px)
    """
    # Escape XML special characters
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    # Calculate dimensions matching GNS3's text rendering
    # TypeWriter monospace: ~0.9 pixels per character per font size point
    width = max(1, int(len(text) * font_size * 0.9))
    height = int(font_size * 2.4)

    return f"""<svg width="{width}" height="{height}"><text font-family="{font_family}" font-size="{font_size}" font-weight="{font_weight}" fill="{color}" fill-opacity="1.0">{text}</text></svg>"""


def create_ellipse_svg(
    rx: int, ry: int, fill: str = "#ffffff", border: str = "#000000", border_width: int = 2
) -> str:
    """Generate SVG for an ellipse"""
    width = rx * 2
    height = ry * 2
    return f"""<svg height="{height}" width="{width}">
  <ellipse cx="{rx}" cy="{ry}" fill="{fill}" fill-opacity="1.0"
           rx="{rx}" ry="{ry}" stroke="{border}" stroke-width="{border_width}" />
</svg>"""


def create_line_svg(x2: int, y2: int, stroke: str = "#000000", stroke_width: int = 2) -> str:
    """Generate SVG for a line

    Args:
        x2: X coordinate of end point (relative to x, y position)
        y2: Y coordinate of end point (relative to x, y position)
        stroke: Line color
        stroke_width: Line width in pixels

    Note: Line starts at (0, 0) in SVG, which maps to the drawing's (x, y) position.
          End point is at (x2, y2) relative to start.
    """
    # Calculate SVG dimensions to fit the line
    width = abs(x2) + stroke_width
    height = abs(y2) + stroke_width

    # Adjust start/end points if line goes in negative direction
    x1 = stroke_width // 2 if x2 >= 0 else abs(x2) + stroke_width // 2
    y1 = stroke_width // 2 if y2 >= 0 else abs(y2) + stroke_width // 2
    x2_adj = x1 + x2
    y2_adj = y1 + y2

    return f"""<svg height="{height}" width="{width}">
  <line stroke="{stroke}" stroke-width="{stroke_width}" stroke-linecap="round"
        x1="{x1}" y1="{y1}" x2="{x2_adj}" y2="{y2_adj}" />
</svg>"""


from topology_diagram import export_topology_diagram, generate_topology_diagram_content
