"""Lab Setup Workflow Prompt

Guides users through staged declarative lab planning, inventory-backed links, and supported
guest configuration intents.
"""

import ipaddress
import math
from typing import Dict, List, Tuple

from .rendering import (
    bounded_prompt_output,
    markdown_text,
    python_string_literal,
    safe_path_component,
    validate_prompt_text,
)

_MAX_LOGICAL_LINKS = 64
_TRANSIT_IPV4_POOL = ipaddress.IPv4Network("172.30.0.0/16")

# ============================================================================
# Layout Algorithms - Calculate Node Positions
# ============================================================================


def calculate_star_layout(spoke_count: int) -> Dict[str, Tuple[int, int]]:
    """Calculate positions for star topology (hub-and-spoke)

    Args:
        spoke_count: Number of spoke devices

    Returns:
        Dict mapping device names to (x, y) coordinates
    """
    center_x, center_y = 960, 540  # Center of 1920x1080 workspace
    radius = 300  # Distance from hub to spokes

    positions = {"Hub": (center_x, center_y)}

    if spoke_count == 0:
        return positions

    angle_step = 360 / spoke_count
    for i in range(spoke_count):
        angle_rad = math.radians(i * angle_step)
        x = int(center_x + radius * math.cos(angle_rad))
        y = int(center_y + radius * math.sin(angle_rad))
        positions[f"Spoke{i + 1}"] = (x, y)

    return positions


def calculate_mesh_layout(device_count: int) -> Dict[str, Tuple[int, int]]:
    """Calculate positions for full mesh topology

    Arranges devices in a circle for clear visualization.

    Args:
        device_count: Number of devices

    Returns:
        Dict mapping device names to (x, y) coordinates
    """
    center_x, center_y = 960, 540
    radius = 350

    positions = {}

    if device_count == 0:
        return positions

    angle_step = 360 / device_count
    for i in range(device_count):
        angle_rad = math.radians(i * angle_step)
        x = int(center_x + radius * math.cos(angle_rad))
        y = int(center_y + radius * math.sin(angle_rad))
        positions[f"R{i + 1}"] = (x, y)

    return positions


def calculate_linear_layout(device_count: int) -> Dict[str, Tuple[int, int]]:
    """Calculate positions for linear topology (chain)

    Args:
        device_count: Number of devices

    Returns:
        Dict mapping device names to (x, y) coordinates
    """
    if device_count == 0:
        return {}

    start_x, y = 200, 540
    spacing = min(350, 15_000 // max(1, device_count - 1))

    positions = {}
    for i in range(device_count):
        x = start_x + (i * spacing)
        positions[f"R{i + 1}"] = (x, y)

    return positions


def calculate_ring_layout(device_count: int) -> Dict[str, Tuple[int, int]]:
    """Calculate positions for ring topology

    Args:
        device_count: Number of devices

    Returns:
        Dict mapping device names to (x, y) coordinates
    """
    return calculate_mesh_layout(device_count)  # Same visual layout


def calculate_ospf_layout(area_count: int, routers_per_area: int) -> Dict[str, Tuple[int, int]]:
    """Calculate positions for OSPF topology with backbone area

    Creates Area 0 (backbone) in center with other areas radiating outward.

    Args:
        area_count: Number of OSPF areas (including Area 0)
        routers_per_area: Routers per area

    Returns:
        Dict mapping device names to (x, y) coordinates
    """
    center_x, center_y = 960, 540
    positions = {}

    # Area 0 backbone routers in center
    if area_count > 0:
        backbone_radius = 150
        for i in range(routers_per_area):
            angle_rad = math.radians(i * (360 / routers_per_area))
            x = int(center_x + backbone_radius * math.cos(angle_rad))
            y = int(center_y + backbone_radius * math.sin(angle_rad))
            positions[f"ABR0-{i + 1}"] = (x, y)

    # Other areas radiating outward
    area_radius = 400
    for area_idx in range(1, area_count):
        area_angle_rad = math.radians(
            (area_idx - 1) * (360 / (area_count - 1 if area_count > 1 else 1))
        )
        area_center_x = int(center_x + area_radius * math.cos(area_angle_rad))
        area_center_y = int(center_y + area_radius * math.sin(area_angle_rad))

        # Routers within this area
        local_radius = 100
        for i in range(routers_per_area):
            angle_rad = math.radians(i * (360 / routers_per_area))
            x = int(area_center_x + local_radius * math.cos(angle_rad))
            y = int(area_center_y + local_radius * math.sin(angle_rad))
            positions[f"R{area_idx}-{i + 1}"] = (x, y)

    return positions


def calculate_bgp_layout(as_count: int) -> Dict[str, Tuple[int, int]]:
    """Calculate positions for BGP topology

    Creates multiple AS with edge routers.

    Args:
        as_count: Number of Autonomous Systems

    Returns:
        Dict mapping device names to (x, y) coordinates
    """
    center_x, center_y = 960, 540
    positions = {}

    if as_count == 0:
        return positions

    # Each AS gets 2 routers (iBGP pair)
    as_radius = 350
    local_radius = 120

    for as_idx in range(as_count):
        angle_rad = math.radians(as_idx * (360 / as_count))
        as_center_x = int(center_x + as_radius * math.cos(angle_rad))
        as_center_y = int(center_y + as_radius * math.sin(angle_rad))

        # Two routers per AS
        positions[f"AS{as_idx + 1}-R1"] = (int(as_center_x - local_radius / 2), as_center_y)
        positions[f"AS{as_idx + 1}-R2"] = (int(as_center_x + local_radius / 2), as_center_y)

    return positions


# ============================================================================
# Link Generation Functions
# ============================================================================


def generate_star_links(spoke_count: int) -> List[Tuple[str, str]]:
    """Generate links for star topology

    Args:
        spoke_count: Number of spoke devices

    Returns:
        List of (node_a, node_b) tuples
    """
    links = []
    for i in range(1, spoke_count + 1):
        links.append(("Hub", f"Spoke{i}"))
    return links


def generate_mesh_links(device_count: int) -> List[Tuple[str, str]]:
    """Generate links for full mesh topology

    Args:
        device_count: Number of devices

    Returns:
        List of (node_a, node_b) tuples
    """
    links = []
    for i in range(1, device_count + 1):
        for j in range(i + 1, device_count + 1):
            links.append((f"R{i}", f"R{j}"))
    return links


def generate_linear_links(device_count: int) -> List[Tuple[str, str]]:
    """Generate links for linear topology (chain)

    Args:
        device_count: Number of devices

    Returns:
        List of (node_a, node_b) tuples
    """
    links = []
    for i in range(1, device_count):
        links.append((f"R{i}", f"R{i + 1}"))
    return links


def generate_ring_links(device_count: int) -> List[Tuple[str, str]]:
    """Generate links for ring topology

    Args:
        device_count: Number of devices

    Returns:
        List of (node_a, node_b) tuples
    """
    links = generate_linear_links(device_count)
    if device_count > 2:
        links.append((f"R{device_count}", "R1"))  # Close the ring
    return links


def generate_ospf_links(area_count: int, routers_per_area: int) -> List[Tuple[str, str]]:
    """Generate links for OSPF topology

    Args:
        area_count: Number of OSPF areas
        routers_per_area: Routers per area

    Returns:
        List of (node_a, node_b) tuples
    """
    links = []

    # Full mesh within Area 0 backbone
    if area_count > 0:
        for i in range(routers_per_area):
            for j in range(i + 1, routers_per_area):
                links.append((f"ABR0-{i + 1}", f"ABR0-{j + 1}"))

    # Each non-backbone area
    for area_idx in range(1, area_count):
        # Ring within area
        for i in range(routers_per_area):
            next_i = (i + 1) % routers_per_area
            links.append((f"R{area_idx}-{i + 1}", f"R{area_idx}-{next_i + 1}"))

        # Connect to backbone (first router in area connects to first ABR)
        if routers_per_area > 0:
            links.append(("ABR0-1", f"R{area_idx}-1"))

    return links


def generate_bgp_links(as_count: int) -> List[Tuple[str, str]]:
    """Generate links for BGP topology

    Args:
        as_count: Number of Autonomous Systems

    Returns:
        List of (node_a, node_b) tuples
    """
    links = []

    # iBGP within each AS
    for as_idx in range(1, as_count + 1):
        links.append((f"AS{as_idx}-R1", f"AS{as_idx}-R2"))

    # eBGP between adjacent AS
    for as_idx in range(1, as_count):
        links.append((f"AS{as_idx}-R2", f"AS{as_idx + 1}-R1"))

    # Close the circle for > 2 AS
    if as_count > 2:
        links.append((f"AS{as_count}-R2", "AS1-R1"))

    return links


def _topology_request_error(topology_type: str, device_count: int) -> str | None:
    """Validate counts before layout/link generation can allocate unbounded output."""
    if not isinstance(topology_type, str):
        return "topology_type must be a string"
    if topology_type not in {"star", "mesh", "linear", "ring", "ospf", "bgp"}:
        return "topology_type must be star, mesh, linear, ring, ospf, or bgp"
    if type(device_count) is not int:
        return "device_count must be an integer"
    limits = {
        "star": (1, 64),
        "mesh": (2, 11),
        "linear": (2, 65),
        "ring": (3, 64),
        "ospf": (1, 16),
        "bgp": (1, 32),
    }
    minimum, maximum = limits[topology_type]
    if not minimum <= device_count <= maximum:
        return f"{topology_type} device_count must be from {minimum} through {maximum}"
    return None


# ============================================================================
# IP Addressing Schemes
# ============================================================================


def generate_topology_link_address_plan(
    topology_type: str, links: List[Tuple[str, str]]
) -> List[Dict[str, object]]:
    """Plan unique /30 transit addresses per logical non-OSPF link, without guest names."""
    if not isinstance(topology_type, str):
        raise ValueError("a supported non-OSPF topology is required")
    if topology_type not in {"star", "mesh", "linear", "ring", "bgp"}:
        raise ValueError("a supported non-OSPF topology is required")
    if not isinstance(links, list) or not 1 <= len(links) <= _MAX_LOGICAL_LINKS:
        raise ValueError("logical link count must be from 1 through 64")

    normalized_links = set()
    plan: List[Dict[str, object]] = []
    subnets = set()
    for index, link in enumerate(links):
        if (
            not isinstance(link, tuple)
            or len(link) != 2
            or any(not isinstance(name, str) or not 1 <= len(name) <= 64 for name in link)
        ):
            raise ValueError("each logical link must contain two bounded node names")
        node_a, node_b = link
        if node_a == node_b:
            raise ValueError("a logical link cannot connect a node to itself")
        normalized = tuple(sorted((node_a, node_b)))
        if normalized in normalized_links:
            raise ValueError("logical links must be unique")
        normalized_links.add(normalized)

        subnet = ipaddress.IPv4Network(
            (int(_TRANSIT_IPV4_POOL.network_address) + index * 4, 30)
        )
        if not subnet.subnet_of(_TRANSIT_IPV4_POOL) or subnet in subnets:
            raise ValueError("transit subnet pool is exhausted or overlapping")
        subnets.add(subnet)
        link_kind = "transit"
        if topology_type == "bgp":
            as_a = node_a.partition("-")[0]
            as_b = node_b.partition("-")[0]
            link_kind = "intra_as_transit" if as_a == as_b else "inter_as_transit"
        plan.append(
            {
                "link_key": f"LINK-{index + 1:04d}",
                "link_kind": link_kind,
                "subnet_cidr": str(subnet),
                "endpoint_a": {
                    "node_name": node_a,
                    "ipv4_cidr": f"{subnet.network_address + 1}/30",
                },
                "endpoint_b": {
                    "node_name": node_b,
                    "ipv4_cidr": f"{subnet.network_address + 2}/30",
                },
            }
        )
    return plan


def _link_address_map(plan: List[Dict[str, object]]) -> Dict[str, Dict[str, str]]:
    """Project planned addresses by node and stable link key, never by guest interface."""
    result: Dict[str, Dict[str, str]] = {}
    for link in plan:
        link_key = str(link["link_key"])
        for endpoint_key in ("endpoint_a", "endpoint_b"):
            endpoint = link[endpoint_key]
            if not isinstance(endpoint, dict):
                raise ValueError("logical link endpoint is malformed")
            node_name = str(endpoint["node_name"])
            result.setdefault(node_name, {})[link_key] = str(endpoint["ipv4_cidr"])
    return result


def generate_star_ips(spoke_count: int) -> Dict[str, Dict[str, str]]:
    """Return link-keyed star IPs; values are plans, not guest interface assignments."""
    error = _topology_request_error("star", spoke_count)
    if error:
        raise ValueError(error)
    return _link_address_map(
        generate_topology_link_address_plan("star", generate_star_links(spoke_count))
    )


def generate_mesh_ips(device_count: int) -> Dict[str, Dict[str, str]]:
    """Return link-keyed mesh IPs; values are plans, not guest interface assignments."""
    error = _topology_request_error("mesh", device_count)
    if error:
        raise ValueError(error)
    return _link_address_map(
        generate_topology_link_address_plan("mesh", generate_mesh_links(device_count))
    )


def generate_linear_ips(device_count: int) -> Dict[str, Dict[str, str]]:
    """Return link-keyed linear IPs; values are plans, not guest interface assignments."""
    error = _topology_request_error("linear", device_count)
    if error:
        raise ValueError(error)
    return _link_address_map(
        generate_topology_link_address_plan("linear", generate_linear_links(device_count))
    )


def generate_ring_ips(device_count: int) -> Dict[str, Dict[str, str]]:
    """Return link-keyed ring IPs; values are plans, not guest interface assignments."""
    error = _topology_request_error("ring", device_count)
    if error:
        raise ValueError(error)
    return _link_address_map(
        generate_topology_link_address_plan("ring", generate_ring_links(device_count))
    )


def generate_ospf_ips(area_count: int, routers_per_area: int) -> Dict[str, Dict[str, str]]:
    """Generate IP addresses for OSPF topology

    Args:
        area_count: Number of OSPF areas
        routers_per_area: Routers per area

    Returns:
        Dict mapping node names to interface IP configs
    """
    ips = {}

    # Area 0 backbone - 10.0.x.x range
    for i in range(routers_per_area):
        ips[f"ABR0-{i + 1}"] = {"Loopback0": f"10.0.0.{i + 1}/32"}
        # Transit addresses are planned separately without guessed interface names.

    # Other areas - 10.{area}.x.x range
    for area_idx in range(1, area_count):
        for i in range(routers_per_area):
            ips[f"R{area_idx}-{i + 1}"] = {"Loopback0": f"10.{area_idx}.0.{i + 1}/32"}

    return ips


def _ospf_node_area_id(node_name: str) -> int | None:
    prefix, separator, router_number = node_name.partition("-")
    if not separator or not router_number.isdigit():
        return None
    if prefix == "ABR0":
        return 0
    if prefix.startswith("R") and prefix[1:].isdigit():
        return int(prefix[1:])
    return None


def _ospf_link_area_id(node_a: str, node_b: str) -> int:
    area_a = _ospf_node_area_id(node_a)
    area_b = _ospf_node_area_id(node_b)
    if area_a is None or area_b is None:
        raise ValueError("OSPF link endpoints do not identify a known area")
    if area_a == area_b:
        return area_a
    if area_a == 0:
        return area_b
    if area_b == 0:
        return area_a
    raise ValueError("OSPF link crosses two non-backbone areas")


def generate_ospf_link_address_plan(
    area_count: int, routers_per_area: int = 3
) -> List[Dict[str, object]]:
    """Return stable OSPF transit subnets without guessing port or guest names."""
    if type(area_count) is not int or not 1 <= area_count <= 16:
        raise ValueError("area_count must be between 1 and 16")
    if type(routers_per_area) is not int or routers_per_area != 3:
        raise ValueError("the current OSPF link generator requires exactly 3 routers per area")

    links = generate_ospf_links(area_count, routers_per_area)
    normalized = [tuple(sorted(link)) for link in links]
    if len(links) > 64 or len(normalized) != len(set(normalized)):
        raise ValueError("OSPF links exceed the batch limit or contain duplicates")

    pool = ipaddress.IPv4Network("172.31.0.0/16")
    plan: List[Dict[str, object]] = []
    for index, (node_a, node_b) in enumerate(links):
        subnet = ipaddress.IPv4Network(
            (int(pool.network_address) + index * 4, 30)
        )
        if not subnet.subnet_of(pool):
            raise ValueError("OSPF transit address pool is exhausted")
        plan.append(
            {
                "link_key": f"OSPF-LINK-{index + 1:04d}",
                "area_id": _ospf_link_area_id(node_a, node_b),
                "subnet_cidr": str(subnet),
                "endpoint_a": {
                    "node_name": node_a,
                    "ipv4_cidr": f"{subnet.network_address + 1}/30",
                },
                "endpoint_b": {
                    "node_name": node_b,
                    "ipv4_cidr": f"{subnet.network_address + 2}/30",
                },
            }
        )
    return plan


def generate_bgp_ips(as_count: int) -> Dict[str, Dict[str, str]]:
    """Return link-keyed BGP underlay IPs, without AS policy or guest interface assignments."""
    error = _topology_request_error("bgp", as_count)
    if error:
        raise ValueError(error)
    return _link_address_map(
        generate_topology_link_address_plan("bgp", generate_bgp_links(as_count))
    )


# ============================================================================
# Main Prompt Generator
# ============================================================================


def render_lab_setup_prompt(
    topology_type: str,
    device_count: int,
    template_name: str = "Alpine Linux",
    project_name: str = "Lab Topology",
) -> str:
    """Generate lab setup workflow prompt

    Args:
        topology_type: Type of topology (star, mesh, linear, ring, ospf, bgp)
        device_count: Number of devices (or spokes for star, areas for OSPF, AS for BGP)
        template_name: GNS3 template to use for nodes
        project_name: Name for the new project

    Returns:
        Formatted workflow prompt
    """

    topology_type = validate_prompt_text(topology_type, "topology_type")
    template_name = validate_prompt_text(template_name, "template_name")
    project_name = validate_prompt_text(project_name, "project_name")
    template_display = markdown_text(template_name)
    project_display = markdown_text(project_name)
    export_component = safe_path_component(project_name)

    request_error = _topology_request_error(topology_type, device_count)
    if request_error:
        return bounded_prompt_output(f"Error: {request_error}.")

    ospf_link_address_plan: List[Dict[str, object]] = []
    ospf_router_id_plan: Dict[str, str] = {}
    topology_link_address_plan: List[Dict[str, object]] = []

    # Calculate layout based on topology type
    if topology_type == "star":
        positions = calculate_star_layout(device_count)
        links = generate_star_links(device_count)
        total_devices = device_count + 1  # spokes + hub
        topology_desc = f"Star topology with 1 hub and {device_count} spokes"
    elif topology_type == "mesh":
        positions = calculate_mesh_layout(device_count)
        links = generate_mesh_links(device_count)
        total_devices = device_count
        topology_desc = f"Full mesh topology with {device_count} routers"
    elif topology_type == "linear":
        positions = calculate_linear_layout(device_count)
        links = generate_linear_links(device_count)
        total_devices = device_count
        topology_desc = f"Linear topology with {device_count} routers in a chain"
    elif topology_type == "ring":
        positions = calculate_ring_layout(device_count)
        links = generate_ring_links(device_count)
        total_devices = device_count
        topology_desc = f"Ring topology with {device_count} routers"
    elif topology_type == "ospf":
        # device_count represents number of areas
        routers_per_area = 3
        positions = calculate_ospf_layout(device_count, routers_per_area)
        links = generate_ospf_links(device_count, routers_per_area)
        ospf_link_address_plan = generate_ospf_link_address_plan(
            device_count, routers_per_area
        )
        ospf_router_id_plan = {
            node_name: str(ipaddress.IPv4Interface(values["Loopback0"]).ip)
            for node_name, values in generate_ospf_ips(
                device_count, routers_per_area
            ).items()
        }
        total_devices = device_count * routers_per_area
        topology_desc = (
            f"OSPF topology with {device_count} areas, {routers_per_area} routers per area"
        )
    elif topology_type == "bgp":
        # device_count represents number of AS
        positions = calculate_bgp_layout(device_count)
        links = generate_bgp_links(device_count)
        total_devices = device_count * 2  # 2 routers per AS
        topology_desc = f"BGP topology with {device_count} Autonomous Systems"
    else:
        return bounded_prompt_output(
            "Error: Unsupported topology type. Supported: star, mesh, linear, ring, ospf, bgp."
        )

    if topology_type != "ospf":
        topology_link_address_plan = generate_topology_link_address_plan(topology_type, links)

    # LabPlan uses stable, plan-local keys and exact inventory-backed GNS3 IDs.
    node_key_by_name: Dict[str, str] = {}
    node_plan_lines = []
    for index, (node_name, (x, y)) in enumerate(positions.items(), start=1):
        node_key = f"node-{index:03d}"
        node_key_by_name[node_name] = node_key
        node_plan_lines.append(
            '    {{"key": "{key}", "name": {name}, "template_id": "<exact template UUID>", '
            '"compute_id": "<exact observed compute ID>", "x": {x}, "y": {y}, '
            '"properties": {{}}, "desired_runtime_state": "started"}}'.format(
                key=node_key,
                name=python_string_literal(node_name),
                x=x,
                y=y,
            )
        )

    # Emit logical links only; exact port coordinates require a live node inventory.
    logical_links = (
        [
            (
                str(item["link_key"]),
                str(item["endpoint_a"]["node_name"]),
                str(item["endpoint_b"]["node_name"]),
            )
            for item in ospf_link_address_plan
        ]
        if topology_type == "ospf"
        else [
            (f"LINK-{index + 1:04d}", node_a, node_b)
            for index, (node_a, node_b) in enumerate(links)
        ]
    )
    link_plan_lines = [
        f"- {link_key}: {node_a} <-> {node_b}"
        for link_key, node_a, node_b in logical_links
    ]
    lab_link_plan_lines = [
        (
            '    {{"key": {key}, "endpoint_a": {{"node_key": {node_a_key}, '
            '"port": {{"port_name": "<exact observed port name>"}}}}, '
            '"endpoint_b": {{"node_key": {node_b_key}, '
            '"port": {{"port_name": "<exact observed port name>"}}}}}}'.format(
                key=python_string_literal(link_key),
                node_a_key=python_string_literal(node_key_by_name[node_a]),
                node_b_key=python_string_literal(node_key_by_name[node_b]),
            )
        )
        for link_key, node_a, node_b in logical_links
    ]
    ospf_link_plan_lines = [
        (
            f"- {item['link_key']} | area {item['area_id']} | subnet {item['subnet_cidr']} | "
            f"{item['endpoint_a']['node_name']}={item['endpoint_a']['ipv4_cidr']} | "
            f"{item['endpoint_b']['node_name']}={item['endpoint_b']['ipv4_cidr']} | "
            "GNS3/IOS interface mapping: pending exact inventory"
        )
        for item in ospf_link_address_plan
    ]
    ospf_router_id_plan_lines = [
        f"- {node_name}: router ID {router_id} (identifier only; do not configure Loopback0)"
        for node_name, router_id in sorted(ospf_router_id_plan.items())
    ]
    topology_address_plan_lines = [
        (
            f"- {item['link_key']} | {item['link_kind']} | subnet {item['subnet_cidr']} | "
            f"{item['endpoint_a']['node_name']}={item['endpoint_a']['ipv4_cidr']} | "
            f"{item['endpoint_b']['node_name']}={item['endpoint_b']['ipv4_cidr']}"
        )
        for item in topology_link_address_plan
    ]
    if topology_type == "ospf":
        address_configuration_instructions = (
            "For OSPF, use the deterministic transit plan below. It assigns a /30 per logical link "
            "in 172.31.0.0/16 and one host address per endpoint. Router IDs reuse the deterministic "
            "10/8 values below as identifiers only; do not configure them as Loopback addresses. "
            "Port names remain unresolved until exact node inventory is read.\n\n"
            + "\n".join(ospf_link_plan_lines)
            + "\n\nPlanned router IDs:\n"
            + "\n".join(ospf_router_id_plan_lines)
            + "\n\nFor each endpoint that is explicitly identified as Cisco IOS 15.x and has an exact "
            "observed GNS3/guest interface match, add ordered `LabConfigurationIntent` entries to "
            "the `configurations` list: first `gns3.guest.interface_ipv4.configure.cisco_ios` with "
            "`interface_name`, `ipv4_address`, and `prefix_length=30`; then "
            "`gns3.guest.interface_admin_state.configure.cisco_ios` with `interface_name`, "
            "`expected_ipv4_address`, `prefix_length=30`, and `desired_admin_state=\"up\"`; then "
            "`gns3.guest.routing.ospf_interface.configure.cisco_ios` with `process_id=1`, the "
            "planned `area_id` and `router_id`, exact `interface_name`, `expected_ipv4_address`, "
            "and `prefix_length=30`. Each intent must include the exact `platform_variant` and "
            "`guest_release` in `prerequisite_attestations`; never infer these from a template name. "
            "The runner independently checks the release, interface mapping, and existing address "
            "state. If any prerequisite is unavailable, omit that configuration intent and stage "
            "only the supported topology. The plan applies intents sequentially after nodes start; "
            "a failure or uncertain result stops later intents."
            "\n\nThe IPv4 and admin-state runners do not configure OSPF or save startup configuration. "
            "Admin state and line protocol are separate evidence; setting admin state up does not "
            "guarantee line protocol, adjacency, or reachability. After both endpoints of a link "
            "have completed OSPF configuration, observe each endpoint with the read-only "
            "`ios_ospf_adjacency_wait` tool using exact local/peer router IDs, /30 addresses, area, "
            "process, release, and interface. Continue only when both local observations return "
            "`full_observed`; this confirms each router's local FULL view of the other and does not "
            "prove routes or general reachability. This observer is separate from LabPlan because "
            "it is not a registered configuration workflow."
        )
    else:
        address_configuration_instructions = (
            "Logical transit IPv4 plan (not a guest interface assignment): each link receives a "
            "unique /30 in 172.30.0.0/16. The pool is disjoint from the other generated plans, but "
            "is not checked against networks outside this plan; compare it with the intended lab and "
            "management networks before configuring addresses. No guest interface names are guessed.\n\n"
            + "\n".join(topology_address_plan_lines)
            + "\n\nAfter exact inventory and guest prerequisites are known, add configuration intents to "
            "the same `lab_plan` only for workflow IDs marked executable in `workflow_catalog`. "
            "IOS interface IPv4 uses `gns3.guest.interface_ipv4.configure.cisco_ios` with "
            "`interface_name`, `ipv4_address`, and `prefix_length`; its runner requires an observed "
            "IOS 15.x release, the same unique interface name in GNS3 and IOS, and a fresh overlap "
            "check. Supply exact platform/release attestations and let the runner verify them. If any "
            "evidence is unavailable, leave that endpoint unconfigured and use a later fresh plan. "
            "For BGP, these addresses are underlay transit only: no ASN, peer, route policy, or BGP "
            "configuration is generated."
        )

    readme_section = f"""
# {project_display}

## Topology Overview
- **Type**: {topology_type.capitalize()}
- **Device Count**: {device_count}
- **Template**: {template_display}
- **Created**: <date>

## Network Design

### IP Addressing Scheme
[Document your IP ranges, subnets, management IPs]

Example:
- Management subnet: 192.168.1.0/24
- Node IPs: 192.168.1.10 - 192.168.1.{10 + device_count}

### Node List
| Node Name | IP Address | Non-secret purpose / notes |
|-----------|------------|----------------------------|
| [Fill in from your nodes] | | |

### Links and Connectivity
[Document physical connections between nodes]

Record each link with its stable logical link ID and the exact endpoints/port names observed in GNS3.
Document guest interface names only after they have been independently matched to the connected ports.

## Configuration Notes

### Routing Protocol
[Document OSPF link areas, planned router IDs, exact interface names, and BGP AS/peer policy as applicable]

### Known Issues
[Document any limitations or known problems]

### Troubleshooting Tips
[Document common issues and solutions]

## Access Information

### Console Access
- Use `sessions://console/` resource to view active console sessions
- All nodes use telnet console type

### SSH Access
[Document after configuring SSH on nodes]

## References
- Topology diagram: [Path to SVG/PNG files]
- Configuration backups: [If you create backups]
"""
    readme_section_literal = python_string_literal(readme_section)

    workflow = f"""# Lab Setup: {topology_desc}

This workflow guides creation of a {topology_type} lab topology with inventory-verified links.

## What Will Be Created

- **Project**: {project_display}
- **Topology**: {topology_desc}
- **Total Devices**: {total_devices}
- **Total Links**: {len(links)}
- **Template**: {template_display}

## Prerequisites

- GNS3 server running and authenticated
- Template "{template_display}" available (check with resource `templates://`)
- Sufficient system resources for {total_devices} nodes

## Step 1: Resolve exact templates, images, and compute

Read `templates://`, the relevant compute/resource inventories, and the image inventory for
the platform. For Docker, check `docker_image_inventory` on the exact target compute;
controller `image_inventory` does not prove Docker or non-Docker bytes are present on a
specific compute. If the requested image is absent but the user identifies its exact local
file path, use the existing `image_upload` preview/confirmation flow only when that file is
under `GNS3_IMAGE_UPLOAD_ALLOWED_DIRS`, then re-read inventory. If an exact image exists but
no compatible template exists, use the matching existing template-creation workflow and
re-read `templates://`. Resolve the exact template UUID and `compute_id` for every node.
Review supported node properties and image/resource preflight; do not guess image names,
paths, IDs, or property names. Stop if a target is ambiguous, unavailable, or blocked.

## Step 2: Create or select the project

If the project does not exist, create it with a project-only LabPlan. The project must exist
before nodes can be safely inventoried; a plan that combines a new project with nodes has an
unknown initial topology and is blocked. If the user selected an existing project, use its
exact observed UUID and skip project creation.
Check for an exact or case-insensitive name collision first; if a matching project exists,
resolve whether to reuse that exact UUID or use a different project name before writing.

```python
project_plan = {{
    "schema_version": "1.0",
    "lab_id": "lab-setup",
    "description": {python_string_literal(topology_desc)},
    "project": {{"mode": "create", "name": {python_string_literal(project_name)}}},
    "nodes": [], "links": [], "notes": [],
    "configurations": [], "verifications": [],
}}
lab_plan(action="validate", plan=project_plan)  # schema and catalog only
lab_plan(action="diff", plan=project_plan)  # read-only live preview
# After user approval, apply this exact plan with the returned global fingerprint:
lab_plan(action="apply", plan=project_plan, confirm=True,
         expected_diff_sha256="<exact current diff_sha256>")
```

Review the exact target and complete diff with the user. After approval, apply that unchanged
plan with `confirm=True` and the exact `diff_sha256` returned by `diff`. Never reuse a hash
after the plan or observed state changes. Use the resulting project UUID for the following
plans.

## Step 3: Create and start the nodes with LabPlan

Layout: nodes are positioned using the {topology_type} layout algorithm. Resolve every
template and compute ID from current inventory, then form one plan for the existing project:

```python
node_specs = [
{chr(10).join(node_plan_lines)}
]
topology_plan = {{
    "schema_version": "1.0",
    "lab_id": "lab-setup",
    "description": {python_string_literal(topology_desc)},
    "project": {{"mode": "existing", "project_id": "<exact project UUID>"}},
    "nodes": node_specs,
    "links": [], "notes": [], "configurations": [], "verifications": [],
}}
lab_plan(action="validate", plan=topology_plan)
lab_plan(action="diff", plan=topology_plan)
# After user approval, apply this exact plan with the returned global fingerprint:
lab_plan(action="apply", plan=topology_plan, confirm=True,
         expected_diff_sha256="<exact current diff_sha256>")
```

Review every node's exact template, compute, image/resource preflight, coordinates, and
desired `started` state. If any item is blocked, conflicted, or unknown, stop and resolve it;
do not apply a partial guess. After user approval, apply the exact plan with the returned
global `diff_sha256`. LabPlan creates the nodes in dependency order and then starts them.
Inspect the outcome; an uncertain or partial result requires a fresh `diff` before resuming.
GNS3 `started` state does not prove guest OS readiness.

## Step 4: Resolve ports, connect the topology, and add supported guest intents

Logical links (stable order; IDs are local to this generated plan):
{chr(10).join(link_plan_lines)}

After the nodes exist, call `lab_inventory` for the exact project. Require the topology,
nodes, and links to be fully observed. Resolve each generated name to one exact node and
inspect its complete port inventory. For each endpoint, use an unoccupied Ethernet port
whose occupancy is derived from observed links; do not assume adapter 0/port 0. Allocate a
physical port only once. If inventory is partial, ambiguous, or lacks enough free ports,
stop without linking.

Build a fresh plan for the same project and include the same `node_specs`, plus the exact
link selectors resolved from inventory. For example, replace each placeholder below with
the observed unique port name; if names are unavailable, use both numeric adapter/port
coordinates instead:

```python
link_specs = [
{chr(10).join(lab_link_plan_lines)}
]
```

Include configuration intents only when the exact guest family, release, interface mapping,
parameters, and executable workflow are known. Check `workflow_catalog`; do not send guessed
CLI or use a `catalog_only` workflow. Configuration intents run after the plan's nodes are
started and after its links are applied. Keep the intent list within LabPlan's limit of 128;
use another fresh plan for additional intents. If release/interface evidence is unavailable,
omit guest intents and stage the topology first. Then gather supported read-only evidence or
the user's exact guest details and create a fresh plan. Never claim unsupported hosts are
configured.

For built-in VPCS, no external guest image is needed when the exact VPCS template is present.
Before planning its intent, read the guest's release with the fixed read-only console command
`version`; use the exact observed output, never a guessed release. Only `0.6.1`, `0.6.2`, and
`0.8.1` through `0.8.5` are currently executable. The node's `node_specs` entry must declare
`desired_runtime_state="started"`. This workflow configures one
static IPv4 address, prefix 1-30, and distinct gateway in the same subnet. Saving
`startup.vpc` replaces an existing script without merging it. When available, use
`node_file_inventory` on the exact node to check file metadata; do not read or display script
contents. Tell the user the save may replace prior commands and get explicit approval if a prior
script exists or its presence is unknown. Without that approval, omit this configuration intent.
The workflow verifies the live IPv4
state and save marker, but does not restart the node or prove post-restart persistence or
reachability. LabPlan's diff fingerprints guest parameter values instead of displaying
them, so review the exact values in the submitted plan as well as the diff before approval.

For DHCP, use a separate intent for the same supported VPCS releases and exact observed
release. Do not add both static and DHCP intents for the same node. DHCP requests one lease
from the connected network; it does not configure a server, pool, relay, DNS or IPv6. An
empty VPCS IPv4 state is required to request a lease; an existing valid DHCP lease is saved
without renewal, and a conflicting/static address blocks. The console DHCP command may wait
up to 30 seconds. It must read back a usable address, DHCP server and positive lease before
the workflow saves `startup.vpc`; the final state is checked again. The same startup-file
replacement warning and explicit-approval guard above apply.

The following is schema guidance only: replace every placeholder with exact catalogued
values, or set `config_intents=[]` when no verified configuration is ready. Use
`verifications` only for an exact executable catalog workflow; these run in preview-only
mode and pass only when the workflow reports `already_satisfied`. Keep observers that are
not catalog workflows, including `ios_ospf_adjacency_wait`, as separate read-only calls.

```python
guest_intent = {{
    "key": "<stable intent key>",
    "node_key": "<one node key from node_specs>",
    "workflow_id": "<exact executable workflow_catalog ID>",
    "parameters": {{"<strict workflow parameter>": "<exact value>"}},
    "prerequisite_attestations": {{"<required claim>": "<exact observed value>"}},
}}
config_intents = [guest_intent]  # repeat only for exact, executable intent parameters
topology_plan["links"] = link_specs
topology_plan["configurations"] = config_intents
```

For a VPCS host, the exact registered intent shape is:

```python
vpcs_intent = {{
    "key": "configure-vpcs-edge1",
    "node_key": "<exact VPCS node key from node_specs>",
    "workflow_id": "gns3.guest.management_ipv4.configure.vpcs",
    "parameters": {{
        "ipv4_address": "10.99.0.10",
        "prefix_length": 24,
        "gateway_ipv4": "10.99.0.1",
    }},
    "prerequisite_attestations": {{
        "platform_variant": "vpcs",
        "guest_release": "<exact release read from version>",
    }},
}}
config_intents.append(vpcs_intent)
topology_plan["configurations"] = config_intents
```

For a VPCS host that must obtain its IPv4 settings from DHCP, use this mutually exclusive
intent instead of the static one above:

```python
vpcs_dhcp_intent = {{
    "key": "configure-vpcs-edge1-dhcp",
    "node_key": "<exact VPCS node key from node_specs>",
    "workflow_id": "gns3.guest.management_ipv4.configure.vpcs_dhcp",
    "parameters": {{}},
    "prerequisite_attestations": {{
        "platform_variant": "vpcs",
        "guest_release": "<exact release read from version>",
    }},
}}
config_intents.append(vpcs_dhcp_intent)
topology_plan["configurations"] = config_intents
```

Replace the example address, node key, and release with the user's exact plan and observed
guest values; never treat the example subnet as a recommendation.

Only after adding all intended links and guest intents, review and apply the final plan:

```python
lab_plan(action="validate", plan=topology_plan)
lab_plan(action="diff", plan=topology_plan)
# After user approval, apply this exact plan with the returned global fingerprint:
lab_plan(action="apply", plan=topology_plan, confirm=True,
         expected_diff_sha256="<exact current diff_sha256>")
```

Use the same global review flow for this plan: review the complete diff/preflight with the user,
and only then `apply` with `confirm=True` and that exact `diff_sha256`. LabPlan performs its
own link preflight; do not issue duplicate
`lab_link_preflight` plus `link(action="batch")` writes for these planned links. Extra
objects are not deleted, writes are sequential, and there is no rollback.

## Step 5: Configure IP addressing and OSPF

{address_configuration_instructions}

## Step 6: Verify Topology

Check the topology visually:

```python
preview = export_topology_diagram(
    output_path="C:/allowed-diagrams/{export_component}",
    format="both",
)  # preview only; directory must be in GNS3_TOPOLOGY_DIAGRAM_EXPORT_ALLOWED_DIRS
```

Review the preview's project, output basenames, sizes and hashes, then ask the user
before writing. Repeat the same request with `confirm=True` and the preview's exact
`plan_hmac_sha256` as `expected_plan_hmac_sha256`. Files are never overwritten and
full local paths are not returned. If the PNG renderer is unavailable, `both` may
create only the SVG and report a partial result.

```python
export_topology_diagram(
    output_path="C:/allowed-diagrams/{export_component}",
    format="both",
    confirm=True,
    expected_plan_hmac_sha256=preview["plan_hmac_sha256"],
)
```

## Step 7: Document in Project README

Append the non-secret topology notes without reading the README into the conversation.
The append planner preserves the existing README server-side and skips an identical block.

```python
section = {readme_section_literal}
project_docs(action="append", content=section)  # read-only preview
```

After reviewing the target and keyed content fingerprints, repeat the same `append`
request with the identical `section`, `confirm=True`, and the returned
`plan_sha256` in `expected_plan_sha256`. The combined README limit is 1 MiB.

**Benefits of README Documentation:**
- Quick reference for node IPs and non-secret management details
- Helps troubleshooting by documenting expected behavior
- Facilitates team collaboration and handoffs
- Records configuration decisions and rationale
- Tracks known issues and solutions

## Topology-Specific Notes

"""

    # Add topology-specific guidance
    if topology_type == "star":
        workflow += """**Star Topology:**
- Hub is central connection point
- All traffic between spokes goes through hub
- Good for: Centralized services, hub-and-spoke networks
- Consider: Hub is single point of failure
"""
    elif topology_type == "mesh":
        workflow += f"""**Full Mesh Topology:**
- Every router connects to every other router
- Total links: {len(links)} (n*(n-1)/2 where n={device_count})
- Good for: Redundancy, multiple paths
- Consider: Complexity grows quickly (use for ≤5 devices)
"""
    elif topology_type == "linear":
        workflow += """**Linear Topology:**
- Routers connected in a chain
- Simple serial path
- Good for: WAN simulations, basic routing practice
- Consider: End devices have only one path
"""
    elif topology_type == "ring":
        workflow += """**Ring Topology:**
- Each router connects to exactly two neighbors
- Forms a closed loop
- Good for: Redundancy with minimal links, loop-free protocols
- Consider: Requires spanning tree or similar protocol
"""
    elif topology_type == "ospf":
        workflow += f"""**OSPF Multi-Area Topology:**
- Area 0 (backbone) with {routers_per_area} ABRs in center
- {device_count - 1} additional areas radiating outward
- ABRs connect areas to backbone
- Good for: OSPF learning, hierarchical routing
- Transit /30 addresses, per-link areas, and unique planned router IDs are generated
- Configure addresses and interface-level OSPF only through their exact previewed IOS workflows
- OSPF configuration does not enable interfaces or prove neighbor adjacency
"""
    elif topology_type == "bgp":
        workflow += f"""**BGP Topology:**
- {device_count} Autonomous Systems
- 2 routers per AS (iBGP peering)
- eBGP between adjacent AS
- Good for: BGP learning, AS path manipulation
- BGP process, AS numbers, peers, and routing policy remain unavailable until a verified runner exists
"""

    workflow += """
## Next Steps

1. **Configure routing**: Add only executable `workflow_catalog` entries as ordered
   `LabConfigurationIntent` items in a fresh `lab_plan`. Cisco IOS 15.x supports one planned
   IPv4 address on a non-management Ethernet interface only
   when its name exactly matches both the GNS3 port and IOS interface inventory. The runner does not
   enable the interface or save startup configuration. The separate interface admin-state workflow
   can set one exact mapped transit interface up or down; it reports line protocol separately and
   does not change IPv4 or OSPF. It also supports one static IPv4 route per
   call with a directly connected next hop. It also supports one interface-level OSPFv2 intent per
   IOS 15.x interface; use the generated router ID/area/address and exact matched interface. OSPF
   does not enable interfaces or guarantee adjacency. BGP configuration remains
   catalog-only; `ios_bgp_neighbor_wait` only observes a peer/ASN session that was configured
   separately and does not verify route policy, prefixes, or reachability.
   Do not send guessed routing CLI through generic console or SSH tools.
2. **Test connectivity**: Verify reachability between nodes
3. **Review persistence**: The static-route workflow changes running configuration only. Save device
   configuration through a separately reviewed platform-specific process, then note the result with
   `project_docs`.
4. **Document**: Add labels and drawings to clarify topology

## Troubleshooting

**Nodes not starting:**
- Check system resources (RAM, CPU)
- Verify template is compatible
- Check GNS3 server logs

**Links not connecting:**
- Re-read complete `lab_inventory` for the project and resolve exact node identities and free ports
- Run a fresh `lab_plan(action="diff")` to inspect link preflight blockers
- Check that each physical endpoint is used once and matches the template's observed port inventory

**Topology looks wrong:**
- Export diagram to verify layout
- If positions need adjustment, change the existing node specs in a fresh `lab_plan`,
  review its full diff, and confirm the exact global fingerprint

## Cleanup

To start over:
```python
close_project()
# Then delete project from GNS3 GUI if needed
```
"""

    return bounded_prompt_output(workflow)
