"""Lab Setup Workflow Prompt

Guides users through creating complete lab topologies with automated node placement,
link configuration, and IP addressing.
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
    template_literal = python_string_literal(template_name)
    project_literal = python_string_literal(project_name)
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

    # Generate node creation commands
    node_commands = []
    for node_name, (x, y) in positions.items():
        node_commands.append(
            'node(action="create", template_name={template}, x={x}, y={y}, '
            'node_name={node})'.format(
                template=template_literal,
                x=x,
                y=y,
                node=python_string_literal(node_name),
            )
        )

    # Emit logical links only; exact port coordinates require a live node inventory.
    if topology_type == "ospf":
        link_plan_lines = [
            f"- {item['link_key']}: {item['endpoint_a']['node_name']} <-> "
            f"{item['endpoint_b']['node_name']}"
            for item in ospf_link_address_plan
        ]
    else:
        link_plan_lines = [
            f"- LINK-{index + 1:04d}: {node_a} <-> {node_b}"
            for index, (node_a, node_b) in enumerate(links)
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
            + "\n\nAfter nodes start, configure one endpoint at a time only with the exact IOS 15.x "
            "data-interface workflow from workflow_catalog. Use the observed GNS3 Ethernet port "
            "name as the candidate interface name; the runner requires the same unique name in the "
            "guest, checks the observed release and existing subnet overlap, and blocks if any "
            "evidence differs. Preview and confirm each address separately. If the template, release, "
            "or interface is not verified, leave the endpoint unconfigured. Then run the executable "
            "workflow `gns3.guest.interface_admin_state.configure.cisco_ios` once per endpoint with "
            "that link's exact interface_name, expected_ipv4_address, prefix_length=30, and "
            'desired_admin_state="up". Preview and confirm each admin-state change separately; '
            "read-back reports admin state and line protocol separately. Only after each endpoint "
            "intended to participate in OSPF is administratively up, run "
            "`gns3.guest.routing.ospf_interface.configure.cisco_ios` once per participating link endpoint "
            "using process_id=1, that link's area_id, the endpoint node's planned router_id, the exact "
            "observed interface_name, that endpoint's expected_ipv4_address, and prefix_length=30. "
            "Attest platform_variant=cisco_ios and the exact guest_release; the runner independently "
            "checks `show version`. Preview and confirm every interface separately. The runner changes "
            "only local OSPF process/interface configuration; it does not enable interfaces or save "
            "startup configuration, and reports "
            "neighbor state as separate evidence. Setting admin state up does not guarantee line protocol, "
            "neighbor, or reachability. If an endpoint should remain disabled, use "
            "desired_admin_state=down and do not claim its OSPF adjacency is available."
            "\n\nExample shape for each endpoint (fill only from this plan and observed inventory):\n"
            "```python\n"
            'workflow_run(workflow_id="gns3.guest.routing.ospf_interface.configure.cisco_ios", '
            'project_id="<project UUID>", node_id="<node UUID>",\n'
            '  parameters={"process_id": 1, "area_id": <link area>, '
            '"router_id": "<planned node router ID>",\n'
            '    "interface_name": "<exact GNS3 and IOS interface>", '
            '"expected_ipv4_address": "<planned endpoint /30 host>", "prefix_length": 30},\n'
            '  prerequisite_attestations={"platform_variant": "cisco_ios", '
            '"guest_release": "<exact show version release>"})  # preview\n'
            '```\n'
            "Confirm only that preview with its returned plan_sha256; do not infer IDs, areas, "
            "addresses, or interface names. After both endpoints of each link have completed "
            "OSPF configuration, observe each endpoint with the read-only `ios_ospf_adjacency_wait` "
            "tool using its planned local/peer router IDs, /30 addresses, area, process, release, "
            "and exact interface. Continue only when both local observations return `full_observed`; "
            "this confirms each router's local FULL view of the other and does not prove routes or "
            "general reachability."
            "\n\nExample observer shape (repeat once from each endpoint):\n"
            "```python\n"
            'ios_ospf_adjacency_wait(project_id="<project UUID>", node_id="<local node UUID>",\n'
            '  parameters={"guest_release": "<exact show version release>", "process_id": 1, '
            '"area_id": <link area>, "router_id": "<planned local router ID>",\n'
            '    "interface_name": "<exact GNS3 and IOS interface>", '
            '"expected_ipv4_address": "<local /30 host>",\n'
            '    "expected_neighbor_router_id": "<planned peer router ID>", '
            '"expected_neighbor_ipv4_address": "<peer /30 host>", '
            '"timeout_seconds": 60})\n'
            '```\n'
            "The observer is read-only, bounded to 5-120 seconds, and never changes configuration."
        )
    else:
        address_configuration_instructions = (
            "Logical transit IPv4 plan (not a guest interface assignment): each link receives a "
            "unique /30 in 172.30.0.0/16. The pool is disjoint from the other generated plans, but "
            "is not checked against networks outside this plan; compare it with the intended lab and "
            "management networks before configuring addresses. No guest interface names are guessed.\n\n"
            + "\n".join(topology_address_plan_lines)
            + "\n\nAfter link creation and node startup, configure an address only when the exact guest "
            "interface is independently matched to the GNS3 endpoint and the selected platform has an "
            "executable workflow. IOS IPv4 requires the same unique interface name in GNS3 and guest, "
            "an observed IOS 15.x release, and a fresh overlap check; if any evidence is unavailable, "
            "leave the address as a plan. For BGP, these are underlay transit addresses only: no ASN, "
            "BGP peer, route policy, or BGP configuration is generated."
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

## Step 1: Create Project

Create a new project for this lab:

```python
project(action="create", name={project_literal})
```

This first call is a read-only preview. Review the server, name and effects with the user.
Only after approval, repeat the exact call with `confirm=True` and that preview's
`plan_sha256` as `expected_plan_sha256`. The confirmed create opens the new project.

## Step 2: Create Nodes

Each node call below is its own read-only preview; node creation is not a batch operation.
Review each target/template/name/position with the user. For every node approved, repeat
the exact same call with `confirm=True` and that call's own `plan_sha256` as
`expected_plan_sha256`. Never reuse a project hash or another node's hash.

```python
# Preview each node call separately; confirm only that node with its own hash
{chr(10).join(node_commands)}
```

**Layout**: Nodes are positioned using {topology_type} layout algorithm for optimal visualization.

## Step 3: Resolve and Create Links

Logical links (stable order; the IDs are local to this generated plan):
{chr(10).join(link_plan_lines)}

Do not connect every node on adapter 0/port 0. After all node creates are confirmed, call
`lab_inventory(project_id=<exact UUID returned by project creation>)`. Require
`project_topology.status="observed"` and both nested `nodes.status` and `links.status` to be
`observed`; never treat a partial or failed read as a free-port inventory. Resolve every
generated node name to one exact node UUID. For each node, require `ports_complete=true`
and `port_occupancy_evidence="derived_from_observed_links"`. Use only ports with
`link_type="ethernet"`, valid adapter/port coordinates, `occupied=false`, and
`occupancy_evidence="derived_from_observed_links"`. Sort eligible ports by
`(adapter_number, port_number)` and allocate one new port per endpoint in logical-link
order, consuming each coordinate once. If names/IDs are ambiguous, inventory is incomplete,
occupancy is unknown, or a node lacks enough free Ethernet ports, stop without linking.

Build explicit numeric endpoint pairs using the observed node UUIDs and coordinates. Include
`expected_link_type="ethernet"` on both endpoints in each candidate to make
`lab_link_preflight(project_id=..., links=[...])` recheck the type against its fresh node
inventory. Send at most 64 links per call. Continue only when the overall `status` is
`completed`, every candidate has `status="preconditions_observed"`, and every check has
`status="pass"`. For each verified batch, preview `link(action="batch")` using the exact
node names and observed adapter/port coordinates; review the result and confirm with that
preview's `plan_sha256`. Re-read inventory and preflight after every confirmed batch because
the reads are not reservations. An uncertain outcome must be inspected before retrying.

## Step 4: Start Nodes

Start all nodes in the project only after the link batches are confirmed:

```python
node(action="set", node_name="*", state_action="start")  # read-only preview
```

Review the selected node IDs and states, then repeat this exact request with
`confirm=True` and the preview's `plan_sha256` as `expected_plan_sha256`. If the plan
changes, discard the old hash and review a fresh preview. Wait for each guest to reach a
usable console before attempting configuration.

## Step 5: Configure IP Addressing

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

1. **Configure routing**: Check `workflow_catalog` for an executable workflow that matches each exact guest.
   Cisco IOS 15.x supports one previewed IPv4 address on a non-management Ethernet interface only
   when its name exactly matches both the GNS3 port and IOS interface inventory. The runner does not
   enable the interface or save startup configuration. The separate interface admin-state workflow
   can set one exact mapped transit interface up or down; it reports line protocol separately and
   does not change IPv4 or OSPF. It also supports one static IPv4 route per
   call with a directly connected next hop. It also supports one planned interface-level OSPFv2
   assignment per IOS 15.x interface; use the generated router ID/area/address and exact matched
   interface. OSPF does not enable interfaces or guarantee adjacency. BGP configuration remains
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
- Ensure nodes are created before creating links
- Verify node names match exactly
- Check adapter/port numbers are valid for template

**Topology looks wrong:**
- Export diagram to verify layout
- Manually adjust node positions with `node(action="set")` if needed
- Positions can be fine-tuned: `node(action="set", node_name="NodeName", x=100, y=200)`

## Cleanup

To start over:
```python
close_project()
# Then delete project from GNS3 GUI if needed
```
"""

    return bounded_prompt_output(workflow)
