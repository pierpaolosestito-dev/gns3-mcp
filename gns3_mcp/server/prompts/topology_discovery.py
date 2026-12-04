"""Topology Discovery Workflow Prompt

Guides users through discovering and visualizing network topology using MCP resources and tools.
"""

from .rendering import bounded_prompt_output, markdown_text, validate_prompt_text


async def render_topology_discovery_prompt(
    project_name: str = None, include_export: bool = True
) -> str:
    """Generate topology discovery workflow prompt

    Args:
        project_name: Optional project name to focus on (default: guide user to select)
        include_export: Include export/visualization steps (default: True)

    Returns:
        Formatted workflow instructions as string
    """

    project_name = validate_prompt_text(project_name, "project_name", optional=True)

    project_section = (
        f"**Project: {markdown_text(project_name)}**"
        if project_name
        else """
## Step 1: Select Project

List available projects to find the one you want to explore:

**Using MCP Resources (recommended):**
```
# Browse all projects
Resource: projects://

# View specific project details
Resource: projects://{{project_id}}
```

**Using Tools:**
```
project(action="list")
```

Identify the project ID for the topology you want to discover.
"""
    )

    workflow = f"""# Topology Discovery Workflow

This guided workflow helps you discover and visualize network topology in GNS3 projects.

{project_section}

## Step 2: Discover Nodes

Explore all network devices and hosts in the project:

**Using MCP Resources (recommended):**
```
# List all nodes with basic info
Resource: nodes://{{project_id}}/

# Get detailed node information
Resource: nodes://{{project_id}}/{{node_id}}
```

**Node Information Includes:**
- Node name and type (router, switch, host, etc.)
- Status (`started`, `stopped`, `suspended`, `starting`, `stopping`, or unknown when omitted)
- Console type and port (for device access)
- Icon and position (for visualization)
- Ports and adapters (for connectivity)

**Key Observations:**
- Note node types: routers, switches, hosts, clouds, NAT
- Check node status: which devices are running?
- Identify console types: telnet, VNC, none
- Review port counts: how many interfaces?

## Step 3: Discover Links

Map all network connections between devices:

**Using MCP Resources (recommended):**
```
# List all links with connection details
Resource: links://{{project_id}}/
```

**Link Information Includes:**
- Link ID and type (ethernet, serial, etc.)
- Connected nodes (node_a, node_b)
- Port mappings (adapter/port on each side)
- Port names (e.g., "GigabitEthernet0/0", "eth0")
- Link status (active, suspended)

**Understanding Connectivity:**
- Each link connects two nodes via specific ports
- Adapter numbers map to interface slots (0 = first slot)
- Port numbers map to ports within that slot
- Port names provide human-readable labels

**Example Link Analysis:**
```
Link: R1 (GigabitEthernet0/0) ↔ SW1 (Ethernet0)
- R1: adapter 0, port 0 → "GigabitEthernet0/0"
- SW1: adapter 0, port 0 → "Ethernet0"
- Status: active (green indicator)
```

## Step 4: Discover Templates

View available device templates for understanding device capabilities:

**Using MCP Resources:**
```
Resource: templates://
```

**Template Information:**
- Device types available in this GNS3 installation
- Default configurations and capabilities
- Icon assignments

## Step 5: Discover Drawings

Explore visual annotations in the topology:

**Using MCP Resources:**
```
Resource: drawings://{{project_id}}/
```

**Drawing Types:**
- Rectangles: Containers or zones
- Ellipses: Circular regions
- Lines: Visual connections or boundaries
- Text: Labels and annotations

**Purpose:** Drawings help organize and document topology structure (e.g., "DMZ", "Internal Network", "Cloud Region").
"""

    if include_export:
        workflow += """
## Step 6: Visualize Topology

Export the topology as a visual diagram:

### ⚠️ For Agents: Visual Access Guidance

**Topology diagrams are visual images (SVG/PNG format).** Only access diagrams if:
1. You can process visual information (image analysis capabilities)
2. You need node **physical locations** on the canvas
3. Text-based resources (nodes, links, drawings) don't provide sufficient information

**Agent-Friendly Access (No File I/O):**
```
# Use diagram resource - returns SVG image data directly
Resource: diagrams://{{project_id}}/topology
```

**Human-Friendly Access (File Export):**
File export requires an existing directory in the MCP server's
`GNS3_TOPOLOGY_DIAGRAM_EXPORT_ALLOWED_DIRS` setting. `output_path` is an extensionless
path stem beneath that allowlist. First request a preview and review its project ID,
file basenames, sizes and hashes. Ask the user before writing; then repeat the exact
request with `confirm=True` and the preview's `plan_hmac_sha256`. Files are never
overwritten, full local paths are not returned, and `format="both"` can be partial
when the PNG renderer is unavailable.

**When to Skip Visualization:**
- If you only need connectivity information → Use `links://<project_id>/` resource
- If you only need node status → Use `nodes://<project_id>/` resource
- If you only need device types → Use template resources
- If you cannot process images → Use text-based resources only

### Using export_topology_diagram Tool:

The server must have `GNS3_TOPOLOGY_DIAGRAM_EXPORT_ALLOWED_DIRS` configured. Use an
extensionless output stem inside one of those directories. The first call is a preview;
inspect its project, basenames, sizes and hashes, then ask the user before writing files.

**Preview an SVG export:**
```
export_topology_diagram(
    output_path="C:/allowed-diagrams/topology",
    format="svg"
)
```

After the user reviews and approves the preview, repeat the same request with the
exact fingerprint it returned:
```
export_topology_diagram(
    output_path="C:/allowed-diagrams/topology",
    format="svg",
    confirm=True,
    expected_plan_hmac_sha256="<exact plan_hmac_sha256 from preview>"
)
```

**PNG or both formats:**
```
export_topology_diagram(
    output_path="C:/allowed-diagrams/topology",
    format="both"
)
```
Use `format="png"` for PNG only. The same preview, user approval and exact-fingerprint
confirmation steps apply.

**Custom Crop Region (preview):**
```
export_topology_diagram(
    output_path="C:/allowed-diagrams/topology",
    format="both",
    crop_x=100,
    crop_y=100,
    crop_width=1000,
    crop_height=800
)
```
All four crop values are required together and must be repeated unchanged when confirming.

**Diagram Features:**
- Nodes rendered with icons and labels
- Node status indicators: green = started, red = stopped, amber = suspended, neutral gray = starting/stopping/unknown
- Link/port indicators: green = active (both nodes started, link not suspended); red = suspended link or stopped
  endpoint; gray = inactive/transitional/unknown; amber = suspended node
- Drawings for visual organization
- Auto-fitting to content with padding
- SVG is available for vector-quality presentation output

## Step 7: Analyze Topology Structure

**Common Topology Patterns:**

**Hub-and-Spoke:**
- Central router/switch (hub)
- Multiple edge devices (spokes)
- Example: Branch office connecting to HQ

**Full Mesh:**
- Each device connects to every other device
- High redundancy, high cost
- Example: Data center core layer

**Partial Mesh:**
- Some devices interconnected
- Balance between redundancy and cost
- Example: Regional office connectivity

**Tiered (Hierarchical):**
- Access layer (end devices)
- Distribution layer (aggregation)
- Core layer (high-speed backbone)
- Example: Campus network

**Questions to Answer:**
1. What is the topology pattern? (hub-and-spoke, mesh, tiered, etc.)
2. Which devices are critical path? (single point of failure?)
3. Are there redundant paths? (backup routes?)
4. What are the device roles? (edge, core, access, etc.)
5. How are zones separated? (VLANs, subnets, physical segments?)
"""

    workflow += """
## Troubleshooting Discovery Issues

**Project Not Found:**
- Verify project name is correct
- Check if project is open (`project(action="open", name=...)`)
- List all projects to confirm existence

**No Nodes Returned:**
- Confirm project is open
- Check if project has any devices added
- Verify project ID is correct

**Missing Link Information:**
- Ensure nodes are connected in GNS3 GUI
- Check if links are suspended (show as red)
- Verify adapter/port numbers are valid

**Export Fails:**
- Check output path exists and is writable
- Verify sufficient disk space
- Try SVG format first (smaller, faster)

## Next Steps

Once you've discovered the topology:

1. **Document findings**: Note device roles, connectivity patterns, redundancy
2. **Identify gaps**: Missing links, incomplete redundancy, bottlenecks
3. **Plan changes**: Decide what modifications are needed
4. **Access devices**: Use console or SSH tools to configure devices
5. **Test connectivity**: Verify network paths work as designed

## Related Resources and Tools

**MCP Resources (browsing state):**
- `projects://` - List all projects
- `projects://{id}` - Project details
- `projects://<project_id>/topology_report` - Nodes, links and status in one view
- `nodes://<project_id>/` - All nodes
- `nodes://<project_id>/<node_id>` - Specific node details
- `links://<project_id>/` - All links
- `templates://` - Available templates
- `drawings://<project_id>/` - Visual annotations

**Tools (actions):**
- project(action="open", project_id=...) - select/open an exact project; this changes MCP context
- project(action="create", name=...) - first call is a read-only preview; creation requires
  confirm=True and that preview's exact expected_plan_sha256
- node(action="create", ...) and node(action="set", ...) - preview each exact request first;
  apply only by repeating it with confirm=True and its own expected_plan_sha256
- link(action="batch", connections=[...]) - ordered link preview; repeat the identical batch
  with confirm=True and its own expected_plan_sha256. Operations are sequential, may partially
  apply, and do not roll back
- project_docs(action="append", content=...) - add a note without returning the existing README;
  preview first and pass its returned plan_sha256 as expected_plan_sha256 when confirming. An
  already_satisfied result needs no confirmation. Use get only when the user explicitly needs
  the full README text; update replaces the entire README
- console(operations=[{"type": "send", ...}]) - guest-side device access; mutations remain
  subject to the server mutation policy
- SSH configure accepts only server-mounted `password_secret_ref` / optional
  `enable_secret_ref`; never pass passwords from chat or project docs. Provision accounts out of band
- export_topology_diagram(...) - previews local diagram output; requires user approval and
  exact-fingerprint confirmation to create new files beneath its configured allowlist

Discovery itself is read-only: do not create/start/reconfigure nodes, change links, or write
README notes while gathering facts. A preview does not mutate. If any plan changes, obtain a
fresh preview and hash before asking to apply it.

**Typical Workflow After Discovery:**
1. Discovery (this workflow)
2. SSH Setup (if automating devices) → Use "SSH Setup Workflow" prompt
3. Configuration Changes → Use appropriate tools
4. Troubleshooting (if issues occur) → Use "Troubleshooting Workflow" prompt
"""

    return bounded_prompt_output(workflow)
