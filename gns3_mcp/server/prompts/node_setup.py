"""Node Setup Workflow Prompt

Guided workflow for adding a node and configuring its management IP without handling guest credentials.
"""

import ipaddress
import json
from dataclasses import dataclass
from typing import Any

from .rendering import (
    bounded_prompt_output,
    markdown_text,
    python_string_literal,
    validate_prompt_text,
)


@dataclass(frozen=True)
class _Node:
    name: str
    ip: str
    prefix: str  # prefix length, e.g. 24
    device_type: str


def _call(head: str, items: list[dict[str, Any]]) -> str:
    """Render `<head>[...])` with one dict per line.

    json.dumps (not f-string interpolation) keeps user values with quotes and regex
    backslashes valid in the rendered example.
    """
    if len(items) == 1:
        return f"{head}[{json.dumps(items[0])}])"
    lines = "\n".join(f"    {json.dumps(item)}," for item in items)
    return f"{head}[\n{lines}\n])"


def _console(*ops: dict[str, Any]) -> str:
    return _call("console(operations=", list(ops))


def _workflow_instructions(
    workflow_id: str,
    parameters: dict[str, Any],
    attestations: dict[str, Any],
    title: str,
) -> str:
    """Render a confirmed-runner example without inventing target IDs or attestations."""
    args = [
        f"    workflow_id={json.dumps(workflow_id)}",
        '    project_id="<exact project UUID>"',
        '    node_id="<exact node UUID>"',
        f"    parameters={json.dumps(parameters, separators=(',', ': '))}",
        f"    prerequisite_attestations={json.dumps(attestations, separators=(',', ': '))}",
    ]
    call = "workflow_run(\n" + ",\n".join(args) + "\n)"
    return f"""{title}

First inspect the exact definition with `workflow_catalog(action="detail", workflow_id="{workflow_id}")`. Resolve the project and node UUIDs from current inventory; do not substitute names or guess the guest release/interface. Platform, release, and interface values supplied as prerequisite attestations are operator claims, not facts inferred by the prompt; verify them against the guest and stop if any prerequisite is uncertain.

Preview (no guest change):
```text
{call}
```

Review the complete preview. Only then repeat the same call with `confirm=True` and `expected_plan_sha256` set to the exact hash from that preview. A changed plan needs a new preview and confirmation. A command response alone is not proof; use the structured runner status/evidence and stop on `unknown`, `uncertain`, or `plan_changed`.
"""


def _sw(node: str, command: str | None, pattern: str, timeout: int = 30) -> dict[str, Any]:
    """send_and_wait op. command=None is wait-only (nothing sent); "" sends just Enter."""
    op: dict[str, Any] = {"type": "send_and_wait", "node_name": node}
    if command is not None:
        op["command"] = command + "\n"
    op["wait_pattern"] = pattern
    op["timeout"] = timeout
    return op


def _cisco_ios(d: _Node) -> str:
    n = d.name
    # Unanchored: IOS log lines (%LINK-3-UPDOWN, %SSH-5-ENABLED) can arrive after the prompt
    boot = _console(_sw(n, "", r"\[yes/no\]:|RETURN to get started|[>#]\s*$", 180))
    dialog = _console(_sw(n, "no", r"RETURN to get started|[>#]\s*$", 120))
    ipv4 = _workflow_instructions(
        "gns3.guest.management_ipv4.configure.cisco_ios",
        {"ipv4_address": d.ip, "prefix_length": int(d.prefix)},
        {
            "platform_variant": "cisco_ios",
            "guest_release": "<exact release observed on the guest>",
            "management_interface": "GigabitEthernet0/0",
        },
        "Use the server-owned Cisco IOS management IPv4 runner.",
    )
    ssh = """No verified IOS SSH-enablement runner is registered. Inspect `workflow_catalog` for the exact SSH definition; if it remains `catalog_only`, explain that an approved out-of-band setup is required. Do not send an unverified SSH configuration sequence through MCP console calls. Provision the account out of band and never put its credentials in the prompt or README."""
    return f"""**Cisco IOS IP Configuration** (fresh IOSv prompts: `Router>`, `Router#`)

**1. Wait for boot** (30-60 s after `started`); Enter wakes the console:

```python
{boot}
```

If the output asks `initial configuration dialog? [yes/no]:`, answer `no`:

```python
{dialog}
```

**2. Configure and verify the management interface** (runner is limited to `GigabitEthernet0/0`):

{ipv4}

**3. SSH service**

{ssh}
"""


def _linux(d: _Node) -> str:
    n = d.name
    login = _console(_sw(n, "", r"login:|[#$]\s*$", 300))
    ipv4 = _workflow_instructions(
        "gns3.guest.management_ipv4.configure.linux_alpine_openrc",
        {"ipv4_address": d.ip, "prefix_length": int(d.prefix)},
        {
            "platform_variant": "linux_alpine_openrc",
            "guest_release": "<exact release observed on the guest>",
            "management_interface": "eth0",
        },
        "For the supported Alpine/OpenRC IPv4 mapping, use the registered runner. It accepts only the canonical loopback plus eth0 baseline and may replace `/etc/network/interfaces` after confirmation.",
    )
    ssh_service = _workflow_instructions(
        "gns3.guest.ssh_service.enable.linux_alpine_openrc",
        {},
        {
            "platform_variant": "linux_alpine_openrc",
            "guest_release": "<exact release observed on the guest>",
            "package_repository_reachable": True,
            "ssh_account_provisioned": True,
        },
        "Use the Alpine/OpenRC SSH runner only for observed release 3.22.x-3.24.x. Set both boolean attestations to true only after the operator confirms repository reachability and a pre-provisioned login account; otherwise stop. The runner does not create accounts or authorized keys and does not verify remote login.",
    )
    return f"""**Linux IP Configuration** (Alpine example)

**1. Wait for boot (10-20 s) and inspect the login prompt:**

```python
{login}
```

If a login or password prompt appears, stop the MCP workflow and complete login through GNS3 Desktop or another approved out-of-band process. Do not send account names or passwords in MCP arguments.

**2. Configure and verify management IPv4**

{ipv4}

**3. Enable the SSH service when supported**

{ssh_service}

Debian/Ubuntu systemd and other Alpine releases remain `catalog_only`; use an approved out-of-band setup path rather than sending package/service commands through MCP.
"""


def _mikrotik_routeros(d: _Node) -> str:
    n = d.name
    login = _console(_sw(n, "", r"Login:|\] >", 180))
    ip = _workflow_instructions(
        "gns3.guest.management_ipv4.configure.mikrotik_routeros",
        {"ipv4_address": d.ip, "prefix_length": int(d.prefix)},
        {
            "platform_variant": "mikrotik_routeros",
            "guest_release": "<exact stable or long-term release observed on the guest>",
            "management_interface": "ether1",
        },
        "Use the registered RouterOS management IPv4 runner, limited to stable/long-term RouterOS 7.13+ and ether1.",
    )
    ssh = """No verified RouterOS SSH-enablement runner is registered. Inspect `workflow_catalog` with the SSH workflow ID; while it remains `catalog_only`, do not enable SSH or change its port through MCP console commands. Use an approved out-of-band path and provision the account separately."""
    return f"""**MikroTik RouterOS IP Configuration** (prompt `[user@MikroTik] >`)

**1. Wait for boot and inspect the initial login prompt:**

```python
{login}
```

RouterOS may require a license response or a first-login account change. Complete any account/password prompt through GNS3 Desktop; do not pass account names or passwords through MCP or record them in the README. Resume MCP console actions only after the device reaches its normal prompt.

**2. Configure and verify management IPv4:**

{ip}

**3. SSH service**

{ssh}
"""


def _generic(d: _Node) -> str:
    return f"""**Generic IP Configuration (device_type: {markdown_text(d.device_type)}):**

No verified server-owned IP/SSH runner is registered for this device type. Inspect `workflow_catalog` for an exact definition and availability. If no executable runner matches, explain that configuration and account provisioning must use an approved out-of-band path; do not invent commands, use a generic CLI placeholder, or claim verification from a console response.
"""


_IP_CONFIGS = {
    "cisco_ios": _cisco_ios,
    "linux": _linux,
    "mikrotik_routeros": _mikrotik_routeros,
}
_MGMT_INTERFACE = {
    "cisco_ios": "GigabitEthernet0/0",
    "linux": "eth0",
    "mikrotik_routeros": "ether1",
}
def render_node_setup_prompt(
    node_name: str,
    template_name: str,
    ip_address: str,
    subnet_mask: str = "255.255.255.0",
    device_type: str = "cisco_ios",
) -> str:
    """Generate complete node setup workflow prompt

    This workflow guides the process of:
    1. Creating a new node from template
    2. Starting the node and waiting for boot
    3. Configuring IP through a verified server-owned workflow where available
    4. Documenting non-secret IP/template details in project README
    5. Explaining the guest credential limitation for SSH automation

    Args:
        node_name: Name for the new node (e.g., "Router1")
        template_name: GNS3 template to use (e.g., "Cisco IOSv", "Alpine Linux")
        ip_address: Management IP to assign (e.g., "192.168.1.10")
        subnet_mask: Subnet mask (default: "255.255.255.0"; a prefix length like "24" also works)
        device_type: Device type for SSH (cisco_ios, linux, etc.)
    Returns:
        Formatted workflow instructions as string
    """
    node_name = validate_prompt_text(node_name, "node_name")
    template_name = validate_prompt_text(template_name, "template_name")
    ip_address = validate_prompt_text(ip_address, "ip_address")
    subnet_mask = validate_prompt_text(subnet_mask, "subnet_mask")
    device_type = validate_prompt_text(device_type, "device_type")
    node_display = markdown_text(node_name)
    template_display = markdown_text(template_name)
    device_display = markdown_text(device_type)
    try:
        address = str(ipaddress.IPv4Address(ip_address))
        network = ipaddress.IPv4Network(f"0.0.0.0/{subnet_mask}", strict=False)
        if network.prefixlen < 1:
            raise ValueError
        prefix = str(network.prefixlen)
    except ValueError:
        raise ValueError("A valid IPv4 address and prefix length from 1 to 32 are required.") from None

    d = _Node(node_name, address, prefix, device_type)
    ip_config = _IP_CONFIGS.get(device_type, _generic)(d)
    mgmt_if = _MGMT_INTERFACE.get(device_type, "<mgmt interface>")

    nq, tq = python_string_literal(node_name), python_string_literal(template_name)
    first_read = _console({"type": "read", "node_name": node_name, "mode": "last_page"})
    wait_only = _console(_sw(node_name, None, r"[Ll]ogin:|[>#$]\s*$", 300))
    link_batch = _call(
        'link(action="batch", connections=',
        [
            {
                "action": "connect",
                "node_a": node_name,
                "adapter_a": 1,
                "port_a": 0,
                "node_b": "ExistingRouter",
                "adapter_b": 1,
                "port_b": 0,
            }
        ],
    )
    readme_section = f"""
## Node: {node_display}
- IP Address: {d.ip}/{d.prefix} ({mgmt_if})
- Template: {template_display}, device_type: {device_display}
- SSH service/port: <observed state and port, or not verified>
- Purpose / connected to: <fill in>
"""
    readme_section_literal = python_string_literal(readme_section)

    workflow = f"""# Complete Node Setup: {node_display}

This workflow guides you through setting up **{node_display}** from scratch. For supported management
IPv4, Cisco IOS 15.x data-interface/admin-state/static-route, or Alpine SSH operations,
use the registered `workflow_run`
preview/confirmation flow; do not replay those server-owned commands through `console`.

## Guest Credential Boundary

Never include guest usernames or passwords in prompt inputs, MCP tool arguments, console commands, or the project README. If the console asks for a login, enable password, or other secret, stop and have the user complete that step through GNS3 Desktop or another approved out-of-band process. Resume only after the device reaches its normal prompt without MCP transmitting credentials.

**What This Does:**
1. Create node from template
2. Start node and wait for boot
3. Configure and verify the management IP through a registered runner when supported
4. Document non-secret IP/template details in project README
5. Explain that guest credentials and SSH authentication require an out-of-band process

Where this prompt still uses console for boot/dialog handling, operations in a batch run in order and each `send_and_wait` result carries `output` and `pattern_found`. Do not use console batches as substitutes for registered workflows or treat a command response as verified configuration. `wait_pattern` is a regex.

## Prerequisites

- The right project is current: `project(action="list")`, then `project(action="open", name="<project>")` if needed
- Template "{template_display}" exists: `query_resource("templates://")`

## Step 1: Create Node

The first call is a read-only preview. Review the project, template, compute and node details.
Only after approval, repeat the identical request with confirm=True and the plan_sha256 from
that exact preview as expected_plan_sha256. The node ID is available after creation.

```python
node(action="create", template_name={tq}, node_name={nq}, x=100, y=100)  # preview
node(action="create", template_name={tq}, node_name={nq}, x=100, y=100,
     confirm=True, expected_plan_sha256="<hash from this node preview>")
```

## Step 2: Start Node

Preview and confirm this state change as a separate plan. The preview does not start the node;
the confirmed call may wait for GNS3 to report the requested state.

```python
node(action="set", node_name={nq}, state_action="start")  # preview
node(action="set", node_name={nq}, state_action="start", confirm=True,
     expected_plan_sha256="<hash from this start preview>")
```

started means the VM runs; the OS keeps booting:
- Cisco routers: 30-60 seconds
- Linux nodes: 10-20 seconds
- MikroTik: 15-30 seconds

The first console batch for a node may contain only read ops (others are skipped), so open it with:

```python
{first_read}
```

## Step 2.5: Check Template Usage Field

```python
query_resource("nodes://<project_id>/<node_id>/template")
```

The usage field may contain device-specific setup guidance. Review it without copying any
credential values into MCP prompts, commands or README. A usage field does not override the
registered runner's platform/release scope or authorize an unverified command sequence.

## Step 3: Configure and verify the management IP

{ip_config}
## Step 4: Document non-secret details in Project README

Append only this non-secret section. The MCP reads and preserves the existing README on the
server; do not call project_docs(get) just to preserve existing content.

```python
section = {readme_section_literal}
project_docs(action="append", content=section)  # read-only preview
```

Review the target and keyed content fingerprints. If the result is already_satisfied, no
confirmation is needed. Otherwise repeat the same append call with the identical section,
confirm=True, and that preview's plan_sha256 as expected_plan_sha256. A changed plan needs
a fresh preview and hash.

## Step 5: Guest credential handling

Create or change the guest login out of band through GNS3 Desktop or an approved secret manager. Never pass a password through an MCP prompt/tool argument, console command, or project README. For an existing account, SSH `configure` accepts a non-secret `password_secret_ref` (and optional `enable_secret_ref`) whose files are mounted on the MCP server. Remote proxies require verified HTTPS; if the reference or secure transport is unavailable, stop before configuring the session.

## Step 7: Connect to Network (Optional)

Preview the generated batch below. Review its exact endpoints and order; then repeat the same
request with confirm=True and the plan_sha256 returned by this batch preview. Each batch has
its own hash, operations run sequentially, and there is no rollback. Inspect per-operation
results before retrying an uncertain outcome.

```python
{link_batch}
```

Numbers are (adapter, port): adapter 1 port 0 is the node's second interface. A port name in
adapter_* (case-sensitive, e.g. Gi0/1 or eth1) fixes adapter and port; get names from
link(action="list", project_id="<project_id>") or the node resource.
Then add the non-secret connection note with the README append flow from Step 4.

## Completion Checklist

- [ ] Node created and started
- [ ] Management IPv4 runner reports `completed` or `already_satisfied`; if no runner applies, configuration was handled out of band
- [ ] Guest SSH account was provisioned out of band; no credential is stored in README or MCP prompt
- [ ] SSH service state is reported only from a supported runner or an approved out-of-band check; enabling the service does not prove remote login
- [ ] Network connections made (if needed)
- [ ] Persistence status is confirmed for the specific platform; IOS/RouterOS IPv4 runners change running state and do not save startup configuration

## Next Steps

1. **Configure routed interfaces and routes**: inspect `workflow_catalog`; use `workflow_run` only for
   an exact executable mapping. The IOS interface runner adds one primary IPv4 to a non-management
   Ethernet interface only when its exact name matches a GNS3 port and the guest inventory; it does
   not enable the interface or save startup configuration. The IOS interface admin-state runner
   changes only `shutdown`/`no shutdown` on one exact mapped interface with the planned /30 address;
   it reports administrative state separately from line protocol and does not change IP or OSPF.
   It does not prove the link is up or reachable. The static route runner adds one
   non-default route with a connected next hop. The IOS OSPF runner adds one interface-level
   assignment only for an inventory-matched interface with its planned /30 address, area, and
   router ID. It checks the active router ID and reports neighbors separately; it does not enable
   reset OSPF, prove adjacency, or save startup configuration. Use it only with
   values from the verified OSPF plan; BGP configuration remains catalog-only. The separate
   `ios_bgp_neighbor_wait` tool can observe one explicit peer/ASN session but cannot configure BGP.
   Do not invent commands or use
   generic console/SSH as a substitute.
2. **Back up before major changes**: save the device config and keep non-secret architecture/addressing notes in the README (there is no snapshot tool)
3. **Update architecture notes** in the README with role and relationships
4. **Review the lab**: `query_resource("projects://<project_id>/topology_report")`

## Troubleshooting

**Node won't start:**
- Read the error `details` of the `node` result (missing image, not enough RAM/CPU)
- Check the template: `query_resource("templates://")`
- GNS3 errors: `notification(action="subscribe", project_id="<project_id>")`, then `notification(action="read", filter_action="log.error")`

**Can't access console:**
- Node `started`, console type `telnet`: `query_resource("nodes://<project_id>/<node_id>")`
- Sends skipped? The first batch for a node may only contain `read` ops
- Still booting: `{first_read}` shows the real prompt; wait without sending: `{wait_only}`
- Stale consoles after a GNS3 restart: `gns3_connection(action="reconnect")`

**SSH connection fails:**
- Confirm the SSH service is running and the login account was provisioned out of band
- Use the Alpine SSH runner only for its supported release range and only after both prerequisite attestations are confirmed
- Other SSH enablement variants remain catalog-only unless a verified runner is listed
- This MCP prompt cannot safely pass credentials to the SSH proxy

**IP not working:**
- Review the `workflow_run` result and evidence for supported IOS interface/management IPv4
  or static-route, RouterOS IPv4, or Alpine workflows
- Check correct interface name used
- Confirm subnet doesn't conflict with existing network
- Verify physical connections if connecting to other nodes

## Example: Complete Workflow

Use the same preview-and-confirm cycle described above for each controller mutation. Never
reuse a hash across project, node, link or README plans.

```python
node(action="create", template_name={tq}, node_name={nq}, x=100, y=100)  # preview
node(action="create", template_name={tq}, node_name={nq}, x=100, y=100,
     confirm=True, expected_plan_sha256="<hash from this create preview>")

node(action="set", node_name={nq}, state_action="start")  # preview
node(action="set", node_name={nq}, state_action="start", confirm=True,
     expected_plan_sha256="<hash from this start preview>")

{first_read}

section = {readme_section_literal}
project_docs(action="append", content=section)  # preview
# If not already_satisfied, repeat with the same section, confirm=True,
# and expected_plan_sha256 copied from this append preview.
```

Configure guest credentials outside the MCP prompt before enabling SSH automation.

**Prompt complete.** Apply the steps above and mark the checklist only when each result is supported by runner evidence or an approved out-of-band check. Guest credentials remain outside this prompt.
"""

    return bounded_prompt_output(workflow)
