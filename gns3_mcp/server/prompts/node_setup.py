"""Node Setup Workflow Prompt

Guided workflow for adding a node and configuring its management IP without handling guest credentials.
"""

import ipaddress
import json
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class _Node:
    name: str
    ip: str
    netmask: str  # dotted, e.g. 255.255.255.0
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
    ios = "#"
    boot = _console(_sw(n, "", r"\[yes/no\]:|RETURN to get started|[>#]\s*$", 180))
    dialog = _console(_sw(n, "no", r"RETURN to get started|[>#]\s*$", 120))
    iface = _console(
        _sw(n, "", r"[>#]\s*$"),
        _sw(n, "enable", ios),
        _sw(n, "configure terminal", ios),
        _sw(n, "interface GigabitEthernet0/0", ios),
        _sw(n, f"ip address {d.ip} {d.netmask}", ios),
        _sw(n, "no shutdown", ios),
        _sw(n, "end", ios),
        _sw(n, "show ip interface brief", ios),
    )
    ssh = _console(
        _sw(n, "configure terminal", ios),
        _sw(n, f"hostname {n}", ios),
        _sw(n, "ip domain-name lab.local", ios),
        _sw(n, "crypto key generate rsa modulus 2048", ios, 120),
        _sw(n, "ip ssh version 2", ios),
        _sw(n, "line vty 0 4", ios),
        _sw(n, "login local", ios),
        _sw(n, "transport input ssh", ios),
        _sw(n, "end", ios),
        _sw(n, "write memory", ios, 60),
    )
    return f"""**Cisco IOS IP Configuration** (fresh IOSv prompts: `Router>`, `Router#`)

**1. Wait for boot** (30-60 s after `started`); Enter wakes the console:

```python
{boot}
```

If the output asks `initial configuration dialog? [yes/no]:`, answer `no`:

```python
{dialog}
```

**2. Configure the management interface and verify** (last result = `show ip interface brief`):

```python
{iface}
```

**3. Enable the SSH service and save** (RSA keys need a hostname other than `Router` and a domain name).
Create the local login account separately through GNS3 Desktop or an approved secret-management workflow; this MCP prompt cannot safely handle a guest password.

```python
{ssh}
```
"""


def _linux(d: _Node) -> str:
    n = d.name
    sh = r"[#$]\s*$"
    login = _console(_sw(n, "", r"login:|[#$]\s*$", 300))
    temp_ip = _console(
        _sw(n, f"ip addr add {d.ip}/{d.prefix} dev eth0", sh),
        _sw(n, "ip link set eth0 up", sh),
        _sw(n, "ip addr show eth0", sh),
    )
    interfaces = (
        "cat > /etc/network/interfaces << 'EOF'\n"
        "auto lo\niface lo inet loopback\n\n"
        "auto eth0\niface eth0 inet static\n"
        f"    address {d.ip}\n    netmask {d.netmask}\nEOF"
    )
    persist = _console(
        _sw(n, interfaces, sh),
        _sw(n, "/etc/init.d/networking restart", sh, 60),
    )
    ssh_service = _console(
        _sw(n, "rc-update add sshd default", sh),
        _sw(n, "service sshd start", sh, 60),
    )
    return f"""**Linux IP Configuration** (Alpine example)

**1. Wait for boot (10-20 s) and inspect the login prompt:**

```python
{login}
```

If a login or password prompt appears, stop the MCP workflow and complete login through GNS3 Desktop or another approved out-of-band process. Do not send account names or passwords in MCP arguments.

**2. Configure IP address (temporary) and verify:**

```python
{temp_ip}
```

**3. Make it persistent** (Alpine `/etc/network/interfaces`):

```python
{persist}
```

**4. Enable SSH service** (no `sshd` service? `apk add openssh` first, needs internet). Create the login account and set its password separately through GNS3 Desktop; do not put credentials in MCP prompts, commands or README:

```python
{ssh_service}
```
"""


def _mikrotik_routeros(d: _Node) -> str:
    n = d.name
    ros = r"\] >"
    login = _console(_sw(n, "", r"Login:|\] >", 180))
    ip = _console(
        _sw(n, f"/ip address add address={d.ip}/{d.prefix} interface=ether1", ros),
        _sw(n, "/ip address print", ros),
    )
    ssh = _console(
        _sw(n, "/ip service enable ssh", ros),
    )
    return f"""**MikroTik RouterOS IP Configuration** (prompt `[user@MikroTik] >`)

**1. Wait for boot and inspect the initial login prompt:**

```python
{login}
```

RouterOS may require a license response or a first-login account change. Complete any account/password prompt through GNS3 Desktop; do not pass account names or passwords through MCP or record them in the README. Resume MCP console actions only after the device reaches its normal prompt.

**2. Configure IP address and verify:**

```python
{ip}
```

**3. Enable SSH service.** Create an authorized login account separately through GNS3 Desktop or an approved secret-management workflow; this MCP prompt cannot safely handle its password:

```python
{ssh}
```
"""


def _generic(d: _Node) -> str:
    example = _console(
        _sw(d.name, "", r"[Ll]ogin:|[>#$]\s*$", 180),
        _sw(d.name, "<CLI command>", "<prompt regex>"),
    )
    return f"""**Generic IP Configuration (device_type: {d.device_type}):**

1. Read the console. If login is required, stop and hand off to an approved out-of-band process; resume only at the normal prompt without sending credentials through MCP.
2. Configure IP address {d.ip}/{d.prefix} on the management interface
3. Enable SSH service
4. Create an authorized user and set its password outside this MCP prompt
5. Verify configuration

Send each CLI line as a `send_and_wait` with the device prompt regex as `wait_pattern`
(check the real prompt with a `read` in `last_page` mode first):

```python
{example}
```

Refer to device documentation for specific commands.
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

    This workflow covers the entire process of:
    1. Creating a new node from template
    2. Starting the node and waiting for boot
    3. Configuring IP address via console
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
    try:
        net = ipaddress.IPv4Network(f"0.0.0.0/{subnet_mask}")
        netmask, prefix = str(net.netmask), str(net.prefixlen)
    except ValueError:
        netmask = prefix = subnet_mask

    d = _Node(node_name, ip_address, netmask, prefix, device_type)
    ip_config = _IP_CONFIGS.get(device_type, _generic)(d)
    mgmt_if = _MGMT_INTERFACE.get(device_type, "<mgmt interface>")

    nq, tq = json.dumps(node_name), json.dumps(template_name)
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

    workflow = f"""# Complete Node Setup: {node_name}

This workflow guides you through setting up **{node_name}** from scratch.

## Guest Credential Boundary

Never include guest usernames or passwords in prompt inputs, MCP tool arguments, console commands, or the project README. If the console asks for a login, enable password, or other secret, stop and have the user complete that step through GNS3 Desktop or another approved out-of-band process. Resume only after the device reaches its normal prompt without MCP transmitting credentials.

**What This Does:**
1. Create node from template
2. Start node and wait for boot
3. Configure IP address via console
4. Document non-secret IP/template details in project README
5. Explain that guest credentials and SSH authentication require an out-of-band process

Console ops in one `console(operations=[...])` batch run in order. Each `send_and_wait`
result carries `output` and `pattern_found` - check `pattern_found` before the next step.
`wait_pattern` is a regex.

## Prerequisites

- The right project is current: `project(action="list")`, then `project(action="open", name="<project>")` if needed
- Template "{template_name}" exists: `query_resource("templates://")`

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
credential values into MCP prompts, commands or README.

## Step 3: Configure IP Address

{ip_config}
## Step 4: Document non-secret details in Project README

Append only this non-secret section. The MCP reads and preserves the existing README on the
server; do not call project_docs(get) just to preserve existing content.

```python
section = f\"\"\"
## Node: {node_name}
- IP Address: {ip_address}/{prefix} ({mgmt_if})
- Template: {template_name}, device_type: {device_type}
- SSH port: 22
- Purpose / connected to: <fill in>
\"\"\"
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
- [ ] IP address configured and verified
- [ ] Guest SSH account configured out of band; no credential stored in README or MCP prompt
- [ ] SSH session established only through a credential-safe process
- [ ] Network connections made (if needed)
- [ ] Configuration saved on device

## Next Steps

1. **Configure routing protocols** (OSPF, BGP, etc.) only after SSH credentials are available through a safe process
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
- This MCP prompt cannot safely pass credentials to the SSH proxy

**IP not working:**
- Verify interface is up (`no shutdown` for Cisco)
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

section = f\"\"\"
## Node: {node_name}
- IP Address: {ip_address}/{prefix} ({mgmt_if})
- Template: {template_name}, device_type: {device_type}
- Purpose / connected to: <fill in>
\"\"\"
project_docs(action="append", content=section)  # preview
# If not already_satisfied, repeat with the same section, confirm=True,
# and expected_plan_sha256 copied from this append preview.
```

Configure guest credentials outside the MCP prompt before enabling SSH automation.

**Base setup complete.** {node_name} has its management configuration; guest credentials and SSH automation remain outside this prompt.
"""

    return workflow
