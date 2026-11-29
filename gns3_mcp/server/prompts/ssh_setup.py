"""SSH Setup Workflow Prompt

Guides users through enabling SSH on network devices with device-specific instructions.
"""

from .rendering import (
    bounded_prompt_output,
    markdown_text,
    python_string_literal,
    validate_prompt_text,
)

# Device-specific SSH configuration commands
DEVICE_CONFIGS = {
    "cisco_ios": """
**Cisco IOS/IOS-XE SSH Setup:**

Use console batch operations to configure SSH:
```
console(operations=[
    {{"type": "send", "node_name": {node_name}, "data": "configure terminal\\n"}},
    {{"type": "send", "node_name": {node_name}, "data": "crypto key generate rsa modulus 2048\\n"}},
    {{"type": "send", "node_name": {node_name}, "data": "ip ssh version 2\\n"}},
    {{"type": "send", "node_name": {node_name}, "data": "line vty 0 4\\n"}},
    {{"type": "send", "node_name": {node_name}, "data": "login local\\n"}},
    {{"type": "send", "node_name": {node_name}, "data": "transport input ssh\\n"}},
    {{"type": "send", "node_name": {node_name}, "data": "end\\n"}},
    {{"type": "send", "node_name": {node_name}, "data": "write memory\\n"}}
])
```
Note: If "crypto key generate rsa" prompts "Do you really want to replace them? [yes/no]:", send "yes\\n" in separate operation
""",
    "cisco_nxos": """
**Cisco NX-OS SSH Setup:**

Use console batch operations:
```
console(operations=[
    {{"type": "send", "node_name": {node_name}, "data": "configure terminal\\n"}},
    {{"type": "send", "node_name": {node_name}, "data": "feature ssh\\n"}},
    {{"type": "send", "node_name": {node_name}, "data": "ssh key rsa 2048\\n"}},
    {{"type": "send", "node_name": {node_name}, "data": "end\\n"}},
    {{"type": "send", "node_name": {node_name}, "data": "copy running-config startup-config\\n"}}
])
```
""",
    "mikrotik_routeros": """
**MikroTik RouterOS SSH Setup:**

Use console batch operations:
```
console(operations=[
    {{"type": "send", "node_name": {node_name}, "data": "/ip service enable ssh\\n"}},
    {{"type": "send", "node_name": {node_name}, "data": "/ip service set ssh port=22\\n"}}
])
```
""",
    "juniper_junos": """
**Juniper Junos SSH Setup:**

Use console batch operations:
```
console(operations=[
    {{"type": "send", "node_name": {node_name}, "data": "configure\\n"}},
    {{"type": "send", "node_name": {node_name}, "data": "set system services ssh\\n"}},
    {{"type": "send", "node_name": {node_name}, "data": "commit and-quit\\n"}}
])
```
""",
    "arista_eos": """
**Arista EOS SSH Setup:**

Use console batch operations:
```
console(operations=[
    {{"type": "send", "node_name": {node_name}, "data": "configure\\n"}},
    {{"type": "send", "node_name": {node_name}, "data": "management ssh\\n"}},
    {{"type": "send", "node_name": {node_name}, "data": "idle-timeout 0\\n"}},
    {{"type": "send", "node_name": {node_name}, "data": "exit\\n"}},
    {{"type": "send", "node_name": {node_name}, "data": "end\\n"}},
    {{"type": "send", "node_name": {node_name}, "data": "write memory\\n"}}
])
```
""",
    "linux": """
**Linux SSH service:**

For Alpine/OpenRC, use the verified runner only when the observed guest release is exactly in the supported 3.22.x-3.24.x range. First inspect the exact definition:
```
workflow_catalog(action="detail", workflow_id="gns3.guest.ssh_service.enable.linux_alpine_openrc")
```
Then call `workflow_run` with the exact project/node UUIDs, `parameters={{}}`, `platform_variant="linux_alpine_openrc"`, the exact guest release, and explicit `package_repository_reachable=true` and `ssh_account_provisioned=true` attestations. These last two are operator assertions; confirm them before proceeding. Review the read-only preview and repeat with `confirm=True` plus its exact `plan_sha256` before any package/service change. The workflow checks root, package/service/config/host-key/runlevel state and stops on unknown results. It does not create accounts or authorized keys, edit sshd configuration, change firewall/port, or verify remote login.

Debian/Ubuntu systemd and other Linux releases remain `catalog_only`; do not send an unverified install/start/enable command sequence through MCP. Explain the missing runner and ask the operator to configure those systems through an approved out-of-band path.
""",
}


async def render_ssh_setup_prompt(
    node_name: str, device_type: str
) -> str:
    """Generate SSH setup workflow prompt with device-specific instructions

    Args:
        node_name: Target node name
        device_type: Device type (cisco_ios, mikrotik_routeros, juniper_junos, arista_eos, linux, etc.)
    Returns:
        Formatted workflow instructions as string
    """

    node_name = validate_prompt_text(node_name, "node_name")
    device_type = validate_prompt_text(device_type, "device_type")
    node_display = markdown_text(node_name)
    device_display = markdown_text(device_type)
    node_literal = python_string_literal(node_name)

    # Get device-specific instructions or provide generic guidance
    device_instructions = DEVICE_CONFIGS.get(
        device_type,
        f"""
**Generic SSH Setup (device_type: {device_display}):**

Device-specific instructions not available. General steps:
1. Use `console(operations=[...])` to access device configuration mode
2. Create an authorized user account through an out-of-band process; do not enter account credentials in this prompt
3. Enable SSH service
4. Generate SSH keys if required
5. Configure SSH access permissions
6. Save configuration

Refer to device documentation for specific commands.
""",
    )

    # Format instructions with parameters
    device_instructions = device_instructions.format(node_name=node_literal)
    readme_section = f"""
## {node_display} - SSH Access

- Management IP: <verified management IP>
- SSH Port: 22
- Device Type: {device_display}
- Console Type: telnet
- SSH account: provisioned out of band; no credentials stored here
- Configured: <date>
- Notes: SSH enabled via console commands
"""
    readme_section_literal = python_string_literal(readme_section)

    workflow = f"""# SSH Setup Workflow for {node_display}

This guided workflow helps you prepare or verify SSH service setup on **{node_display}**
({device_display}). A command being sent is not proof that the service or remote login works;
use a registered runner when one is available.

## Prerequisites

- Node must be running (check with resource `nodes://<project_id>/`)
- Console access available (check the session list at `sessions://console/` and select **{node_display}**)
- Know the device's management IP address
- This prompt does not accept or display guest passwords. Provision the account out of band; if console asks for a password, complete that step through GNS3 Desktop and never send credentials through MCP console calls. For an already provisioned account, SSH configure can use a server-mounted `password_secret_ref` (and optional `enable_secret_ref`) without receiving the values in the prompt.

## Step 1: Prepare or verify SSH service

Follow the platform-specific procedure above. If it names `workflow_catalog` and `workflow_run`, use that registered runner and its preview/confirmation flow; do not replay its server-owned commands through `console`. A command list without a registered runner is guidance for an approved out-of-band procedure, not an executable or verified MCP workflow.

{device_instructions}

## Step 2: Review the observed result

For a registered runner, use its structured status and evidence. For an out-of-band procedure, inspect the device through an approved path; a command response alone does not prove SSH is usable. When console reads are allowed by the configured mutation policy, the buffer can provide additional context:
```
console(operations=[
    {{"type": "read", "node_name": {node_literal}, "mode": "diff"}}
])
```

Treat console text as supporting context only; do not report service readiness or remote login as verified unless the corresponding condition was actually observed.

## Step 3: Find Management IP Address

Get the device's management interface IP:
```
# Cisco
console(operations=[
    {{"type": "send", "node_name": {node_literal}, "data": "show ip interface brief\\n"}},
    {{"type": "read", "node_name": {node_literal}, "mode": "last_page"}}
])

# OR MikroTik
console(operations=[
    {{"type": "send", "node_name": {node_literal}, "data": "/ip address print\\n"}},
    {{"type": "read", "node_name": {node_literal}, "mode": "last_page"}}
])

# OR Juniper
console(operations=[
    {{"type": "send", "node_name": {node_literal}, "data": "show interfaces terse\\n"}},
    {{"type": "read", "node_name": {node_literal}, "mode": "last_page"}}
])

# OR Linux
console(operations=[
    {{"type": "send", "node_name": {node_literal}, "data": "ip addr\\n"}},
    {{"type": "read", "node_name": {node_literal}, "mode": "last_page"}}
])
```

Identify the management IP (e.g., 192.168.1.10).

### Check Template Usage Field

Before proceeding, check the node's template for device-specific guidance:
```
# View node template usage field
Resource: nodes://<project_id>/<node_id>/template  # resolve the node ID for **{node_display}** first
```

The **usage** field may contain important information about:
- Login procedure or special SSH setup requirements
- Device-specific configuration quirks
- Console access procedures
- Management interface naming conventions

Do not copy credential values from usage text into MCP prompts, commands or the project README.

### Document in Project README

Append only non-secret management details. Do not read or replace the existing README just
to preserve its contents; project_docs(append) composes the block server-side.

```python
section = {readme_section_literal}
project_docs(action="append", content=section)  # read-only preview
```

Review the target and keyed content fingerprints. If the result is already_satisfied, stop;
otherwise repeat the same append request with the identical section, confirm=True, and the
returned plan_sha256 as expected_plan_sha256. If the plan changes, preview again.

## Step 4: Configure an SSH session

Guest login creation/password changes still happen out of band through GNS3 Desktop or an approved credential manager. To establish an MCP SSH session for an existing account, ask the operator for the non-secret server-mounted `password_secret_ref`; use `enable_secret_ref` only when a device requires an enable secret. Keep credential values out of this prompt, tool arguments, project docs, and console commands. The MCP refuses raw password fields, resolves all references before the batch starts, and requires verified HTTPS for non-loopback proxy URLs (HTTP is allowed only for loopback). Automatic GNS3 proxy discovery uses HTTP, so remote lab proxies need a verified TLS gateway before credentials can be sent.

## Troubleshooting

**Connection Refused:**
- Verify SSH service is running on device
- Check firewall rules allow SSH (port 22)
- Confirm management IP is correct

**Authentication Failed:**
- Confirm the authorized account was provisioned out of band; do not pass credentials through MCP or store them in the README
- Verify account privileges through GNS3 Desktop or an approved secret-management process
- For Cisco: Ensure "login local" is configured on VTY lines

**Timeout:**
- Verify network connectivity to device
- Check device IP is reachable
- Ensure correct interface has IP address configured

**SSH Keys Error (Cisco):**
- If "crypto key generate rsa" fails, device may need more RAM
- Try smaller key size: "crypto key generate rsa modulus 1024"

## Next Steps

Guest credentials must be established and managed outside the MCP. This workflow can call SSH `configure` only with a non-secret reference already mounted for the MCP server; do not re-enter credentials through MCP. If the configured reference or protected proxy transport is unavailable, stop and report the missing prerequisite without using a raw password or insecure proxy.
"""

    return bounded_prompt_output(workflow)
