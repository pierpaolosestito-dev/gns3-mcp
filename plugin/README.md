# GNS3 Lab plugin

Lets Claude build, wire, configure and troubleshoot GNS3 network labs. The plugin
bundles two things:

- **The `gns3` MCP server** ([gns3-mcp](https://pypi.org/project/gns3-mcp/)), started on
  your computer with `uv`. It gives Claude 15 tools for projects, nodes, links, consoles,
  SSH, drawings, notifications and topology export.
- **The `gns3-lab-automation` skill**, which tells Claude how to use those tools: which
  calls to make for each step, the console first-access rule, timing, and troubleshooting.

GNS3 Lab is a community plugin. It is not made or endorsed by the GNS3 project or GNS3
Technologies; GNS3 is a trademark of its owners.

## Where it works

| App | Works? |
|---|---|
| Claude Code (terminal, IDE, desktop Code tab) | Yes. Asks for the GNS3 settings when you enable the plugin |
| Cowork in the desktop app (session on your computer) | Yes. Cowork does not ask for settings - put them in `~/.gns3-mcp/.env` |
| Chat on claude.ai / desktop / mobile | Skill only. Chat does not start local servers; on Claude Desktop use the `.mcpb` extension instead |

## Requirements

- [uv](https://docs.astral.sh/uv/getting-started/installation/) on your `PATH` (`uv` installs
  the server and a matching Python on first start).
- A GNS3 server v3.x that your computer can reach.

## Install

Claude Code in a terminal:

```bash
/plugin marketplace add ChistokhinSV/gns3-mcp
/plugin install gns3-lab@gns3-mcp
```

Claude Code in the desktop app: typing `/plugin ...` there only opens the plugin browser,
which lists plugins from the marketplaces you have already added. Add this one from a
terminal once - the desktop app reads the same settings - with one command that adds the
marketplace and installs the plugin:

```bash
claude plugin install gns3-lab --marketplace ChistokhinSV/gns3-mcp
```

claude.ai / Cowork: **Customize > Plugins > Add > Add marketplace**, enter
`ChistokhinSV/gns3-mcp`, then add **GNS3 Lab**.

## Settings

Claude Code prompts for host, port and one GNS3 credential: password or API key (the
selected secret goes to the system credential store). After a shell install, set them in a terminal session with
`/plugin configure gns3-lab@gns3-mcp`, or leave them empty. Empty fields fall back, in
order, to:

1. environment variables `GNS3_HOST`, `GNS3_PORT`, `GNS3_USER`, and exactly one of `GNS3_PASSWORD` or `GNS3_API_KEY`
2. a `.env` file in the working directory
3. `~/.gns3-mcp/.env` (or the file named by `GNS3_MCP_ENV_FILE`)

For Cowork, create `~/.gns3-mcp/.env`, or let `uvx gns3-mcp configure manual` ask for the
values, check the login and write the file:

```bash
GNS3_HOST=192.168.1.20
GNS3_PORT=80
GNS3_USER=admin
GNS3_PASSWORD=your-password
# Or clear GNS3_PASSWORD and use the GNS3 key created with access_api_key:
# GNS3_API_KEY=gns3_<UUID>_<64-lowercase-hex-secret>
```

`GNS3_API_KEY` authenticates to the GNS3 controller with the owner's privileges. It is not
`MCP_API_KEY` (MCP HTTP/SSE clients) or `SSH_PROXY_API_KEY` (SSH proxy). The full GNS3 key
appears once after validated `access_api_key(action="create")`; store it securely and revoke
it with `action="revoke"` if it is lost. Set only one controller credential. `GNS3_USER` is
used only with password authentication; API-key mode does not prompt for or use a username.

## What it runs and contacts

- **On start**: `uv run --locked` installs `gns3-mcp` and its dependencies from PyPI at the
  exact versions and hashes in the plugin's `uv.lock` (plus Python 3.12 or 3.13 if the
  machine has neither), into a `.venv` inside the plugin folder, then runs the server
  locally over stdio. The first start takes about half a minute, which can exceed Claude
  Code's 30-second connection timeout: if `/mcp` shows the `gns3` server failed, reconnect it
  there (or start a new session) - later starts take under a second.
- **Your GNS3 server**: the GNS3 v3 REST API (login, projects, nodes, links, drawings,
  notifications) and the telnet consoles of your lab devices, at the host and port you set.
- **Your lab's SSH proxy**: only for the SSH, TFTP and HTTP tools - the gns3-ssh-proxy
  container on the GNS3 host (port 8022), which reaches devices inside the lab.
- **Claude**: tool results - node lists, console and command output - go to Claude as
  conversation content.

Nothing is sent anywhere else: no telemetry, no other hosts. The source is at
https://github.com/ChistokhinSV/gns3-mcp.
