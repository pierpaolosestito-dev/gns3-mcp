# GNS3 MCP Server

<img src="plugin/assets/icon.png" alt="GNS3 Lab icon: a gecko climbing a network graph" width="96" align="right">

Model Context Protocol (MCP) server for GNS3 network lab automation. Control GNS3 projects, nodes, and device consoles through Claude Desktop or any MCP-compatible client.

[![PyPI](https://img.shields.io/pypi/v/gns3-mcp)](https://pypi.org/project/gns3-mcp/) · Requires GNS3 server v3.x (v3 API) · [Install page](https://chistokhinsv.github.io/gns3-mcp) · [CHANGELOG.md](CHANGELOG.md)

## Features

- **One-command setup**: `uvx gns3-mcp configure <agent>` for Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, Cline, Kiro, OpenCode, Codex and Gemini CLI - or ask your agent to install it from the [install page](https://chistokhinsv.github.io/gns3-mcp)
- **Claude plugin**: one install for Claude Code and Cowork - the server plus a skill with lab workflows
- **Tools**: project, node and topology operations plus compute and Docker image inventory, image compatibility/upload, appliance registry refresh, and template workflows
- **41 Resources**: Read-only data including images, appliances, computes, pools, GNS3 VM, project stats/manifests, snapshots, per-compute inventories, nodes, links, templates, sessions, proxies, and topology reports
- **5 Prompts**: Guided SSH/setup, discovery, and troubleshooting workflows; caller-supplied text is bounded and escaped for its output context, while Lab Setup guides staged `lab_plan` project/topology changes, global diff confirmation, inventory-verified ports, bounded per-link `/30` plans, and only registered guest workflows with exact prerequisites, including built-in VPCS static or DHCP IPv4
- **Node Control**: Create from exact templates and computes with readiness preflight; configure, rename, delete, duplicate, isolate, restore connectivity, and control nodes with SHA-256 preview/confirmation, strict structured output for mutations, wildcards (`*`, `Router*`, `R[123]`, JSON arrays), and parallel state actions
- **Node Hardware**: RAM, CPUs, adapters, QEMU disks (`hda`/`hdb`/`hdd`), CD-ROM image, QEMU options (e.g. `-cpu host`) on create and set; unapplied fields are named, while arbitrary set values and credentials stay redacted
- **Console Access**: Batch telnet automation with pattern waits, wait-only mode, pagination handling, grep filtering
- **SSH Automation**: Network device automation via Netmiko (200+ device types) through the authenticated SSH proxy; bounded `proxy_ping` is disabled in standard deployments because they grant no `CAP_NET_RAW`
- **Network Topology**: Preview and confirm ordered link batches with topology reconciliation, drawings, SVG/PNG export
- **Drawing Batches**: Strict batches of 1-64 rectangles, ellipses, lines, or text labels; only null fields from other shapes are allowed.
- **Notifications**: Live GNS3 event stream (node/link/drawing changes, logs, compute events)
- **Docker**: Configure Docker nodes and files; inspect, pull, load, and safely remove per-compute images
- **Lab Services**: bounded, authenticated TFTP file management; UDP TFTP is opt-in and read-only by default
- **Tool Discovery**: `search_tools()` with category/capability/resource filtering; `query_resource()` reads any resource from clients without resource support
- **Security**: required API key on every HTTP/SSE entry point (`/health` open for probes), service privilege isolation, HTTPS to GNS3

## Installation

Needs a GNS3 3.x server and [uv](https://docs.astral.sh/uv/getting-started/installation/). Step-by-step page: **https://chistokhinsv.github.io/gns3-mcp**

### Let your agent install it

Paste this into Claude Code, Codex, Cursor or any agent that can run commands:

> Install the GNS3 MCP server from https://chistokhinsv.github.io/gns3-mcp

The agent follows the [install steps for agents](https://chistokhinsv.github.io/gns3-mcp/install.md), asks you for the GNS3 server details and runs `configure`. You can enter the password or API key in your own terminal instead of giving it to the agent.

### Or run one command yourself

```bash
uvx gns3-mcp@latest configure claude
```

Use your agent's name: `claude` (Claude Code), `claude-desktop`, `cursor`, `vscode` (GitHub Copilot), `windsurf` (Devin Desktop), `cline`, `kiro`, `opencode`, `codex` or `gemini`. Without a name it shows a numbered list; `99` (`manual`) is for any other agent: it saves the settings and prints the setup guide. The command:

- asks for the GNS3 host, port and one authentication mode/secret, then checks it with the controller;
- saves settings in `~/.gns3-mcp/.env`, so agent configs hold no GNS3 credentials;
- adds the `gns3` server to the agent's MCP config (other servers stay; a backup of each file is kept);
- adds a short instructions file or block to the agent's rules, telling it to use the GNS3 tools;
- asks last whether to update automatically (default yes): the agent then runs `uvx gns3-mcp@latest`, which picks up a new release at each start but needs internet to start. Answer no for offline labs: the config pins the version that ran `configure` (`gns3-mcp@<version>`).

Restart the agent afterwards and ask it to list your GNS3 projects. Running it again updates the same entries.

GNS3 authentication accepts exactly one controller password (`GNS3_PASSWORD`) or API key (`GNS3_API_KEY`). Use `--auth-mode api-key` to choose a saved key explicitly when both credential types are present; provide the secret through the environment or the hidden prompt, never a command-line option. The API key format is `gns3_<UUID>_<64 lowercase hex>` and can be created with `access_api_key(action="create")` from an authenticated MCP session.

In GNS3 API v3 API-key mode, the client checks `/v3/version` before sending the key and requires release 3.1.0a4 or newer. An unknown or older release fails closed without using the key; a key rejected with HTTP 401/403 is not retried or replaced with password authentication.

In GNS3 API v3 password mode, the client renews an expiring access token before sending the next controller request. It uses the controller refresh route when available and re-authenticates with the configured password on older releases; it does not replay the lab operation. Notification streams obtain fresh credentials when they reconnect.

**Agent not listed, or you prefer to edit the config yourself?** This prints the ready-made config and instructions for every agent, with the file paths for your computer:

```bash
uvx gns3-mcp@latest configure --instructions
```

| Option | Effect |
|---|---|
| `--project` | write the project's config files in the current folder instead of the user-wide config |
| `--dry-run` | show what would change, write nothing |
| `--yes` | no prompts: `--host`, `--port`, and one of `GNS3_PASSWORD` or `GNS3_API_KEY` from the environment; `--user` is optional (default `admin`) and used only with password auth |
| `--no-instructions` | leave the agent's rules alone |
| `--auto-update` / `--no-auto-update` | run `gns3-mcp@latest` (default) or pin this version; the choice is saved and kept by later runs |

### Updating

`gns3_connection(action="check")` returns bounded strict action-specific output for check/retry/reconnect, with the selected action in the result. Check reports connection state, fixed server URL, mutation policy, admin profile, redacted error, sessions, the current project and separate MCP/controller versions. While connected, the controller version GET is capped at 16 KiB/3 s; current-project inventory reads for check/retry/reconnect use an 8 MiB cap and 20 s deadline. If check cannot read project details, it keeps only the selected ID. A failed retry/reconnect project refresh leaves current_project null. The legacy version remains the MCP package version; mcp_version labels it explicitly, and controller_version is informational rather than proof of API compatibility. The optional PyPI notice waits at most 300 ms; GNS3_MCP_UPDATE_CHECK=false disables it. Retry re-authenticates; reconnect also clears console sessions and the notification subscription, while SSH proxy sessions remain open.

| Installed with | Update |
|---|---|
| `configure`, auto-update on | restart the agent |
| `configure`, pinned | `uvx gns3-mcp@latest configure <agent> --yes`, then restart the agent |
| Claude plugin | `claude plugin update gns3-lab@gns3-mcp` (or turn on auto-update for the marketplace in `/plugin` > Marketplaces) |
| `.mcpb` extension | install the new `.mcpb` from the [releases](https://github.com/ChistokhinSV/gns3-mcp/releases) |
| Docker | `docker compose pull && docker compose up -d` |

Run `configure` as `gns3-mcp@latest`: a plain `uvx gns3-mcp ...` keeps using the version uvx cached on its first run.

### Other ways

| You use | Install | Platforms |
|---|---|---|
| Claude Code or Cowork, with the lab skill | [Claude plugin](#claude-plugin-claude-code-and-cowork) | Windows, macOS, Linux (needs uv) |
| Claude Desktop, without a terminal | [`.mcpb` extension](#claude-desktop-mcpb) - double-click | Windows, macOS |
| Your own config files or `pip install` | [Manual setup](#manual-setup) | Windows, macOS, Linux |
| A shared HTTP server | [Docker](#docker-deployment) or the [Windows service](#advanced-setup) | any |

### Claude plugin (Claude Code and Cowork)

The plugin installs the `gns3` MCP server (started locally with `uv run --locked`; `plugin/uv.lock` pins the server and every dependency by hash) together with the `gns3-lab-automation` skill, which teaches Claude the lab workflows. Requires [uv](https://docs.astral.sh/uv/getting-started/installation/) on `PATH`.

```bash
# In Claude Code in a terminal
/plugin marketplace add ChistokhinSV/gns3-mcp
/plugin install gns3-lab@gns3-mcp
```

- **Claude Code in the desktop app**: `/plugin ...` there only opens the plugin browser, which lists plugins from marketplaces you have already added. Run this once in a terminal (the desktop app reads the same settings); it adds the marketplace and installs the plugin:
  ```bash
  claude plugin install gns3-lab --marketplace ChistokhinSV/gns3-mcp
  ```
- **Claude Code** asks for GNS3 host, port, and either a password or API key when the plugin is enabled (the selected secret goes to the system credential store).
- **Cowork** (desktop app): **Customize > Plugins > Add > Add marketplace** → `ChistokhinSV/gns3-mcp`, add **GNS3 Lab**. Cowork does not ask for settings, so put them in `~/.gns3-mcp/.env`:
  ```bash
  GNS3_HOST=192.168.1.20
  GNS3_PORT=80
  GNS3_USER=admin
  GNS3_PASSWORD=your-password
  # Or leave GNS3_PASSWORD empty and use a key created by access_api_key:
  # GNS3_API_KEY=gns3_<UUID>_<64-lowercase-hex-secret>
  ```
- Chat on claude.ai doesn't start local servers - on Claude Desktop use the `.mcpb` below.

Empty plugin settings fall back to environment variables, then `./.env`, then `~/.gns3-mcp/.env` (or `GNS3_MCP_ENV_FILE`). Details: [plugin/README.md](plugin/README.md).

**Skill only:** [skill-plugin/](skill-plugin/README.md) (**GNS3 Lab Guide**) is the same skill without the server. It is the version for Anthropic's plugin directory, which takes no local MCP server from community publishers. With it, set the server up once with `uvx gns3-mcp configure claude`, then `claude plugin install gns3-lab-guide --marketplace ChistokhinSV/gns3-mcp`. Install one of the two plugins, not both (the skill would load twice).

### Claude Desktop (.mcpb)

The `.mcpb` is an [MCP Bundle](https://github.com/modelcontextprotocol/mcpb) (manifest 0.4, uv runtime): it holds only the source, and Claude Desktop installs the Python dependencies with its own uv on first start (allow ~30 s). Windows and macOS.

1. Download `mcp-server.mcpb` from [Releases](https://github.com/ChistokhinSV/gns3-mcp/releases), or build it: `just build` (creates `mcp-server\mcp-server.mcpb`)
2. **Install**: double-click it, drag it into Claude Desktop, or **Settings > Extensions > Advanced settings > Install Extension…**
3. **Enter credentials** when the installer asks: GNS3 host, port, and either a password or a GNS3 API key.
   Change them later in Settings > Extensions > GNS3 Lab Controller. The selected secret is passed as an environment variable, never on the command line.
4. **Check logs** if issues occur:
   ```
   Windows: %APPDATA%\Claude\logs\mcp-server-GNS3 Lab Controller.log
   macOS:   ~/Library/Logs/Claude/mcp-server-GNS3 Lab Controller.log
   ```

> The Claude directory no longer lists `.mcpb` extensions; install from the file. For Claude Code and Cowork use the plugin instead.

## Tools

Error responses and application error logs omit upstream response bodies, full request URLs, and raw exception messages. Updated validation paths and error contexts avoid echoing rejected values, credentials, config bodies, and local paths when they are not needed. Observable HTTP status and each operation's existing outcome are retained, including `partial` and `uncertain`; a status alone does not prove whether a route, schema, or resource caused the error. Successful tool results still return their documented data.

Tool arguments follow the MCP JSON schema exactly: integer and boolean fields require JSON integers and booleans, and decimal fields accept only finite JSON numbers (integers are accepted too). Numeric strings are not coerced. Prompt arguments remain strings. For patches, omission means no change; nested `null` follows the specific field contract: project metadata rejects it, `link_style` clears only the supplied style key, GNS3 VM settings allow it only for `vmname`, and an empty `filters` object clears all link filters. Top-level `node.properties: null` or `{}` adds no overrides; nested null values remain raw JSON values.

| Tool | Actions / purpose |
|------|-------------------|
| `gns3_connection` | check, retry, reconnect; strict action-specific structured output |
| `project` | `list`, `open`, `create` (safe filename-component name, preview and exact fingerprint confirmation; auto-opens; optional `resource_pool_id` creates in a pool for superadmins), `close`, `delete`, `duplicate` (native copy; safe name, preview and exact fingerprint confirmation; source must be open, unlocked and stopped). `open`, `close`, standard/pool `create`, `delete`, and `duplicate` return strict MCP structured content while preserving their JSON result shape |
| `project_stats` | Read-only bounded native object counts with strict MCP structured output; requires the exact project UUID and an open project |
| `access_whoami` | Read-only authenticated GNS3 username, user ID, active state and superadmin flag; sensitive profile fields are omitted |
| `access_user` | Read bounded user inventory/detail or preview and confirm regular-user create, partial update, or permanent delete; requires the opt-in admin profile and verified GNS3 superadmin identity; passwords are never returned; confirmed mutations have redacted cancellation receipts |
| `access_group` | Read bounded group/membership inventories or preview and confirm create/rename/delete/add-member/remove-member; requires the opt-in admin profile and verified GNS3 superadmin identity; writes require mutation policy `allow`, a single-use plan hash, and cancellation receipt lookup |
| `access_role` | Read roles or preview/confirm bounded role creation, metadata updates, deletion, and privilege grants/revokes; requires the opt-in admin profile and verified GNS3 superadmin identity; confirmed mutations have target-free cancellation receipt lookup |
| `access_acl` | Read bounded endpoint/ACE inventories or preview and confirm one ACE create/update/delete; exact endpoint path, explicit principal/flags, admin profile, verified superadmin and mutation policy `allow`; group membership is snapshot-bound and confirmed mutations have target-free cancellation receipts |
| `access_privilege_catalog` | Read-only bounded catalog of controller privilege definitions; does not report privileges granted to the current user |
| `access_api_key` | List bounded metadata for the authenticated user's keys, or preview/confirm create, revoke, restore, and permanent delete with exact plan hashes; the full bearer is returned once only after validated create success; cancellation receipts are available through `operation_receipt` |
| `server_statistics` | Read-only GNS3 v3 statistics; v3.0.0-.6 returns compute-only partial data, v3.1.0a1-a4 returns partial aggregate data without uptime, and v3.1.0a5+ supports the complete aggregate shape; admin profile and verified superadmin required |
| `server_settings` | Read-only bounded controller settings; admin profile and verified superadmin required; strict output redacts paths, credentials, repository URLs, usernames, image references, and interface/host lists |
| `iou_license_status` | Read-only IOU license content presence and controller check flag; never returns license content; admin profile and verified superadmin required |
| `iou_license_update` | Preview and confirm a controller IOU license replacement from a mounted secret basename; process-local HMAC fingerprint, admin profile, verified superadmin, mutation policy `allow`, one bounded read-back, and strict redacted output |
| `controller_reload` | Preview and confirm one global controller reload; admin profile, verified superadmin, mutation policy `allow`, exact plan hash, bounded loaded-project inventory, one POST, one optional read-back, and cancellation receipt |
| `controller_shutdown` | Preview and confirm global shutdown only when `Server.local=true`; admin profile, verified superadmin, mutation policy `allow`, exact plan hash, bounded loaded-project inventory, one POST, no read-back/retry, and cancellation receipt |
| `server_settings_update` | Preview and confirm a partial update of four allowlisted non-restart settings; admin profile, verified superadmin, mutation policy `allow`, exact plan hash, bounded read-back, and strict structured output required |
| `project_metadata` | Read allowlisted project metadata; update safe fields with preview, exact fingerprint, mandatory ETag and read-back. Only `update` returns strict MCP structured content; `get` keeps its JSON string. Name changes preflight project-name/file collisions and verify the `.gns3` rename; variable broadcasts block all writes. |
| `project_lock` | Read lock state as a JSON string; `lock` and `unlock` require preview/confirmation and return strict MCP structured content with bounded read-back outcomes. Member IDs are omitted. |
| `notification` | Subscribe/read controller or project events; variable fields are redacted before MCP buffering and output, while GNS3's upstream broadcast is unchanged. |
| `snapshot` | `list`, `get`, `create`, `delete`, `restore`; strict action/status `structuredContent` accompanies the unchanged JSON text; mutations require an exact preview hash; restore is gated to source-audited GNS3 v3.1.0a5-a7 and uses a pre-restore checkpoint when safe |
| `node` | `list`, `create`, `delete`, `set`, `reset_console`, `duplicate`, `isolate`, and `restore_connectivity` (mutations use preview and exact `expected_plan_sha256`; open-key node properties accept bounded JSON values only) |
| `node_wait` | Read-only bounded wait for an exact project/node UUID and any controller `NodeStatus` (`started`, `stopped`, `suspended`, `starting`, `stopping`); use after a lifecycle timeout without repeating the mutation |
| `link` | `list`, `detail`, `filters`, `iface` (effective Cloud/NAT mapping on audited v3.0.5/.6 and v3.1.0a1-a7 tags), `batch` (connect / disconnect), `update` (one conditional per-link branch), and `reset` (one non-conditional exact-link reset); mutations use exact plan confirmation and strict action-specific structured output |
| `link_markers` | Bounded marker inventory; preview/confirm private per-link marker mutations and project-wide definition create/update/pause/resume/delete |
| `link_capture` | Strict action-specific structured output for capture `start`/`stop`, Web Wireshark restart, stopped PCAP download, and bounded partial live stream; confirmed lifecycle/export cancellation has a scoped process-local receipt; state is read through `link(action="detail")` |
| `pcap_timeline` | Read-only timeline summary of a local classic PCAP under the configured allowlist; payloads and PCAPNG are not parsed |
| `pcap_frame_search` | Read-only bounded search by timestamp and captured frame length; returns metadata rows only |
| `drawing` | `list`; preview and exact-fingerprint confirmation for `create`, `update`, `delete`, and ordered `batch` |
| `console` | Typed batch of `send`, `send_and_wait`, `read`, and `keystroke`; max 32 operations, bounded output and strict `structuredContent` |
| `ssh` | Strict typed batch of `configure`, `command`, `read`, `job_status`, `job_wait`, `disconnect`; bounded strict `structuredContent`, secret references only |
| `node_file` | Strict action-specific Docker/VPCS file `read`/`write`; `configure_network` is Docker-only; 4 MiB project/node inventories, 1 MiB UTF-8 file body, 4,096-character path; network configuration accepts up to 64 interfaces with fields up to 64 characters; GNS3 symlink confinement is not guaranteed |
| `node_file_inventory` | Strict structured complete/error inventory; requires a verified GNS3 v3.1.0a2+ release before the files route is sent; preserves GNS3's source `extension` field on v3.1.0a3 or `file_type` on audited v3.1.0a4-a7 releases; 2 MiB node list, 512 KiB file response, 1,000 records, 256 KiB output, 30-second fetch deadline |
| `ssh_file_upload` | Preview/confirm a 4 MiB no-overwrite SFTP upload; strict metadata-only `structuredContent`, no caller-selected remote directory, process-local cancellation receipt by plan hash |
| `compute_inventory` | Read-only compute list/status and per-compute reported capabilities; 8 MiB response, 45 s deadline, 20,000-record and 4 MiB output caps; strict structured list/get output; bounded resource views at `computes://` and `computes://{compute_id}` |
| `resource_pool_inventory` | Read-only bounded pool list or exact pool membership with strict structured list/get output; resource URIs at `pools://` and `pools://{pool_id}` |
| `resource_pool_manage` | Preview and confirm GNS3 pool create/rename/delete or project membership changes; all five actions return strict action-specific structured output while preserving the runner JSON contract; membership removal and delete require verified superadmin identity |
| `compute_vm_inventory` | Read-only bounded VirtualBox or VMware VM inventory with strict structured output; resources at `computes://{compute_id}/virtualbox/vms` and `computes://{compute_id}/vmware/vms` |
| `gns3vm_inventory` | Read-only controller GNS3 VM settings, supported engines, and VM names per engine with strict structured output; resource URI at `gns3vm://` |
| `gns3vm_settings_update` | Preview/confirm a superadmin-only strict patch; strict structured outcomes with hash correlation and settings read-back; VM runtime always unverified |
| `compute_network_interface_inventory` | Read-only bounded safe host-interface inventory with strict structured output on an explicit compute; resource at `computes://{compute_id}/network/interfaces` |
| `lab_inventory` | Bounded read-only aggregate snapshot with strict structured output; up to 20,000 catalog/compute records, 2,000 nodes, 10,000 links, 8 MiB per response, 4 MiB output, and 120-second aggregate deadline |
| `project_manifest` | Read-only, redacted manifest with strict MCP structured output for lookup, full partial, and output-limit branches |
| `lab_report` | Bounded, redacted operational JSON report with topology, snapshot IDs, prerequisite evidence, explicit coverage limits, and MCP structured content |
| `lab_report_export` | Preview and confirm the exact bounded report as a new local JSON file beneath a dedicated allowlist |
| `project_archive` | Inspect allowlisted archives; preview and confirm bounded project export or import as a new project, with integrity checks and explicit side-effect reporting |
| `lab_plan` | Validate/diff as JSON text; apply with whole-plan confirmation, topological lifecycle, supported E1 guest intents, and redacted evidence. Rejects static and DHCP IPv4 intents on one VPCS node. Only `apply` also returns bounded structured content |
| `operation_receipt` | Read a bounded, redacted process-local receipt for cancelled confirmed operations, including lab plans, guest workflows, snapshot/pool/GNS3 VM/project-doc changes, proxy requests, controller mutations, local report/symbol publication, and PCAP cleanup; exposes a discriminated structured result |
| `workflow_catalog` | Read-only list/detail/strict parameter validation for versioned guest workflows; accepts only the bounded union of server-registered parameter models, reports runner availability per workflow, and returns strict bounded structured content |
| `workflow_run` | Preview and confirm mapped server-owned guest workflows; includes Cisco IOS 15.x routed-interface IPv4, exact-interface admin up/down, static routes, and one-interface OSPFv2; RouterOS 7.13+, restricted Alpine/OpenRC management IPv4, Alpine OpenSSH service enablement, and built-in VPCS static or DHCP IPv4 with `startup.vpc` persistence, bounded console steps, and redacted verification evidence. The VPCS preview warns that saving replaces any existing startup script. Static and DHCP intents are separate; an already satisfied state is save-only, while conflicting state blocks. Strict parameter and prerequisite-attestation unions are revalidated against the selected workflow ID; IOS, RouterOS, Alpine, and VPCS results return strict structured content alongside the existing JSON text. No caller-supplied command or script schema is accepted |
| `ios_ospf_adjacency_wait` | Read-only bounded observation of one planned IOS 15.x OSPF neighbor on an exact interface and /30 peer address, using strict bounded parameters and a 60 s default timeout; returns strict status/evidence structured content, and `FULL` is local adjacency evidence only |
| `ios_bgp_neighbor_wait` | Read-only bounded observation of one planned IOS 15.x BGP peer and local/remote AS using strict bounded parameters and a 60 s default timeout; returns strict status/evidence structured content and does not configure BGP or verify prefixes, policy, or reachability |
| `lab_preflight` | Read-only preflight for 1-32 exact template/compute candidates; input JSON <=2 MiB, source bodies <=4 MiB, 20,000 catalog/compute records, 120-second shared deadline and 4 MiB output/parser cap with strict structured output and coverage fallback |
| `lab_link_preflight` | Read-only exact endpoint and port checks for 1-64 links; 64 KiB combined input, 4 MiB source/output/parser caps, 20,000 projects/2,000 nodes/10,000 links, 60-second shared deadline, strict structured results and coverage fallback |
| `docker_image_inventory` | Read-only bounded Docker image list with strict structured output on an explicit compute; resource at `computes://{compute_id}/docker/images` |
| `docker_image_pull` | Preview and submit a confirmed Docker pull; an installed reference needs explicit update consent |
| `docker_image_pull_status` | Compare inventory with a local pre-pull snapshot; notifications are advisory and completion is not causally verified |
| `docker_image_load` | Preview Docker archive tags/collisions, then stream with explicit replace consent |
| `docker_image_delete` | Preview and remove an exact per-compute image reference; `force` only bypasses template reference checks |
| `docker_template_create` | Preview and create a Docker template after checking its exact compute image; redacts the start command from results |
| `virtualbox_template_create` | Preview and create a VirtualBox template from an exact VM name on a selected compute |
| `vmware_template_create` | Preview and create a VMware template from an exact compute-side VMX path |
| `image_inventory` | Strict structured controller image inventory at `images://`; 8 MiB body, 20,000 records, 4 MiB JSON output, 45-second deadline and explicit partial/truncation counts |
| `image_delete` | Preview and confirm deletion of one exact controller image path; server-enforced reference guard, bounded read-back and target-free cancellation receipt; never invokes global prune |
| `appliance` | Strict structured list/get/install and confirmed registry refresh; release-gated on 70 stable v2.2 tags, v3.0.0-.6 and v3.1.0a1-a7; preview shows release-specific cleanup effects; guest images are not downloaded |
| `image_catalog_sync` | Preview a controller-wide image catalog dry-run, poll a bounded job page, and confirm one clean result |
| `symbol_inventory` | Strict structured inventory for built-in and custom controller symbols; 2 MiB response/output, 5,000 records and a 45-second deadline |
| `symbol_dimensions` | Read one exact inventoried symbol within byte/time limits and calculate GIF/PNG/JPEG/UTF-8 SVG dimensions locally |
| `symbol_export` | Preview and confirm a bounded symbol export to a new allowlisted local image file |
| `symbol_delete` | Preview and confirm deletion of one exact custom controller symbol; warns that project references are not scanned |
| `qemu_image_create` | Preview and create a blank QEMU image in the controller catalog with a safe filename and confirmed size/format |
| `qemu_node_disk_create` | Preview and create a blank QEMU disk in a stopped node's working directory |
| `qemu_node_disk_resize` | Superadmin-only preview and extension of an existing node-local QEMU disk after a controller-wide reference scan; identity response capped at 64 KiB |
| `qemu_node_disk_delete` | Superadmin-only preview and deletion of an unreferenced node-local QEMU disk with file/sidecar reconciliation |
| `image_compatibility` | Strict structured read-only size catalog and MD5 matching; 8 MiB response, 4 MiB output, 1,000 checksums and bounded request/deadline |
| `image_upload` | Hash and preview an allowed image, then stream once after exact confirmation; cancellation returns a queryable bounded receipt; GNS3 overwrite is unsupported |
| `appliance` | Local list/get, template install, and confirmed registry sync on 70 stable v2.2 tags plus v3.0.0-.6/v3.1.0a1-a7; sync preview shows release-specific effects and requires the exact `plan_sha256` |
| `image_template_install` | Preview matching available images with a controller-bound `plan_sha256`; confirm with that hash and the same set of up to 20,000 exact MD5 checksums. GNS3 3.1.0a5 may confirm completion without per-template details; output marks them unavailable instead of inventing records |
| `qemu_template_create` | Preview and create a QEMU template using available controller images |
| `dynamips_template_create` | Preview and create a Dynamips template from an available controller IOS image |
| `dynamips_idlepc_calibrate` | Preview and confirm runtime Idle-PC calibration for one existing Dynamips node; may start/stop it |
| `iou_template_create` | Preview and create an IOU template from an available controller IOL image; release-aware defaults are shown only for source-audited controller releases |
| `vpcs_template_create` | Preview and create a custom VPCS template with a base script and console defaults |
| `ethernet_hub_template_create` | Preview and create an Ethernet hub template with a custom port layout |
| `ethernet_switch_template_create` | Preview and create an Ethernet switch template with typed VLAN/QinQ port mappings |
| `cloud_template_create` | Preview and create a Cloud template after checking its host interface mappings on a compute |
| `template_manage` | Preview and update metadata, duplicate, or delete non-built-in templates |
| `template_base_config` | List/read template base configs; preview and confirm safe file writes |
| `project_docs` | `get`; `update` (overwrite); `append` (server-side block append); writes use redacted preview, exact hash confirmation, and readback verification |
| `notification` | `subscribe`, `read`, `unsubscribe`, `status` |
| `proxy_ping` | Bounded ICMP diagnostics (literal IP only; disabled in standard proxy deployments) |
| `tftp`, `http_client` | SSH proxy lab services; optional fresh random 64-hex `receipt_key` enables target-free cancellation transport evidence; `http_client.headers` is capped at 64 headers/32 KiB |
| `query_resource`, `search_tools`, `export_topology_diagram` | resource access, tool discovery, diagram export |

### Strict image and template outputs

Image upload/sync/install, Docker image operations, QEMU image/disks, all template creators, `template_manage`, and `template_base_config` return strict MCP `structuredContent` alongside their existing JSON text. The output contract is action/status-specific and includes the wrapper's error branches; malformed runner output becomes a redacted `invalid_response`. `appliance` is typed for `list`, `get`, `install`, and `sync`. `template_base_config(action="get")` includes the file text because that action explicitly requests it; list and update results do not echo configuration contents.

The MCP `strict-output` tag and registry capability mark tools whose every public action branch returns a validated strict model. The marker also covers project/compute/lab inventories and reports, project statistics/manifests, access and controller administration, image/symbol inventories and compatibility, operation receipts, and guest workflow catalog/run/observer outputs. It is intentionally absent from `project`, `project_metadata`, `project_lock`, `node`, `drawing`, and `link`, whose public actions still include legacy text results.

### Controller resource cancellation receipts

After cancellation of a confirmed `image_catalog_sync(action="start")`, `appliance(action="install" or "sync")`, `image_template_install`, Docker image pull/load/delete, QEMU image/disk mutation, template creation/update, snapshot create/delete/restore, pool management, GNS3 VM settings update, or project README update/append, query `operation_receipt(scope="controller_resource_mutation", fingerprint=<same confirmed expected_plan_sha256>)`. The receipt is target-free, redacted, process-local, and expires after 15 minutes; the store keeps at most 128 records and 64 action rows. Restart, expiry, or a missing record returns `unknown`.

A receipt reports only the exact action, last phase, dispatch/response evidence, HTTP status, and `causality_established=false`. A `readback` phase means the runner entered an already-existing reconciliation read; it does not mean that read completed. Only a strictly validated 2xx acknowledgement for `template_base_config_update` sets `controller_acknowledgement_validated`; it still does not prove persistence. A dispatched image sync may include `controller_job_id`; Docker pull may include `local_operation_id`, which can be checked with `docker_image_pull_status` using the original compute/image. The query performs no controller read, retry, or rollback. Inspect current state and obtain a fresh preview before confirming again.

Exact method/path/action matches prevent unrelated controller writes from being attributed. Snapshot restore may return separate `snapshot_restore_checkpoint` and `snapshot_restore` rows; a current read-back phase means that existing read started, not that it completed. Cancellation does not start another read, retry, or rollback.

For TFTP upload/delete and HTTP `get`/`status`, pass a fresh random 64-hex `receipt_key`; query `operation_receipt` with the matching scope (`tftp_mutation` or `http_client`) and the same key as `fingerprint`. The optional key is not sent to the proxy. The receipt records only action, phase, dispatch/response booleans, bounded HTTP status, and `causality_established=false`; it omits filename, content, URL, and headers. Without the key there is no cancellation receipt. HTTP GET/HEAD targets may have side effects, and transport evidence does not establish a target outcome.

Hub, switch, and Cloud template port mappings use separate strict input schemas. They accept 1 to 64 ports and reject unknown or cross-type fields. Cloud ports are discriminated as Ethernet, TAP, or UDP; contiguous indexes, case-insensitive unique names, UDP local-port uniqueness, host/interface validation, and compute interface preflight remain enforced by the template implementation. Dynamips `slot_modules` and `wics` accept only the named slots and module types supported by the server; other platform-specific template validation remains in the Dynamips implementation. Docker `extra_configs` and `custom_adapters` use strict nested records, with at most 100 entries per list and a shared 1 MiB UTF-8 cap for injected file contents. VirtualBox and VMware custom adapter records use shared typed fields with separate list/number limits: 36 adapters numbered 0-35 and 10 numbered 0-9, respectively.

`diagrams://<project_id>/topology` and `export_topology_diagram` share a bounded renderer. It verifies the exact project, caps node/link/drawing reads and symbol downloads, validates drawing SVG before embedding, escapes labels, and returns/writes only a complete diagram. Node status indicators distinguish started/stopped/suspended from neutral starting/stopping/unknown; missing status is never shown as stopped. Link colors distinguish active, suspended, and inactive/unknown. The SVG resource is capped at 4 MiB; local PNG output is capped at 16 MiB. See the server instructions for all count, deadline, geometry, and symbol budgets.

Local export is disabled until `GNS3_TOPOLOGY_DIAGRAM_EXPORT_ALLOWED_DIRS` lists existing directories, separated with the operating system path separator. `output_path` must be a safe extensionless stem beneath one of those roots; symlink/reparse path components and Windows device names are rejected. The tool first returns a bounded strict preview with project ID, requested formats, output basenames, sizes and SHA-256 hashes. After reviewing it and obtaining user approval, repeat the exact request with `confirm=True` and its `plan_hmac_sha256` as `expected_plan_hmac_sha256`. The plan binds the project snapshot, rendering options, and destination; changed plans require a fresh preview. Output never includes full local paths or diagram bytes, existing files are never overwritten, and `GNS3_MCP_MUTATION_POLICY=read_only` blocks publication while still allowing preview. Files are staged and published via no-overwrite hard links. A `both` request may return `partial` if PNG rendering is unavailable or one file cannot be published; inspect the reported basenames before retrying. Renderer/source bounds remain those above. A concurrent local process with write access to an allowlisted directory can still race a path change between checks.

### Session and proxy resources

Console session resources validate canonical project UUIDs and node names. Project filtering reads at most 20,000 nodes from an 8 MiB response with a 20-second timeout; the local table returns at most 5,000 rows and 4 MiB, with returned/omitted counts when partial. Console details expose an allowlisted session summary and omit internal error text.

SSH status, history, buffer, and proxy health use one streaming JSON reader that requests identity encoding, checks `Content-Length`, rejects compressed/oversized bodies and duplicate JSON keys, and enforces a 10-second request deadline. Source limits are 256 KiB for status, 4 MiB for history, 2 MiB for buffer, and 64 KiB for health; serialized MCP output is capped at 4 MiB. SSH reads require a canonical selected project UUID, a node name of at most 128 characters, and exact project/node identity in the response. History is limited to 100 records and a 256-character search; buffer pages are limited to 100. Proxy registry and session inventories continue to use their existing 128/64 KiB source caps, 64-proxy/16-session limits, and aggregate deadline through the shared reader.

All 41 native resource endpoints and `query_resource` share a final output boundary. URI input is limited to 2,048 UTF-8 bytes, path arguments to 128 characters/512 UTF-8 bytes, and each result to 4 MiB of UTF-8. Oversized or invalid results fail as a complete redacted error; they are never cut mid-JSON, Markdown, or SVG. Native SVG resource errors remain valid minimal SVG documents. `query_resource` accepts only `format="table"` or `format="json"`; it returns the reader's native format for either value.

`image_catalog_sync` operates on every image root configured on the GNS3 controller. Run `action="preview"`, poll the returned job with `action="status"`, then review the counters and confirm an error-free completed dry-run with its exact `plan_sha256` via `action="start"`. The operation is asynchronous, cannot target one compute/root, and is never retried automatically. See `gns3_mcp/server/instructions.md` for permissions, error redaction, sidecar effects, and upstream limits.

`image_delete(image_path=...)` accepts only an exact path from `image_inventory()`. Review its preview, then repeat with `confirm=True` and the same `expected_plan_sha256`; the mutation policy must allow writes. The tool blocks the reserved `prune` selector locally, sends one exact controller DELETE, and verifies the path with a bounded read-back. GNS3 blocks images still referenced by templates or projects, but the public detail API exposes neither those references nor an atomic `If-Match` token; the preview and result disclose that race. No retry or causal claim is made. After cancellation, query `operation_receipt(scope="image_delete", fingerprint=<confirmed plan_sha256>)`; inspect the current inventory before requesting another preview.

`dynamips_idlepc_calibrate(project_id=..., node_id=...)` is limited to one exact existing Dynamips node in a stable `started` or `stopped` state. Review its owner-bound preview, including image, `idlepc`, `idlemax`, and `idlesleep`, and confirm with the same `expected_plan_sha256`; mutation policy must allow writes. Although the GNS3 endpoint is a GET, its algorithm changes the runtime Idle-PC while testing candidates and may start/stop a stopped node. The request is bounded to 250 seconds, sent once, and never retried. The response is the selected value, not an independent read-back; the template is not updated. GNS3 provides no `If-Match` on this route, so a change after the final node check remains possible. Use the existing node setter or `dynamips_template_create` if you want to store a value explicitly. After cancellation, query `operation_receipt(scope="dynamips_idlepc", fingerprint=<confirmed plan_sha256>)` and inspect the node before another calibration. The pure-proposal and image-level upstream routes are not exposed because they can reset a node's current value or delete a project named `AUTOIDLEPC`.

For standalone `node(action="create")`, the preview now embeds `prerequisite_preflight` for the exact template and `compute_id`, including safe image/VM/Cloud/resource properties that override template defaults. Review every check before confirming: an observed blocker stops creation, while unknown availability stays visible, is bound to the plan fingerprint, and can proceed only with that exact confirmation. `node.properties` keeps template-specific names open but accepts only a JSON object capped at 64 KiB, depth 8, 128 entries per object/array, and 4,096 total values; property values remain redacted. To compare placement candidates first, call `lab_preflight` with the same `template_id` and a different `compute_id` for each candidate; its optional `properties` object uses the same JSON bounds plus the narrower readiness allowlist and 64-entry `ports_mapping` limit, not arbitrary node settings. Select explicitly, since GNS3 does not expose reliable free CPU/RAM for ranking. An absent Docker image is unknown because GNS3 may pull/synchronize it during native node creation; registry access is not guaranteed. Use `docker_image_pull` when you want an explicit pre-pull. `lab_plan` already performs its own batch preflight and reuses that evidence.

The MCP validates `node(action="create")` preview, error, and result JSON into strict `structuredContent` while retaining the action's status, redaction, and confirmation fields. The `node(action="list")` output and all other `node` actions retain their existing output contract.

After confirmation, node creation accepts only HTTP 201 with a JSON object no larger than 512 KiB and a usable `node_id` UUID; the UUID is normalized before it can enter a receipt or a follow-up update. The pre-create inventory and any recovery reads are capped at 8 MiB, 20,000 records, and 20 seconds per request. If GNS3 returns a successful response without a usable identity, MCP checks for a single new node matching the template and, when reported, the compute. A unique usable candidate can continue through the requested name/position/property updates; otherwise the strict result is `uncertain`, with a fixed failure category and up to 64 candidate UUIDs. Inspect the project before retrying an uncertain create. Recovery polling is bounded by `GNS3_NODE_CREATE_RECOVERY_WAIT`, with a hard maximum of 60 seconds; matching a new candidate does not prove which client created it.

Each create follow-up `PUT` is bounded to 8 MiB/30 seconds and must return HTTP 200 JSON with the same node UUID. An unusable response triggers one exact-node read-back (8 MiB/20 seconds); strict output is `partial` when requested fields are verifiably missing and `uncertain` when read-back is unavailable. A successful read-back that observes every requested field permits continuation with a warning, without claiming causality. Property values, response bodies, and raw errors are omitted; MCP does not retry or roll back.

For rename, opt-in stop/start calls require HTTP 200 JSON, the exact node UUID, a 512 KiB response cap, and a 30-second timeout. The API status values `started`, `stopped`, `suspended`, `starting`, and `stopping` are preserved; an omitted status remains unknown (`null`). If the initial node state is `started`, MCP waits on bounded exact-node reads and proceeds only after observing `stopped`; after an ambiguous stop or wait outcome it uses that single bounded reconciliation window and never sends a second stop. A rename that needs a stop proceeds without a lifecycle request when already `stopped`; other initial states fail closed. A fresh ETag read immediately before the rename `PUT` must still report `stopped`. Before restarting, MCP reads the exact current state and sends at most one start request only when it observes `stopped`; after a start error it reads the exact node once and never retries. Strict follow-up output separates whether the requested name/position was observed from whether the original `started` state was restored, and includes the observed lifecycle state when known. Inspect the node before recovering with `node(action="set")`. These bounds apply to create follow-ups; the existing `node(set)` call path is unchanged.

Before each create follow-up `PUT`, MCP reads the exact node with a bounded 8 MiB/20-second GET and requires the strong GNS3 ETag. It sends that exact tag with `If-Match`; a missing or invalid tag prevents the write unless the requested state is already observed. A stale precondition (HTTP 412) is never retried and is reconciled with one exact-node read-back. If name/position required a stop and restart, MCP reads a fresh ETag after the lifecycle transition and confirms the node still reports `stopped` before applying the rename; it also verifies that name/position remain before applying properties. `node(set)` keeps its existing conditional-update flow.

### Create a project

`project(action="create", name=...)` previews creation and automatic opening; confirm with the exact `expected_plan_sha256`. The create response is streamed with a 512 KiB cap and must include a valid project UUID before MCP sends the separate open request. If GNS3 reports a successful HTTP response with malformed JSON, an invalid Project object, an oversized response, or an unusable UUID, the result is `unknown`: inspect `project(action="list", format="json")` before retrying. `project(action="open")` also checks that the response UUID matches the exact selected project; if the response is invalid or mismatched, the result is `uncertain` and MCP leaves its current selection unchanged. Inspect project status before retrying either action. MCP does not expose response bodies or repeat writes.

### Create a project in a resource pool

`project(action="create", name=..., resource_pool_id=...)` extends the existing create-and-open flow. It requires a verified GNS3 superadmin so the MCP can verify the complete project inventory and both `Project.Allocate` and `Pool.Modify` privileges. Review the project inventory digest, pool and full membership snapshot in the preview, then confirm with the exact `expected_plan_sha256`. GNS3 performs project creation, pool membership, and project opening as separate requests; the create and membership writes are not atomic. The API has no conditional membership token, so another client can still race after the final scan. If membership cannot be verified, the new project is preserved and the result includes its `project_id`; inspect inventories before recovery, and use `resource_pool_manage(action="add_project")` if the project is still outside the pool. MCP never deletes the project or retries an uncertain membership request automatically.

### Resource pool inventory

`query_resource("pools://")` lists bounded pool IDs and names; `query_resource("pools://<pool_id>")` reads one exact pool and its project members. Both use `Pool.Audit`. Each upstream JSON body is capped at 2 MiB, the combined detail read has a 45 second deadline, and MCP output is capped at 4 MiB. The list returns at most 500 pools and the detail at most 1,000 members; output truncation is reported with total, returned, and omitted counts. These resources do not expose ACLs, compute placement, or project topology.

### Resource pool management

`resource_pool_manage` previews and confirms `create`, `rename`, `add_project`, `remove_project`, and `delete` using the exact `plan_sha256`. Each action returns strict action-specific `structuredContent` alongside the unchanged JSON text produced by the internal runner. Membership changes use a complete cross-pool scan capped at 64 pools, 10,000 memberships, and 256 KiB per pool response. `remove_project` and `delete` require verified superadmin identity; removal changes pool membership metadata and does not delete the project. Pool deletion also requires a complete ACL scan (10,000 ACEs, paths up to 2,048 characters), blocks pool-path ACEs, shared memberships and incomplete project inventory, and previews at most 200 projects. It deletes pool membership metadata, not project files; external writers can still race because GNS3 offers no `If-Match` for these operations. Structured `requested_resource_pool_id` and `requested_project_id` fields identify the IDs supplied for membership/delete calls; they are request selectors and do not claim controller read-back evidence.

`query_resource("gns3vm://")` returns the same bounded, read-only controller GNS3 VM inventory text as `gns3vm_inventory`; the tool also returns strict `structuredContent`. Source responses are capped at 64 KiB for settings, 128 KiB for engines, and 512 KiB per engine VM list; reads share a 90-second deadline, with at most 8 engines and 2,000 VMs per engine. Output is capped at 4 MiB and returns a deterministic prefix with explicit partial counts if necessary.

Per-compute resources require an explicit compute ID from `compute_inventory(action="list")`: `computes://<compute_id>/docker/images`, `/virtualbox/vms`, `/vmware/vms`, and `/network/interfaces`. The upstream lists are unpaginated. Each inventory GET uses an 8 MiB body cap, compute detail checks use 1 MiB, requests time out after 20 seconds within one 45-second deadline, records are limited to 20,000 and serialized MCP output to 4 MiB. Truncation returns a deterministic prefix with total, returned, and omitted counts. Interface results omit IP addresses, MAC addresses, and netmasks; Docker and VM errors omit raw upstream details. GNS3 v3.1.0a7's Docker image response schema guarantees the `image` reference; optional daemon metadata is retained only if the controller returns it.

### Project and node inventory resources

Exact node detail also returns the controller's native `tags` when present. An absent/null field remains `null`, while an observed empty list remains `[]`; the MCP accepts at most 64 tags of at most 128 UTF-8 bytes each and fails closed on malformed or oversized tag data instead of truncating it. GNS3 v3.1.0a7 defines this field; the v2.2.62 node schema does not. Tag edits continue through the existing `node(action="set")` property path.

`projects://` reads the unpaginated project list with an 8 MiB body cap and a 45-second deadline. It accepts up to 5,000 records and caps the rendered table or JSON at 4 MiB; omitted rows are reported with counts. `projects://<id>` uses a direct GET for the canonical project UUID, capped at 1 MiB. `nodes://<pid>/` verifies that exact project, then reads its node list with an 8 MiB cap and the same 45-second overall deadline; output is limited to 20,000 rows and 4 MiB. Exact node detail uses the direct GNS3 node GET, with an 8 MiB body cap and 4 MiB output cap. Node template usage reads the exact node and associated template (template body capped at 1 MiB) within one 45-second deadline.

`links://<pid>/` and `drawings://<pid>/` verify the canonical project UUID, then read source arrays with 8 MiB caps under a shared 45-second deadline. Link reads also fetch nodes (8 MiB) to resolve exact endpoints and port names. Each list is limited to 20,000 source records and 4 MiB output; link or drawing records that cannot be represented, or do not fit whole, are omitted and counted. SVG is never cut mid-record. `templates://` uses an 8 MiB source cap and 5,000-row/4 MiB table limits; `templates://<tid>` uses a canonical UUID, exact response identity, a 1 MiB source cap and 4 MiB output. Node/template detail over the output budget returns a valid partial identity summary. Reader failures omit raw GNS3 exception text.

Confirmed `drawing(create|update|delete|batch)` plans use separate bounded snapshots: project and drawing responses up to 8 MiB, lock response up to 4 KiB, at most 20,000 records per inventory, and 60 seconds per snapshot. Create/update responses are capped at 512 KiB, each write at 10 seconds, the confirmed sequence at 900 seconds, and planner JSON at 1 MiB. A write already started may finish only its existing bounded post-write snapshot after the batch deadline; later entries are not attempted. Mutating actions return strict structured content for their redacted preview and outcomes, while preserving the same JSON text. `drawing(list)` keeps the native bounded `drawings://` resource output.

### Project README updates

`project_docs(action="update", content=...)` previews a full README overwrite; an empty string is supported. `project_docs(action="append", content=...)` previews adding one Markdown block while reading and preserving the previous README only on the server. If that exact block is already present, append returns `already_satisfied` and sends no write. Neither write action returns README text or an unkeyed content digest: previews/results expose process-local HMAC-SHA-256 fingerprints plus byte/character counts and `plan_sha256`. Targets expose project ID, name, and status; the controller filesystem path stays in the private HMAC plan so a path change invalidates confirmation. Write actions return strict action-specific MCP `structuredContent`, capped at 1 MiB; `get` remains JSON text and returns the full README only when explicitly requested. Repeat the same action/content with `confirm=True` and the exact `expected_plan_sha256` to write; the tool rereads the project inventory and README before POST and verifies the exact stored text by readback without returning it. The README and proposed content are limited to 1 MiB. Planner snapshots share a 30-second deadline across project inventory and README reads. `get` has a 20-second deadline; when project ID is omitted, current-project selection caps inventory at 8 MiB/20,000 records and 20 seconds. GNS3's project-file POST has no `If-Match`, so a concurrent writer can still race between the final read and write. The process-local confirmation expires when the MCP server restarts. After a confirmed update/append is cancelled, query `operation_receipt(scope="controller_resource_mutation", fingerprint=<same expected_plan_sha256>)`; inspect the README before a new preview if the receipt is unknown or uncertain.

The read-only resource `projects://<id>/readme` first checks the exact canonical project UUID, then streams README content with a 1 MiB source cap and a 20-second per-read/45-second aggregate deadline. The complete Markdown is returned as JSON only when the serialized result fits 4 MiB; oversized source/output returns a small valid JSON error and never partial Markdown. If the file endpoint reports 404, the project is rechecked before returning the default notes template.

### Project snapshots

Use `snapshot(action="list", project_id=...)` to read the snapshot inventory and `get` with an exact snapshot UUID for one record. The controller has no snapshot-item GET route, so `get` selects from the project list. Resources are available at `projects://{project_id}/snapshots/` and `projects://{project_id}/snapshots/{snapshot_id}`. Read access requires `Snapshot.Audit`. Project and snapshot GET responses are streamed with an 8 MiB cap and share a 45 second inventory deadline; the source inventory is limited to 500 snapshots. List output is capped at 4 MiB; when needed it returns a `partial` prefix with total, returned, and omitted counts. Exact-ID `get` still searches the complete validated source inventory.

Every `snapshot` action now validates its JSON result into strict, bounded `structuredContent` correlated with the requested action, project, snapshot ID, create name, confirmation state, and restore checkpoint inputs. The existing JSON text remains unchanged. Invalid runner output is represented only by `status="invalid_response"`; restore success remains `completed_payload_unverified` because GNS3 exposes no API to compare the imported archive bytes.

Snapshot restore is blocked during preflight unless the controller is one of the source-audited, symlink-fixed GNS3 v3.1.0a5-a7 releases; unknown, unavailable, older, or unaudited release strings fail closed before preview confirmation or checkpoint creation. The HTTP client repeats this gate on the exact restore route before dispatch. Update GNS3 to a verified fixed release to restore snapshots. Project archive import already rejects symlinks, including those in nested snapshots, but a stored snapshot restore is imported directly by the controller and bypasses that MCP archive scan.

`create`, `delete`, and `restore` first return a preview; repeat the same exact project/action/arguments with `confirm=True` and the preview's `plan_sha256` (as `expected_plan_sha256`) to apply. Confirmations are process-local HMACs and expire when the MCP server restarts. Mutations require the project open, unlocked, and `GNS3_MCP_MUTATION_POLICY` to permit writes. Create additionally requires known runtime state and stopped emulated nodes; snapshot names are safe ASCII basenames.

Restore replaces the project's current `project-files` contents and internally closes/reopens the project. When all node runtime states are known and no emulated node is running, MCP creates a uniquely named pre-restore checkpoint first. If emulated nodes are running, the first preview blocks and asks for a new preview with `allow_without_checkpoint=True`; accepting this can lose guest state as GNS3 closes nodes. Unknown node types/states remain blocked. The project's `auto_start` setting can start nodes on reopen. The private inventory fingerprint includes the README content, read with a 1 MiB transfer cap.

After confirmation, MCP checks the checkpoint record, rereads the project/snapshot/runtime/topology/README state, then sends one bounded restore request without retrying. It verifies that the project is open and its inventories can be read, but GNS3 exposes no API to verify the imported archive payload; a successful result is therefore `completed_payload_unverified`. Partial or uncertain outcomes require inspection before any new attempt. GNS3 snapshots omit image files and nested snapshots, restore is not transactional, the APIs provide no conditional write token, and the fingerprint does not include every remote project/compute file byte. The v3.1.0a7 API has no supported snapshot-description update route.

### Project duplication

`project(action="duplicate", project_id=..., name=..., reset_mac_addresses=False)` uses GNS3's native project duplication route. The destination name is limited to 128 Unicode letters/numbers plus internal spaces, dots, underscores, and hyphens; path separators, control characters, trailing punctuation, and Windows device names are rejected. It also requires an unused destination name in the visible project inventory, an already-open and unlocked source, and known stopped emulated nodes. Its preflight needs `Project.Audit`, `Node.Audit`, `Link.Audit`, `Drawing.Audit`, and `Snapshot.Audit`; GNS3 also requires `Project.Allocate` at `/projects` or a resource pool containing the source. Review the preview, then repeat the same arguments with `confirm=True` and the exact `plan_sha256` as `expected_plan_sha256`. The duplicate is left closed and does not change MCP's selected project. `reset_mac_addresses=True` asks GNS3 to regenerate adapter MAC addresses.

GNS3 regenerates project/topology IDs and preserves resource-pool membership. Depending on compute placement it may use a local copy or export/import fallback; source images remain external and are not duplicated. MCP verifies the new project's visible UUID, exact name, and status, but cannot verify every project-file byte because the current API has no generic project-directory inventory. Name checks are not reservations: if another client creates the same name, GNS3 may rename this duplicate. A timeout, mismatched name, or uncertain result is not safe to retry until the project list and GNS3 state have been inspected. The confirmation fingerprint includes bounded source topology, snapshots, drawings, README, lock/runtime, server identity, and the currently visible project IDs/names; non-README project files remain outside that fingerprint.

### Project dependency manifest

`project_manifest(project_id=...)` requires an exact canonical project UUID (36-character input bound) and never falls back to MCP's current project selection. It reads project/lock state, GNS3 version, nodes, links, drawings, snapshots, exact referenced templates, controller image catalog entries, and only the per-compute Docker/VirtualBox/VMware/interface inventories needed by observed nodes. The JSON reports source API, scope, timestamps, truncation, and unknown/partial results. Template defaults and node properties are listed as separate references. The MCP tool returns the same bounded JSON in text and strict structured content, with separate schemas for invalid target, uncertain lookup, full manifest, output-limit summary, and emergency summary; a schema mismatch returns a fixed `invalid_response`.

Node inventory status preserves all five controller `NodeStatus` values (`started`, `stopped`, `suspended`, `starting`, `stopping`). Missing, null, or unsupported status is not inferred as stopped; `lab_report` labels unavailable status as `unknown` and counts the observed values separately.

Node inventory status preserves all five controller `NodeStatus` values (`started`, `stopped`, `suspended`, `starting`, `stopping`). Missing, null, or unsupported status is not inferred as stopped; `lab_report` reports unavailable status as `unknown` and counts observed values separately.

The same bounded manifest is browsable at `projects://{project_id}/manifest`. Native counts for a project that is currently open are available at `projects://{project_id}/stats`; a closed project returns `unavailable` because GNS3 computes these counts from in-memory objects. The `project_stats` MCP tool exposes strict structured output for `invalid_target`, `not_found`, `unavailable`, `available`, `error`, and `invalid_response`; its legacy JSON text remains available. Structured `invalid_target` omits the caller-supplied invalid ID. Counts are bounded, the inventory reads use an 8 MiB response cap and 5,000-record limit, and the initial state check, native stats read, and final state check share a 45-second deadline. The open-before/open-after checks are not an atomic snapshot.

The response is always `partial`: GNS3's current API cannot list arbitrary project files and README is deliberately not read; local archive members are available through `project_archive`, but are not evidence about the live project's complete filesystem. QEMU/Dynamips/IOU image catalog matches do not prove that the file exists on a particular compute; IOU license, guest startup, UDP peer reachability, and service readiness are not checked. Cloud interface checks use the matched template mapping (up to 64 ports); larger mappings are reported as truncated and not fully checked. Node-level mapping overrides are not resolved by this join. Drawing SVG/text, snapshot names/descriptions, guest configuration, credentials, and raw controller errors are omitted. Reads are limited to eight concurrent requests, 20 seconds per request and 180 seconds total. Inventories have per-source record limits, at most 32 referenced computes and 64 per-compute asset/interface inventory requests scheduled. Every manifest JSON response requests identity encoding and is capped at 8 MiB during streaming; unexpected compressed responses are rejected, oversized sources are marked unavailable/partial, and existing client consumers without the opt-in cap retain their normal behavior. The serialized manifest is capped at 4 MiB: if exceeded, the tool returns a valid partial summary with counts of omitted topology/dependency records. This is a dependency observation, not a reservation or boot guarantee.

`lab_report(project_id=...)` derives a second, smaller report from that bounded manifest. It requires the exact canonical project UUID and is read-only. The JSON includes project identity/status, controller version, bounded node/link/snapshot summaries, prerequisite check statuses, source coverage, and interpretation limits. MCP clients receive the same redacted report as JSON text and as structured content, with strict schemas for full, compact, output-limit, unavailable, and invalid-target outcomes. It never copies asset names or paths, guest configuration, README/drawing content, credentials, or raw API errors. The report is always marked `partial` because project/API reads are not atomic and GNS3 does not expose a complete live file inventory. Detail caps are 500 nodes, 2,000 links and 100 snapshots; the serialized response is capped at 1 MiB and falls back to a counts/coverage summary if needed. This tool does not replace candidate-specific `lab_preflight`; it summarizes dependency evidence already collected by `project_manifest`.

`lab_report_export(project_id=..., output_path=...)` previews and confirms one local JSON copy of that report. It is disabled until `GNS3_LAB_REPORT_EXPORT_ALLOWED_DIRS` names existing local directories, separated with the operating system path separator. The destination must be a new safe `.json` filename beneath an allowlisted directory; path components containing symlinks or reparse points are rejected. Preview reports the exact file SHA-256, byte count, report coverage hash, basename and allowlist root index, but never returns the full path or report contents. Repeat with `confirm=True` and the exact `plan_hmac_sha256`. The preview artifact is process-local, expires after 10 minutes and is single-use; confirmation recollects the report and compares its substantive facts/coverage while ignoring collection timestamps, then publishes the exact bytes that were previewed. Output is capped at 1 MiB, staged beside the destination, flushed and published with a no-overwrite hard link. Existing files and mutation policy `read_only` block publication; local file systems without hard-link support fail safely. Path components are checked again before publication, though a concurrent local process with write access to the allowlisted directory can still race a parent path change. A restart or preview-cache eviction requires a new preview.

If a confirmed `lab_report_export` or `symbol_export` is cancelled, query `operation_receipt(scope="local_file_publication", fingerprint=<same plan_hmac_sha256>)`. The process-local receipt identifies the action and phase and, once publication starts, exposes only the safe output basename and worker outcome (`published`, `not_published`, or `unknown`); it always sets `causality_established=false`. Cancellation during preflight reports `not_attempted` and no basename. The query performs no filesystem read, cleanup, retry, or rollback. Inspect the intended destination before requesting a fresh preview; the receipt expires after 15 minutes and is lost on restart or store eviction.

### Project archives

`project_archive(action="inspect", file_path=...)` inspects a regular `.gns3project` beneath `GNS3_PROJECT_ARCHIVE_ALLOWED_DIRS`. It hashes the input, prevalidates ZIP/ZIP64 structure, checks canonical member paths and contained relative symlinks, then verifies decompressed size and CRC without extracting or uploading content. It supports stored, deflate, bzip2, LZMA and ZIP Zstandard method 93. Its bounded manifest includes relative member names, size/category totals, project UUID/name/version/revision, topology counts, template/compute IDs and allowlisted asset basenames. Properties, variables, credentials, guest configuration, drawing/link bodies and full local paths are omitted; target-server availability is not verified.

`member_summary.symlink_count` counts every symlink in the archive, including entries beyond the bounded list of member names. The import preflight rejects symlinks because GNS3 can move entries from `images/` into the controller-wide image directory.

`project_archive(action="export", project_id=..., output_path=...)` previews and then confirms an archive export for one exact project UUID. The destination directory must already exist beneath `GNS3_PROJECT_EXPORT_ALLOWED_DIRS`; an existing destination is never replaced. Review the project state, output path and inclusion options, then repeat with `confirm=true` and the exact `plan_hmac_sha256`. The project must be open, unlocked and have all emulated nodes stopped; the MCP does not stop nodes, unlock the project, or select another project. Images and snapshots are excluded by default and require separate opt-ins. GNS3's route calls `project.dump()` before streaming, so it saves the current topology server-side. The MCP requests interoperable ZIP/DEFLATE, enforces the compressed-byte cap and total stream deadline, writes a same-directory staging file, validates its SHA-256 and members with the C3b scanner, rechecks project state, then atomically publishes without overwrite. Failed or interrupted streams are not published; the controller may still have performed `project.dump()`.

`project_archive(action="import", file_path=...)` previews a validated archive as a **new project**. The source must be a regular `.gns3project` under `GNS3_PROJECT_ARCHIVE_ALLOWED_DIRS`. Review the archive hash, new UUID v4, requested name (validated as a safe single filename component, 1-128 characters), dependencies from the project and its snapshots, target GNS3 version, and side effects; then repeat with the exact `new_project_id`, name/options, `confirm=true` and `plan_hmac_sha256`. A colliding UUID/name, missing or truncated referenced template, unknown compute reference, unavailable connected compute for nodes, unsupported future topology revision, any symlink, snapshot archive from a different source project, or a snapshot tree deeper than one level blocks the import. GNS3-supported archives directly under `snapshots/` are each fully scanned before preview; other snapshot paths block. The scanner stages only those nested archive members in a temporary directory and shares compressed-byte, uncompressed-byte, entry-count, central-directory (64 MiB) and deadline budgets across the outer project and snapshots; at most 100 direct snapshots are accepted for inspection. Snapshot images count toward the image policy. Archives containing `images/` files in the project or snapshots block by default; `allow_image_import=true` explicitly accepts possible changes to the controller-wide image catalog. The MCP streams one ZIP POST with the configured compressed-byte cap, verifies the source SHA-256 before its final chunk, bounds the JSON response and applies a total deadline. GNS3 regenerates topology IDs, chooses computes automatically, may create remote compute project directories or transfer node files, and leaves the imported project closed with auto-open/auto-start disabled. The API has no transaction or rollback; after any attempted POST the MCP reconciles the exact UUID and reports `created`, `partial` or `uncertain`. If the tool call is cancelled after POST begins, it closes the local source and attempts one bounded 10-second reconciliation of the preview UUID before propagating cancellation; the caller may receive no result, so inspect that UUID before any retry. Never retry an uncertain import before inspecting controller and compute side effects.

Both directory allowlists are disabled by default. Set `GNS3_PROJECT_ARCHIVE_ALLOWED_DIRS` to permit local input inspection/import and `GNS3_PROJECT_EXPORT_ALLOWED_DIRS` to permit local export output. The compressed archive cap defaults to 20 GiB; uncompressed member and aggregate caps default to 40 GiB, entry cap to 20,000, and integrity scan deadline to 1,800 seconds. The central directory, `project.gns3` and MCP output have fixed 64 MiB, 4 MiB and 2 MiB caps. Export and import stream deadlines default to 1,800 seconds. GNS3 cannot enumerate arbitrary project files for preflight, and project API reads are not an atomic snapshot; the output manifest reports members actually present in the returned archive.

### Example

```python
# Preview, then create an Ubuntu VM with a bigger boot disk and cloud-init ISO.
# Copy plan_sha256 from the preview into the confirmed call; property values are
# omitted from the preview response and remain bound to its process-local fingerprint.
node(action="create", template_name="Ubuntu Cloud Guest", node_name="ops1", x=0, y=0,
     ram=8192, cpus=4, adapters=2, hda_disk_image="ops1-60G.qcow2",
     cdrom_image="ops1-seed.iso", options="-cpu host")
node(action="create", template_name="Ubuntu Cloud Guest", node_name="ops1", x=0, y=0,
     ram=8192, cpus=4, adapters=2, hda_disk_image="ops1-60G.qcow2",
     cdrom_image="ops1-seed.iso", options="-cpu host", confirm=True,
     expected_plan_sha256="<preview plan_sha256>")

# Read one exact link and discover its available filters (both UUIDs must be canonical).
link(action="detail", project_id="<canonical-project-uuid>", link_id="<canonical-link-uuid>")
link(action="filters", project_id="<canonical-project-uuid>", link_id="<canonical-link-uuid>")
link(action="iface", project_id="<canonical-project-uuid>", link_id="<canonical-link-uuid>")
link_markers(action="link", project_id="<canonical-project-uuid>", link_id="<canonical-link-uuid>")
link_markers(action="project", project_id="<canonical-project-uuid>")
link_markers(action="definitions", project_id="<canonical-project-uuid>")
# Preview, then confirm one marker on an exact link and explicit marker-capable endpoint.
link_markers(action="create", project_id="<canonical-project-uuid>", link_id="<canonical-link-uuid>",
             marker_name="dns", bpf="udp port 53", capture_node_id="<canonical-node-uuid>",
             data_link_type="DLT_EN10MB")
# Confirm by repeating the same create request with these fields:
# confirm=True, expected_plan_sha256="<exact plan_sha256 from preview>"
link_markers(action="update", project_id="<canonical-project-uuid>", link_id="<canonical-link-uuid>",
             marker_name="dns", bpf="udp port 5353", enabled=False)
# Confirm by repeating the same update patch with confirm=True and the preview plan_sha256.
link_markers(action="update", project_id="<canonical-project-uuid>", link_id="<canonical-link-uuid>",
             marker_name="dns", bpf="udp port 5353", enabled=False, confirm=True,
             expected_plan_sha256="<exact plan_sha256 from preview>")
# Preview then confirm an irreversible deletion of this private marker.
link_markers(action="delete", project_id="<canonical-project-uuid>", link_id="<canonical-link-uuid>",
             marker_name="dns")
# Repeat with confirm=True and the exact preview expected_plan_sha256.
# Project-wide definitions use definition_name and do not take link_id/marker_name.
link_markers(action="definition_create", project_id="<canonical-project-uuid>",
             definition_name="dns", bpf="udp port 53", data_link_type="DLT_EN10MB")
# Repeat the exact request with confirm=True and expected_plan_sha256 from preview.
link_markers(action="definition_update", project_id="<canonical-project-uuid>",
             definition_name="dns", bpf="udp port 5353")
link_markers(action="definition_pause", project_id="<canonical-project-uuid>", definition_name="dns")
link_markers(action="definition_resume", project_id="<canonical-project-uuid>", definition_name="dns")
link_markers(action="definition_delete", project_id="<canonical-project-uuid>", definition_name="dns")
# Preview a single conditional update, then repeat it with the exact preview hash.
link(action="update", project_id="<canonical-project-uuid>", link_id="<canonical-link-uuid>", suspend=True)
link(action="update", project_id="<canonical-project-uuid>", link_id="<canonical-link-uuid>",
     suspend=True, confirm=True, expected_plan_sha256="<preview plan_sha256>")
# Filter updates replace the complete map; discover capabilities first.
link(action="update", project_id="<canonical-project-uuid>", link_id="<canonical-link-uuid>",
     filters={"delay": [25, 5]})
link(action="reset", project_id="<canonical-project-uuid>", link_id="<canonical-link-uuid>")
# Preview capture start with a new, safe remote PCAP basename.
link_capture(action="start", project_id="<canonical-project-uuid>", link_id="<canonical-link-uuid>",
             capture_file_name="lab_run_01.pcap")
# Repeat with confirm=True and expected_plan_sha256 from that preview.
link_capture(action="stop", project_id="<canonical-project-uuid>", link_id="<canonical-link-uuid>")
# Repeat the stop with confirm=True and expected_plan_sha256 from its preview.
# Preview a Web Wireshark restart while this link has an active capture.
link_capture(action="restart_viewer", project_id="<canonical-project-uuid>", link_id="<canonical-link-uuid>")
# Repeat with confirm=True and expected_plan_sha256 from that preview.
# Preview local download after the capture has stopped; configure GNS3_PCAP_EXPORT_ALLOWED_DIRS first.
link_capture(action="download", project_id="<canonical-project-uuid>", link_id="<canonical-link-uuid>",
             output_path="C:/GNS3/pcaps/lab_run_01.pcap")
# Confirm with the preview's expected_plan_sha256; the local file is never overwritten.
# While a capture is active, preview a bounded live stream to a new partial artifact.
link_capture(action="stream", project_id="<canonical-project-uuid>", link_id="<canonical-link-uuid>",
             output_path="C:/GNS3/pcaps/lab_run_01_live.pcap")
# Confirm with the preview's expected_plan_sha256; the capture keeps running.
# Summarize a local classic PCAP (the path must be under GNS3_PCAP_EXPORT_ALLOWED_DIRS).
pcap_timeline(file_path="C:/GNS3/pcaps/lab_run_01.pcap", bucket_seconds=1)
pcap_frame_search(file_path="C:/GNS3/pcaps/lab_run_01.pcap",
                  min_captured_bytes=1400, result_limit=25)
# Preview the ordered link change, then confirm the exact hash returned by the preview.
# Each batch entry is a strict connect or disconnect object; batches contain 1-64 entries.
link(action="batch", connections=[{"action": "connect", "node_a": "ops1", "adapter_a": "eth0",
     "port_a": 0, "node_b": "SW1", "adapter_b": "Ethernet2", "port_b": 0}])
link(action="batch", connections=[{"action": "connect", "node_a": "ops1", "adapter_a": "eth0",
     "port_a": 0, "node_b": "SW1", "adapter_b": "Ethernet2", "port_b": 0}], confirm=True,
     expected_plan_sha256="<preview plan_sha256>")
# On the exact audited GNS3 v3.1.0a7 release, one standalone connect may let GNS3
# select a free compatible port. Omit adapter_a for the automatic endpoint.
link(action="batch", connections=[{"action": "connect", "node_a": "R1", "port_a": "auto",
     "node_b": "SW1", "adapter_b": "Ethernet2", "port_b": 0}])
# Review the selector-only preview and confirm its hash; assigned_endpoints reports
# the concrete adapter/port observed in the post-create read-back.
# If a confirmed link mutation is cancelled, query operation_receipt with
# scope="link_mutation" and that exact expected_plan_sha256 before planning again.
# If a confirmed drawing mutation is cancelled, query operation_receipt with
# scope="drawing_mutation" and that exact expected_plan_sha256 before planning again.
# If server_settings_update is cancelled, query operation_receipt with
# scope="controller_settings" and its exact expected_plan_sha256 before planning again.
# If an API-key action is cancelled, query operation_receipt with scope="access_api_key"
# and its exact expected_plan_sha256; inspect the owned-key inventory before a fresh preview.
# If a confirmed role mutation is cancelled, query operation_receipt with
# scope="access_role" and its exact expected_plan_sha256 before planning again.
# If an ACL create/update/delete is cancelled, query operation_receipt with
# scope="access_acl" and its exact expected_plan_sha256 before planning again.
# Start it and wait for the login prompt.
node(action="set", node_name="ops1", state_action="start")
node(action="set", node_name="ops1", state_action="start", confirm=True,
     expected_plan_sha256="<preview plan_sha256>")
# If the bounded start wait expires, continue observing without sending another start request.
node_wait(project_id="<project UUID>", node_id="<node UUID>", target_status="started", timeout_seconds=60)
console(operations=[{"type": "read", "node_name": "ops1"}])  # first access: read only
console(operations=[{"type": "send_and_wait", "node_name": "ops1",
                     "wait_pattern": "login:", "timeout": 180}])  # wait-only, sends nothing
```

The ordered link planner requires every create response to be HTTP 201 JSON with a `link_id` UUID; the client streams at most 512 KiB by default. A malformed successful response is read back against the expected topology change and reported as `effect_observed_after_api_error`, `failed_no_change`, or `uncertain`, with no retry. That outcome includes a fixed `api_failure_category` and the HTTP status when available; non-2xx errors keep their existing outcome handling. The planner still verifies the exact endpoint delta and stops the batch after any failed or uncertain operation.

Console sends report `not_sent`, `sent`, or `uncertain`; `sent` means the local writer drain completed and does not confirm guest receipt. The MCP never replays a payload after `writer.write` is invoked. An uncertain operation stops the batch, marks remaining operations `not_attempted`, and requires inspecting the guest before a new request.

Console batches use action-specific typed inputs, reject extra fields, and are validated before console access or writes. Bounds are 32 operations, 256 KiB aggregate UTF-8 text, 16 KiB per send/command, 256-character patterns, at most 8 pagination patterns, 1-100 pages/context lines, and 300 seconds of aggregate `send_and_wait` timeout. Caller-supplied console regex matching has a 50 ms per-match limit, with 250 ms aggregate for a `read` filter and 1 second aggregate for `send_and_wait`/pagination or pattern-based keystrokes. Read timeouts return a redacted error; a timeout after guest input was sent returns `uncertain` and stops the rest of the batch.

Link `detail` returns one bounded typed projection and whether GNS3 supplied an ETag; it omits the controller's local `capture_file_path` and marker bodies. `capture_file_name` is returned only when it is a bounded safe basename; unsafe values are redacted across detail, list, and `links://`. `filters` returns the per-link filter capabilities reported by GNS3. `iface` reads the effective Ethernet interface or UDP peer tuple selected by one exact Cloud/NAT link, and returns a strict discriminator (`kind="ethernet"` or `kind="udp"`); it does not duplicate the template-level mapping shown in the project manifest. The direct route requires `Link.Audit` and is enabled only on source-audited tags v3.0.5/.6 and v3.1.0a1-a7. Upstream returns 409 when no Cloud/NAT port mapping is found and skips `port_number=0` in its match, so a first-port Cloud/NAT link can also return 409. On the audited tags v3.1.0a5-a7, a 409 triggers a bounded exact-link fallback through node detail; successful fallback output is marked `status="partial"`, `source="node_detail_fallback"` and freshness-unknown because GNS3 may have returned cached node data. This fallback also requires `Node.Audit`. If it cannot prove one exact mapping, the original 409 is retained. An unverified controller release is rejected before the route dispatch. A 404 indicates the exact project or link was not found. These exact-link reads require canonical UUIDs. The existing list tool and `links://` resource also omit `capture_file_path`.


Marker previews include each endpoint's observed node status in their fingerprint and output. All five controller `NodeStatus` values are preserved; a missing or null status stays null, and endpoint lifecycle state is not itself a marker eligibility gate.

The per-link `update` patch accepts `bpf`, `tag`, `direction`, `enabled`, `color`, and `highlight_duration`; `capture_node_id`, DLT and marker name cannot be changed. Omit a field to retain its value. `direction="both"` clears the direction filter; tag, color and highlight cannot be cleared with null, and empty BPF is rejected. Unchanged BPF/tag/direction values are removed from the effective patch to avoid needlessly reopening the PCAP. A changed BPF/tag/direction rebuilds only that marker and may flush/reopen its PCAP; `enabled` toggles without closing it; color/highlight are controller/UI metadata not sent to uBridge. Update uses one bounded PUT after exact preview confirmation and full re-read; it never retries. The controller merges marker state before calling the compute and swallows compute errors, so a 200 plus read-back does not prove compute convergence. The update response, request body and output are capped at 512 KiB, 16 KiB and 64 KiB; marker reads/outputs remain capped at 2 MiB. Inherited markers must be changed through the project definition API. Update requires an open, unlocked project, `Project.Audit`, `Link.Audit`, `Link.Modify` and `GNS3_MCP_MUTATION_POLICY=allow`.

Per-link `delete` requires the exact project/link UUIDs and private marker name, an open unlocked project, and a capture node that is still an endpoint. It blocks inherited/reserved global markers. The process-local HMAC preview shows the marker state and warns that GNS3 asks the compute to delete its marker PCAP; confirmation repeats bounded project/lock/link/marker reads and sends exactly one DELETE, without retry. The route has no `If-Match`, so another client can still race after the final re-read. After any possible dispatch, the tool reads the marker inventory back and reports controller removal separately from PCAP deletion; a 204 only proves controller acknowledgement because GNS3 swallows compute-side deletion errors. Output never includes the remote PCAP path. Delete requires `Project.Audit`, `Link.Audit`, `Link.Modify` and `GNS3_MCP_MUTATION_POLICY=allow`.

Project-wide definitions use `definition_name` and no `link_id` or `marker_name`. `definition_create` and `definition_update` preview the projected inherited copies and require an open, unlocked project; pause/resume reconcile both the stored `paused` field and each inherited controller marker's `enabled` field; `definition_delete` warns that the definition and inherited copies will be removed. Each operation has a process-local HMAC preview, full bounded re-read, mutation-policy check, one controller request without retry, and bounded read-back. The fan-out is capped at 64 project links; snapshots are non-atomic and GNS3 v3.1.0a7 has no `If-Match`, transaction or rollback for these routes. Read-back can confirm the controller's definition/link/copy records, not compute convergence or PCAP cleanup. Ethernet copies always use `DLT_EN10MB`; serial links inherit only with a WAN DLT. Global-definition changes require `Project.Audit`, `Project.Modify` and `GNS3_MCP_MUTATION_POLICY=allow`. Create/update use bounded JSON bodies/responses and allow up to 335 seconds for controller fan-out; the same no-retry outcome handling applies to pause/resume/delete.

`update` accepts exactly one of `suspend`, `filters`, `link_style`, or `show_filters_icon`. It requires an open, unlocked project, a controller ETag, preview plus exact process-local HMAC confirmation, and a final recheck before one conditional PUT. `show_filters_icon` requires a verified GNS3 v3.1.0a3+ release; older, unknown, or API v2 configurations return a blocked preview before the write. Filter maps replace the complete current map (omitted filters are removed); style fields merge with the observed style. Every dispatched update gets bounded read-back; a 412 or uncertain result is never retried automatically. A repeated `window_drop` filter restarts its schedule even when its values are unchanged.

`reset` requires explicit canonical project/link UUIDs, an open unlocked project, a preview fingerprint, and a final read of the strong ETag immediately before one POST. GNS3 v3.1.0a7's reset route does not accept `If-Match`, so another writer can race after that read. The controller may delete and recreate the compute-side link, causing a brief outage or partial failure. MCP reads the exact link back after every possible POST and reports `acknowledged`, `failed`, or `uncertain`; never retry an uncertain reset blindly. This requires `Project.Audit`, `Link.Audit`, `Link.Modify`, and `GNS3_MCP_MUTATION_POLICY=allow`.

The mutating `link` actions `batch`, `update`, and `reset` return action-specific strict structured content alongside their bounded JSON text. Batch output and parser input are capped at 1 MiB, with bounded inventories, a 900-second batch deadline, and no rollback; update output is capped at 768 KiB and its request body at 64 KiB; reset output is capped at 64 KiB. A single standalone connect may request `port_a="auto"` or `port_b="auto"` only on exact audited GNS3 v3.1.0a7; the preview fingerprints the selector, and `assigned_endpoints` reports the concrete coordinates after read-back. The parser rejects unknown fields, duplicate JSON keys, and non-finite numbers, and checks target IDs and outcome evidence. `list`, `detail`, and `filters` keep their existing formats; detail and filter actions remain JSON text.

`link_capture(action="start"|"stop"|"restart_viewer"|"download"|"stream", project_id=..., link_id=...)` requires the exact `expected_plan_sha256` confirmation before every mutation or local file creation. Start requires a new basename matching `[A-Za-z0-9][A-Za-z0-9_-]{0,79}.pcap`; it uses `DLT_EN10MB` and leaves Web Wireshark disabled. GNS3 has no API to check whether a remote PCAP name already exists, so choose a fresh name. Stop, `restart_viewer`, and `stream` require link detail to report `capturing=true`; viewer restart leaves packet capture running, and stream export never calls capture stop. Start/stop/restart/stream require an open, unlocked project and `Project.Audit`, `Link.Audit`, `Link.Capture`, plus `GNS3_MCP_MUTATION_POLICY=allow`. GNS3's capture routes do not support `If-Match`; the tool rechecks before one dispatch, reads link state after start/stop, and reports `acknowledged`, `failed`, or `uncertain` without retries. A viewer restart acknowledgement means only that GNS3 returned its status response: MCP cannot open or verify a browser window or WebSocket session. GNS3 sends a `ws_url` notification during viewer startup; MCP redacts `ws_url` and WebSocket URLs recursively before notifications enter the shared buffer, so `notification(read)` does not provide the viewer endpoint. Download requires `Project.Audit`, `Link.Audit`, and `Link.Capture`; the project must be open, the capture observed stopped before and after streaming, and link detail must expose a safe remote `.pcap` basename; absent or redacted remote names block download because GNS3 serves its stored path; a safe name does not prove that the remote file was not reused, since GNS3 has no collision inventory; it uses `GNS3_PCAP_EXPORT_ALLOWED_DIRS`, an identity-encoded bounded response, exact PCAP media type and Content-Length checks, SHA-256, and same-directory staging followed by no-overwrite hard-link publication; the destination filesystem must support hard links or the export fails safely. The default byte cap is 20 GiB and stream deadline 1,800 seconds. It reports the output filename, byte count and hash, never local or remote full paths or PCAP bytes. The output is hashed but not parsed as a PCAP-format validator. A concurrent client can race the stopped-state checks because the file route has no conditional read. Live `stream` requires an active capture and known capture compute; it uses the same allowlist and byte/deadline settings, and always saves a nonempty file with `partial=true` and `completeness_verified=false`. The HTTP stream closes at the byte cap or deadline; the MCP never stops capture. The result reports bytes, SHA-256, whether truncation occurred, a safe termination reason, and post-stream capture state if observed. GNS3 provides no stream Content-Length or completion marker, so the file is never described as complete. If a confirmed `start`, `stop`, or `restart_viewer` is cancelled, query `operation_receipt(scope="link_capture_mutation", fingerprint=<same expected_plan_sha256>)`. The process-local row contains the action, project/link UUIDs, phase, whether an HTTP response arrived, whether the existing client accepted its exact acknowledgement, and only the existing start/stop desired-state read-back; `restart_viewer` read-back remains `unknown`. It stores no capture filename, path, WebSocket URL, body, or PCAP data; cancellation still propagates, and neither lookup nor cancellation adds a read, retry, or rollback. Inspect capture state (and the viewer manually) and request a fresh preview before another action. All five actions return strict action/status-specific structured content alongside bounded JSON text. The stream preview `partial=true` describes the intended artifact, not a file already published; only terminal `partial` or `partial_with_warning` results report a saved file. The download and stream parsers cap runner JSON at 32 KiB and reject duplicate keys, extra fields, and inconsistent status/evidence without exposing local paths or PCAP bytes. Use `link(action="detail")` to read capture state.

If a confirmed `download` or `stream` is cancelled, query `operation_receipt(scope="link_capture_export", fingerprint=<same expected_plan_sha256>)`. The process-local receipt reports the local phase, whether the staging file was removed, and whether a final file was published (always false for observed cancellation); if cleanup is unresolved, it includes only the generated staging basename and marks manual cleanup required. It stores no output path, file content, packet bytes or hash. Lookup performs no filesystem/controller reads and no cleanup; inspect the configured export directory and remove that exact staging file deliberately, then request a fresh preview. Receipts expire after 15 minutes and are lost on process restart or store eviction.

For selective node isolation, use `node(action="isolate", project_id=..., node_id=...)` with exact UUIDs, review the incident-link preview, then repeat with its `expected_plan_sha256`. The tool suspends only links observed active and preserves links already suspended. Save the returned opaque `isolation_id`; `node(action="restore_connectivity", project_id=..., node_id=..., isolation_id=...)` previews and restores only the links recorded for that handle. Handles live in this MCP process for up to 24 hours and are lost on restart; GNS3's native `unisolate` resumes every incident link, so it is not used. Each operation is limited to 64 incident links and stops at the first stale or uncertain result.

## Manual setup

`uvx gns3-mcp configure --instructions` prints these steps with the paths for your computer. The sections below show them per client.

### Claude Code without the plugin

**Prerequisites:**
- GNS3 server running and accessible
- Claude Code installed
- **uv package manager** (for uvx): Install with `pip install uv` or download from https://github.com/astral-sh/uv

**Option 1: Using uvx (Recommended - Faster)**

```powershell
# Single command - no .env file needed!
claude mcp add --transport stdio gns3-mcp `
  --env GNS3_HOST=192.168.1.20 `
  --env GNS3_PORT=80 `
  --env GNS3_USER=admin `
  --env GNS3_PASSWORD=your-password `
  --scope user `
  -- uvx gns3-mcp@latest

# Verify installation
claude mcp get gns3-mcp
# Should show: Status: ✓ Connected
```

**Option 2: Using pip (Traditional)**

```powershell
# Step 1: Install package
pip install gns3-mcp

# Step 2: Add to Claude Code with credentials
claude mcp add --transport stdio gns3-mcp `
  --env GNS3_HOST=192.168.1.20 `
  --env GNS3_PORT=80 `
  --env GNS3_USER=admin `
  --env GNS3_PASSWORD=your-password `
  --scope user `
  -- gns3-mcp

# Step 3: Verify installation
claude mcp get gns3-mcp
# Should show: Status: ✓ Connected
```

> **Why uvx?** 10-100× faster than pip, automatic dependency isolation, no venv management needed.

---

### Installation by Editor

<details>
<summary><b>Claude Code (Detailed Setup)</b></summary>

### Claude Code Setup

**STDIO Mode (Recommended)**

STDIO mode runs only when Claude Code is active and does not expose an HTTP service or require an MCP transport key. GNS3 controller authentication is still required through one of `GNS3_PASSWORD` or `GNS3_API_KEY`.

**Using uvx (Recommended):**

```powershell
# 1. Install uv (one-time setup)
pip install uv

# 2. Create .env file
@"
GNS3_HOST=192.168.1.20
GNS3_PORT=80
GNS3_USER=admin
GNS3_PASSWORD=your-password
"@ | Out-File -FilePath .env -Encoding ASCII

# 3. Add to Claude Code
claude mcp add --transport stdio gns3-mcp --scope user -- uvx gns3-mcp@latest

# 4. Verify
claude mcp get gns3-mcp
```

**Using pip:**

```powershell
# 1. Install package globally
pip install gns3-mcp

# 2. Create .env file in project directory
@"
GNS3_HOST=192.168.1.20
GNS3_PORT=80
GNS3_USER=admin
GNS3_PASSWORD=your-password
"@ | Out-File -FilePath .env -Encoding ASCII

# 3. Add to Claude Code
claude mcp add --transport stdio gns3-mcp --scope user -- gns3-mcp

# 4. Verify
claude mcp get gns3-mcp
# Should show: Status: ✓ Connected
```

**Environment Variables:**

| Variable | Required | Description | Example |
|----------|----------|-------------|---------|
| `GNS3_HOST` | Yes | GNS3 server IP/hostname | `192.168.1.20` |
| `GNS3_PORT` | Yes | GNS3 server port | `80` or `3080` |
| `GNS3_API_VERSION` | No | `3` | GNS3 API namespace; `2` selects the v2.2 API (source-audited baseline: 2.2.62), `3` selects v3 |
| `GNS3_USER` | Password mode | GNS3 username; ignored in API-key mode | `admin` |
| `GNS3_PASSWORD` | One of these two | GNS3 controller password | `your-password` |
| `GNS3_API_KEY` | One of these two | GNS3 controller bearer key, format `gns3_<UUID>_<64 lowercase hex>` | created with `access_api_key(action="create")` |

Set exactly one GNS3 credential. `GNS3_API_KEY` has the permissions of its owner; it is not `MCP_API_KEY` (MCP HTTP/SSE access) or `SSH_PROXY_API_KEY` (SSH proxy access). The `access_api_key` tool shows the full key only in its validated create result. Store it securely; revoke a lost key with `action="revoke"` or permanently remove it with `action="delete"`.

</details>

<details>
<summary><b>Cursor & Windsurf (JSON Configuration)</b></summary>

### Cursor Setup

**Configuration File Location:**
- **Project-specific:** `.cursor\mcp.json` (in project directory)
- **Global:** `%USERPROFILE%\.cursor\mcp.json`

**Using uvx (Recommended):**

1. Install uv: `pip install uv`

2. Create/edit `.cursor\mcp.json`:

```json
{
  "mcpServers": {
    "gns3-mcp": {
      "command": "uvx",
      "args": ["gns3-mcp@latest"],
      "env": {
        "GNS3_HOST": "192.168.1.20",
        "GNS3_PORT": "80",
        "GNS3_USER": "admin",
        "GNS3_PASSWORD": "your-password"
      }
    }
  }
}
```

**Using pip:**

1. Install package: `pip install gns3-mcp`

2. Create/edit `.cursor\mcp.json`:

```json
{
  "mcpServers": {
    "gns3-mcp": {
      "command": "gns3-mcp",
      "args": [],
      "env": {
        "GNS3_HOST": "192.168.1.20",
        "GNS3_PORT": "80",
        "GNS3_USER": "admin",
        "GNS3_PASSWORD": "your-password"
      }
    }
  }
}
```

3. Restart Cursor

---

### Windsurf Setup

**Configuration File Location:** `%USERPROFILE%\.codeium\windsurf\mcp_config.json`

**Using uvx (Recommended):**

1. Install uv: `pip install uv`

2. Create/edit `mcp_config.json`:

```json
{
  "mcpServers": {
    "gns3-mcp": {
      "command": "uvx",
      "args": ["gns3-mcp@latest"],
      "env": {
        "GNS3_HOST": "192.168.1.20",
        "GNS3_PORT": "80",
        "GNS3_USER": "admin",
        "GNS3_PASSWORD": "your-password"
      }
    }
  }
}
```

**Using pip:**

1. Install package: `pip install gns3-mcp`

2. Create/edit `mcp_config.json`:

```json
{
  "mcpServers": {
    "gns3-mcp": {
      "command": "gns3-mcp",
      "args": [],
      "env": {
        "GNS3_HOST": "192.168.1.20",
        "GNS3_PORT": "80",
        "GNS3_USER": "admin",
        "GNS3_PASSWORD": "your-password"
      }
    }
  }
}
```

3. Restart Windsurf

> **Note:** Cursor and Windsurf use identical configuration formats.

</details>

---

### Troubleshooting

**Connection Issues:**
```powershell
# Test GNS3 server connectivity (no auth needed for this endpoint)
curl http://192.168.1.20:80/v3/version

# Check Claude Code MCP status
claude mcp get gns3-mcp

# View detailed logs (Claude Code)
# Check console output when running commands
```

**Common Issues:**
- **"gns3-mcp not found"**: Ensure package is installed (`pip list | findstr gns3-mcp`)
- **"Connection refused"**: Verify GNS3 server is running and accessible
- **"Authentication failed"**: Check credentials in `.env` file
- **"Socket is closed"**: SSH session expired, reconnect automatically on next command
- **Dropped console connection**: reopened by the next `console` operation (its result has `warnings`); after a GNS3 restart, if tools fail, `gns3_connection(action="reconnect")`
- **Node change "not applied by GNS3"**: the key is wrong for that node type or misplaced - check `query_resource("nodes://<project_id>/<node_id>")`

**For Claude Desktop issues:**
Check logs at:
```
C:\Users\<username>\AppData\Roaming\Claude\logs\mcp-server-GNS3 Lab Controller.log
```

---

### Advanced Setup

<details>
<summary><b>HTTP Mode (Always-Running Service)</b></summary>

### HTTP Mode Configuration

**HTTP mode** requires a persistent service and API key authentication. Only use if you need the service always running or network access from other machines.

**Prerequisites:**
- `.env` file with exactly one GNS3 credential (`GNS3_PASSWORD` or `GNS3_API_KEY`)
- `MCP_API_KEY` for the MCP HTTP/SSE listener; this is separate from GNS3 authentication

**Setup:**

1. Add to `.env`:
   ```powershell
   # Generate with: python -c "import secrets; print(secrets.token_urlsafe(32))"
   MCP_API_KEY=your-random-token-here
   ```

2. Configure Claude Code:
   ```powershell
   claude mcp add --transport http gns3-mcp http://127.0.0.1:8100/mcp --scope user `
     --header "MCP_API_KEY: your-random-token-here"
   ```

3. Start server (in separate terminal):
   ```powershell
   gns3-mcp --transport http --http-port 8100
   ```

**Note**: `MCP_API_KEY` is required for HTTP/SSE transport - the server refuses to start without it. Every HTTP entry point checks it (`gns3-mcp`, Docker, `server.cmd install`, `python -m gns3_mcp.server.main`). `GET /health` needs no key.

</details>

<details>
<summary><b>Windows Service (Production Deployment)</b></summary>

### Windows Service Deployment

Run MCP server as a Windows service with WinSW and uvx (for HTTP mode).

**📖 See [PORTABLE_SETUP.md](PORTABLE_SETUP.md) for detailed instructions.**

**Quick Setup:**
```batch
# 1. Install uv (if not already installed)
pip install uv

# 2. Set environment variables from .env (requires Administrator)
.\set-env-vars.ps1

# 3. Install and start service (requires Administrator)
.\server.cmd install
```

**Service Management:**
```batch
# Check status
.\server.cmd status

# Start/stop/restart
.\server.cmd start
.\server.cmd stop
.\server.cmd restart

# After code updates
.\server.cmd reinstall        # Reinstall service

# Service from the local checkout (.venv, picks up code changes on restart)
.\server.cmd dev-install
.\server.cmd dev-reinstall

# Remove service
.\server.cmd uninstall

# Development mode (direct run, no service)
.\server.cmd run
```

After restarting the service, reconnect the MCP client (Claude Code: `/mcp` > gns3-mcp > Reconnect).

**Key Features:**
- ✅ **Portable**: Works from any folder location (no hardcoded paths)
- ✅ **No venv**: Uses uvx for automatic isolation
- ✅ **Secure**: Credentials in Windows environment variables
- ✅ **Simple**: Automated setup with PowerShell script
- **User**: GNS3MCPService (low privilege, optional)
- **Startup**: Automatic
- **Logs**: `mcp-http-server.log` and `GNS3-MCP-HTTP.wrapper.log`

</details>

<details>
<summary><b>Development Setup (Contributors)</b></summary>

### Manual Installation from Source

**Requirements:**
- Python ≥ 3.10
- GNS3 Server v3.x running and accessible

**Setup:**
```powershell
# Install dependencies
pip install -r requirements.txt

# Create .env file
@"
GNS3_HOST=192.168.1.20
GNS3_PORT=80
GNS3_USER=admin
GNS3_PASSWORD=your-password
"@ | Out-File -FilePath .env -Encoding ASCII

# Run directly (STDIO mode, reads .env from the current directory)
python gns3_mcp\cli.py

# Or add to Claude Code (project-scoped)
claude mcp add --transport stdio gns3-mcp --scope project -- python "C:\full\path\to\gns3_mcp\cli.py"
```

> Set one GNS3 credential through `GNS3_PASSWORD` or `GNS3_API_KEY` in the environment or `.env`; server entrypoints never accept either secret as a command-line argument. A GNS3 API key uses the format `gns3_<UUID>_<64 lowercase hex>`.

**Quality checks and tests:**
```powershell
just check                                  # lint, format, type check, tests, version + changelog
python -m pytest tests\unit -q              # unit tests only
just bump minor                             # bump version in all three version files
```

**Build .mcpb package:**
```powershell
just build
# Creates: mcp-server\mcp-server.mcpb
```

**Release:** push a `vX.Y.Z` tag - GitHub Actions publish PyPI, the `.mcpb` GitHub release and the Docker Hub image.

</details>

---

## Local PCAP timeline

`pcap_timeline(file_path=..., bucket_seconds=1)` reads a local `.pcap` file under `GNS3_PCAP_EXPORT_ALLOWED_DIRS`. It supports classic PCAP 2.4 in both byte orders and both timestamp resolutions; it reads packet headers and skips payload bytes without retaining them. The result contains aggregate packet counts and captured/original byte totals by time bucket, plus scan status. `pcap_frame_search(file_path=..., start_timestamp_unix_ns=..., end_timestamp_unix_ns=..., min_captured_bytes=..., max_captured_bytes=..., result_limit=50)` scans the same file and returns matching frame index, timestamp and captured/original lengths; provide at least one timestamp or length bound. Timestamp bounds are inclusive Unix nanoseconds; frame-length bounds are inclusive bytes. Search returns at most 100 rows and reports whether the scan was complete and whether observed matches exceeded the result limit. Both tools return strict, action-specific structured content with a 128 KiB output cap; malformed or oversized results become a redacted `invalid_response`. PCAPNG, packet payloads, addresses, and protocol decoding are not supported. Symlinks, reparse points, and non-regular files are rejected. The shared scanner caps bytes at 512 MiB, frames at 500,000, buckets at 600 for timelines, and wall time at 30 seconds. Any byte/frame/deadline cap makes the result partial; a timeline bucket overflow is aggregated separately and also marks its timeline incomplete. Output includes only the input basename, never its full local path.

## Docker Deployment

[![Docker Image Version](https://img.shields.io/docker/v/chistokhinsv/gns3-mcp)](https://hub.docker.com/r/chistokhinsv/gns3-mcp)
[![Docker Pulls](https://img.shields.io/docker/pulls/chistokhinsv/gns3-mcp)](https://hub.docker.com/r/chistokhinsv/gns3-mcp)

Run GNS3 MCP Server in Docker for isolated deployment, easier management, and multi-platform support.

### Quick Start with Docker Compose

**Prerequisites:**
- Docker Desktop installed
- GNS3 server running and accessible
- Network access to GNS3 server

**Step 1: Get the repository sources**

```bash
git clone https://github.com/ChistokhinSV/gns3-mcp.git
cd gns3-mcp
```

The Compose file builds the MCP server and SSH proxy from this checkout, so keep the complete repository directory on the Docker host.

**Step 2: Create .env file**

```bash
cat > .env <<EOF
GNS3_HOST=192.168.1.20
GNS3_PORT=80
GNS3_USER=admin
GNS3_PASSWORD=your-password
MCP_API_KEY=$(python3 -c "import secrets; print(secrets.token_urlsafe(32))")
SSH_PROXY_API_KEY=$(python3 -c "import secrets; print(secrets.token_urlsafe(32))")
HTTP_PORT=8000
LOG_LEVEL=INFO
EOF
```

Or copy from template:
```bash
curl -O https://raw.githubusercontent.com/ChistokhinSV/gns3-mcp/master/.env.example
mv .env.example .env
# Edit .env with your GNS3 credentials; keep the generated MCP and SSH proxy keys
```

**Step 3: Start services**

```bash
# Build the repository version and start MCP server plus SSH proxy
docker-compose up -d --build

# View logs
docker-compose logs -f

# Check health
curl http://localhost:8000/health
curl http://localhost:8022/health
```

**Step 4: Configure Claude Desktop/Code**

For **Claude Code** (HTTP mode, key from `.env`):
```powershell
claude mcp add --transport http gns3-mcp http://localhost:8000/mcp --scope user `
  --header "MCP_API_KEY: your-random-token-here"
```

For **Claude Desktop**, use the `.mcpb` package (STDIO) instead - see Installation.

### Using Docker Run (without compose)

```bash
docker run -d \
  --name gns3-mcp-server \
  -p 8000:8000 \
  --env-file .env \
  --restart unless-stopped \
  chistokhinsv/gns3-mcp:latest
```

Put GNS3 credentials and `MCP_API_KEY` in `.env`, not in the Docker command. Set exactly one GNS3 credential. `GNS3_API_KEY` is consumed only by the MCP container; optional proxy discovery/widgets use their separate `CONTROLLER_API_KEY` setting.

### Container Management

```bash
# View logs
docker-compose logs -f gns3-mcp
docker-compose logs -f ssh-proxy

# Restart services
docker-compose restart

# Stop services
docker-compose down

# Update to latest version
docker-compose pull
docker-compose up -d
```

### Environment Variables

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `GNS3_HOST` | Yes | - | GNS3 server IP/hostname |
| `GNS3_PORT` | No | `80` | GNS3 API port |
| `GNS3_USER` | Password mode | - | GNS3 username; ignored in API-key mode |
| `GNS3_PASSWORD` | One of these two | - | GNS3 controller password |
| `GNS3_API_KEY` | One of these two | - | GNS3 bearer key (`gns3_<UUID>_<64 lowercase hex>`) |
| `MCP_API_KEY` | Yes | - | Key clients send in the `MCP_API_KEY` header; container exits without it |
| `SSH_PROXY_API_KEY` | Yes for Docker Compose / when using SSH proxy | - | Shared secret matching `PROXY_API_KEY` on each proxy; MCP sends HTTP Basic auth as user `proxy` |
| `SSH_PROXY_BIND_ADDRESS` | Yes for bundled Compose | `192.168.1.20` in sample | Local IPv4 interface where Nginx listens on host port 8022; wildcard addresses are rejected |
| `SSH_PROXY_ALLOWED_HOSTS` | No | configured proxy host only | Comma-separated additional hostnames allowed for registry-discovered lab proxies; MCP never sends the proxy key to other hosts |
| `GNS3_MCP_GUEST_SECRET_DIR` | No | `/run/secrets` in Compose | Server-side directory containing externally managed guest secret files, one safe reference basename per file |
| `SSH_PROXY_CA_BUNDLE` | No | system CA bundle | Optional path inside the MCP container to a private CA bundle used to verify HTTPS SSH proxies |
| `PROXY_STATIC_REGISTRY` | No | empty | Optional JSON array of static lab proxy records; each URL is validated and its host must be approved by `SSH_PROXY_ALLOWED_HOSTS` or match `SSH_PROXY_URL` |
| `PROXY_DISCOVERY_HELPER_REQUIRED` | No | `false` | Require a fresh isolated discovery snapshot before the proxy registry can claim its inventory is complete; set `true` when dynamic discovery is expected |
| `WIDGET_MANAGER_ENABLED` | No | `false` | Enables optional traffic widgets, which scan host `/proc` and create/update/delete GNS3 drawings; the separate `docker-compose.widgets.yml` override also grants host PID visibility |
| `PROXY_DISCOVERY_INTERVAL_SECONDS` | No | `30` | Refresh interval (5-120 seconds) for the isolated helper, when the `proxy-discovery` Compose profile is enabled |
| `TFTP_UDP_BIND_ADDRESS` | No | `127.0.0.1` | Local IPv4 for optional UDP TFTP; change to a GNS3 lab-facing interface and restrict UDP/69 with the host firewall before enabling the profile |
| `CONTROLLER_SCHEME` | No | `https` | Scheme used by optional proxy controller clients (discovery/widgets); HTTP requires `CONTROLLER_ALLOW_HTTP=true` |
| `CONTROLLER_PORT` | No | `443` for HTTPS / `80` for HTTP | Controller port for the optional proxy clients |
| `CONTROLLER_USERNAME` | Password mode | `admin` | Optional proxy-client username; not needed with `CONTROLLER_API_KEY` |
| `CONTROLLER_PASSWORD` | Exactly one if a proxy controller client starts | password mode | Root Compose falls back to `GNS3_PASSWORD` only when this variable is unset; set it empty with API-key mode |
| `CONTROLLER_API_KEY` | Exactly one if a proxy controller client starts | - | GNS3 bearer key for discovery/widgets only; keep it in `.env.proxy`, never the root `.env` |
| `CONTROLLER_VERIFY_SSL` | No | `true` | Verify the controller certificate; disabling verification emits a warning |
| `CONTROLLER_ALLOW_HTTP` | No | `false` | Explicitly allow unencrypted HTTP controller requests; use only on a trusted, isolated network |
| `HTTP_EGRESS_ALLOWED_CIDRS` | No | empty (deny all HTTP destinations) | Comma-separated IP networks allowed for HTTP client/device proxy; loopback, link-local, multicast, unspecified and reserved addresses remain blocked |
| `HTTP_EGRESS_HTTP_PORTS` | No | `80` | Comma-separated ports allowed for HTTP destinations |
| `HTTP_EGRESS_HTTPS_PORTS` | No | `443` | Comma-separated ports allowed for HTTPS destinations |
| `HTTP_EGRESS_MAX_TIMEOUT_SECONDS` | No | `30` | Maximum per-request HTTP timeout (hard cap 120 seconds) |
| `HTTP_EGRESS_MAX_CLIENT_RESPONSE_BYTES` | No | `262144` | Maximum decoded response body returned by `http_client` (hard cap 4 MiB) |
| `HTTP_EGRESS_MAX_REQUEST_HEADERS` | No | `32` | Maximum custom request headers accepted by `http_client` (hard cap 64) |
| `HTTP_EGRESS_MAX_REQUEST_HEADER_BYTES` | No | `8192` | Maximum combined custom request-header bytes (hard cap 32 KiB) |
| `HTTP_EGRESS_MAX_RESPONSE_HEADER_BYTES` | No | `8192` | Maximum selected upstream response-header bytes returned (hard cap 32 KiB) |
| `HTTP_EGRESS_MAX_PROXY_REQUEST_BYTES` | No | `1048576` | Maximum request body for device reverse proxy (hard cap 16 MiB) |
| `HTTP_EGRESS_MAX_PROXY_RESPONSE_BYTES` | No | `16777216` | Maximum total raw response body for device reverse proxy (hard cap 64 MiB) |
| `HTTP_EGRESS_MAX_WEBSOCKET_MESSAGE_BYTES` | No | `262144` | Maximum WebSocket message size (hard cap 1 MiB) |
| `HTTP_EGRESS_MAX_WEBSOCKET_SECONDS` | No | `3600` | Maximum WebSocket session duration (hard cap 24 hours) |
| `HTTP_PROXY_MAX_ACTIVE_REQUESTS` | No | `4` | Active device HTTP relay requests per proxy process (range 1-128 subject to the aggregate 160 MiB HTTP payload budget; excess returns 429 `HTTP_RELAY_LIMIT`) |
| `HTTP_PROXY_MAX_ACTIVE_WEBSOCKETS` | No | `16` | Active device WebSocket relays per proxy process (range 1-64 subject to the aggregate 128 MiB queue budget; excess closes with 1013) |
| `HTTP_PORT` | No | `8000` | MCP server port |
| `LOG_LEVEL` | No | `INFO` | Logging level |
| `GNS3_MCP_UPDATE_CHECK` | No | `true` | `false`: `gns3_connection check` does not look up newer releases on PyPI |
| `GNS3_USE_HTTPS` | No | `false` | Use HTTPS for GNS3 |
| `GNS3_VERIFY_SSL` | No | `true` | Verify SSL certs |
| `GNS3_MCP_MUTATION_POLICY` | No | `allow` | `read_only`: allow previews and reads while blocking GNS3 writes, guest input/commands, confirmed SFTP guest uploads, arbitrary HTTP client requests, TFTP upload/delete, and local diagram/archive/PCAP export; invalid values prevent startup |
| `GNS3_MCP_ADMIN_PROFILE_ENABLED` | No | `false` | `true`: opt in to controller-wide administrative MCP tools; requires a dedicated process and verified GNS3 superadmin identity |
| `GNS3_NODE_CREATE_TIMEOUT` | No | `180` | Seconds `node create` waits for GNS3 (first use of a template with big images is slow) |
| `GNS3_NODE_CREATE_RECOVERY_WAIT` | No | `60` | Seconds to keep looking for the node after a timeout or unusable successful response (hard maximum 60), then name and place it |
| `GNS3_IMAGE_UPLOAD_ALLOWED_DIRS` | No | Disabled | Local directories the MCP may read for GNS3 image uploads and Docker archive loads; separated by the OS path separator |
| `GNS3_IMAGE_UPLOAD_MAX_BYTES` | No | `21474836480` | Maximum size in bytes (20 GiB) for a GNS3 image or Docker archive upload |
| `GNS3_IMAGE_UPLOAD_TIMEOUT` | No | `1800` | Finite positive maximum seconds allowed for one GNS3 image or Docker archive upload |
| `GNS3_PROJECT_ARCHIVE_ALLOWED_DIRS` | No | Disabled | Local directories readable for project archive inspection; separated by the OS path separator |
| `GNS3_PROJECT_EXPORT_ALLOWED_DIRS` | No | Disabled | Local directories writable for project archive export; separated by the OS path separator |
| `GNS3_PCAP_EXPORT_ALLOWED_DIRS` | No | Disabled | Local directories readable for PCAP timeline analysis and writable for stopped PCAP export or live partial stream; separated by the OS path separator |
| `GNS3_PCAP_EXPORT_MAX_BYTES` | No | `21474836480` | Maximum bytes for one stopped PCAP download or live partial stream (20 GiB; accepted range 1 byte-100 GiB) |
| `GNS3_PCAP_EXPORT_TIMEOUT` | No | `1800` | Maximum seconds for one stopped PCAP download or live stream (accepted range 5-7,200) |
| `GNS3_SYMBOL_EXPORT_ALLOWED_DIRS` | No | Disabled | Local directories writable for confirmed symbol exports; separated by the OS path separator |
| `GNS3_PROJECT_ARCHIVE_MAX_BYTES` | No | `21474836480` | Maximum compressed `.gns3project` inspection/export size in bytes (20 GiB) |
| `GNS3_PROJECT_ARCHIVE_MAX_MEMBER_BYTES` | No | `42949672960` | Maximum uncompressed size of one archive member (40 GiB) |
| `GNS3_PROJECT_ARCHIVE_MAX_UNCOMPRESSED_BYTES` | No | `42949672960` | Maximum aggregate uncompressed archive size (40 GiB) |
| `GNS3_PROJECT_ARCHIVE_MAX_ENTRIES` | No | `20000` | Maximum files and directories in one archive |
| `GNS3_PROJECT_ARCHIVE_TIMEOUT` | No | `1800` | Maximum seconds for one full archive integrity scan |
| `GNS3_PROJECT_EXPORT_TIMEOUT` | No | `1800` | Maximum seconds for one GNS3 project export stream |
| `GNS3_PROJECT_IMPORT_TIMEOUT` | No | `1800` | Maximum seconds for one GNS3 project import stream |

See [.env.example](.env.example) for complete list.

Set `GNS3_MCP_MUTATION_POLICY=read_only` to run the MCP with writes disabled. Previews and observed reads remain available; project open/close and node lifecycle changes count as GNS3 state changes. Console sends/keystrokes, arbitrary guest SSH commands, confirmed SFTP guest uploads, and HTTP requests to caller-selected URLs are blocked because their effects cannot be classified reliably. A mixed console or SSH batch containing one blocked command is rejected before any element runs. SSH session setup/status/read/disconnect, bounded `proxy_ping`, and TFTP list/status/download remain available. TFTP upload/delete, topology diagram export, project archive export, local PCAP file creation, and project archive import are blocked. The selected policy appears in `gns3_connection(action="check")`. The policy covers calls through MCP tools; direct access to SSH-proxy routes must be restricted separately at the proxy/network boundary. The default `allow` preserves existing behavior, and unsupported policy values stop server startup.

Controller-wide administrative tools use a separate opt-in profile. Leave `GNS3_MCP_ADMIN_PROFILE_ENABLED=false` for the standard profile. Set it to `true` only for a dedicated MCP process configured with the intended GNS3 controller and a verified superadmin account; do not share that process with unrelated operators. `gns3_connection(action="check")` reports the selected profile. Every administrative action must still verify the superadmin identity, and writes also require `GNS3_MCP_MUTATION_POLICY=allow` plus their own exact confirmation. This toggle does not grant GNS3 privileges or isolate MCP clients by itself.

`server_statistics()` supports only source-audited GNS3 v3 statistics contracts. Releases v3.0.0-.6 return compute-only records with `scope=compute_only` and always `partial`; v3.1.0a1-a4 return aggregate sections with `uptime_seconds=null` and always `partial`; v3.1.0a5+ uses the full aggregate shape. Unverified/older releases return strict `unsupported_controller_release` before the statistics route is sent. Responses are capped at 8 MiB with a 90-second deadline, 20,000-record caps, 1,024-key maps, 256-character text fields, and a 4 MiB output cap. The strict output reports compute coverage for aggregate responses and distinguishes `complete` from `partial`; even `complete` is not an atomic server snapshot.

`server_settings()` reads the running controller configuration with a 1 MiB response cap, 30-second total deadline, 256-item list inspection cap, 1,024-character returned text cap, and 4 MiB output cap. It requires the admin profile and verified superadmin identity. Its strict allowlist covers `Server`, `Controller`, `VPCS`, `Dynamips`, `IOU`, `Qemu`, and `WebWireshark`; every path is reduced to a configured state, passwords are represented only by a redacted state, and usernames, repository URL, image reference, interface lists, and allowed host/origin lists are reduced to presence/counts. `Controller.jwt_secret_key` is omitted upstream; deprecated VirtualBox/VMware sections are not returned. Unknown or missing fields and oversized lists produce `partial`. The response describes the running configuration and can include command-line overrides, so it does not prove what is persisted in the config file. GNS3 VM settings remain available through `gns3vm_inventory()` and are separate from this endpoint.

`iou_license_status()` reads `GET /v3/iou_license` with an admin profile, verified superadmin, 1 MiB body cap, 30-second total deadline, and 8 KiB output cap. It returns only `license_content_present` and the controller-side `license_check` boolean. That flag is separate from `IOU.license_check` in `server_settings()`; both can disable IOU license checks. Presence does not prove that the key is valid or that an IOU compute has checked it. The tool never returns or hashes `iourc_content`, its length, or its path; oversized or malformed responses fail with a fixed redacted result.

`iou_license_update(secret_ref=..., license_check=...)` previews and confirms a replacement from a non-empty UTF-8 IOU license file in the externally mounted secret directory. It requires the admin profile, verified superadmin identity, mutation policy `allow`, and the exact process-local HMAC `plan_sha256`; the fingerprint binds both target secret and currently observed controller license without exposing either. Confirmation rereads the mounted secret, sends one bounded `PUT /v3/iou_license`, then performs at most one bounded GET read-back. Raw license content and response stay in memory and never enter tool output. `controller_state_observed` means the controller reports the target at read-back; it does not prove which writer caused the state or that `Controller.save()` persisted it to disk. Empty content is rejected because the upstream save path does not delete the prior file. No automatic retry or rollback occurs. After cancellation, query `operation_receipt(scope="iou_license", fingerprint=<exact expected_plan_sha256>)`; it stores only phase/status/read-back tri-state with `causality_established=false` and reuses the already-planned read-back, never issuing a new GET.

`controller_reload(confirm=False)` requires the opt-in admin profile and a freshly verified superadmin even for preview. The bounded plan shows only the currently loaded projects (up to 512), with each UUID, name, opened/closed state, and `auto_open`/`auto_start` flags; unloaded `.gns3` files and directory state are not enumerable through this API. Each inventory GET is capped at 4 MiB and 20 seconds; the full call has a 360-second deadline, the POST timeout is at most 300 seconds, and strict output is capped at 512 KiB. Confirm with the exact `plan_sha256` and `GNS3_MCP_MUTATION_POLICY=allow`. The MCP rechecks identity and the inventory immediately before one `POST /v3/reload`; GNS3 exposes no ETag/If-Match, so another project change can still race after the final check. There is no retry or rollback. The operation can close projects whose directories are missing/empty, load projects discovered on disk, create compute-side nodes/links for `auto_open`, and schedule `auto_start` asynchronously. A strict body-free HTTP 204 is only controller acknowledgement: it does not prove a complete reload, disk persistence, or device readiness. At most one bounded project inventory read-back follows a possible dispatch; it is an observation without causal attribution. After cancellation, query `operation_receipt(scope="controller_reload", fingerprint=<exact expected_plan_sha256>)`; the process-local receipt records only phase/status/read-back tri-state, and cancellation does not trigger an extra GET. Inspect a fresh inventory and preview before another reload.

`controller_shutdown(confirm=False)` requires the opt-in admin profile and a freshly verified superadmin even for preview. The MCP reads the controller version's `local` flag (16 KiB/10 seconds) and fails closed unless it is exactly `true`; it then shows a bounded inventory of up to 512 currently registered projects with UUID, name, state, and auto flags. Project inventory is capped at 4 MiB/20 seconds; the full call deadline is 360 seconds, shutdown POST timeout at most 300 seconds, and strict output at 512 KiB. Confirm with the exact `plan_sha256` and `GNS3_MCP_MUTATION_POLICY=allow`; the MCP rebuilds identity, local flag, and inventory before one `POST /v3/shutdown`. GNS3 attempts to close all registered projects, including stopping non-always-running nodes and closing projects on computes; cleanup may remove unused project pictures and stop Web Wireshark resources. Some close steps may fail or be skipped, and the route still proceeds to SIGTERM. GNS3 has no ETag/If-Match, and the MCP does not poll after dispatch. Only a body-free HTTP 204 is reported as controller acknowledgement; project-close completion and process termination remain unverified. A lost response after dispatch is `uncertain`; there is no retry or rollback. After cancellation, query `operation_receipt(scope="controller_shutdown", fingerprint=<exact expected_plan_sha256>)`; the process-local receipt contains only status, phase, unknown read-back, and `causality_established=false`, and it performs no GET. Re-establish and verify the controller before creating a fresh shutdown preview; do not retry blindly.

`server_settings_update(settings_patch={...})` accepts a non-empty patch containing only `default_symbol_theme` (the seven GNS3 symbols), `report_errors` and `auto_discover_images` (booleans), or `image_sync_interval` (integer >=10 seconds). Null, empty patches and every other settings field are rejected. Preview and confirmation require the admin profile, a freshly verified GNS3 superadmin, mutation policy `allow`, and the exact `plan_sha256`; the plan shows only these four non-secret settings. A plan with `report_errors=true` warns that GNS3 sends crash reports to its team. Confirmation rebuilds and compares the plan, sends one partial `PUT /v3/settings`, then performs at most one bounded GET read-back. The PUT response is capped at 1 MiB with a 25-second timeout; the full call has a 120-second deadline and structured output is capped at 64 KiB. `applied` requires a matching response, empty `restart_required`, and exact read-back; otherwise the result is `partial` or `uncertain`, with no retry. GNS3 can reject a field owned by a higher-priority config file, the running snapshot may include command-line overrides, and concurrent writers can still race after the final read because this route has no ETag/If-Match. After cancellation, query `operation_receipt(scope="controller_settings", fingerprint=<exact expected_plan_sha256>)`; inspect fresh settings and preview before another attempt.

`access_user(action="delete", user_id=...)` requires the opt-in admin profile, verified superadmin identity, mutation policy `allow`, and the upstream `User.Allocate` privilege (superadmins bypass the controller ACE check). Preview the exact inventoried regular-user UUID and confirm with its single-use `expected_plan_sha256` within five minutes. The plan describes the direct membership/ACE foreign-key cascades and GNS3's separate cleanup of the `/users/{user_id}` ACE path. Confirmation rebuilds identity and inventory, rejects changed targets and every superadmin, then sends one bounded body-free `DELETE /v3/access/users/{user_id}` requiring HTTP 204. One exact GET read-back must return 404 before the result is `deleted`; failures after possible dispatch are `uncertain`, never retried, and do not claim causality. GNS3 has no ETag/If-Match, so an external writer can still race after the final inventory check. After a confirmed create, update, or delete is cancelled, query `operation_receipt(scope="access_user", fingerprint=<exact expected_plan_sha256>)`; it stores only action, phase, status, unknown read-back, and `causality_established=false`, and does not issue a GET. Request a fresh preview before another mutation.

`access_group(action="list")` reads the controller-wide `/v3/access/groups` inventory; `action="get"` requires one exact canonical `group_id`. `action="members", group_id=...` lists only canonical member UUIDs after checking the exact group detail; member data is capped at 1 MiB, 2,048 records and a 30-second deadline. `action="create", name=...` accepts 3-128 ASCII letters, digits, underscore or hyphen and returns a preview; confirm with its exact `expected_plan_sha256` within five minutes. `action="rename", group_id=..., name=...` previews a rename; built-in groups cannot be renamed, exact-name collisions are rejected, and an unchanged name returns `already_satisfied` without a PUT. `action="add_member"` or `"remove_member"` requires exact `group_id` and `user_id`; built-in group membership is protected and already-satisfied membership returns without a write. Create/rename/membership/deletion writes require `GNS3_MCP_ADMIN_PROFILE_ENABLED=true`, verified GNS3 superadmin identity and mutation policy `allow`. Create sends one bounded `POST /v3/access/groups` (4 KiB request, 16 KiB response, HTTP 201 JSON); rename sends one bounded `PUT /v3/access/groups/{uuid}` with only `{"name": ...}` (4 KiB request, 16 KiB response, HTTP 200 JSON); membership sends one body-free PUT/DELETE expecting exact 204. Mutation plans are process-local, single-use, TTL 300 seconds and capped at 128 entries, and recheck identity/state before dispatch. Every write has bounded exact read-back, no retry/rollback, and `causality_established=false`; ambiguous post-dispatch outcomes are `uncertain`. Membership changes may alter access inherited through group ACEs; the tool reports this potential and does not compute effective rights. Group deletion uses `action="delete", group_id=...` with a preview and exact plan hash. It blocks built-in groups, shows all members plus bounded ACE evidence, then deletes only path-scope ACE IDs from the plan whose complete records remain unchanged in a post-delete inventory; it returns `group_delete_cleanup_limit_exceeded` when there are more than 32 planned path ACEs, before deleting the group. Group deletion, membership/group-ACE cascades and path-ACE cleanup are separate writes without rollback. The result distinguishes `deleted`, `partial` and `uncertain`; never repeat an uncertain deletion before inspecting state and requesting a fresh preview. GNS3 exposes no ETag or idempotency key, so external writers can still race after preflight and between ACL read-back and exact-ID cleanup. After cancelling a confirmed create/rename/delete/add_member/remove_member, query `operation_receipt(scope="access_group", fingerprint=<exact expected_plan_sha256>)`; it stores only action, phase and status with unknown read-back, no group/user/ACE IDs or request data, and no new GET. Inspect group, membership and ACL state and request a fresh preview before another mutation.

`access_role(action="list")` reads bounded role metadata and its embedded privilege assignments; `action="get", role_id=...` reads one exact role UUID. To create a role, call `action="create", name=...` with an optional description; to change metadata, call `action="update", role_id=..., patch={...}`. To assign or remove one privilege, first read `access_privilege_catalog`, then call `action="grant_privilege"` or `action="revoke_privilege"` with the exact `role_id` and catalog `privilege_id`. To delete a non-built-in role, call `action="delete", role_id=...`; its preview shows assigned privileges, role-bound ACE count/sample and every `/roles/<uuid>` path ACE planned for cleanup. If more than 32 path-scope ACEs exist, deletion stops before writing with `role_delete_cleanup_limit_exceeded`; remove or review those ACEs first. Review the exact preview and confirm with its `expected_plan_sha256` within five minutes. Names must be non-empty and at most 256 characters; descriptions are limited to 2,048 characters. Update accepts `name` and/or `description`; `name=null` is rejected and `description=null` clears it. Built-in roles are protected from metadata, privilege and delete operations; exact-name conflicts are rejected. Unchanged fields are omitted, and already-satisfied updates or privilege assignments perform no write. All mutations require `GNS3_MCP_ADMIN_PROFILE_ENABLED=true`, a verified superadmin and mutation policy `allow`; previews are process-local, single-use, TTL 300 seconds, capped at 128 and bound to the owner identity. Create/update send one bounded POST 201 or PUT 200; privilege grant/revoke sends one bodyless PUT/DELETE 204; role deletion sends one bodyless DELETE 204 and may then clean up at most 32 planned path ACEs using exact ACE IDs. Each confirmed action verifies the result with a bounded read-back. Delete may return `partial` when planned ACEs changed, new ACEs appeared or cleanup failed; an `uncertain` result must be inspected before any fresh preview, never retried blindly. GNS3 has no ETag or idempotency key, so external writers can still race after preflight. Role rename preserves the role UUID and ACE bindings. `access_privilege_catalog` remains the single controller-wide privilege-definition catalog; it does not report effective user access. Assignment changes may affect ACE evaluation, but the MCP does not calculate effective rights.

After cancellation of confirmed `create`, `update`, `delete`, `grant_privilege` or `revoke_privilege`, query `operation_receipt(scope="access_role", fingerprint=<same expected_plan_sha256>)`. It returns one target-free row with action, phase and status, `readback_status=unknown`, `later_steps_status` and `causality_established=false`; it retains no role, privilege or ACE IDs, names, request data or cleanup count. The role deletion and its concurrent ACL cleanup share the same row. The cancellation handler and receipt query issue no GET. After `uncertain`, inspect role, privilege and ACL state and request a fresh preview before another mutation.

`access_acl(action="endpoints")` lists the current endpoint catalog and exact resource-pool UUID paths from the bounded pool inventory, with the aggregate `/pools` path omitted; `action="list"` and `action="get", ace_id=...` read bounded ACE state. Create with `action="create", ace={...}` requires an exact catalog `path` other than the synthetic `/`, an existing role, exactly one user/group principal, and explicit boolean `allowed` and `propagate`. Update with `action="update", ace_id=..., patch={...}` accepts a non-empty strict patch; the MCP builds the full upstream PUT from the current ACE, preserves omitted fields, and permits explicit null for `allowed`/`propagate` as `unspecified`. Delete with `action="delete", ace_id=...` removes the exact ACE UUID. Review each plan and confirm with its exact `expected_plan_sha256` within five minutes. All reads and writes require the opt-in admin profile and verified superadmin; mutations also require policy `allow`, a process-local owner-bound single-use preview, final inventory/references recheck and bounded read-back. Create/update send one bounded POST/PUT; delete reuses the body-free 204 client primitive. Group ACE previews and confirmation bind built-in status, member count and an ordered membership digest while exposing no member UUIDs. Outputs describe only potential grant/deny and propagation effects; they do not calculate effective rights. Results distinguish no-op, confirmed desired state and `uncertain`; no retry or rollback occurs. GNS3 offers no ETag/If-Match, so external writers can still race after the final check. If a confirmed create/update/delete is cancelled, query `operation_receipt(scope="access_acl", fingerprint=<same expected_plan_sha256>)`; it stores one target-free action/status row and performs no GET. Inspect current ACL, role, principal and group membership state and request a fresh preview before another mutation.

TFTP HTTP file operations accept safe single-component ASCII basenames only. Uploads and downloads stream through the authenticated proxy; one file is capped at 16 MiB by default, storage at 256 MiB and 512 entries. Replacing a file requires `overwrite=True`; delete names one exact file. MCP upload/delete return action-specific structured outcomes; list/download/status keep their JSON-text response. An upload/delete `acknowledged` result reflects only the proxy's HTTP 200 response, with `remote_state_verified=false` and `causality_established=false`. Proxy 5xx or transport failures after dispatch are `uncertain`; inspect the named file before retrying. `read_only` returns `blocked` before dispatch. Optional UDP TFTP runs as a separate, chrooted, read-only Compose service bound to loopback by default; set `TFTP_UDP_BIND_ADDRESS` to a GNS3-facing host IPv4 before enabling `docker compose --profile tftp-udp up -d`. TFTP has no client authentication, so restrict UDP/69 with a host firewall. Device-to-proxy UDP uploads are disabled; use the authenticated MCP upload tool.

Optional proxy discovery and traffic widgets authenticate to GNS3 independently from the MCP. If either client starts, configure exactly one `CONTROLLER_PASSWORD` or `CONTROLLER_API_KEY`; `CONTROLLER_USERNAME` is used only for password login. API-key mode sends the key directly as Bearer, makes no login request, and does not retry or fall back to password after HTTP 401. The key inherits its GNS3 owner's privileges and has no separate scopes; use a non-superadmin account with only the required audit/drawing permissions where GNS3 supports them. Controller requests use verified HTTPS by default; HTTP requires `CONTROLLER_ALLOW_HTTP=true` on a trusted isolated network.

For root Compose API-key mode, copy `.env.proxy.example` to `.env.proxy`, fill `CONTROLLER_API_KEY`, and leave `CONTROLLER_PASSWORD=` explicitly empty. Use `--env-file .env --env-file .env.proxy` to supply Compose interpolation values. The `gns3-mcp` service still declares only `.env` as its `env_file`; never add `.env.proxy` there or put `CONTROLLER_API_KEY` in the root `.env`. The key reaches only `proxy-discovery-helper` and, with `docker-compose.widgets.yml`, `ssh-proxy-api`; Nginx and GNS3 lab proxy nodes do not receive it. An explicit empty `CONTROLLER_PASSWORD` suppresses the fallback from `GNS3_PASSWORD`; if unset, existing password-mode fallback is preserved.

Examples with the isolated file:

```bash
docker compose --env-file .env --env-file .env.proxy --profile proxy-discovery up -d
docker compose --env-file .env --env-file .env.proxy -f docker-compose.yml -f docker-compose.widgets.yml up -d
```

The SSH proxy requires `SSH_PROXY_API_KEY` in the MCP environment and the same value as `PROXY_API_KEY` on each proxy container. The main Compose deployment runs FastAPI on loopback port 8080 and Nginx on host port 8022, bound only to `SSH_PROXY_BIND_ADDRESS`; the root Compose requires this to be a local IPv4 reachable by the MCP container. GNS3-managed proxy nodes run the same image in authenticated API-only mode on port 8022 inside their GNS3 Docker network. The proxy accepts HTTP Basic credentials (username `proxy`); MCP tools attach them automatically. `/health` is the only unauthenticated HTTP route. For lab proxy routing, configure `PROXY_STATIC_REGISTRY` as a JSON array of records containing `proxy_id`, `hostname`, `project_id`, and an HTTP(S) origin `url` with explicit port. URLs cannot contain credentials, paths, queries, or fragments. MCP sends the proxy key only when the URL hostname matches `SSH_PROXY_URL` or an explicit `SSH_PROXY_ALLOWED_HOSTS` entry. Automatic discovery is off by default; `docker compose --profile proxy-discovery up -d` starts a fixed-function worker with no network listener, while the public API receives only its bounded read-only snapshot. `/proxy/registry` distinguishes `available` (the configured inventory is usable, including `host_only`) from `inventory_complete` (the configured proxy set is complete). Set `PROXY_DISCOVERY_HELPER_REQUIRED=true` when the helper is expected; scans then fail closed while its snapshot is missing, invalid, or stale, including when static entries also exist. The public API service never mounts Docker's socket. The helper's socket mount still grants full Docker Engine authority if the helper is compromised; prefer the static registry and enable the helper only when that tradeoff is acceptable. Traffic widgets remain disabled by default; enabling them requires the separate `docker-compose.widgets.yml` override, which grants host PID visibility. Optional discovery/widget requests to the GNS3 controller use HTTPS with certificate validation by default, independently from the MCP's `GNS3_USE_HTTPS` setting. For trusted, isolated HTTP deployments set `CONTROLLER_SCHEME=http`, `CONTROLLER_PORT=80`, and `CONTROLLER_ALLOW_HTTP=true`; HTTP and disabled certificate verification emit warnings. Host networking is retained for lab reachability, so Compose cannot set the host firewall: restrict TCP/8022 to the MCP clients on the selected interface. Optional UDP TFTP binds loopback by default; after setting `TFTP_UDP_BIND_ADDRESS` to the GNS3-facing host IPv4, restrict UDP/69 to trusted lab sources. Basic authentication does not encrypt proxy ingress traffic, so keep it on a trusted network or terminate verified TLS before remote access.

For guest SSH, mount externally managed secrets for the MCP service with the example [docker-compose.guest-secrets.example.yml](docker-compose.guest-secrets.example.yml). `ssh(configure)` takes a `password_secret_ref` and optional `enable_secret_ref`; it rejects raw password fields, resolves every reference before the batch starts, and keeps values out of tool results. The reference is the mounted file's basename, e.g. `r1_password`. Secret files are read-only, UTF-8, at most 4096 bytes, and must not end in a newline. External secret tooling owns their storage and rotation; do not put guest values in `.env`, MCP arguments, project docs, or console calls. Because Basic auth does not encrypt traffic, the MCP sends guest credentials only to a verified HTTPS proxy or an HTTP loopback endpoint. When a proxy ID needs registry resolution, `SSH_PROXY_URL` must also be verified HTTPS or loopback because the registry request uses Basic authentication. Automatic discovery announces HTTP URLs; for a remote lab proxy, place a TLS gateway in front and use a trusted certificate. Set `SSH_PROXY_CA_BUNDLE` and mount that CA file read-only when it is not in the MCP container's system trust store. A batch with a missing secret or insecure target/registry is rejected before any SSH operation or rebind teardown.

The MCP `ssh` tool accepts up to 32 operations as a strict discriminated union keyed by `type`: `configure`, `command`, `read`, `job_status`, `job_wait`, or `disconnect`. `configure.device_dict` allows only `device_type`, `host`, `username`, and optional `port`; credentials use `password_secret_ref` and optional `enable_secret_ref`. `command` accepts one string (16 KiB) or 1-128 configuration lines (4 KiB each, 64 KiB total), with `expect_string`, `read_timeout` (0.1-900 s), and `wait_timeout` (0-120 s). `read` accepts `diff`, `last_page`, `num_pages`, or `all`, up to 100 pages/context lines, an optional 256-character pattern, and a proxy override. Job actions require canonical lowercase UUIDs; `job_status.include_output` defaults to false and `job_wait` omits output. Extra fields and raw credential fields are rejected. Typed validation precedes the existing whole-batch checks, which remain responsible for aggregate 256 KiB input, 300 s wait/deadline, 512 KiB output, secret resolution, and protected proxy transport. The wrapper returns strict action/status-specific `structuredContent` for invalid, policy, normal, pending, failed, uncertain, and not-attempted outcomes; the output parser is capped at 8 MiB.

All ten MCP SSH proxy response-body callsites are streamed under route caps, including error bodies: configure/disconnect/ping/status 64 KiB, command/config-set/buffer/job status/job output 2 MiB, and history 8 MiB. Malformed, compressed, or over-cap bodies produce redacted errors without partial payloads. The MCP `ssh` and `console` output parsers are capped at 8 MiB; `ssh_file_upload` at 32 KiB. These are response caps. SSH requests to the proxy are capped at 1 MiB except the exact `/ssh/file-upload` route, which accepts at most 4 MiB and two concurrent requests. `ssh_file_upload` takes base64 content, requires explicit canonical project/node UUIDs, the selected open unlocked project, a started node, and an already-connected exact SSH session with Netmiko `device_type="linux"`. That device-type setting is not independent proof of the guest OS. The preview binds the bytes' SHA-256, size, safe basename, node and session UUID; confirmation re-reads the target. Upload requires the guest's SFTP subsystem, creates a private temporary file with exclusive create, verifies its digest, and publishes with standard no-overwrite rename. It writes only in the server-normalized initial SFTP directory, accepts no remote directory, and reports no absolute guest path. A missing SFTP subsystem fails without a shell-command fallback; TFTP staging remains available for guest-initiated pulls. After any dispatched timeout or mismatched response, inspect the guest before retrying. Commands are limited to 16 KiB UTF-8; configuration batches to 128 lines/64 KiB; and returned job or buffer output to 256 KiB UTF-8 per response, with `output_truncated` when capped. Per-session retained job output is capped at 16 MiB and buffer text at 10 MiB, measured in UTF-8 bytes; both are configurable from 256 KiB to 64 MiB. `TRIM_BUFFER_SIZE` defaults to 5 MiB and cannot exceed `MAX_BUFFER_SIZE`. Once a buffer has discarded older content, reads report `buffer_retention_truncated`; when the aggregate job-output cap is reached, older completed output is evicted first and its metadata remains with `output_evicted`/`output_truncated`. History keeps at most 1000 jobs (configurable from 1 to 1000) without pruning running jobs. Buffer regex filters accept at most 256 characters, scan at most 1 MiB, and have a 50 ms matching budget. `expect_string` uses a stricter pattern subset: no groups, alternation, braces, backreferences, or lookarounds, and at most one quantifier. Netmiko does not provide a timeout for each internal prompt match, so the bounded `read_timeout` cannot interrupt a single match over accumulated output. The MCP `ssh` batch accepts at most 32 operations/256 KiB of text, limits aggregate command and job wait declarations to 300 seconds, enforces a 300-second wall-clock deadline, and returns at most 512 KiB aggregate guest output. `job_wait` polls for up to 120 seconds, then makes one bounded final read of up to 10 seconds, subject to the batch deadline; it is pinned to the project selected when that wait begins. If a dispatched operation is interrupted, its outcome is uncertain and later operations are not sent.

If a confirmed `ssh_file_upload` is cancelled, query `operation_receipt(scope="ssh_file_upload", fingerprint=<exact confirmed plan_sha256>)`. A pre-dispatch cancellation is `not_attempted`. After dispatch, the MCP drains only the already-started POST for at most 60 seconds before propagating cancellation; an exact 200 response and matching metadata report the proxy acknowledgement and its existing final SFTP SHA-256 read-back, while an absent, malformed, or mismatched response remains `uncertain`. The process-local receipt stores only phase, response status/acknowledgement and read-back flags; it stores no guest path, filename, file bytes, or secrets, and `causality_established` remains false. No retry or additional guest read is made. If the receipt is unknown or uncertain, inspect the guest and request a fresh preview before another upload.

SSH `job_status` looks up a job only in the requested node's session. The proxy's direct job routes also require both node name and job ID; they return status metadata by default and include output/error only with `include_output=true`. MCP `job_status` includes `output_truncated` and `output_evicted` even when output content is omitted; `output_size_bytes` describes the currently retained bounded job output. Request `include_output: true` only when the text is needed; an evicted job has status/history metadata but no longer has retained output text.

Use `job_wait` in the `ssh` operations batch to poll that same scoped job until it is completed, failed, not found, unreadable, or the bounded wait expires. It accepts `wait_timeout` from 0 to 120 seconds, followed by one final read bounded to 10 seconds (also subject to the batch deadline). It omits output unconditionally, reports the exact project/node/job scope, and stops the batch on pending or uncertain outcomes. After a timeout, call `job_wait` again to resume observing the existing job; do not resubmit its command.

The proxy serializes connection checks and Netmiko I/O per node. It allows at most one active command/configuration job per SSH session; an overlapping command, configuration, or session reconfiguration returns `SSH_SESSION_BUSY` instead of being queued. By default each proxy allows 4 live SSH sessions and 4 active jobs across all sessions; both quotas are configurable from 1 to 16 with `MAX_SSH_SESSIONS` and `MAX_ACTIVE_SSH_JOBS`. Exceeding a quota returns a stable resource-limit code; requests are rejected before a new session/job is published. The configured session count multiplied by the per-session buffer and job-output caps must not exceed 128 MiB UTF-8. A node name remains bound to the same exact destination, account, device settings, and session timeout; a process-local HMAC fingerprint stores only a digest. A changed configuration returns `SSH_SESSION_CONFIG_MISMATCH` until `force: true` explicitly replaces the session. Cleanup keeps busy sessions and reports them separately. If a dispatched job is interrupted, its recorded status is failed with an explicit uncertain device-side outcome; inspect the job before retrying.

SSH fields are also bounded: node name 128 characters, host 253, device type 64, username 128, password/enable secret 4096 UTF-8 bytes, port 1-65535, and session timeout 60-86400 seconds. The proxy checks idle TTL every 60 seconds by default (`SSH_SESSION_SWEEP_INTERVAL_SECONDS`, configurable 5-3600); session activity includes configure, command/config, buffer/status/history/job reads, and job completion. Busy sessions are never evicted. Per-command `read_timeout` is 0.1-900 seconds and `wait_timeout` 0-120 seconds. Buffer reads allow 1-100 pages and 0-100 context lines; history allows 1-100 entries with a 256-character search; cleanup accepts up to 128 node names.

During graceful proxy shutdown, new session/job work is rejected and the proxy waits up to `SSH_SHUTDOWN_DRAIN_TIMEOUT_SECONDS` (30 seconds by default, configurable from 1 to 900) for active jobs, session creation, and the TTL sweeper. It then closes idle sessions. If the deadline expires, cleanup preserves sessions whose Netmiko worker or lifecycle operation is still using them; those tasks are not cancelled by the drain.

For `read(mode="diff")`, an unfiltered response cut at the 256 KiB cap advances only through the delivered prefix, so the next read can continue with the remaining output. If a filtered diff is truncated, its cursor stays unchanged because filtered lines cannot be mapped safely to the source buffer; the result reports `diff_cursor_advanced: false` so the caller can retry or narrow the filter.

HTTP egress is denied until `HTTP_EGRESS_ALLOWED_CIDRS` explicitly lists the lab networks it may reach. The MCP `http_client` accepts only `get` (GET) and `status` (HEAD); either request can have target-side effects, so its output does not claim whether the target changed. Under `GNS3_MCP_MUTATION_POLICY=read_only`, the tool returns a fixed `Blocked by mutation policy` result before contacting the proxy. Both `http_client` and device reverse-proxy requests require literal IPs and scheme-specific allowlisted ports; DNS names, loopback, link-local, multicast, unspecified, and reserved addresses are rejected. The HTTP client verifies TLS by default, does not follow redirects or environment proxies, and returns at most its configured body limit. The device reverse proxy at `/http-proxy/{ip}:{port}/...` passes through a bounded FastAPI relay: request and total raw response bytes, response headers, and execution time are capped. Per proxy process, at most 4 HTTP relays (configurable 1-128 subject to a 160 MiB aggregate payload budget) and 16 WebSockets (1-64 subject to a 128 MiB aggregate queue budget) run concurrently by default; overload returns HTTP 429 with `HTTP_RELAY_LIMIT` or accepts and closes a WebSocket with code 1013. Startup rejects combinations of concurrency and per-request body/message caps that exceed those budgets. The HTTP slot remains occupied through downstream response delivery, including disconnect/error cleanup. Redirects to the same device are rebased through the proxy path; other targets are suppressed. Cookies are scoped to that device's proxy path. WebSockets remain supported with TLS verification for `wss`, per-message and total-duration limits, and proxy credentials are not forwarded to the device. Set separate HTTP/HTTPS port lists when a device UI uses a nonstandard port. `verify_ssl=false` applies only to an explicit `http_client` request for a known device with a self-signed certificate. The reverse proxy uses port 8022; the unused exact `/http-proxy` registry-management endpoint has been removed.

SSH proxy routing is tracked per node. Reconfiguring a node onto a different proxy first requests an exact-node disconnect from the old proxy; the MCP changes the mapping only after the new proxy returns a valid session ID. A failed old-proxy teardown preserves the prior mapping and prevents configuration on the new proxy. A failed new configure after successful teardown is reported as an incomplete rebind, with the prior mapping retained for a safe retry. Node deletion cleans up only the proxy mapped to that node; it does not sweep other proxies for a same-named session.

### Multiple GNS3 Controllers

Each MCP server process connects to one fixed GNS3 controller using its own `GNS3_HOST`, `GNS3_PORT`, `GNS3_API_VERSION`, and either `GNS3_PASSWORD` or `GNS3_API_KEY` environment. `GNS3_API_VERSION` defaults to `3`; set it to `2` for the GNS3 v2.2 API; the current source-audited baseline is v2.2.62. Version selection is explicit and does not auto-detect or retry another API after an authentication failure. GNS3 v2 uses password HTTP Basic authentication and does not accept a v3 API key. Only audited v2 routes are enabled; controller-wide image catalog, appliance install/version, and per-template base-config inventory remain v3-only; appliance registry refresh is gated to exact audited stable v2.2.0-.62 tags (including seven .1 patches), v3.0.0-.6, and v3.1.0a1-a7. In API v3, traffic-marker and per-template base-config routes require GNS3 server 3.1.0a5 or later; a bounded /v3/version read (16 KiB, 3 s) is cached per client, and unsupported or unverifiable releases fail closed with UNSUPPORTED_CONTROLLER_RELEASE_FEATURE before those routes are sent. Other routes and the v2 route gate are unaffected. In API v2, an explicit custom node_name is allowed only on source-audited releases v2.2.40 through v2.2.62; preview and final dispatch fail closed on older, unverifiable, or unaudited releases, while omitting node_name lets GNS3 choose the name. The release check uses bounded, cached /v2/version. Any other unmapped controller operation returns `UNSUPPORTED_API_VERSION_FEATURE` with a safe feature category before HTTP dispatch. `GNS3_USER` is used with password authentication and ignored in API-key mode. To work with multiple controllers, create a separate named MCP server entry for each controller so each entry starts its own process and has its own credentials, project selection, console sessions, notifications, and SSH state. `gns3_connection(action="check")` reports the controller URL and selected API version for the active entry. Bounded `project(open)` accepts the audited 201 response on v2 and 200/201 on v3; bounded node start/stop accept either 200 with a Node body or 204 with no body, followed by a bounded read of the exact node. GNS3 3.1.0a5 may return 204 without item details for appliance and image-template installation; the MCP reports that detail as unavailable.

Do not switch controller profiles inside one running process. HTTP/SSE is a single-operator boundary: every client using that process shares its selected project, console and notification managers, and SSH-proxy state. `MCP_API_KEY` authenticates access to the process but does not give each MCP client a separate identity or state; it is distinct from the GNS3 controller credential and `SSH_PROXY_API_KEY`. Use a separate server process, listener port, key, and GNS3 credentials for each independent operator/context. The default listener is local (`127.0.0.1`); apply network access controls before exposing it remotely. Keep passwords and GNS3 API keys in environment or a credential store, never in tool arguments.

### Architecture

The Docker deployment includes two containers:

1. **gns3-mcp** - Main MCP server (port 8000, endpoint `/mcp`)
   - Provides MCP protocol access to GNS3
   - Streamable HTTP transport, `MCP_API_KEY` header auth; `GET /health` open for the healthcheck
   - Bridge network mode

2. **gns3-ssh-proxy-api + gns3-ssh-proxy-nginx** - SSH gateway (Nginx on port 8022, FastAPI on private loopback 8080)
   - Enables SSH access to lab devices
   - Host network mode (required for isolated lab networks)
   - Netmiko-based automation

### Troubleshooting

**Container won't start:**
```bash
docker-compose logs gns3-mcp
docker-compose logs ssh-proxy
```

**Cannot connect to GNS3:**
```bash
# Test from container
docker exec gns3-mcp-server curl -v http://192.168.1.20/v3/version

# Check connectivity
docker exec gns3-mcp-server ping -c 3 192.168.1.20
```

**Health check failing:**
```bash
# Manual health check
curl -v http://localhost:8000/health

# Check container status
docker ps --filter name=gns3-mcp
```

For more details, see [docs/DOCKER_HUB.md](docs/DOCKER_HUB.md).

---

## Documentation

- **[CHANGELOG.md](CHANGELOG.md)** - Version history and release notes
- **[plugin/](plugin/README.md)** - Claude plugin for Claude Code and Cowork: server + `gns3-lab-automation` skill
- **[skill-plugin/](skill-plugin/README.md)** - skill-only plugin (GNS3 Lab Guide) for Anthropic's plugin directory
- **[DEPLOYMENT.md](DEPLOYMENT.md)** - SSH proxy deployment instructions
- **[PORTABLE_SETUP.md](PORTABLE_SETUP.md)** - Windows service setup
- **[ERROR_CODES.md](ERROR_CODES.md)** - Error codes returned by tools
- **[docs/architecture/](docs/architecture/)** - Architecture documentation and C4 diagrams

## License

MIT License

GNS3 MCP Server and the GNS3 Lab plugin are a community project, not made or endorsed by the GNS3 project or GNS3 Technologies. GNS3 is a trademark of its owners.

## Author

Sergei Chistokhin (Sergei@Chistokhin.com)
