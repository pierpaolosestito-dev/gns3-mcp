# GNS3 MCP Server

Automation for GNS3 v3 network labs: projects, nodes, links, device consoles (telnet), SSH through a proxy, drawings, notifications and topology export.

## Rules

- **Use these tools only.** The GNS3 API needs JWT auth that the server handles; never call it with curl or httpx.
- **Current project.** Node, link, console and drawing tools act on the selected project. If exactly one project is open, MCP may select it automatically; when several are open, it leaves the target unset and asks you to choose. Use `project(action="list", format="json")` to inspect IDs, then `project(action="open", project_id=...)` to select an exact project. Names remain supported only when unique. `gns3_connection(action="check")` shows the server and selected project.
- **Controller and HTTP scope.** One MCP server process connects to one fixed GNS3 controller. Configure another named MCP server entry/process for each controller; do not change endpoints inside a running process. HTTP/SSE is for one logical operator/context per process: all clients share project selection, console/notification managers, and SSH-proxy state. `MCP_API_KEY` authenticates the process but does not isolate MCP clients. Use a separate process, listener, API key, and GNS3 credentials for every independent operator/context. The HTTP listener defaults to `127.0.0.1`; restrict network access if you bind it elsewhere. `gns3_connection(action="check")` shows the active controller URL.
- **Mutation policy.** `GNS3_MCP_MUTATION_POLICY` is process-wide and accepts `allow` (default) or `read_only`; an unsupported value prevents startup. In `read_only`, previews and reads remain available while GNS3 writes/state changes, console input, arbitrary SSH commands, arbitrary HTTP client requests, TFTP upload/delete, and local topology diagram export are blocked at runtime. A mixed console/SSH batch with a blocked operation is rejected before any item runs. SSH session management and read operations remain available. `gns3_connection(action="check")` reports the active policy. This policy applies to MCP tool calls; direct SSH-proxy endpoints require separate network/proxy controls.
- **TFTP files.** Use safe single-component ASCII filenames. Upload sends raw bytes through the authenticated proxy, is capped at `TFTP_MAX_FILE_BYTES` (default 16 MiB), and fails on an existing file unless `overwrite=True` is explicitly set. Download is streamed and has the same per-file cap. The proxy limits the directory to `TFTP_MAX_FILES` entries (default 512) and `TFTP_MAX_TOTAL_BYTES` (default 256 MiB); list omits symlinks/non-files and fails rather than returning a partial inventory over the entry cap. Delete names one exact regular file. UDP TFTP is disabled unless `TFTP_UDP_ENABLED=true`; when enabled, the daemon is jailed to the dedicated root and can only read files. It has no client authentication, so enable it only with a host firewall scoped to trusted lab networks. Device-to-proxy UDP uploads are not supported; use the authenticated MCP upload.
- **SSH proxy authentication.** MCP proxy calls use HTTP Basic authentication with username `proxy`; set `SSH_PROXY_API_KEY` for the MCP process to the same secret as `PROXY_API_KEY` on every proxy. Registry-discovered proxy hosts must match `SSH_PROXY_URL` or an explicit hostname in `SSH_PROXY_ALLOWED_HOSTS`; do not allow arbitrary hosts. Configure GNS3-managed proxy containers with `PROXY_API_KEY` through their protected server-side environment, or they will fail closed. Only `GET /health` is public. Basic authentication does not encrypt the key, so use loopback/trusted networking or a verified TLS endpoint when traffic leaves the host.
- **Avoid exposing old README content.** Prefer `query_resource("projects://<id>/topology_report")` and `lab_inventory` for observed topology/state. `project_docs(action="get")` returns the full README verbatim and may expose historical sensitive content; call it only when the caller explicitly needs that text. Use `project_docs(action="append", content=...)` to add a note without reading the existing README into the conversation. Never store guest credentials there.
- **Set nodes with a reviewed plan.** Every `node(action="set")` request first returns a plan for the selected node IDs, safe change fields, configuration/state order, and `plan_sha256`. Repeat with `confirm=True` and that exact `expected_plan_sha256` to apply. Property values and credentials are fingerprinted but redacted. Configuration PUTs use the node ETag with `If-Match`; a 412 means the node changed. Changing Ethernet switch ports is blocked while links are attached and the links are reread before PUT, though link changes can still race after that check. State actions use separate non-conditional endpoints and can race with another client. The tool reports per-node configuration and state results without claiming rollback.
- **Nodes boot slowly.** A confirmed `node(action="set", state_action="start")` waits up to ~60 s for `started`; the device OS needs more time before its console or SSH answers.
- **Console first access.** The first `console` batch for a node never accessed may contain only `read` operations; other operations are skipped. Read once, then send.
- **Dropped consoles reopen by themselves.** If a node's console connection closed (node restart, network reset), the next `console` operation reopens it and keeps the read-first state; that result has a `warnings` entry. `CONSOLE_DISCONNECTED` means reopening failed.
- **Trust what results say.** `unapplied_properties` (create) or `configuration.unapplied_fields` (set) lists keys GNS3 did not apply; values remain redacted. Error details from set are reduced to exception type and HTTP status so arbitrary property values are not echoed.
- **Record what you build** with `project_docs(action="append", content=...)`; review its redacted plan and confirm with the exact hash. Append preserves the existing README server-side, deduplicates an identical Markdown block, and never returns the prior text. `update` replaces the whole README and should be used only when the caller intends an overwrite.
- **Create a project deliberately.** `project(action="create", name=..., path=...)` is a read-only preview and returns the server, requested name/path, current project selection, effects, and `plan_sha256`. Review it, then repeat with `confirm=True` and `expected_plan_sha256` copied exactly from that preview. MCP rereads visible project names and the selected project before applying; if the plan changed, review the new preview and confirm it again. The name check is limited to projects visible to this GNS3 user and cannot reserve the name against another client. Creation and opening are separate GNS3 requests: if creation succeeds but opening fails, the result preserves the created `project_id` and says not to repeat create.
- **Delete a project deliberately.** `project(action="delete", project_id=...)` previews the exact project, path/status, current MCP selection, and node count when the project is open. Confirm only by repeating with `confirm=True` and the exact `expected_plan_sha256`; MCP rereads project metadata and node inventory and returns a new preview if they changed. A closed project's node count is unknown. Deletion irreversibly removes nodes, disks, and files. After DELETE the tool checks the visible project inventory; if the response or verification is uncertain, inspect GNS3 and its server log before retrying because filesystem cleanup can be partial.
- **Delete nodes deliberately.** Every `node(action="delete")` request first previews the exact node IDs/states selected by a name, JSON name list, or pattern, along with attached links that GNS3 will also delete. Confirm with `confirm=True` and the exact `expected_plan_sha256`. Locked nodes and closed projects are blocked. The tool rereads state before applying and after each DELETE; because GNS3 deletes attached links before the node and the operation has no rollback, inspect the returned per-node results before retrying an uncertain batch.

## Tools

| Tool | Actions / operations |
|---|---|
| `project` | `list`, `open`, `create` (preview and exact fingerprint confirmation; auto-opens), `close`, `delete` (impact preview and exact fingerprint confirmation); use `project_id` for close or duplicate names |
| `node` | `list`, `create`, `delete` and `set` (preview and exact fingerprint confirmation); `set` accepts properties and `state_action` start/stop/suspend/reload/restart |
| `link` | `list`, `batch` of `connect` / `disconnect` (ordered preview and exact fingerprint confirmation; per-operation reconciliation; no rollback) |
| `console` | batch of `send`, `send_and_wait`, `read`, `keystroke` |
| `ssh` | ordered batch of `configure`, `command`, `read`, `job_status`, `disconnect`; stops on failed/pending/uncertain outcome, with no rollback |
| `node_file` | Docker nodes: `read`, `write`, `configure_network` |
| `compute_inventory` | Read-only compute list/status and per-compute reported capabilities |
| `compute_vm_inventory` | Read-only VirtualBox/VMware VM list on an explicit compute |
| `compute_network_interface_inventory` | Read-only safe host-interface list on an explicit compute |
| `lab_inventory` | Read-only aggregate snapshot; optional project ID and explicit compute ID add project topology and per-compute asset inventories |
| `lab_plan` | `validate`, `diff`, or globally confirmed `apply` for a strict version 1.0 plan; apply reconciles each structural operation |
| `workflow_catalog` | Read-only `list`, `detail`, or strict parameter `validate` for versioned guest workflow definitions; all entries are catalog-only |
| `lab_preflight` | Read-only per-node check using exact template ID and explicit compute ID; checks supported assets and reports unknown requirements |
| `lab_link_preflight` | Read-only exact project/node/port check; detects current occupancy and conflicts across proposed links |
| `docker_image_inventory` | Read-only Docker image list on an explicit compute ID |
| `docker_image_pull` | Preview and submit a confirmed Docker image pull on an explicit compute |
| `docker_image_pull_status` | Read correlated pull events and verify inventory after completion |
| `docker_image_load` | Preview and stream an allowed local `docker save` archive to a compute |
| `docker_image_delete` | Preview and remove one exact Docker image reference from a compute |
| `docker_template_create` | Preview and create a typed Docker template tied to a verified compute image |
| `virtualbox_template_create` | Preview and create a VirtualBox template from a VM verified on an explicit compute |
| `vmware_template_create` | Preview and create a VMware template from an exact VMX path on an explicit compute |
| `image_inventory` | Read-only image inventory; filters: type, availability, exact filename |
| `qemu_image_create` | Preview and confirm creation of a blank QEMU catalog image; format and size are typed |
| `qemu_node_disk_create` | Preview and confirm creation of a blank disk in one stopped QEMU node's working directory |
| `qemu_node_disk_resize` | Preview and confirm an additive extension of an existing node-local QEMU disk |
| `qemu_node_disk_delete` | Preview and confirm deletion of a node-local QEMU disk after reference checks |
| `image_compatibility` | Read known image sizes or match caller-supplied MD5 checksums to appliance definitions |
| `image_upload` | Preview/upload a local image from an allowed directory; upload needs `confirm=True` |
| `appliance` | Search/read local appliance definitions; `install` creates a template only after `confirm=True` |
| `image_template_install` | Preview checksum matches, then confirm creation of matching templates |
| `qemu_template_create` | Preview and create a QEMU template from an image marked available in GNS3 |
| `dynamips_template_create` | Preview and create a platform-specific Dynamips template from an IOS image marked available |
| `iou_template_create` | Preview and create an IOU template from an IOL image marked available |
| `vpcs_template_create` | Preview and create a custom VPCS template with a base script and console defaults |
| `ethernet_hub_template_create` | Preview and create a custom Ethernet hub template port layout |
| `ethernet_switch_template_create` | Preview and create a custom Ethernet switch template with VLAN/QinQ ports |
| `cloud_template_create` | Preview and create a Cloud template after checking its mappings on an explicit compute |
| `template_manage` | Preview and confirm template metadata updates, duplication, or deletion |
| `template_base_config` | List/read per-template base configs; preview and confirm file writes |
| `project_docs` | `get`, `update` the project README |
| `drawing` | `list`; preview and exact-fingerprint confirmation for `create`, `update`, `delete`, and ordered `batch` |
| `export_topology_diagram` | SVG/PNG of the canvas |
| `notification` | `subscribe`, `read`, `unsubscribe`, `status` |
| `query_resource` | read any resource URI (list below) |
| `gns3_connection` | `check`, `retry`, `reconnect` |
| `tftp`, `http_client` | Bounded TFTP file operations and HTTP requests through the authenticated SSH proxy |
| `search_tools` | find tools by category or capability |

### Drawing plans

- Mutations target the explicit `project_id` when supplied, otherwise the selected project. The project must be open and observed as unlocked; the lock check uses GNS3's `Project.Audit` endpoint and the plan fails closed if the caller cannot read it.
- First call `drawing` with `create`, `update`, `delete`, or `batch` to receive a read-only plan. Review the target and each operation, then repeat the same request with `confirm=True` and its exact `expected_plan_sha256`.
- Create batches are limited to 64 drawings and apply sequentially. The MCP stops after the first failed or uncertain operation, reports earlier outcomes and does not attempt rollback or blind retry.
- Generated and supplied SVG is size limited, parsed as XML, and restricted to safe SVG elements and attributes. External references, stylesheets, scripts, event attributes, and other unsupported markup are rejected. Drawing text and raw SVG are omitted from mutation previews and results; use the drawings resource when full SVG is needed.
- GNS3 drawing routes do not provide ETag/If-Match. The MCP rereads and compares the project/drawing snapshot before each request and after each mutation, but another writer can still race after the last read.

### Project README updates

- `project_docs(action="update", content=..., project_id=...)` previews the exact project target, current README state, and proposed content using SHA-256 hashes and byte/character counts only. Neither old nor proposed README text is returned in update previews or results because it may contain credentials.
- Repeat the update with the same content, `confirm=True`, and the exact `expected_plan_sha256` from the latest preview. The confirmation uses a process-local HMAC and expires when the MCP server restarts. An empty string is a valid replacement; content is limited to 1 MiB.
- The tool rereads project metadata and README before POST, then reads the file back to verify exact content. A missing README and an existing empty README are distinguished internally. GNS3 v3.1.0a7 returns 404 for a missing project file and the project-file POST has no `If-Match`; a concurrent writer can still race between the final GET and POST. The route accesses the project file directly, so the README operation does not require opening the topology. File updates are separate from guest node files and do not configure a device.

## Computes

- `compute_inventory(action="list")` lists controller-known compute IDs, names, connection state, and resource-usage percentages when available. It never returns configured usernames or passwords.
- `compute_inventory(action="get", compute_id=...)` reads one compute's capabilities when available, including supported node types, platform, CPU count, and raw memory/disk capacity values. GNS3 does not label capacity units in this response, so the tool does not convert them. A disconnected or older compute may not report capabilities; `null` means unknown, not zero.
- `compute_vm_inventory(compute_id=..., vm_type="virtualbox"|"vmware")` reads the VM list from the selected compute. VirtualBox returns `vmname` and raw `ram` (the public schema does not specify units); VMware returns `vmname` and the compute-side `vmx_path`. It does not start, stop, modify, or create VMs/templates. A known disconnected compute or a reported missing emulator capability is returned as such; unknown capabilities do not substitute for a successful inventory query.
- `compute_network_interface_inventory(compute_id=...)` reads interfaces from only the selected compute through GNS3's fixed `compute/network/interfaces` forward path. It returns names, type and safe link metadata but omits host IP addresses, MAC addresses and netmasks. Some older responses do not report bridge identity or link state; unknown fields are not inferred. A successful inventory does not guarantee that an interface remains available when a Cloud node starts.
- `docker_image_inventory(compute_id=...)` lists Docker references and daemon metadata on that exact compute. Get its ID from `compute_inventory(action="list")`; Docker images are not part of the controller-level `image_inventory()`.
- `lab_inventory(project_id=..., compute_id=...)` combines the visible project list, current or explicit project topology, controller templates/images/computes, local appliance definitions (without registry update), and (only for an explicit compute ID) Docker/VM/interface inventories. Each source reports its API scope and status (`observed`, `unsupported`, `error`, `not_checked`, `not_requested`, or a project lookup result); the aggregate can be `ok` or `partial`. It redacts template usage, Docker environment, injected configs, raw controller errors, host IP/MAC data, and console endpoints. Port occupancy is derived from the links in that snapshot. Controller-level non-Docker image inventory does not prove per-compute presence; CPU/memory usage does not reserve capacity; this tool never mutates GNS3 state.
- `lab_plan(action="validate", plan={...})` validates schema version `1.0` for project target, nodes, links, diagram notes, project README, configuration intents, and verification intents. Node template/compute IDs and link node-key/port references are explicit; node names and plan keys must be unique. The result contains only property/intent keys and process-local HMAC fingerprints, never property values, note text, README content, or intent parameters. Validation does not query the controller or mutate GNS3.
- `lab_plan(action="diff", plan={...})` reads the visible project list and, for an existing target project, nodes, links, drawings, README and lock state; it reuses `lab_preflight` and `lab_link_preflight`. Results distinguish `already_satisfied`, `create`, `update_candidate`, `conflict`, `blocked`, `unknown`, `dependency_pending`, and `not_executable`. Node keys are plan-local and resolve by a unique case-insensitive name; links resolve by node IDs and explicit port coordinates. Exact drawing notes are identified by generated SVG and coordinates; README text and arbitrary properties are only fingerprinted. A diff is not a reservation, and controller reads are not atomic. The operation performs no writes; configuration and verification intents remain `not_executable` until E1/E2 exist. Fingerprints are process-local and change after server restart.
- `lab_plan(action="apply", plan={...}, confirm=False)` returns the current safe diff and its global `diff_sha256`; it makes no writes. Review the entire diff, then repeat with `confirm=True` and that exact `expected_diff_sha256`. Apply stops before any write if the initial diff has a blocker, conflict, or unknown state. It processes project create/open/select, node create/update, one link at a time, notes and README in that order. Each existing planner first produces its own preview; immediately before confirmation the complete lab diff must still match the current fingerprint. A new full diff follows every mutation and the expected object must read back before the next operation. Unexpected changes or uncertain outcomes stop the sequence; inspect `operations` and `last_verified_diff_sha256`, then call `diff` again and confirm the new fingerprint to resume. Extra objects are never deleted, there is no rollback, and no sequence is transactional. Configurations and verifications stay deferred until E1/E2 are implemented. Apply fingerprints are process-local and expire when the server restarts.
- `workflow_catalog(action="list", platform=...)` lists the registered workflow and platform profiles. Use `detail` with an exact `workflow_id` for prerequisites, semantic steps, parameter schema, source prompt and limitations. Use `validate` with the same ID and a `parameters` object to check strict types, IPv4 canonical notation, prefix length 0-32, and Cisco IOS hostname/domain fields. Errors do not echo invalid parameter values; successful validation returns parameter names but not values. Unknown IDs/platforms and platform mismatches are not executable. Every current definition reports `execution_state="catalog_only"` and `executable=false`: this tool only reads server-owned metadata and validates input, and never calls GNS3, console, SSH, or the proxy. Platform family names do not prove guest image or release compatibility; confirm those prerequisites out of band. Arista EOS has a platform profile but no registered SSH-enable workflow.
- `lab_preflight(candidates=[{node_name, template_id, compute_id}, ...])` checks 1-32 exact candidate template/compute pairs without creating nodes. It reports template existence, compute connection/capability, declared CPU/RAM settings (including QEMU `maxcpus`), Docker image references, VirtualBox/VMware inventory entries, Cloud interfaces, and controller catalog images where applicable. A proven missing/unusable asset is blocked; unknown availability or an ambiguous inventory match remains unknown. Top-level status is `partial` if any candidate has unknown checks, otherwise `blocked` if a candidate has a proven blocker, or `completed` if all supported checks are conclusive. Candidate status `prerequisites_observed` is not a boot/readiness guarantee. Non-Docker image presence on the selected compute remains unknown; reported CPU totals are context only because the API does not establish an allocatable limit, and raw compute memory units/free/reserved capacity are not inferred. Source metadata is returned without duplicating full inventories. The tool does not validate links or mutate state.
- `lab_link_preflight(project_id=..., links=[{endpoint_a, endpoint_b}, ...])` checks 1-64 proposed links against an explicit project UUID and exact existing node IDs. Each endpoint must specify either `port_name` or both numeric `adapter_number` and `port_number`; `auto` allocation is not preflightable. It reads project, nodes, and links only and never opens or modifies the project. A known absent node/port or occupied port is blocked; incomplete/ambiguous port or link metadata is unknown. It simulates reservations across the entire request and reports repeated endpoint use, including both ends of one proposed link. The project, node, and link GETs are separate reads, not an atomic snapshot; free-port observations can become stale before a later mutation and are not reservations. If the project ID is not visible in the caller's project list, the result is unknown because it may be hidden by controller permissions.
- Before `docker_image_pull`, call `notification(action="subscribe")` and confirm `notification(action="status")` reports a connected controller scope. Review the preview and repeat with `confirm=True` plus its `plan_sha256`; an installed exact reference requires `update_existing=True` to make updating explicit.
- A successful `docker_image_pull` response means only that GNS3 accepted the asynchronous request. It returns a `progress_id`; call `docker_image_pull_status` with that ID to read `docker.image.pull` progress and, after a completed event, verify the exact reference in the compute inventory. A timeout or missing event does not prove failure; inspect notifications and inventory before retrying. Prefer digest-pinned references when reproducibility matters.
- `docker_image_load(compute_id=..., file_path=...)` accepts a local `docker save` tar or gzip archive only under `GNS3_IMAGE_UPLOAD_ALLOWED_DIRS`. It reads bounded `manifest.json` without extracting layers and previews RepoTags, installed tag collisions, size, SHA-256, and target. Repeat with `confirm=True` and its `plan_sha256`; if collisions exist, set `allow_replace=True` and obtain a fresh preview. The returned inventory difference verifies tags after load. `GNS3_IMAGE_UPLOAD_MAX_BYTES` and `GNS3_IMAGE_UPLOAD_TIMEOUT` also bound this transfer; archive bytes are never returned to the model.
- `docker_image_delete(compute_id=..., image=...)` accepts only an exact reference from that compute's inventory and previews matching Docker templates. Confirm with the preview's `plan_sha256`. If templates reference the image, deletion is blocked unless a fresh preview explicitly sets `force=True`; force bypasses only the template guard and may leave templates unable to start nodes. GNS3 still rejects deletion when a container uses the image, including a stopped node. After a timeout or API error the tool checks inventory before advising a retry; review the result and do not retry blindly.
- `docker_template_create(name=..., compute_id=..., image=...)` requires the exact reference returned by `docker_image_inventory` for the selected compute. It checks the compute state/capabilities, rejects a known disconnected or non-Docker compute, then checks the image and template-name collision before showing a SHA-256 preview. Confirm with `confirm=True` and that preview's `plan_sha256`. It does not pull or load an image; use `docker_image_pull` or `docker_image_load` first. Typed settings include adapter count/custom adapters, memory/CPU, command, environment, console/AUX, validated host mappings, persistent container paths, and injected config files. The tool rejects arbitrary host paths, constrains container paths and sizes, binds environment/config contents into the plan, and redacts their contents from preview/results and API errors. Image availability is checked again just before template creation, but later image removal or container startup/runtime errors remain possible.
- `virtualbox_template_create(name=..., compute_id=..., vmname=...)` requires an exact `vmname` from `compute_vm_inventory(vm_type="virtualbox")`. It rechecks compute capability, VM inventory and name/version collisions immediately before template creation, and requires the preview's `plan_sha256`. VirtualBox properties are typed to the GNS3 3.1 schema; omitted settings use that server schema's defaults. The inventory's `ram` is shown as raw because its public schema does not state units, and is not copied automatically. GNS3's create-template service does not validate that the VM still exists, so the MCP performs this check and reports that later VM removal/runtime failure remains possible.
- `vmware_template_create(name=..., compute_id=..., vmx_path=...)` requires the exact `vmx_path` from `compute_vm_inventory(vm_type="vmware")`; the path is remote to the selected compute and is never opened on the MCP host. It rechecks compute capability, VMX inventory and template-name collision before the POST, and requires the preview's `plan_sha256`. VMware adapter, clone, headless, console, shutdown and port settings are typed to GNS3 3.1. The controller template service does not verify that the VMX path still exists, so the MCP performs an immediate preflight and later runtime availability remains external state.

## Images

- `image_inventory()` queries the GNS3 controller image catalog. Optional filters are `image_type` (`qemu`, `ios`, `iou`), `availability`, and exact, case-sensitive `name`.
- The current public image schema does not return `compute_id`; catalog results do not prove that a file is present on the compute where a node will run.
- This tool only reads the catalog. It does not upload, install, remove, or distribute image files.
- `image_compatibility(action="catalog")` returns known appliance image sizes. `image_compatibility(action="check", checksums=[...])` checks 32-character MD5 values (1–1000 per call) against appliance definitions; a match does not prove compute availability or bootability.
- `image_upload(file_path=...)` only reads files under `GNS3_IMAGE_UPLOAD_ALLOWED_DIRS`. It returns a preview unless `confirm=True`; an existing filename also needs `overwrite=True`. `install_appliances=True` can create templates and therefore also requires explicit confirmation. The tool streams the file and does not return its binary contents.
- `appliance(action="list")` reads locally known definitions without updating the online registry. `appliance(action="install", appliance_id=...)` previews template creation; choose an explicit version when several are available and use `confirm=True` to create it. The tool does not download image files.
- `image_template_install()` previews templates that match images currently marked available. To apply the preview, repeat with `confirm=True` and copy `candidate_checksums` into `expected_checksums`. GNS3 may report some matches as skipped; this operation creates templates and does not download images.
- `qemu_image_create(image_name=..., image_format=..., size_mb=...)` previews a blank image in the controller's default QEMU image directory. It accepts `qcow2`, `qcow`, `vpc`, `vdi`, or `raw` (the controller may reject raw if disabled), with an MCP maximum of 1048576 MiB. Optional QEMU format settings are typed. `full` preallocation can consume the full virtual size and free space is not checked. Confirm only after reviewing the preview with `confirm=True` and the same `plan_sha256`; the tool rereads the QEMU image inventory after the request. The result is controller-catalog scoped and does not prove compute availability. GNS3 3.1 publishes a misspelled `vdmk` VMDK enum that the backend passes directly to `qemu-img`, so this tool deliberately omits VMDK creation; use `image_upload` for a pre-created VMDK.
- `qemu_node_disk_create(node_name=..., disk_name=..., image_format=..., size_mb=...)` creates a blank disk in the selected QEMU node's working directory, not the global image catalog. It requires the node to be stopped, accepts a safe filename-only basename, checks the node's file listing for collisions, and rereads that listing after creation. Review target, format, virtual size, and warnings; repeat with `confirm=True` and the same `plan_sha256`. It accepts `qcow2`, `qcow`, `vpc`, `vdi`, or `raw`; `vdmk` VMDK creation is omitted because GNS3 passes that spelling directly to `qemu-img`. Free space is not checked, and this tool does not attach the disk to the node or make it available to other projects.
- `qemu_node_disk_resize(node_name=..., disk_name=..., extend_mb=...)` adds the requested positive number of MiB to one existing node-local QEMU disk. It requires a verified GNS3 superadmin identity (non-superadmin project inventories can be filtered), the exact QEMU node to be stopped, the disk filename to resolve uniquely, and no references to that file from another QEMU node in the controller-wide scan. With linked clone enabled or unknown, any recognized QEMU overlay file in the node blocks the operation. Review the reference scan and file metadata, then repeat with `confirm=True` and the preview's `plan_sha256`. The GNS3 route adds `+extendM`; MCP caps each extension at 1048576 MiB. GNS3 exposes no read-only virtual-capacity query, so a successful PUT plus file-list reconciliation cannot prove the resulting virtual disk size. Filesystem aliases cannot be ruled out.
- `qemu_node_disk_delete(node_name=..., disk_name=...)` can delete only a unique node-local disk when the verified superadmin's controller-wide scan finds no reference in the target or another QEMU node and the target is stopped. The scan includes HDA-HDD, linked-clone backing-file fields, CD-ROM, BIOS, kernel, initrd, and explicit custom options across all projects returned to the superadmin. A non-superadmin, incomplete scan, any reference, or possible linked-clone overlay blocks deletion. The GNS3 compute route removes the disk and its `.md5sum` sidecar; review both in the preview, then confirm the same `plan_sha256`. After DELETE the tool rereads the node file list and reports success only when both are absent. The API has no conditional delete token, so another client can add a reference between the final scan and DELETE; filesystem aliases also remain outside the scan.
- `qemu_template_create()` accepts one or more exact QEMU image paths from `image_inventory()` for HDA/HDB/HDC/HDD, CD-ROM, kernel, initrd, or BIOS slots. It verifies each path is marked available, includes every slot and checksum in the preview plan, and creates no image bytes. Repeat with `confirm=True` and the preview's `plan_sha256`. Controller inventory does not prove availability on a specific compute.
- `dynamips_template_create()` requires an exact IOS image path marked available and one of the supported Dynamips platforms. It previews and fingerprints platform-specific settings (RAM/NVRAM, chassis or C7200 NPE/midplane, slots/WICs, console, Idle-PC and disks); confirm with the preview's `plan_sha256`. The GNS3 controller checks the image record and local file during template creation, but controller inventory does not prove the image can be used on a remote compute. Creating a template does not upload IOS or prove that the selected router image boots.
- `iou_template_create()` requires an exact IOL image path marked available and previews settings for RAM/NVRAM, Ethernet/serial adapters, base config filenames, Layer 1 keepalives, and console. Confirm with the preview's `plan_sha256`. It does not upload an image or verify IOU license/runtime configuration: the GNS3 compute must have a valid `.iourc`/license and usable runtime before the node can start.
- `vpcs_template_create(name=...)` previews a custom VPCS template with optional `base_script_file`, `console_type` (`telnet`, `ssh`, or `none`), `console_auto_start`, metadata, and optional default compute. The script filename must be a safe basename; use `template_base_config` to list/read/write its content. Confirm with the preview's `plan_sha256`. Use the existing VPCS builtin for standard nodes.
- `ethernet_hub_template_create(name=..., ports_mapping=[...])` accepts 1 to 64 ports with unique contiguous `port_number` values from 0 and unique names. Each port accepts only `port_number` and `name`; use the existing builtin for its standard eight-port layout. Review and confirm the preview's `plan_sha256`.
- `ethernet_switch_template_create(name=..., ports_mapping=[...])` accepts 1 to 64 unique contiguous ports. Each needs `port_number`, `name`, `type` (`access`, `dot1q`, or `qinq`) and `vlan` (1 to 4094); `ethertype` is optional and only non-default values are valid with `qinq`. Console may be `none` or `telnet`. Use the builtin for the standard eight access ports in VLAN 1. Review and confirm the preview's `plan_sha256`.
- `cloud_template_create(name=..., compute_id=..., ports_mapping=[...])` requires an explicit compute and checks Ethernet interface names against `compute_network_interface_inventory`. Ethernet ports use `type`, `port_number`, `name`, and exact `interface`. TAP ports use those fields plus optional `bridge`; the TAP name is format-checked, and a bridge must exist on the compute. If bridge role is missing from a legacy response, the preview reports that it could only verify the name. UDP ports use `lport`, `rhost`, and `rport`; host/port syntax is validated but remote reachability is not tested. Mapping indexes must be contiguous, names and UDP local ports unique. Review `compute_network_preflight` and confirm with the preview's `plan_sha256`; GNS3 cannot guarantee an interface remains available when the Cloud node starts.
- `template_manage(action="update" | "duplicate" | "delete")` only operates on non-built-in templates and requires a matching preview `plan_sha256` before changing state. Delete always sends `prune_images=False`, so image files are preserved. GNS3 may reject deletion when a project uses the template.
- `template_base_config(action="list")` lists per-template filenames; `get` returns the selected UTF-8 file and warns that it may contain secrets. `update` accepts a safe basename and at most 256 KiB UTF-8 text, previews hashes rather than returning the content, and requires `confirm=True` with the same `plan_sha256`. The GNS3 API may create a new file; it has no delete endpoint.

## Nodes

```python
node(action="create", template_name="Cisco IOSv", node_name="R1", x=0, y=0)
node(action="create", template_name="Ubuntu Cloud Guest", node_name="ops1", x=200, y=0,
     ram=8192, cpus=4, adapters=2, hda_disk_image="ops1-60G.qcow2",
     cdrom_image="seed.iso", options="-cpu host")
# Repeat the exact Ubuntu call with these confirmation fields from its preview:
# confirm=True, expected_plan_sha256="<preview plan_sha256>"
node(action="set", node_name="ops1", properties={"adapter_type": "virtio-net-pci"})
node(action="set", node_name="*", state_action="start")        # preview all exact matches
# Repeat with confirm=True and expected_plan_sha256 copied from that preview.
```

- `node(action="create")` is preview-only until repeated with `confirm=True` and the exact `expected_plan_sha256` from the latest preview. Select a template by exact `template_id`, or by a unique exact `template_name`; duplicate names require the ID. The preview binds project, template record, compute record, current node inventory, coordinates, requested name, and property values. Property values are omitted from the response. The fingerprint uses a process-local HMAC key, so a server restart requires a fresh preview. A disconnected compute or duplicate requested node name blocks creation; unknown compute connectivity is shown as a warning.
- GNS3 creates the node before some name/position/property follow-up updates. Those requests are not transactional; if an update fails, the node can remain. The result includes its ID when known. Inspect the node before retrying; do not assume the preview adds rollback.
- `set` applies configuration before the optional state transition. Compute-backed parameters require stopped nodes; the tool blocks unsupported parameter/node-type combinations and reports exact unapplied field names. Disk slots: `hda` boot, `hdb` second, `hdc` via `properties`, `hdd` fourth.
- Patterns for `set`/`delete`: `*`, `R*`, `*-Core`, `R[123]`, JSON array `'["R1","R2"]'`. Several-node `set` returns per-node status, configuration and state reconciliation; it is not transactional. `delete` returns a plan and per-node reconciliation results.
- Set plans fingerprint the full node representation and requested values with the process-local HMAC key. The preview shows only safe typed values and property keys; arbitrary property values and secrets are not returned. GNS3 v3.1.0a7 supports ETag/If-Match for node PUT; if an ETag is missing, configuration updates are blocked. State lifecycle endpoints have no conditional header, so a state change can still race after the last read.
- Every `node(action="delete")` request first lists exact node IDs/states and attached links. Repeat with `confirm=True` and the exact `expected_plan_sha256` to apply. GNS3 deletes attached links before the node; locked nodes and closed projects are blocked. The delete sequence has no rollback, so inspect per-node results before retrying an uncertain or partial result.
- Switch `ports` can change only while no links are attached.
- First use of a template with big disk images (Windows, multi-GB qcow2) can keep GNS3 busy for minutes. `create` waits up to 180 s, then looks for the node and names and places it. A `TIMEOUT` error means the node may still appear: do not create again; check `node(action="list")` later and fix name/position with `node(action="set")`.

## Links

```python
link(action="batch", connections=[
    {"action": "connect", "node_a": "R1", "adapter_a": "GigabitEthernet0/0", "port_a": 0,
     "node_b": "SW1", "adapter_b": "Ethernet2", "port_b": 0},
    {"action": "disconnect", "link_id": "<id from link list>"},
])
# Review the resolved endpoints and impact, then repeat the same operation with:
link(action="batch", connections=[{"action": "connect", "node_a": "R1",
     "adapter_a": "GigabitEthernet0/0", "port_a": 0, "node_b": "SW1",
     "adapter_b": "Ethernet2", "port_b": 0},
    {"action": "disconnect", "link_id": "<id from link list>"}], confirm=True,
     expected_plan_sha256="<exact hash from preview>")
```

A batch first returns a process-local HMAC plan; no link changes happen until the exact `plan_sha256` is sent with `confirm=True`. It can target an explicit `project_id`, otherwise it uses the selected project. The plan simulates connect/disconnect operations in order, rereads project/nodes/links before each request, and verifies each result. A port name in `adapter_*` fixes adapter and port (`port_*` ignored); with numbers the link uses (`adapter_*`, `port_*`) - switches keep all ports on adapter 0. Names are case-sensitive. GNS3 create/delete requests have no conditional fingerprint and no rollback; if a result is uncertain, inspect the topology before retrying.

## Console

```python
console(operations=[{"type": "read", "node_name": "R1", "mode": "last_page"}])        # first access
console(operations=[
    {"type": "send", "node_name": "R1", "data": "\n"},
    {"type": "send_and_wait", "node_name": "R1", "command": "show ip route\n",
     "wait_pattern": "R1#", "timeout": 30, "handle_pagination": True},
])
console(operations=[{"type": "send_and_wait", "node_name": "R1",
                     "wait_pattern": "login:", "timeout": 180}])   # no command = wait only
```

- `read` modes: `diff` (new output, default), `last_page` (25 lines), `num_pages` + `pages`, `all` (whole buffer - use rarely). Grep with `pattern`, `case_insensitive`, `before` / `after` / `context`.
- Check the real prompt with `last_page` before choosing a `wait_pattern` (regex).
- `keystroke` keys: `enter`, `ctrl_c`, `ctrl_z`, `ctrl_d`, `esc`, `tab`, `space`, `up`, `down`, `backspace`.
- `raw: True` on `send` skips escape processing (e.g. MikroTik). Keep pasted lines short on FortiOS and older IOS.
- SSH sessions default to a 4-hour idle timeout (`session_timeout` can be 60-86400 seconds). Expiry is checked on the next `configure` request; periodic session eviction remains future work. Buffer retention is 10 MiB by default and job-output retention is 16 MiB per session; both are UTF-8 byte caps configurable from 256 KiB to 64 MiB. The buffer trims to 5 MiB by default when full and reports `buffer_retention_truncated` after older content is discarded. The history limit defaults to 1000 jobs (configurable from 1 to 1000) and does not prune a running job. Each buffer response and retained output per job is capped at 256 KiB UTF-8 and sets `output_truncated` when content is clipped or evicted; job status/history also report `output_evicted`. Filter patterns are limited to 256 characters, scan at most 1 MiB, and have a 50 ms matching budget.

## SSH

Guest SSH credentials must be provisioned out of band. The `configure` operation accepts
credentials as ordinary MCP arguments; this server has no protected guest-secret input.
Do not pass a guest password from chat or `project_docs`, or store one in the README. Use
the command examples only after a session has been established through an approved
credential-safe process.

```python
ssh(operations=[
    {"type": "command", "node_name": "R1", "command": "show version"},
    {"type": "command", "node_name": "R1", "command": ["interface Gi0/1", "no shutdown"]},
])
proxy_ping(target="10.1.0.1", count=2, timeout_seconds=1, proxy="host")  # bounded ICMP from proxy
```

- `host` is the device's lab IP. `proxy` on `configure` (default `host`) picks a lab proxy for isolated networks: `query_resource("proxies://")`. Later operations, including `read` and `job_status`, follow the proxy mapped to that node; `read` may override it explicitly.
- `proxy_ping` accetta solo un IP letterale, 1-5 pacchetti e timeout di 1-5 secondi; per una rete isolata si può specificare il `proxy_id`. Il target `@` è riservato e non può essere usato per eseguire comandi locali.
- Options: `force: True` for an explicit fresh session or to replace a node's existing target/account/configuration, `session_timeout` (60-86400 seconds); per command `expect_string`, `read_timeout` (0.1-900 seconds), `wait_timeout` (0-120 seconds; long jobs report progress). A mismatched session returns `SSH_SESSION_CONFIG_MISMATCH` until `force: True`; an active job still blocks reconfiguration with `SSH_SESSION_BUSY`. `expect_string` is limited to 256 characters and one quantifier; groups, alternation, braces, backreferences, and lookarounds are rejected. Netmiko has no per-match regex timeout; a bounded `read_timeout` cannot interrupt one internal match.
- `persist` is a deprecated compatibility input and has no effect; the proxy does not save guest credentials for reconnect. SSH configuration fields remain ordinary, unprotected tool arguments until H4d adds a configured secret provider.
- Sessions expire after the configured idle timeout (4 hours by default) and are recreated on the next `configure`; the proxy does not evict idle sessions periodically yet.
- `read` uses the SSH output buffer and accepts `mode`, `pages`, `pattern`, `case_insensitive`, `invert`, `before`, `after`, and `context` filters.
- A truncated unfiltered `read(mode="diff")` advances only past output actually returned, so the next read can continue. A truncated filtered diff preserves its cursor and reports `diff_cursor_advanced: false`; retry with a narrower filter or use a paged mode. Each buffer response is capped at 256 KiB UTF-8.
- Poll a long command with `{"type": "job_status", "node_name": "R1", "job_id": "<job_id>"}`. The proxy looks up the job only inside that node's session; status and timestamps, retained output size, `output_truncated`, and `output_evicted` are returned by default. Set `include_output: true` only when the bounded output and possible job error are needed; evicted text cannot be recovered from job history.
- The tool validates the complete batch before execution, allows at most 32 operations and 256 KiB of input text, then runs operations sequentially under a 300-second wall-clock deadline. Aggregate command wait declarations above 300 seconds are rejected before execution. It stops on the first failed, pending, or uncertain result; a dispatched operation interrupted by the deadline is uncertain and later operations are `not_attempted`. Guest output in one batch is capped at 512 KiB total; per-job and per-buffer responses are capped at 256 KiB and mark `output_truncated`. Completed guest/session effects are not rolled back. Inspect a pending or uncertain operation before submitting another command to that node.
- The proxy serializes Netmiko work per node and permits one active command/configuration job per session. Overlapping command, configuration, or reconfiguration calls return `SSH_SESSION_BUSY`; requests are rejected instead of queued. Cleanup preserves busy sessions and reports them. After an interrupted dispatched job, its remote effect is uncertain; inspect its status/output before retrying.
- A node name stays bound to the same exact SSH destination/account/device settings and session timeout. The proxy compares a process-local HMAC fingerprint and stores only its digest; it does not reveal the differing fields. Use `force: True` to replace a mismatched session after verifying the intended target and approved credential source.

## Notifications

```python
notification(action="subscribe", project_id="<id>")          # omit project_id for controller events
notification(action="read", filter_action="node.updated")    # modes: diff (default), all, last + limit
```

Project events: `node.*`, `link.*`, `drawing.*`, `snapshot.restored`, `ping`. Controller events: `compute.*`, `project.*`, `template.*`, `log.error|warning|info`, `ping` (CPU/memory). One subscription at a time; buffer keeps 5000 events.

## Resources (`query_resource`)

`projects://`, `projects://<id>`, `projects://<id>/readme`, `projects://<id>/topology_report`, `nodes://<pid>/`, `nodes://<pid>/<nid>`, `nodes://<pid>/<nid>/template`, `links://<pid>/`, `drawings://<pid>/`, `templates://`, `templates://<tid>`, `sessions://console/`, `sessions://ssh/`, `sessions://ssh/<node>/history`, `sessions://ssh/<node>/buffer`, `proxies:///status`, `proxies://`, `diagrams://<pid>/topology`.

## Connection

The server starts without waiting for GNS3 and authenticates in the background (retry 5 s -> 300 s). `gns3_connection(action="check")` shows the state and last error, the current project and the server version; when PyPI has a newer gns3-mcp it adds `update_available` with the update command - tell the user. `retry` re-authenticates now, `reconnect` also clears console/SSH/notification sessions (use after a GNS3 restart; a single dropped console needs no reconnect).

## Troubleshooting

| Symptom | Do this |
|---|---|
| "No project opened" / wrong project | `project(action="list", format="json")`, then `project(action="open", project_id=...)` |
| Console times out or is silent | node `started`? `read` with `last_page`; boot may still run - wait-only `send_and_wait` |
| Console type is vnc/spice | only telnet consoles are supported; change with `node(action="set", console_type="telnet")` (node stopped) |
| SSH `SSH_DISCONNECTED` | `configure` again with `force: True` |
| `unapplied_properties` | key unknown for that node type - check `nodes://<pid>/<nid>` |
| `The image '<x>' is missing` | upload the image to the GNS3 server first |
| Link "port in use" | `link(action="list")`, disconnect the old link in the same batch |
| Tools fail after GNS3 restart | `gns3_connection(action="reconnect")` |

Guided workflows are available as prompts: "Node Setup Workflow", "Lab Setup Workflow", "SSH Setup Workflow", "Topology Discovery Workflow", "Troubleshooting Workflow".
