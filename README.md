# Vincula

**One operational environment across your computers, for people and AI agents.**

Vincula connects Windows and Linux machines so an authorized agent can discover resources, run native software, move files and distribute
independent work. Its optional desktop tools let people share mouse, keyboard and text clipboard across screens.

The agent decides what to do. Vincula provides authenticated connections, destination-owned permissions, persistent execution and results
through the Model Context Protocol (MCP). Codex has been used in physical acceptance tests; other MCP clients use the same interface,
subject to their own compatibility and approval policies.

[Getting started](#getting-started-with-core) · [Capabilities](#vincula-core) · [Desktop](#vincula-desktop) ·
[Evidence](#platform-support-and-validation) · [Roadmap](#roadmap)

## Core and Desktop

| Component | Role | Requires a graphical session? |
| --- | --- | --- |
| **Vincula Core** | Node registry, execution, files, resources, distributed plans and recovery | No architectural dependency on the desktop; installed startup roles have specific gaps below |
| **Vincula Desktop** | Status, transfers, scripts, remote desktop, shared input and clipboard | Yes, for the graphical features and their local consent |

Core uses Python, SQLite, OpenSSH and MCP over `stdio`. Desktop uses Python/GTK 3 on Ubuntu and C#/WinForms on Windows, with separate
display and input-sharing engines. Desktop is optional: an agent does not need Deskflow, a remote desktop or an open Vincula window.

## Architecture

```mermaid
flowchart LR
    A["AI agent / MCP client"] --> M["Local Vincula MCP"]
    M --> R["Origin's node registry · stable UUIDs"]
    M --> L["Local worker · programs and files"]
    M -->|"Verified SSH routes"| N["Enrolled Windows / Linux workers"]
    D["Optional local Discovery metadata"] -.-> M
```

The registry supports dynamic node identities, not a fixed Ubuntu/Windows pair or a limit of three computers. Ethernet and Wi-Fi are
transports, not identities. Each originating computer has its own registry and routes; this is not a globally replicated catalog.

A destination worker runs under its configured OS account and records job state, logs and exit codes. A receiving-only Linux node does not
need an AI model, Codex, an outgoing SSH identity or a graphical login. A controller needs authenticated routes to its destinations; an
agent asks MCP to operate rather than managing SSH keys itself.

<a id="vincula-agent-infrastructure"></a>

## Vincula Core

### Use the installed software, without registering every command

`execute_process` accepts a native executable, arguments, working directory, environment and optional text input. An authorized agent can
use any compatible installed CLI or programmatic interface within the worker account's permissions. New command variants do not require a
Vincula source change, program preregistration or an adapter.

Adapters remain useful for reusable, versioned capabilities. They are optional. An updated worker can also open a native terminal using
Linux PTY or Windows ConPTY. Applications run with the worker account's OS permissions and the destination's access policy.

| Capability | Interface and guide |
| --- | --- |
| Discover nodes, OS, CPU, memory, availability and installed commands | `list_nodes`, `get_node_status`, `discover_tools` — [MCP](docs/agent-mcp.md), [sessions](docs/sessioni-mcp.md) |
| Execute new native commands; retain output, status and exit codes; stop work | `execute_process`, `read_process`, `stop_job` — [Native execution](docs/native-process-mcp.md), [jobs](docs/lavori-mcp.md) |
| Run an interactive program, send keyboard input, resize, and resume reading after disconnect | `get_terminal_support`, `open_terminal`, `read_terminal`, `send_terminal_input`, `resize_terminal` — [Native terminals](docs/native-process-mcp.md#native-terminals) |
| Browse, read and transfer files through configured roots | `list_file_roots`, `request_file`, `transfer_file` — [Files](docs/file-mcp.md) |
| Run independent parts and recover existing jobs or plans | `submit_batch`, `get_batch` — [Batches](docs/calcolo-distribuito.md), [recovery](docs/recupero-runtime.md) |
| Compare data and compute costs, then run prepared native commands | `preview_execution_plan`, `get_node_resources`, `submit_execution_plan`, `get_execution_plan`, `stop_execution_plan` — [Resource plans](docs/resource-scheduling.md) |
| Transfer large files with bounded blocks, checkpoints and explicit resume | `start_large_transfer`, `advance_large_transfer`, `stop_large_transfer`, `resume_large_transfer` — [Protocol](docs/large-file-protocol.md) |
| Own an autonomous copy on a Linux worker after the client disconnects | `prepare_large_copy`, `start_large_copy_run`, `get_large_copy_run`, `stop_large_copy_run` — [Copy runtime](docs/core-copy-runtime.md) |
| Discover and invoke optional versioned software adapters | `discover_capabilities`, `submit_capability` — [Capabilities](docs/capacita-mcp.md) |
| Observe local Discovery associations and existing Core links | `get_discovery_info` — [Optional bridge](docs/discovery-core-bridge.md) |
| Prepare a fresh local runtime, enroll nodes and configure destination-owned access | [Local setup](docs/local-core-setup.md), [invitations](docs/node-enrollment.md), [registry](docs/registro-nodi.md), [owner access](docs/node-owner-access.md) |

Stable identifiers let clients retrieve existing submissions and recover recorded results. Native plans support explicit recovery against
the original authority and history. These mechanisms do not imply automatic coordinator failover or a global exactly-once guarantee.
Resource requests govern declared admission; CPU, RAM and GPU OS hard limits are not enforced. Large-file and autonomous-copy features
require their own owner opt-in; automatic relaunch after an uncertain crash remains separate from explicit recovery.

### Ask or Full: the destination owner chooses

- **Ask:** new work requires destination approval; native approval binds the exact manifest.
- **Full:** delegated work proceeds without a confirmation for every command.

On Windows and Ubuntu, open **Nodi → Questo dispositivo → Accesso agente**, choose Ask or Full and select
**Applica**. Selecting a remote computer shows its reported mode in read-only form. The switch uses the current
Core policy and keeps the configured OS rights, native execution setting and file grants.

The operator chooses the profile and explicitly enables general native execution when wanted. Updating an existing installation does not
silently expand that delegation. Full operates within the worker account's normal OS rights, without automatic elevation or an OS sandbox.
Structured file-root grants do not restrict arbitrary native programs. The AI client's own approval settings remain independent of Vincula's
destination policy.

SSH uses verified host keys and operator-authorized routes. Linux controllers can use an OS-managed outgoing identity; private keys are
never included in public node invitations. Persistent history provides operational traceability, not a complete enterprise user audit. See
[controller identity](docs/controller-identity.md) and [runtime recovery](docs/recupero-runtime.md).

The upcoming association flow has an opt-in [Core JSON ingress](docs/core-json-ingress.md)
that reuses destination Ask/Full decisions. It is not yet a replacement for the
complete SSH transport or automatic node installation.

### Discovery is an optional, evolving integration

The bridge reads the installed provider's versioned public JSON contract through a private SQLite snapshot. It correlates associations with
**existing Core UUIDs**. New optional fields are ignored and unfamiliar well-formed values remain opaque metadata; an
unsupported schema produces a structured result without disabling other Core tools.

An observed address is not guessed to be an SSH endpoint. Association does not install a worker, provision credentials or grant execution.
Discovery revocation does not imply that existing Core credentials were revoked. Discovery and Mobile remain independent repositories; this
work does not modify them. Qualification uses fabricated provider state and CLI fixtures, not an installed Discovery deployment. [Contract,
guarantees and next step](docs/discovery-core-bridge.md).

## Platform support and validation

As of **December 2, 2026**, the installed runtime has **27 helpers**; new MCP sessions from Ubuntu, Windows and Kali expose **40 tools**. The
[installed main `e9cd6a3` qualification](docs/collaudo-core27-mcp40-20261202.md) verifies fresh saved-profile clients on all three origins
and nine native execution directions. The sampled already-open Codex binding still exposes 39 tools; saved profiles and fresh sessions
are distinct from active connections. Existing clients acquire changes on their normal refresh; this rollout did not restart open apps.

| Platform | Verified Core roles | Remaining startup qualification |
| --- | --- | --- |
| Ubuntu | Controller and worker; managed outgoing identity | Installed worker uses a user service; fully login-independent roles need qualification |
| Windows | Controller and worker in the normal user context | Installed worker uses an Interactive/Limited task; headless outgoing controller is not qualified |
| Kali Linux | Controller and worker; receiving system service | Receiver tested after reboot and encrypted-disk unlock without GUI login; newer outgoing identity needs fresh-boot revalidation |
| macOS | Not currently supported | — |

| Physical acceptance | Evidence |
| --- | --- |
| Installed main Core27, 40 tools from three origins and nine native execution directions, December 2 | [Current rollout](docs/collaudo-core27-mcp40-20261202.md), [structured results](docs/collaudi/2026-12-02-core27-mcp40.json) |
| Native programs from each of three origins to each destination: nine checks, logs and intentional exit `7` | [Rollout](docs/collaudo-rollout-core.md), [structured receipts](docs/collaudi/2026-11-26-rollout-core.json) |
| November 29 installed 39-tool Core27 and native plans recovered from fresh Windows/Kali clients | [Runtime rollout](docs/collaudo-core27-installato.md), [native plans](docs/collaudo-piani-nativi-installati.md) |
| Six file directions, **67,109,121 bytes per file**, independent destination hashes | [File acceptance](docs/collaudo-file-sei-direzioni.md) |
| Windows Stop, Kali explicit resume, original transfer UUID and verified blocks retained | [Stop and resume](docs/collaudo-stop-windows-ripresa-kali.md) |
| Windows-primary three-screen mouse, keyboard and all six text-clipboard directions | [Desktop qualification](docs/desktop-multinode-implementation.md) |

The [headless Kali receiver test](docs/collaudo-core-headless.md) used real Windows Codex; Ubuntu recovered the same job. [Distributed
recovery](docs/collaudo-recupero-triade.md) also preserved identifiers and approvals in isolated QA profiles, with origin loss emulated. The
earlier Windows nested-SSH timeout remains a documented limitation.

For the optional bridge, candidate [`c3d4587`](https://github.com/Daniele-Cangi/Vincula/commit/c3d45876c485971ea9707e35fa7c2fc4da3b3fd3)
passed 27 targeted Linux tests. Native Windows qualification ran 27 tests: **25 passed, two expected skips** for Linux-only `setsid` and
unavailable symlink privilege, zero failures or errors. These include SQLite snapshots, provider-tree cleanup and real MCP stdio fixtures.
[Windows qualification receipt](https://github.com/Daniele-Cangi/Vincula/pull/43#issuecomment-7291502214). This does not certify real
Discovery enrollment or installation of the Discovery provider on existing nodes.

### Distributed computing benchmarks

The [November 29 native CPU benchmark](docs/collaudo-benchmark-nativo.md) compares the same workload in nine measured cases: three
repetitions per mode, with identical data already on each node. Dataset transfer during these measurements was **0 bytes / 0 seconds**.

| Mode | Median total execution |
| --- | ---: |
| Ubuntu serial | 20.127 s |
| Ubuntu local parallel, three processes | 10.157 s |
| Ubuntu + Windows + Kali | 11.142 s |

Distributed execution was **1.81× faster than serial**, and took **9.70% longer than local parallel execution**. [Reproduction
protocol](docs/benchmark-native-tre-nodi.md) · [Structured results](docs/collaudi/2026-11-29-native-cpu-benchmark.json).

The [earlier cold-data benchmark](docs/benchmark-cpu-tre-nodi.md) included remote input transfers and is a separate comparison. Early
[two-node validation](docs/calcolo-distribuito.md) proved concurrent execution and correct results, without a reproducible timing
comparison. These CPU tests do not demonstrate universal speedup, pooled RAM/VRAM or GPU acceleration.

## Getting started with Core

This is a source-based setup, not yet an automatic fresh-machine installer. Prepare Python 3.10+, OpenSSH, reachable nodes and independently
verified host fingerprints. Follow the [registry](docs/registro-nodi.md) or [invitation](docs/node-enrollment.md) guide for identities and
routes. Configure only the roles each computer needs.

For a packaged Linux origin with an existing private Core catalog, run `vincula-core prepare-sdk` as its owner, then configure the
client once with command `/usr/bin/vincula-core` and arguments `["mcp-serve"]`. The optional [controller SDK](docs/controller-sdk.md)
uses an owner-local venv; it needs Python 3.10+ and `python3-venv`, and requires no local worker. Destination Ask/Full policies and
verified SSH routes remain authoritative. Receiving-only nodes do not need this SDK. The source-based alternative follows.

1. Create a Python environment and install the Core dependencies from the repository root:

   ```sh
   # Linux
   python3 -m venv work/vincula-mcp
   work/vincula-mcp/bin/python -m pip install -r agent/requirements.txt
   ```

   ```powershell
   # Windows PowerShell
   py -3 -m venv work/vincula-mcp
   .\work\vincula-mcp\Scripts\python.exe -m pip install -r agent\requirements.txt
   ```

2. For a **new destination runtime**, use its environment's interpreter to run
   `python -I -B agent/local_setup.py --profile full`, or choose `--profile ask`
   for exact-request approval. This [local setup](docs/local-core-setup.md) prepares
   the 27 helpers, database, stable local identity and owner policy in one command.
   Worker startup and authenticated SSH are separate: follow [authorized jobs](docs/lavori-mcp.md)
   or the [Linux service guide](docs/core-service.md). Existing managed installations
   use their update workflow; this fresh setup preserves them.
3. Configure the MCP client on each origin to launch the **absolute interpreter path**
   with `-B` and the **absolute path to `agent/server.py`**, over `stdio`. Use the required
   environment and route configuration in [MCP setup](docs/agent-mcp.md). Linux controller identities have a separate
   [setup guide](docs/controller-identity.md).
4. With the same interpreter, run `python -B agent/check.py` to check node discovery and
   status. Then verify an authorized native command and its result on the intended node.

## Vincula Desktop

| App | Runs on | Source and usage |
| --- | --- | --- |
| Windows Dock | Ubuntu / GTK 3 | [Source](outputs/Windows%20Dock), [guide](outputs/Windows%20Dock/LEGGIMI.txt) |
| Linux Dock | Windows / WinForms | [Source](outputs/Linux%20Dock), [guide](outputs/Linux%20Dock/LEGGIMI.txt) |

<a id="appunti-condivisi"></a>

### Managed mouse, keyboard and clipboard group

On Windows, open **Mouse e tastiera → Configura gruppo di schermi** to choose members and screen positions. Use **Avvia gruppo** to start
and **Ferma gruppo** to stop the managed session. Receivers require their graphical sessions and any local consent; on Ubuntu Wayland, grant
GNOME's input and clipboard request. The other Vincula app windows do not need to be open. Copy text, move to the destination screen and
paste normally.

The physically qualified layout is Ubuntu—Windows—Kali, with Windows primary. Other primary roles and graphical environments require further
qualification. Desktop consent and Core Ask/Full delegation are independent. Use file transfers for files, rather than text clipboard.
[Managed group, prerequisites and evidence](docs/desktop-multinode-implementation.md) · [Node catalog and layout](docs/catalogo-gui.md).

<a id="configurazione"></a>
<a id="avvio-dai-sorgenti"></a>

### Desktop setup and source builds

The app guides retain the **legacy two-PC** Ethernet, SSH, loopback VNC and input/clipboard profiles; their `Attiva/Disattiva condivisione`
controls describe that separate mode, not the managed group above. See [Ubuntu app setup](outputs/Windows%20Dock/LEGGIMI.txt), [Windows app
setup](outputs/Linux%20Dock/LEGGIMI.txt) and the [desktop backend](docs/desktop-backend.md). The direct Ethernet example is not a Core
requirement; other authorized networks can be used.

Launch GTK from the repository with `./"outputs/Windows Dock/windows-dock.py"`. For the Windows source build, use Windows PowerShell 5.1 and
the [WinForms build recipe in CI](.github/workflows/functional-tests.yml), including `System.Web.Extensions.dll`; follow [runtime
packaging](docs/catalogo-gui.md). Remote-display support and the managed input group have different platform prerequisites.

## Roadmap

[Vincula Monitor](docs/vincula-monitor.md) tracks the Windows monitoring
checkpoint, the seven dashboard areas and the telemetry planned for
adaptive distributed computing.

The target Vincula Professional experience is **install → discover → associate → use**. The owner confirms the controller identity and
grants Full access together when associating the computer. Full allows native execution with the worker account's OS permissions.
Core then provisions and verifies the connection and worker and makes the ready node available to already configured MCP agents.
The [multi-node plan](docs/piano-infrastruttura-multinodo.md) orders the remaining work:

1. Complete fresh-node setup with minimal operator intervention.
2. Evolve the Discovery bridge into verified pairing and Core provisioning, keeping its
   public contract adaptable and Discovery/Mobile repositories independent.
3. Make newly associated, ready nodes available without reconfiguring every MCP client.
4. Remove repetitive credential, runtime and capability setup for authorized agents.
5. Qualify interactive PTY/ConPTY on the installed workers.
6. Qualify operation independently of graphical login.
7. Consolidate updates, transfers, recovery and data-aware heterogeneous computing.

The acceptance test starts with a fresh fourth node and an already configured MCP session. After the owner associates the node once, the
agent should see it and run a native task. The test should also cover a second authorized origin and a later endpoint change. An isolated
virtual node can exercise the software flow before qualification on a new computer. An optional coordination skill can guide agents.

## Development and documentation

```sh
python -B -W error::DeprecationWarning -W error::ResourceWarning -m unittest discover -s agent -p 'test_*.py' -v
```

[Functional CI](https://github.com/Daniele-Cangi/Vincula/actions) covers Windows/Ubuntu and Python 3.10/3.14, MCP smoke tests and desktop
build checks. Physical-machine and graphical acceptance require the corresponding setup. Most detailed guides are currently in Italian. See
also [file-transfer plan](docs/large-file-transfers.md), [desktop coordinator](docs/desktop-coordinator.md) and [GUI
enrollment](docs/catalogo-gui.md).

<a id="componenti-esterni"></a>

## External components

Deskflow, Barrier, TigerVNC, TightVNC, x11vnc, OpenSSH and x2vnc are installed separately. The [managed Deskflow
engine](third_party/deskflow/README.md) includes the GNOME 50 clipboard changes; do not apply that patch twice. Separate [Deskflow 1.27.0
clipboard patch](outputs/Windows%20Dock/deskflow-gnome50-clipboard.patch) and [x2vnc 1.7.2
patch](outputs/Windows%20Dock/x2vnc-no-clipboard.patch) retain upstream licensing.

<a id="licenza"></a>

## License

Original Vincula code is [GPL-3.0-or-later](LICENSE). The x2vnc patch retains `GPL-2.0-or-later`; its [included license
text](outputs/Windows%20Dock/x2vnc-COPYING.txt) comes from the upstream distribution.
