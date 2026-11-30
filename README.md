# Vincula

**A shared operational environment for people, AI agents and distributed computing.**

Vincula connects multiple Windows and Linux computers into a shared operational environment. People can share input devices, clipboard and files across their computers; AI agents can discover enrolled nodes, inspect their resources and available tools, execute native programs, move data, distribute independent workloads and recover results after a disconnection. The aim is to remove repeated infrastructure setup and context switching, so an authorized agent can use the available machines without being told how to connect for every new project.

Vincula is not an AI model or an agent framework. It provides an execution and coordination layer through the Model Context Protocol (MCP), while the connected agent decides how to approach its task. Codex has been used in real-machine acceptance tests; other MCP-compatible clients can integrate through the same interface, subject to their own client compatibility and approval policies.

This repository contains two complementary components:

| Component | Purpose |
| --- | --- |
| **Vincula Core** | Node discovery, authenticated remote execution, persistent jobs, distributed batches, reusable capabilities, file access and recovery. |
| **Vincula Desktop** | Remote desktop, machine status, file transfers, shared mouse, keyboard and clipboard. Managed three-node input and clipboard sharing has been installed and physically qualified with Windows as the primary. |

## Project status — 30 November 2026

The latest documented installed Core uses 27 runtime helpers and exposes 39 MCP tools through fresh client sessions on three physical computers (Ubuntu, Windows and Kali Linux). The stable source baseline includes the CPU benchmark and destination-owner setup APIs. Existing open clients and installed helpers do not necessarily include every subsequent source change.

| Milestone | Documented status |
| --- | --- |
| Native execution and resource-aware plans | Installed on all three PCs; native Python/PowerShell, plan recovery across origins and exact results verified. [Runtime rollout](docs/collaudo-core27-installato.md) · [Native plans](docs/collaudo-piani-nativi-installati.md) |
| Managed desktop group | Merged and deployed; three physical screens with Windows primary, six clipboard directions confirmed by the operator. [PR #26](https://github.com/Daniele-Cangi/Vincula/pull/26) · [Desktop qualification](docs/desktop-multinode-implementation.md) |
| Large-file transfers | Six physical directions completed with 67,109,121 bytes per file and independently verified destination hashes. [Transfer acceptance](docs/collaudo-file-sei-direzioni.md) |
| Transfer recovery | Stop from Windows and explicit resume from Kali using the original transfer identity; already verified blocks were not recopied. [Stop and resume](docs/collaudo-stop-windows-ripresa-kali.md) |
| Node setup | Shared origin setup in CLI/desktop and destination-owner access plan/apply merged; a complete one-step bootstrap is still missing. [PR #36](https://github.com/Daniele-Cangi/Vincula/pull/36) · [Owner access](docs/node-owner-access.md) |
| Distributed CPU | Correct results in physical two-node and three-node runs; local parallel and distributed baselines are compared below. [Latest benchmark](docs/collaudo-benchmark-nativo.md) |
| Discovery integration | Optional read-only bridge adds a fortieth source-level tool through a versioned public contract. Targeted Linux and native Windows qualification pass after the earlier failures were corrected; see [PR #43](https://github.com/Daniele-Cangi/Vincula/pull/43) and the [bridge contract](docs/discovery-core-bridge.md). Deployment to existing installations and automatic provisioning remain separate. |

The current product direction is **Professional first**: make the shared infrastructure easy to adopt for individuals, developers and small teams, with one initial choice of Ask or Full for authorized resources. Enterprise administration is a future extension, not an implemented edition. Discovery and Mobile are separate companion research projects for simplified enrollment, network intelligence and additional device capabilities; they are not yet part of a unified Core installation.

The target experience is **install → associate → authorize → use**: a newly added computer should become usable by authorized agents without repeated SSH, credential, runtime or project-specific configuration.

## Architecture

```mermaid
flowchart TD
    A["AI agent / MCP client"] --> M["Vincula MCP server (local)"]
    M --> R["Local node registry"]
    M --> U["Ubuntu worker"]
    M -->|SSH| W["Windows worker"]
    M -->|SSH| K["Kali Linux worker"]
    U --> UJ["Local jobs, tools and files"]
    W --> WJ["Local jobs, tools and files"]
    K --> KJ["Local jobs, tools and files"]
```

This example uses Ubuntu as the controller. Windows and Kali can also originate requests using their own local MCP server and configured routes. Every enrolled computer has a persistent identity (UUID). SSH routes are specific to the originating computer; the registry is not a globally replicated database.

The destination worker executes under its own operating-system account, applies local permissions and records job state and results. Jobs can continue after the controller disconnects. A receiving-only Linux node does not require a local AI model, a running Codex client, a graphical session or an outgoing SSH identity.

Vincula Core uses Python, SQLite, OpenSSH and MCP over standard input/output. The desktop clients use Python/GTK 3 on Ubuntu and C#/WinForms on Windows, with separate remote-display and input-sharing engines.

<a id="vincula-agent-infrastructure"></a>

## Vincula Core

### What an agent can do

| Capability | Interface / documentation |
| --- | --- |
| Discover enrolled nodes and read CPU, memory, OS and availability | `list_nodes`, `get_node_status` — [Node discovery](docs/agent-mcp.md) |
| Observe optional Discovery associations and existing Core links | `get_discovery_info` — [Discovery bridge](docs/discovery-core-bridge.md) |
| Execute registered programs or new commands and arguments | `start_job`, `execute_process` — [Jobs](docs/lavori-mcp.md), [native execution](docs/native-process-mcp.md) |
| Read job state, output and exit codes; request cancellation | `read_job`, `read_process`, `stop_job` — [Jobs](docs/lavori-mcp.md) |
| Discover installed commands and maintain catalog-based sessions | `discover_tools`, `open_shell`, `send_shell_command` — [Sessions](docs/sessioni-mcp.md) |
| Browse, read and transfer files within configured roots, including between remote nodes | `list_file_roots`, `request_file`, `transfer_file` — [File access](docs/file-mcp.md) |
| Run independent tasks in parallel on different computers | `submit_batch`, `get_batch` — [Distributed batches](docs/calcolo-distribuito.md) |
| Assign prepared native commands using fresh resources and shared local admission | `get_node_resources`, `submit_execution_plan`, `get_execution_plan`, `stop_execution_plan` — [Resource-aware plans](docs/resource-scheduling.md) |
| Transfer large files with bounded blocks, checkpoints and explicit owner opt-in | `get_large_file_info`, `start_large_transfer`, `advance_large_transfer`, `get_large_transfer`, `stop_large_transfer`, `resume_large_transfer`, `cleanup_large_transfer` — [Protocol](docs/large-file-protocol.md), [remaining plan](docs/large-file-transfers.md) |
| Queue autonomous copies on a Linux Core worker | `get_copy_runtime_info`, `prepare_large_copy`, `start_large_copy_run`, `get_large_copy_run`, `stop_large_copy_run` — [Runtime, opt-in and limits](docs/core-copy-runtime.md) |
| Discover and invoke versioned, parameterized software adapters | `discover_capabilities`, `submit_capability`, `get_capability_run` — [External capabilities](docs/capacita-mcp.md) |
| Recover existing distributed plans and results from another reachable node | [Runtime recovery](docs/recupero-runtime.md) |
| Run a Linux worker independently of desktop login | [Core service](docs/core-service.md) |
| Use an OS-managed outgoing SSH identity on Linux controllers | [Controller identity](docs/controller-identity.md) |
| Add nodes through verified public invitations using the GUI or local JSON CLI | [Node enrollment](docs/node-enrollment.md), [registry](docs/registro-nodi.md) |

The current [MCP server](agent/server.py) exposes 40 tools, including optional local Discovery inspection. The bridge reads an installed provider through its versioned JSON contract and observes existing D8 links; it does not grant Core execution or convert discovery addresses into SSH routes. Enrollment, service installation and local policy configuration are still separate operator-facing functions. Resource budgets govern declared admission; CPU, RAM and GPU OS hard limits are not enforced. Large-file transfers and the new [Linux Core copy runtime](docs/core-copy-runtime.md) are disabled by default. The manual protocol uses bounded advancement calls; the Core runtime owns the copy after its MCP client closes. Automatic relaunch after an uncertain crash and a Windows headless outgoing provider remain future work. Source changes do not imply installation on existing nodes.

The next product milestone is one flow for professionals and small teams: add a computer, associate it, authorize Ask or Full, and make it usable by an agent without repeated SSH, credential or runtime configuration. The [multinode plan](docs/piano-infrastruttura-multinodo.md) tracks this work, PTY/ConPTY and login-independent operation. Native commands remain available without program preregistration or a mandatory orchestration framework.

### Example workflow

An agent receives a request to analyze a dataset using the available computers. It discovers nodes, checks the relevant tools and capabilities, chooses the inputs and workload partitions, submits the jobs and collects their results. Vincula provides the execution and transport mechanisms; workload decomposition and semantic interpretation remain the responsibility of the agent or application.

Jobs and plans have stable identifiers. Repeating the same request with the same identifier retrieves or resumes the existing submission rather than blindly creating a new one. Replicated manifests allow a different origin to recover existing jobs; native plans also support explicit idempotent submission recovery against the original authority and history. This is not automatic coordinator failover or a global exactly-once guarantee.

### Access model and security boundary

Use Vincula only on systems you own or are authorized to administer.

The destination operator chooses the local access policy. The Professional design favors an initial explicit delegation rather than repeating approval for each already authorized operation:

- **Ask:** new jobs require approval on the destination; native process approval is tied to the exact request manifest.
- **Full:** authorized jobs can run without individual confirmation.
- **Native execution:** an independent, explicit opt-in permits new executable/argument combinations without preregistering each command. Existing installations do not gain this permission automatically on update.

Full access with native execution enabled grants substantial control within the worker account's normal OS permissions. It is **not an OS sandbox**, does not automatically elevate privileges, and does not enforce structured file-root grants against arbitrary native programs. Client-side AI approval policies still apply independently.

SSH authentication uses operator-configured routes and verified host keys. Linux controllers can use a dedicated system-managed identity so that the AI client need not handle private keys or interactive passphrases. Private keys are not included in node invitations. Persistent local job history records requests, execution state, output and exit codes. This is operational traceability, not a complete per-user enterprise audit; Full is a deliberate delegation of the worker account's authority.

See [native process execution](docs/native-process-mcp.md), [controller identity](docs/controller-identity.md) and [runtime recovery](docs/recupero-runtime.md) for guarantees and limitations.

## Platform support and validation

| Platform | Core | Desktop |
| --- | --- | --- |
| Ubuntu Linux | Controller and worker tested; managed controller identity and Linux service available | Windows Dock (GTK 3) |
| Windows | Controller and worker tested in the normal user context | Linux Dock (WinForms) |
| Kali Linux | Controller and worker tested; receiving service verified after reboot and local disk unlock | Qualified participant in the managed desktop group; no separate Kali desktop application qualification |
| macOS | Not currently supported | Not currently supported |

The installed Windows worker still uses an Interactive/Limited scheduled task; the headless Windows controller is not yet qualified. Ubuntu's installed worker uses a user service. Kali's receiving service was tested after reboot and disk unlock; its newer outgoing identity has not been revalidated after a fresh reboot. These results do not imply unattended startup of every role on every platform.

### Three-node execution matrix

The November 26 rollout used actual MCP sessions and executed a new program from each origin on every destination. All nine checks verified the expected log and intentional exit code `7`.

| Origin / destination | Ubuntu | Windows | Kali |
| --- | --- | --- | --- |
| Ubuntu | Pass | Pass | Pass |
| Windows | Pass | Pass | Pass |
| Kali | Pass | Pass | Pass |

Windows passed in an Interactive/Limited user task; the earlier nested-SSH execution attempt timed out. The later November 29 rollout verified the 39-tool installed runtime and native execution on all three PCs. Two native plans recovered their original results from fresh clients on Kali and the actual Windows worker. The nested-SSH timeout remains a separately documented limitation.

- [November 26 rollout report](docs/collaudo-rollout-core.md) and [structured test receipts](docs/collaudi/2026-11-26-rollout-core.json).
- [Headless Kali receiver test](docs/collaudo-core-headless.md): real Windows Codex executed a new program after a Kali reboot and local encrypted-disk unlock, without a graphical user login; Ubuntu recovered the same job.
- [Distributed recovery test](docs/collaudo-recupero-triade.md): batch and capability recovery across three physical machines in isolated QA profiles, preserving original identifiers and pending approvals. Origin unavailability was emulated in this test.
- [Installed Core27 rollout](docs/collaudo-core27-installato.md) and [native plan acceptance](docs/collaudo-piani-nativi-installati.md).
- [Six-direction large-file acceptance](docs/collaudo-file-sei-direzioni.md): 402,654,726 logical payload bytes in total, verified hashes, publication and cleanup. An initial Windows lock-permission failure required explicit owner-local recovery; the source fix is separate from deployment.
- [Cross-origin Stop and resume](docs/collaudo-stop-windows-ripresa-kali.md): application-level epoch fencing and explicit recovery, not proof of immediate cessation of network traffic or autonomous crash recovery.
- [Functional CI](https://github.com/Daniele-Cangi/Vincula/actions): Windows and Ubuntu, Python 3.10 and 3.14, runtime tests, MCP smoke tests and desktop source/build checks. [Last validated main baseline](https://github.com/Daniele-Cangi/Vincula/actions/runs/46316290356).

### Distributed computing benchmarks

Early [two-node Ubuntu/Windows validation](docs/calcolo-distribuito.md) demonstrated simultaneous execution of independent parts and correctness against a local result. The public report does not provide a reproducible timing comparison for that early Ethernet trial.

The November 29 [native CPU benchmark](docs/collaudo-benchmark-nativo.md) compares serial Ubuntu, three parallel processes on Ubuntu and independent parts on Ubuntu, Windows and Kali, with identical inputs prepositioned on the nodes. All nine measured cases match the independent oracle.

| Execution mode | Median execution total |
| --- | ---: |
| Ubuntu serial | 20.127 s |
| Ubuntu local parallel | 10.157 s |
| Three-node distributed | 11.142 s |

Distributed execution was **1.81× faster than serial execution** in this scenario. The distributed run took 9.70% longer than local parallel execution. No dataset transfer was measured in these cases. See the [reproduction protocol](docs/benchmark-native-tre-nodi.md) and [structured results](docs/collaudi/2026-11-29-native-cpu-benchmark.json).

#### Earlier cold-data benchmark — 22 November

The earlier benchmark split an identical Python CPU workload across three physical computers, including the transfer of remote inputs. Twelve cases (three repetitions per mode) produced the same canonical result.

| Execution mode | Median compute time | Median end-to-end time |
| --- | ---: | ---: |
| ASUS / Ubuntu | 19.974 s | 20.491 s |
| Lenovo / Windows | 11.144 s | 28.191 s |
| X260 / Kali | 20.427 s | 41.490 s |
| Three-node distributed | 8.799 s | 24.637 s |

Distributed computing reduced the critical compute time from 11.144 s on the fastest serial node to 8.799 s. With inputs initially on Ubuntu, the distributed end-to-end time was nevertheless longer than local Ubuntu execution. The earlier and newer tests show why workload partitioning, data locality, network and coordination costs matter. Neither proves universal speedup, shared RAM/VRAM or GPU acceleration. The goal is to select the most useful available resources, including workloads that need different operating systems or hardware, rather than distribute every task.

[Benchmark methodology, raw records and reproducible workload](docs/benchmark-cpu-tre-nodi.md).

## Getting started with Core

Prerequisites: a supported Windows or Linux system, Python 3.10 or newer, OpenSSH and access to the intended nodes. The repository contains source code; external components, SSH credentials, host-key pins and node-specific configuration must be prepared locally.

1. Set up key-based SSH access to the destination computers and verify host fingerprints independently. Configure the [node registry](docs/registro-nodi.md) or use [public node invitations](docs/node-enrollment.md).
2. Create a Python environment on the computers that will run MCP or workers.

   Linux:

   ```sh
   python3 -m venv work/vincula-mcp
   work/vincula-mcp/bin/python -m pip install -r agent/requirements.txt
   ```

   Windows (PowerShell):

   ```powershell
   py -3 -m venv work/vincula-mcp
   .\work\vincula-mcp\Scripts\python.exe -m pip install -r agent\requirements.txt
   ```

3. On each destination, use its environment's Python interpreter to run `python agent/jobs.py init`, then prepare and start its worker as described in [authorized jobs](docs/lavori-mcp.md). Choose the access policy locally. Start with `ask` and enable general execution only when you intend to grant that capability.
4. Configure your MCP client to launch the absolute path of the environment's Python interpreter with `-B` followed by the absolute path of `agent/server.py`, using the `stdio` transport. This prevents bytecode caches from changing a verified Core source release. See [MCP setup](docs/agent-mcp.md) for the required environment and SSH configuration.
5. Run `python -B agent/check.py` with the same interpreter to validate node discovery and status without writing bytecode caches in the source release. For a boot-managed Linux receiver or a desktop-independent controller, follow the separate [Core service](docs/core-service.md) and [controller identity](docs/controller-identity.md) guides.

The [installed three-node runtime report](docs/collaudo-core27-installato.md) records the Core27 rollout, fresh MCP clients and native execution checks, with the remaining acceptance work stated separately.

## Vincula Desktop

The original two-computer desktop workflow and the managed multi-node input-sharing group remain independent of Core execution.

| Application | Runs on | Source | Guide |
| --- | --- | --- | --- |
| Windows Dock | Ubuntu | [Python / GTK 3](outputs/Windows%20Dock) | [Setup and usage (Italian)](outputs/Windows%20Dock/LEGGIMI.txt) |
| Linux Dock | Windows | [C# / WinForms](outputs/Linux%20Dock) | [Setup and usage (Italian)](outputs/Linux%20Dock/LEGGIMI.txt) |

The applications expose remote status, transfers, script execution, remote desktop and input sharing. Both also include node catalog, invitation and verification interfaces. Importing an invitation registers a node; the separate authenticated check does not by itself establish running-worker or desktop readiness.

The managed desktop backend was merged in [PR #26](https://github.com/Daniele-Cangi/Vincula/pull/26) and deployed across Ubuntu, Windows and Kali. The operator confirmed mouse, keyboard and all six clipboard directions in the Windows-primary layout. A separate desktop SFTP transfer of 1 GiB completed with a matching hash while input sharing was stopped. A dedicated Kali desktop application, arbitrary primary layouts and broader graphical-session qualification remain separate. [Multi-node desktop implementation and evidence](docs/desktop-multinode-implementation.md).

<a id="appunti-condivisi"></a>

### Shared clipboard

Open **Linux Dock on Windows** to start sharing. Once connected, copy text, move the pointer to the other screen and paste using `Ctrl+V` or the destination application's Paste command. Text clipboard synchronization is bidirectional.

In **Mouse e tastiera** (Mouse and keyboard), change the Ubuntu screen's position even while sharing is active; the session reconnects automatically. Linux Dock remembers layout, clipboard and auto-start preferences. **Disattiva condivisione** (Disable sharing), next to **Desktop remoto**, stops sharing and suspends automatic reconnection until the application is reopened or sharing is manually re-enabled. Use **Trasferimenti** for individual files.

Barrier 2.4 may clear Ubuntu's local clipboard when its session starts, even with clipboard synchronization disabled.

<a id="configurazione"></a>

### Direct Ethernet configuration (existing two-PC desktop workflow)

These are the original example settings for the optional desktop pair, not a requirement for the general Core network. Other enrolled nodes can use their own reachable SSH routes.

1. Assign direct Ethernet addresses, for example `192.168.77.1/24` on Ubuntu and `192.168.77.2/24` on Windows.
2. Configure OpenSSH on both computers with key authentication, and verify the host key fingerprints on the computers themselves. The example uses port `2222` on Ubuntu's cable interface. For Windows Dock, save the verified Windows public host key in `outputs/Windows Dock/host.known_hosts`, in the format `192.168.77.2 ssh-ed25519 <verified public host key>`. The app looks for `~/.ssh/id_ed25519_windows_dock`. Its guide describes environment overrides for addresses and accounts.
3. For Linux Dock, configure the `linux-dock` alias in `%LOCALAPPDATA%\Linux Dock\ssh_config`. Set the Linux address, port, account, authentication key and verified known-hosts file. Use `StrictHostKeyChecking yes`, `BatchMode yes` and `IdentitiesOnly yes`.
4. For remote desktop, configure authenticated VNC servers on loopback port `5909` and install compatible viewers. Windows Dock looks for TigerVNC under `~/.local/share/linux-dock/vnc/bin/`. Linux Dock looks for TightVNC Viewer under `%LOCALAPPDATA%\Linux Dock\vnc-package\PFiles\TightVNC\`. Prepare each local VNC profile with restricted access.
5. For input sharing from Windows, use Deskflow 1.27 in `%LOCALAPPDATA%\Linux Dock\input-engine\deskflow-1.27.0-win-x64-portable`. On Ubuntu/X11, install Barrier 2.4 and place its client at `~/.local/share/linux-dock/vnc/bin/barrierc`. Install [receive-input.sh](outputs/Linux%20Dock/receive-input.sh) as an executable at `~/.local/share/linux-dock/vnc/receive-input`. Configure Deskflow and Barrier TLS profiles with mutually verified fingerprints. Deskflow listens on `127.0.0.1:24800`; reverse SSH forwarding exposes port `24801` on Ubuntu loopback.
6. On Wayland, use Deskflow with libportal 0.10 or later for mouse, keyboard and text clipboard sharing, and grant clipboard access in GNOME. The application guides describe the receiver and Ubuntu-primary configuration. Remote desktop from Windows to Ubuntu uses the X11 VNC server.

<a id="avvio-dai-sorgenti"></a>

### Launch Desktop from source

On Ubuntu, install Python 3, GTK 3 and the OpenSSH client, then run from the repository root:

```sh
./"outputs/Windows Dock/windows-dock.py"
```

On Windows, run from the repository root using **Windows PowerShell 5.1**:

```powershell
$dest = Join-Path $env:LOCALAPPDATA 'Linux Dock'
[void][IO.Directory]::CreateDirectory($dest)
$source = [IO.File]::ReadAllText((Resolve-Path 'outputs/Linux Dock/LinuxDock.cs').Path)
Add-Type -TypeDefinition $source -OutputType WindowsApplication `
  -ReferencedAssemblies 'System.dll','System.Core.dll','System.Drawing.dll','System.Windows.Forms.dll','System.Web.Extensions.dll' `
  -OutputAssembly (Join-Path $dest 'Linux Dock.exe')
Copy-Item 'outputs/Linux Dock/linux-dock.ico' $dest
Copy-Item 'outputs/Linux Dock/linux-dock-icon.png' $dest
& (Join-Path $dest 'Linux Dock.exe')
```

## Roadmap and known limitations

The [multi-node infrastructure plan](docs/piano-infrastruttura-multinodo.md) tracks remaining work. The next priorities follow the Professional product goal of minimizing repeated operator setup:

- Complete the optional Discovery bridge, then integrate authenticated pairing, endpoint changes, revocation and provisioning into Core. The present bridge draft is not an execution route or a finished installer.
- Unify installation, owner authorization and runtime/transport configuration; make newly enrolled nodes available to authorized agents without manually repeating the origin-specific catalog setup.
- Extend native execution with interactive PTY/ConPTY and incremental input. Existing native jobs are noninteractive and catalog sessions are not a universal terminal.
- Qualify login-independent Windows and Ubuntu operation and revalidate Kali's managed controller after a fresh boot.
- Consolidate the deployed desktop group, installation, layout support and graphical consent ([desktop backend](docs/desktop-backend.md)).
- Qualify autonomous large-file copies on the installed physical network, explicit recovery and runtime updates; improve data-aware scheduling and real heterogeneous CPU/GPU/NPU workload testing.
- Qualify additional MCP clients and integrate the separate Android/mobile runtime and its capability interface. Do not infer GPU/NPU availability or speedup from CPU tests.

The main product acceptance test is to add an unprepared fourth computer, associate and authorize it once, then let an agent in a new project discover and execute a real task on it. Repeat from another authorized origin and after an endpoint change. These are future acceptance criteria, not a completed test.

Vincula does not currently provide an integrated LLM, pooled hardware memory, transparent distributed GPU training, automatic coordinator election or a globally consistent execution guarantee. A connected agent can build higher-level workflows on top of the infrastructure.

## Development

Run the runtime test suite with the project's Python environment:

```sh
python -W error::DeprecationWarning -W error::ResourceWarning -m unittest discover -s agent -p 'test_*.py' -v
```

See the [CI workflow directory](.github/workflows) and [functional test runs](https://github.com/Daniele-Cangi/Vincula/actions). Tests involving actual computers, credentials, display servers or external engines require the corresponding local setup.

## Documentation

Most detailed setup and validation guides are currently written in Italian; this English README provides the project overview.

| Area | Guide |
| --- | --- |
| MCP setup | [Discovery and status](docs/agent-mcp.md) |
| Node configuration | [Registry](docs/registro-nodi.md) · [Enrollment](docs/node-enrollment.md) · [Destination-owner access](docs/node-owner-access.md) |
| Workloads | [Jobs](docs/lavori-mcp.md) · [Native processes](docs/native-process-mcp.md) · [Sessions](docs/sessioni-mcp.md) |
| Data and capabilities | [Files](docs/file-mcp.md) · [Large-file protocol](docs/large-file-protocol.md) · [Autonomous copy runtime](docs/core-copy-runtime.md) · [Capabilities](docs/capacita-mcp.md) · [Batches](docs/calcolo-distribuito.md) · [Resource-aware scheduling](docs/resource-scheduling.md) |
| Reliability | [Runtime recovery](docs/recupero-runtime.md) · [Core service](docs/core-service.md) · [Controller identity](docs/controller-identity.md) |
| Desktop | [Catalog](docs/catalogo-gui.md) · [Coordinator](docs/desktop-coordinator.md) · [Backend](docs/desktop-backend.md) |
| Project status | [Roadmap](docs/piano-infrastruttura-multinodo.md) · [Core27 rollout](docs/collaudo-core27-installato.md) · [Native plans](docs/collaudo-piani-nativi-installati.md) · [File directions](docs/collaudo-file-sei-direzioni.md) · [Native CPU benchmark](docs/collaudo-benchmark-nativo.md) · [Earlier cold-data CPU benchmark](docs/benchmark-cpu-tre-nodi.md) |

<a id="componenti-esterni"></a>

## External components

Deskflow, Barrier, TigerVNC, TightVNC, x11vnc, OpenSSH and x2vnc are installed separately. The [x2vnc patch](outputs/Windows%20Dock/x2vnc-no-clipboard.patch) applies to x2vnc 1.7.2. The [included GPL text](outputs/Windows%20Dock/x2vnc-COPYING.txt) comes from the x2vnc distribution. The [GNOME 50 clipboard patch](outputs/Windows%20Dock/deskflow-gnome50-clipboard.patch) applies to Deskflow 1.27.0 under Deskflow's license.

The [managed multi-node desktop engine](third_party/deskflow/README.md) has been merged and deployed on the three test computers; see [implementation status and remaining validation](docs/desktop-multinode-implementation.md). The managed patch already includes the GNOME 50 clipboard changes and must not be applied twice. Deployment and qualification of further environments remain separate.

<a id="licenza"></a>

## License

Original Vincula code is distributed under the [GNU General Public License v3.0 or later](LICENSE) (`GPL-3.0-or-later`).

The x2vnc patch retains `GPL-2.0-or-later`. Its [license text](outputs/Windows%20Dock/x2vnc-COPYING.txt) is included alongside the patch.
