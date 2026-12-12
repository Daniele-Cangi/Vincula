# Core JSON ingress for node association

`jobs.py core-stdin` is an opt-in, single-request entrypoint for the upcoming
Core-specific SSH association flow. It reuses the installed worker's JSON
dispatcher and `wire_framing` format. It creates no listener, daemon, queue,
program registry or alternative authorization system.

The SSH original command must be exactly `vincula-core-json-v1`. One existing
length-prefixed UTF-8 JSON frame is read from stdin; one JSON `result` or `error`
is returned. Completion does not depend on stdin EOF. A second frame is not
dispatched. Request and response limits are the existing direct-execution
transport limits. Duplicate object keys, non-finite numbers, invalid UTF-8,
unknown actions and owner CLI actions are rejected.

All ordinary JSON actions delegate to `jobs.dispatch`: jobs, native processes,
resource observations, plans, file requests, capability runs, inventory,
durable command sessions and copy metadata. Owner operations such as `init`,
`mode`, `approve`, `register`, policy setters and worker lifecycle operations
are not exposed. A missing runtime is not initialized.

For the read-only request `{"action":"node-info"}`, the destination binds its
own service catalog in the forced command with `jobs.py core-stdin --catalog
/absolute/path/nodes.json`. This request takes no other fields. It reports the
canonical node UUID and OS family, the runtime state UUID, the Ask/Full mode,
whether native execution is enabled, and the worker generation and freshness
when a worker has been observed. Policy and worker status come from one
read-only database snapshot. Enrollment must compare the result with the Core
identity bound to the Discovery association and the expected policy through
the authenticated SSH route.

The controller's local `professional.py runtime-verify` operation joins this
observation to a live D9 session and revalidates the Discovery grant using the
operation UUID in the reviewed setup plan. It uses the plan's verified Ed25519
pin and tests for the expected Core and state UUIDs, Full native execution and
a fresh compatible worker. It returns the verified worker generation. It
expects the plan, pin and state UUID to come from the trusted owner setup
handoff. Discovery's signed grant alone does not attest those Core inputs.
`runtime-activate` performs the same verification, then publishes the
origin-local route and host pin through the existing catalog transaction.
Exact retries reuse the original operation and catalog entry. A route with
`ssh.core_state_id` selects the fixed Core SSH commands. The server reloads
the catalog on each call, so open MCP sessions can see and use a newly
activated node. It checks node identity and worker freshness for inventory.
CPU, RAM and GPU observations remain available through `get_node_resources`.
Core requests that use the job database check the pinned state UUID inside
their destination transaction before applying operations.

## One-association Core handoff

`core pair-core` opens a Discovery session and a temporary HTTPS listener.
It writes a private ticket containing the D9 code, the pinned TLS certificate
and a session token. The owner presents that ticket to `receiver join` via
stdin. The receiver verifies the listener certificate before using D9 and
receives the controller's public SSH key and approved release digest only
after Discovery confirms the exact session and node.

The Linux receiver verifies its local package, prepares the runtime in Full,
installs the restricted controller key and ensures a live worker. It sends its
public receiver offer back over the same authenticated channel. The controller
uses the original session UUID for the Discovery provision grant, verifies the
offer over pinned OpenSSH and publishes the route to the running MCP catalog.
Exact repeats of a submitted offer are accepted within the session. The
controller removes its private ticket when the operation finishes.

The combined loopback qualification uses real HTTPS, Discovery and OpenSSH,
a fresh receiver runtime and an MCP session opened before pairing. The Linux
installer links Vincula's managed key file before the fixture starts the
listener. The fixture verifies that an authorization from the original key
file still works. The [desktop add-node flow](professional-discovery.md#aggiungi-un-nodo-da-desktop)
uses the same ticket. [Python TLS API](https://docs.python.org/3/library/ssl.html)

## Linux receiver preparation

The bundled `receiver prepare` command takes the owner's selected profile
and an authenticated controller public key from the enrollment flow. It
resumes the existing owner-local setup and publishes the key in the private
`core-authorized-keys` file under the runtime. When given the destination's
public host key and listener endpoints, it returns a public `receiver_offer`
with the invitation and state UUID for the controller. Transfer that object
through the authenticated enrollment handoff. The rest of the response is
for the local installer.

The Linux installer can link the managed file with `install --link-openssh`.
It verifies the configuration and leaves listener lifecycle to the OS or
operator. Each managed key uses `restrict` and fixes the command
to the Core receiver with that runtime's state UUID. The owner can revoke a
specific key and leave other controller entries in place. The managed file
is separate from personal SSH authorization files. The foreground
`receiver serve` command also starts the prepared worker. Persistent startup
uses the platform service installer. [OpenSSH key options](https://man.openbsd.org/sshd#AUTHORIZED_KEYS_FILE_FORMAT)

Ask/Full is read on the destination by the same backend as before. Full permits
arbitrary native process argv without registering a program. Ask queues that
same request as pending until the destination owner approves its exact digest.
The origin's profile is not a request field and cannot promote the destination.
This entrypoint adds no sandbox and does not change the OS account's privileges.

An error or lost SSH reply does not prove that the request had no effect.
Keep its original job/plan/request UUID and immutable manifest; inspect its
outcome or use the existing operation-specific idempotent retry rules. Never
generate another execution ID just because a reply was lost or exceeded a
response limit.

<a id="binary-large-file-transfers"></a>

## Binary file transfers

Large-file tools and ordinary `transfer_file` requests use
`vincula-core-transfer-v1` for paired nodes. The receiver
reads one bounded `transfer_wire` frame, checks the recorded Core state UUID
and controller-key binding, verifies the payload hash, and checks the actual
state again inside the destination transaction. MCP and autonomous copy use
the same binary block format and existing owner policies. Copy binding
metadata uses the JSON command. On Windows the binary request has an outer
length prefix so the PowerShell launcher can forward the complete frame
without waiting for EOF. Replies use the same binary frame on both systems.

Ordinary transfers keep the existing export and import request UUIDs, folder
grants, Ask/Full policy, and 64 MiB limit. The destination stages the bytes
for the approved request and pins the source size and SHA-256. A retry with
the original transfer UUID can replay blocks already delivered. The final
checksum is verified before publication, and an existing destination file
is protected against overwrite. A paired SSH key exchanges bounded blocks
using those request IDs. SFTP remains available at legacy endpoints.

### Windows file ownership

Ordinary imports on Windows create the publication inode with the SID of
the authenticated account as owner. Windows still inherits the DACL of
the destination directory. This keeps inherited `OWNER RIGHTS` entries
usable when the publishing SSH process uses an elevated token and the
worker uses the limited token of the same account. The SHA-256 check,
atomic publication and overwrite protection use the existing request.
[Windows file security and access rights](https://learn.microsoft.com/en-us/windows/desktop/FileIO/file-security-and-access-rights).

On the physical Lenovo, an MCP job created a fixture under the existing
QA grant. The previous and candidate commit functions each published the
same 262,185-byte payload using isolated request databases and the real
elevated SSH process. The files had identical DACLs. The previous file
was owned by the Administrators group, and the original limited worker
received `PermissionError`. The candidate file was owned by the account,
and the same worker read its SHA-256
`5590106aa6b6d0b9c612451e927e35ba98dc724f38df86eca625e93b3d39e801`.
Worker receipt `cbd245d3-c652-4be8-8ff1-7c50ff8baf85` exited with code 0.
The 33 targeted Windows tests passed and the fixture was removed. The
candidate helpers were exercised in isolation from the installed runtime.

Release `80854ec` was then activated on the Lenovo while its worker was
idle. The installed helper digests matched the release manifest. From
Ubuntu, the ordinary MCP route published a 262,178-byte file into a fresh
folder created by the limited Windows worker, with its normal inherited
permissions. The worker read the matching SHA-256, and calling
`transfer_file` again with the same UUID returned the original receipt.
Both test folders were removed. The new Lenovo MCP sessions exposed 50
tools and reached the three PCs. [Activation and transfer receipts](collaudi/2026-12-12-windows-publication-rollout.json).

On Kali, two isolated Core profiles used a real OpenSSH listener on loopback
with a pinned host key and a managed controller key. The 4,194,311-byte
upload waited for import approval and the 4,194,314-byte download waited
for export approval. Both published files matched the source SHA-256.
A repeated MCP request returned the original receipt in both directions.
The installed OpenSSH service and its forwarding policy stayed in place.

The candidate `747ba28` also passed the same exchange between physical
Ubuntu and Kali over Wi-Fi. Each computer used an isolated Core profile.
Kali's temporary listener accepted the Ubuntu address and a dedicated
controller key. The upload and download matched their source SHA-256,
required the expected Ask approval on Kali and returned the original receipt
on retry. The listener and its test keys were retired after the exchange.

After a Windows Core upgrade, activation refreshes recognized managed
launchers once the worker is available. The refresh preserves every
controller key and its binding. The streaming launcher removes the
Windows transfer length prefix before forwarding the binary frame, so
a restored worker receives the same input as before.

The [Windows qualification on Python 3.10 and 3.14](https://github.com/Daniele-Cangi/Vincula/actions/runs/47387606014)
replaced a previous launcher after successful activation and preserved the
original entry when the candidate worker was rolled back. In both cases,
an isolated S4U task ran a native job in Windows session 0. The PowerShell
test also transferred a full-size binary block to a test process that
accepts only the previous worker's arguments. Deployment on the physical Lenovo is a
separate check.

An isolated Linux OpenSSH trial published a 4,194,877-byte file after reading
and writing both blocks through the fixed Core command. The source and
published SHA-256 matched. The receiver rejected a request for a different
Core state UUID. The Windows test exercises the PowerShell launcher and a
full-size block on the Windows runner.

## Qualification and remaining integration

The automated tests use temporary runtimes and real child workers on the host
running the suite. They verify Ask waiting for owner approval, Full execution
of unregistered Python argv, logs and exit code 7, stable rereads and UUID
replay, rejected changed manifests, bounded frames, one dispatch without EOF,
rejection of administrative payloads and no initialization of a missing node.
They do **not** install SSH, authorize a key or prove an SSH forced-command
configuration. Each platform's CI result is a separate qualification.

Routes without `ssh.core_state_id` use the existing transport. A Core JSON
route can handle native jobs and the JSON operations of the dispatcher.
The isolated loopback test activates a prepared fourth node with
real OpenSSH, finds it from two open MCP sessions with distinct authorized
SSH keys, runs a native job from one origin and reads the same result from the
other. An exact repeat of activation preserves the catalog revision.

Before enabling automatic association with a Core-purpose SSH identity:

- Qualify activation on the platform listeners already running on the
  physical nodes.
- Recover an interrupted ticket exchange before the authenticated receiver
  offer has been saved. An accepted offer already resumes from the local
  catalog, and published routes can refresh their paired endpoint.
- Wire Discovery revocation to selective receiver-key removal and update the
  origin catalogs. The receiver can already remove the identified key and
  leave the other controllers' keys in place.
- Qualify provisioning and reconnects on the supported destination OSes.
- Qualify ordinary and autonomous file operations end to end for each
  supported platform and route combination.

`open_terminal` uses process protocol 3 over the same framed JSON action.
The worker provides [PTY on Linux or ConPTY on Windows](native-process-mcp.md#native-terminals).
`open_shell` remains the durable session API for individual commands.
Discovery integration remains optional and evolving; this change neither
modifies its repository nor treats a presence address as authenticated SSH trust.
