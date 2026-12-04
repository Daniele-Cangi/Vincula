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
`ssh.core_state_id` selects the fixed Core JSON transport. The server reloads
the catalog on each call, so open MCP sessions can see and use a newly
activated node. It checks node identity and worker freshness for inventory.
CPU, RAM and GPU observations remain available through `get_node_resources`.
Core requests that use the job database check the pinned state UUID inside
their destination transaction before applying operations.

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
SFTP, binary blocks, autonomous copy and desktop require their respective
transports. The isolated loopback test activates a prepared fourth node with
real OpenSSH, finds it from two open MCP sessions with distinct authorized
SSH keys, runs a native job from one origin and reads the same result from the
other. An exact repeat of activation preserves the catalog revision.

Before enabling automatic association with a Core-purpose SSH identity:

- Issue the public controller identity and authenticated Core descriptor in the
  same owner-approved association, then provision the destination key and worker.
- Apply revocation to the Core credential and its live routing entries as part
  of the association lifecycle. Discovery revocation currently blocks grant
  reuse. Installed SSH authorizations have their own lifecycle.
- Qualify provisioning and reconnects on the supported destination OSes.
- Reuse `transfer_wire` for binary large-file blocks and migrate autonomous copy
  callers as well as the MCP caller. The JSON dispatcher still rejects binary
  block operations.
- Replace generic SFTP staging with I/O bound to the existing approved file
  request IDs, then qualify every relevant MCP tool end to end.

OS PTY/ConPTY support remains separate work: the existing `open_shell` API is a
durable session for registered commands, not a native interactive terminal.
Discovery integration remains optional and evolving; this change neither
modifies its repository nor treats a presence address as authenticated SSH trust.
