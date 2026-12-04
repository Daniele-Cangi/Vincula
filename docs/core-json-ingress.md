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

Existing node routes and production installations continue to use their current
transport. This change does not switch them to a restricted key or mark a new
node ready. Do not configure this JSON-only ingress as the exclusive transport
for the current forty-tool server: it does not yet cover the whole transport.

Before enabling automatic association with a Core-purpose SSH identity:

- Compose one-time owner authorization of the public controller identity and
  authenticated target descriptor with the existing invitation/import flow.
- Qualify the actual SSH forced-command boundary, including the target account,
  host pin and operating-system protections, preserving Full arbitrary argv.
- Provide target-owned status and identity/probe handlers; these currently use
  inline source in the legacy transport.
- Reuse `transfer_wire` for binary large-file blocks and migrate autonomous copy
  callers as well as the MCP caller. The JSON dispatcher still rejects binary
  block operations.
- Replace generic SFTP staging with I/O bound to the existing approved file
  request IDs, then qualify every relevant MCP tool end to end.

OS PTY/ConPTY support remains separate work: the existing `open_shell` API is a
durable session for registered commands, not a native interactive terminal.
Discovery integration remains optional and evolving; this change neither
modifies its repository nor treats a presence address as authenticated SSH trust.
