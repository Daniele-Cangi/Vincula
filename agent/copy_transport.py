# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded owner-configured copy RPCs from a Linux Core authority.

This module neither discovers credentials nor imports an MCP/server/worker.
Its caller supplies an already validated explicit service registry and owns the
controller's process-tree guardian and durable call ledger. An SSH exception,
including a valid receiver error, never proves absence of remote effects.
Unconfirmed exchanges retain their original Attempt on the unchanged exception;
the caller must retain custody instead of dropping it or retrying the request.
"""
import io
import json
import math
import subprocess
import sys
from uuid import UUID

import copy_io_exchange
import node_ssh
import plan_journal
import transfer_wire
import wire_framing

JSONENTRY_PROTOCOL = 1
MAX_JSON_REPLY_BYTES = 1024 * 1024  # Existing framed RPC response acceptance bound.
METADATA_TIMEOUT_SECONDS = 12
LINUX_BINDING_COMMAND = 'python3 -IB "$HOME/.local/share/vincula-jobs/jobs.py" copy-binding-framed-stdin'
WINDOWS_BINDING_BOOTSTRAP = (
    "import os,runpy,sys;"
    "sys.argv=['jobs.py','copy-binding-framed-stdin'];"
    "runpy.run_path(os.path.join(os.environ['LOCALAPPDATA'],'Vincula-Jobs','jobs.py'),"
    "run_name='__main__')"
)
WINDOWS_BINDING_COMMAND = f'py.exe -3 -IB -c "{WINDOWS_BINDING_BOOTSTRAP}"'


class ProtocolError(ValueError):
    """An invalid reply may follow effects; original local custody is retained."""
    def __init__(self, message, attempt=None):
        super().__init__(message)
        self.attempt = attempt
        self.remote_effects_unknown = True


class RemoteError(ValueError):
    """Receiver errors are bounded data, not no-effect or cleanup receipts."""
    def __init__(self, message, attempt):
        super().__init__("The remote copy receiver reported an error.")
        self.remote_message, self.attempt = message, attempt
        self.remote_effects_unknown = True


def _uuid(value):
    if not isinstance(value, str):
        raise ValueError("Use a canonical registered node UUID.")
    try:
        canonical = str(UUID(value))
    except ValueError:
        raise ValueError("Use a canonical registered node UUID.") from None
    if canonical != value:
        raise ValueError("Use a canonical registered node UUID.")
    return value


def _encode(value):
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True,
                          separators=(",", ":"), allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, UnicodeError, RecursionError):
        raise ValueError("Copy RPCs require finite UTF-8 JSON.") from None


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate reply field.")
        result[key] = value
    return result


def _number(value):
    result = float(value)
    if not math.isfinite(result):
        raise ValueError("Non-finite reply number.")
    return result


def _constant(value):
    raise ValueError("Non-finite reply number.")


def _json_reply(raw, attempt):
    if len(raw) > MAX_JSON_REPLY_BYTES:
        raise ProtocolError("Copy metadata reply exceeds its size limit.", attempt)
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique,
                          parse_float=_number, parse_constant=_constant)
    except (ValueError, UnicodeError, RecursionError):
        raise ProtocolError("Invalid copy metadata JSON reply.", attempt) from None


def _unwrap(reply, body, attempt):
    if isinstance(reply, dict) and set(reply) == {"result"}:
        return reply["result"], body
    if isinstance(reply, dict) and set(reply) == {"error"} and isinstance(reply["error"], str) and not body:
        raise RemoteError(reply["error"], attempt)
    raise ProtocolError("Use the exact copy RPC result or error envelope.", attempt)


def _binary_reply(raw, attempt):
    if len(raw) > transfer_wire.MAX_FRAME_BYTES:
        raise ProtocolError("Copy binary reply exceeds its size limit.", attempt)
    stream = io.BytesIO(raw)
    try:
        reply, body = transfer_wire.read(stream)
        if stream.tell() != len(raw):
            raise ValueError("Trailing copy frame bytes.")
    except (ValueError, TypeError):
        raise ProtocolError("Invalid copy binary reply frame.", attempt) from None
    return _unwrap(reply, body, attempt)


def binding_command(family):
    if family == "linux":
        return LINUX_BINDING_COMMAND
    if family == "windows":
        return WINDOWS_BINDING_COMMAND
    raise ValueError("Unsupported copy binding destination platform.")


def _popen(argv, **options):
    # No global subprocess/node_ssh mutation and no shell or caller-selected cwd.
    return subprocess.Popen(argv, creationflags=(subprocess.CREATE_NO_WINDOW if node_ssh.WINDOWS else 0), **options)


class Client:
    """Use only an explicit operator catalog; Windows authorities are deferred.

    Before eligibility, the controller must observe
    framed_binding_rpc_version >= JSONENTRY_PROTOCOL on every remote receiver.
    This requirement is distinct from its older binding protocol version1.
    """
    def __init__(self, registry, runtime):
        if sys.platform != "linux" or runtime.WINDOWS is not False:
            raise ValueError("Copy transport currently requires a Linux Core authority.")
        local_id = _uuid(registry.local_id)
        local = registry.get(local_id)
        if local.node_id != local_id or local.family != "linux" or local.route is not None:
            raise ValueError("Use the explicit local Linux authority identity.")
        self.registry, self.runtime = registry, runtime

    def rpc(self, node_id, request, payload=b""):
        node_id = _uuid(node_id)
        node = self.registry.get(node_id)
        if node.node_id != node_id or node.family not in {"linux", "windows"}:
            raise ValueError("Use a canonical supported node from the explicit service catalog.")
        if not isinstance(request, dict) or type(payload) is not bytes:
            raise ValueError("Use a copy RPC object and immutable binary payload.")
        action, version = request.get("action"), request.get("protocol_version")
        if (type(version) is not int or not isinstance(action, str) or (action, version) not in {("large-files", 2), ("copy-binding", 1)}
                or not isinstance(request.get("operation"), str) or not request["operation"]
                or "payload" in request):
            raise ValueError("Only versioned large-file and copy-binding RPCs are accepted.")
        route = node.route
        if route is not None and route.core_state_id is not None:
            request = node_ssh.bound_core_request(route, request)
        # Snapshot JSON so local and remote receivers see the same data. No
        # request values, paths or code are interpolated into the fixed argv.
        raw = _encode(request)
        document = json.loads(raw)
        if action == "large-files":
            packet = transfer_wire.pack(document, payload)
        else:
            if payload:
                raise ValueError("Copy-binding RPCs cannot carry binary content.")
            packet = wire_framing.pack(raw, plan_journal.MAX_REQUEST_BYTES)
        if node_id == self.registry.local_id:
            fields = dict(document)
            fields.pop("action")
            if action == "large-files":
                result, body = self.runtime.large_files.dispatch(self.runtime, payload=payload, **fields)
                return _binary_reply(transfer_wire.pack({"result": result}, body), None)
            result = self.runtime.copy_endpoint_runtime.dispatch(self.runtime, **fields)
            return _unwrap(_json_reply(_encode({"result": result}), None), b"", None)
        if route is None or not route.configured():
            raise ValueError("The registered peer has no available explicit SSH route.")
        if route.core_state_id is not None:
            command = node_ssh.CORE_TRANSFER_COMMAND if action == "large-files" else node_ssh.CORE_RPC_COMMAND
            if action == "large-files":
                packet = transfer_wire.transport_packet(packet, node.family, core_bound=True)
        else:
            command = transfer_wire.fixed_command(node.family) if action == "large-files" else binding_command(node.family)
        node_ssh.require_route(route, "ssh", (command,))
        argv = [str(node_ssh.executable("ssh")), "-T", *node_ssh.OPTIONS, *route.options, route.destination, command]
        # Do not wrap these exceptions: Unconfirmed and other failures carry
        # the original process/thread/pipe Attempt required by the guardian.
        attempt = copy_io_exchange.run(argv, packet, timeout=(transfer_wire.BLOCK_TIMEOUT_SECONDS if action == "large-files" else METADATA_TIMEOUT_SECONDS),
                                       stdout_limit=(transfer_wire.MAX_FRAME_BYTES if action == "large-files" else MAX_JSON_REPLY_BYTES),
                                       stderr_limit=copy_io_exchange.MAX_STDERR, env=node_ssh.environment(), factory=_popen)
        if action == "large-files":
            return _binary_reply(attempt.stdout, attempt)
        return _unwrap(_json_reply(attempt.stdout, attempt), b"", attempt)
