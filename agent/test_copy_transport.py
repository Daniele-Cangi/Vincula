# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later
"""Core copy protocol/ownership fakes and real owner-local SQLite guards."""
from contextlib import ExitStack
from dataclasses import replace
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

import copy_transport as transport
import copy_io_exchange
import node_registry
import transfer_wire
import wire_framing


class Input(io.BytesIO):
    def close(self):
        if not self.closed:
            self.submitted = self.getvalue()
        super().close()


class Child:
    def __init__(self, reply, code=0):
        self.stdin, self.stdout, self.stderr = Input(), io.BytesIO(reply), io.BytesIO(b"bounded private stderr")
        self.code, self.waits, self.kills = code, [], 0

    def wait(self, timeout):
        self.waits.append(timeout)
        return self.code

    def kill(self):
        self.kills += 1


class TransportTests(unittest.TestCase):
    def setUp(self):
        self.guards = ExitStack()
        self.addCleanup(self.guards.close)
        self.guards.enter_context(patch.object(subprocess, "Popen", side_effect=AssertionError("No real process")))
        self.guards.enter_context(patch.object(socket, "create_connection", side_effect=AssertionError("No network")))
        # Linux-origin protocol tests are synthetic on other test platforms.
        self.guards.enter_context(patch.object(transport.sys, "platform", "linux"))
        self.guards.enter_context(patch.object(transport.node_ssh, "WINDOWS", False))
        self.local, self.linux, self.windows = [str(uuid4()) for _ in range(3)]
        self.route = node_registry.Route("198.51.100.9", ("-F", "/dev/null", "-o", "User=operator",
                                                       "-i", "/operator/identity", "-o", "UserKnownHostsFile=/operator/pins"))
        self.registry = node_registry.Registry(self.local, [
            node_registry.Node(self.local, "Local", "linux"),
            node_registry.Node(self.linux, "Linux peer", "linux", ("peer",), self.route),
            node_registry.Node(self.windows, "Windows peer", "windows", (), self.route)])
        self.client = transport.Client(self.registry, SimpleNamespace(WINDOWS=False))

    def exchange(self, node, request, raw_reply, *, payload=b"", code=0):
        child = Child(raw_reply, code)
        environment = {"ONLY_TEST_ENV": "literal"}
        original_run = transport.node_ssh.run
        with patch.object(transport.subprocess, "Popen", return_value=child) as popen, \
                patch.object(transport.node_ssh, "environment", return_value=environment):
            result = self.client.rpc(node, request, payload)
        self.assertIs(transport.node_ssh.run, original_run)
        self.assertEqual(popen.call_count, 1)
        argv, options = popen.call_args.args[0], popen.call_args.kwargs
        self.assertEqual(argv[:-1], [str(transport.node_ssh.executable("ssh")), "-T", *transport.node_ssh.OPTIONS,
                                     *self.route.options, self.route.destination])
        self.assertEqual(options["creationflags"], 0)
        self.assertIs(options["env"], environment)
        self.assertIsNone(options["cwd"])
        self.assertFalse(options["shell"])
        self.assertTrue(options["close_fds"])
        self.assertEqual(options["bufsize"], 0)
        self.assertTrue(all(options[key] == subprocess.PIPE for key in ("stdin", "stdout", "stderr")))
        self.assertTrue(all(stream.closed for stream in (child.stdin, child.stdout, child.stderr)))
        self.assertEqual(child.kills, 0)
        return result, argv, child

    def test_primitive_only_adds_a_context_manager_annotation_to_qualified_source(self):
        # Preserve the historical native qualification without claiming that
        # the amended file has those exact bytes. No executable body may drift.
        raw = Path(copy_io_exchange.__file__).read_bytes()
        historical = raw.replace(b"from contextlib import AbstractContextManager\n", b"", 1)
        historical = historical.replace(b"lock: AbstractContextManager = field(default_factory=Lock)",
                                        b"lock: object = field(default_factory=Lock)", 1)
        self.assertEqual(sha256(historical).hexdigest(),
                         "3bf30f06cfe4f8b4aa3d026b9f536447cfa4c94abfeaa2140e3611b8e8f8c1d6")

    def test_both_fixed_binary_commands_and_non_utf8_body_cross_the_real_frame_codec(self):
        data = bytes(range(256)) * 100 + b"\x00\xff\xfe"
        request = {"action": "large-files", "protocol_version": 2, "operation": "block-read", "index": 0}
        for node, command in ((self.linux, transfer_wire.LINUX_COMMAND), (self.windows, transfer_wire.WINDOWS_COMMAND)):
            with self.subTest(target=command):
                (reply, body), argv, child = self.exchange(node, request, transfer_wire.pack({"result": {"index": 0}}, data))
                self.assertEqual((reply, body), ({"index": 0}, data))
                self.assertEqual(argv[-1], command)
                self.assertEqual(transfer_wire.read(io.BytesIO(child.stdin.submitted)), (request, b""))

    def test_full_block_write_and_request_json_never_enter_ssh_argv(self):
        data = b"\xff\x00" * (transfer_wire.BLOCK_BYTES // 2)
        request = {"action": "large-files", "protocol_version": 2, "operation": "block-write",
                   "request_id": str(uuid4()), "index": 0, "expected": {"sha256": sha256(data).hexdigest()},
                   "test_literal": 'accent è / backslash\\ quote" emoji🙂'}
        (_, body), argv, child = self.exchange(self.windows, request, transfer_wire.pack({"result": {"stored": True}}), payload=data)
        self.assertEqual(body, b"")
        self.assertEqual(transfer_wire.read(io.BytesIO(child.stdin.submitted)), (request, data))
        self.assertNotIn(request["request_id"], " ".join(argv))
        self.assertNotIn(request["test_literal"], " ".join(argv))

    def test_fixed_binding_entry_and_legacy_framing_are_separate_from_plan(self):
        request = {"action": "copy-binding", "protocol_version": 1, "operation": "status", "endpoint_id": str(uuid4())}
        for node, command in ((self.linux, transport.LINUX_BINDING_COMMAND), (self.windows, transport.WINDOWS_BINDING_COMMAND)):
            (reply, body), argv, child = self.exchange(node, request, b'{"result":{"bound":false}}\n')
            self.assertEqual((reply, body), ({"bound": False}, b""))
            self.assertEqual(argv[-1], command)
            self.assertIn("copy-binding-framed-stdin", argv[-1])
            self.assertNotIn("journal-framed-stdin", argv[-1])
            self.assertEqual(json.loads(wire_framing.read(io.BytesIO(child.stdin.submitted), transport.plan_journal.MAX_REQUEST_BYTES)), request)
        self.assertEqual(transport.JSONENTRY_PROTOCOL, 1)

    def test_paired_peers_use_authorized_and_state_bound_binary_and_binding_routes(self):
        state_id = str(uuid4())
        request = {"action": "large-files", "protocol_version": 2, "operation": "block-write"}
        status = {"action": "copy-binding", "protocol_version": 1, "operation": "status"}
        payload = b"\x00\xff"
        original_nodes = [self.registry.get(node) for node in (self.local, self.linux, self.windows)]
        ssh = transport.node_ssh
        for peer, family in ((self.linux, "linux"), (self.windows, "windows")):
            with self.subTest(family=family):
                link = node_registry.DiscoveryLink(self.local, peer, Path("/python"), Path("/state"))
                route = replace(self.route, core_state_id=state_id, discovery=link)
                registry = node_registry.Registry(self.local, [
                    replace(node, route=route) if node.node_id == peer else node for node in original_nodes
                ])
                self.client = transport.Client(registry, SimpleNamespace(WINDOWS=False))
                with patch.object(ssh, "require_discovery_authorization") as require:
                    result, argv, child = self.exchange(peer, request, transfer_wire.pack({"result": {}}), payload=payload)
                    self.assertEqual(result, ({}, b""))
                    self.assertEqual(argv[-1], ssh.CORE_TRANSFER_COMMAND)
                    source = io.BytesIO(child.stdin.submitted)
                    if family == "windows":
                        source = io.BytesIO(wire_framing.read(source, transfer_wire.MAX_FRAME_BYTES))
                    self.assertEqual(transfer_wire.read(source), ({**request, "expected_core_state_id": state_id}, payload))
                    require.assert_called_once_with(link)
                    require.reset_mock()
                    result, argv, child = self.exchange(peer, status, b'{"result":{}}')
                    self.assertEqual(result, ({}, b""))
                    self.assertEqual(argv[-1], ssh.CORE_RPC_COMMAND)
                    source = io.BytesIO(child.stdin.submitted)
                    raw = wire_framing.read(source, transport.plan_journal.MAX_REQUEST_BYTES)
                    self.assertEqual(json.loads(raw), {**status, "expected_core_state_id": state_id})
                    require.assert_called_once_with(link)
                with patch.object(ssh, "require_discovery_authorization",
                                  side_effect=ssh.DiscoveryAuthorizationError("Revoked")), \
                        patch.object(copy_io_exchange, "run") as run:
                    with self.assertRaises(ssh.DiscoveryAuthorizationError):
                        self.client.rpc(peer, request, payload)
                    run.assert_not_called()

    def test_only_existing_timeouts_and_output_limits_are_selected(self):
        for action, version, timeout, limit, reply in (("large-files", 2, 30, transfer_wire.MAX_FRAME_BYTES, transfer_wire.pack({"result": {}})),
                                                     ("copy-binding", 1, 12, 1024 * 1024, b'{"result":{}}')):
            attempt = SimpleNamespace(stdout=reply)
            with patch.object(copy_io_exchange, "run", return_value=attempt) as run:
                self.client.rpc(self.linux, {"action": action, "protocol_version": version, "operation": "info"})
            self.assertEqual(run.call_args.kwargs["timeout"], timeout)
            self.assertEqual(run.call_args.kwargs["stdout_limit"], limit)
            self.assertEqual(run.call_args.kwargs["stderr_limit"], 16384)
            self.assertIs(run.call_args.kwargs["factory"], transport._popen)

    def test_rejects_noncanonical_or_unregistered_node_before_io(self):
        request = {"action": "large-files", "protocol_version": 2, "operation": "info"}
        for node in ("peer", self.linux.upper(), self.linux.replace("-", ""), str(uuid4()), None):
            with self.subTest(node=node), self.assertRaises(ValueError):
                self.client.rpc(node, request)

    def test_fail_closed_on_windows_or_unidentified_origin(self):
        with self.assertRaises(ValueError):
            transport.Client(self.registry, SimpleNamespace(WINDOWS=True))
        with patch.object(transport.sys, "platform", "win32"), self.assertRaises(ValueError):
            transport.Client(self.registry, SimpleNamespace(WINDOWS=False))
        invalid = node_registry.Registry(self.local, [node_registry.Node(self.local, "Other", "windows")])
        with self.assertRaises(ValueError):
            transport.Client(invalid, SimpleNamespace(WINDOWS=False))

    def test_only_two_versioned_domains_and_finite_bounded_request_data(self):
        bad = [{"action": "plan", "protocol_version": 1, "operation": "info"},
               {"action": "copy-binding", "protocol_version": True, "operation": "info"},
               {"action": ["large-files"], "protocol_version": 2, "operation": "info"},
               {"action": "large-files", "protocol_version": 1, "operation": "info"},
               {"action": "large-files", "protocol_version": 2, "operation": "info", "payload": "elsewhere"},
               {"action": "large-files", "protocol_version": 2, "operation": "info", "x": float("nan")},
               {"action": "large-files", "protocol_version": 2, "operation": "info", "x": "x" * transfer_wire.MAX_METADATA_BYTES},
               {"action": "copy-binding", "protocol_version": 1, "operation": "info", "x": "x" * wire_framing.MAX_WIRE_BYTES}]
        for request in bad:
            with self.subTest(action=request["action"]), self.assertRaises(ValueError):
                self.client.rpc(self.linux, request)
        for action, version, data in (("large-files", 2, b"x" * (transfer_wire.BLOCK_BYTES + 1)), ("copy-binding", 1, b"x")):
            with self.assertRaises(ValueError):
                self.client.rpc(self.linux, {"action": action, "protocol_version": version, "operation": "info"}, data)

    def test_binary_malformed_truncated_integrity_and_trailing_are_not_success_or_retry(self):
        valid = transfer_wire.pack({"result": {}}, b"payload")
        cases = [b"", b"zzzzzzzz\n", b"00004001\n", valid[:-1], valid[:-1] + b"X", valid + b"extra",
                 b"x" * (transfer_wire.MAX_FRAME_BYTES + 1)]
        for raw in cases:
            attempt = SimpleNamespace(stdout=raw)
            with patch.object(copy_io_exchange, "run", return_value=attempt) as run, self.assertRaises(transport.ProtocolError) as caught:
                self.client.rpc(self.linux, {"action": "large-files", "protocol_version": 2, "operation": "info"})
            self.assertIs(caught.exception.attempt, attempt)
            self.assertTrue(caught.exception.remote_effects_unknown)
            self.assertEqual(run.call_count, 1)

    def test_plain_metadata_reply_requires_exact_finite_unique_envelope(self):
        cases = [b"", b'{"result":{}}trailing', b'{"result":{},"result":{}}', b'{"result":NaN}', b'{"result":1e999}',
                 b'{"result":{},"error":"ambiguous"}', b'{"error":1}', b'[]', b'\xff', b"x" * (transport.MAX_JSON_REPLY_BYTES + 1)]
        for raw in cases:
            attempt = SimpleNamespace(stdout=raw)
            with patch.object(copy_io_exchange, "run", return_value=attempt) as run, self.assertRaises(transport.ProtocolError) as caught:
                self.client.rpc(self.linux, {"action": "copy-binding", "protocol_version": 1, "operation": "info"})
            self.assertIs(caught.exception.attempt, attempt)
            self.assertEqual(run.call_count, 1)

    def test_receiver_errors_and_unconfirmed_preserve_original_attempt_and_no_effect_is_not_promised(self):
        request = {"action": "large-files", "protocol_version": 2, "operation": "info"}
        attempt = copy_io_exchange.Attempt(("synthetic",), b"", {})
        attempt.buffers["stdout"] = transfer_wire.pack({"error": "PRIVATE_BOUNDED_RECEIVER_DETAIL"})
        with patch.object(copy_io_exchange, "run", return_value=attempt), self.assertRaises(transport.RemoteError) as caught:
            self.client.rpc(self.linux, request)
        self.assertIs(caught.exception.attempt, attempt)
        self.assertEqual(caught.exception.remote_message, "PRIVATE_BOUNDED_RECEIVER_DETAIL")
        self.assertNotIn("PRIVATE_BOUNDED_RECEIVER_DETAIL", str(caught.exception))
        self.assertTrue(caught.exception.remote_effects_unknown)
        error = copy_io_exchange.Unconfirmed("synthetic unknown cleanup", attempt)
        with patch.object(copy_io_exchange, "run", side_effect=error) as run, self.assertRaises(copy_io_exchange.Unconfirmed) as caught:
            self.client.rpc(self.linux, request)
        self.assertIs(caught.exception, error)
        self.assertIs(caught.exception.attempt, attempt)
        self.assertEqual(run.call_count, 1)


@unittest.skipUnless(sys.platform == "linux", "First increment supports Linux authorities only")
class ActualLocalReceiverTests(unittest.TestCase):
    def setUp(self):
        import jobs
        self.jobs = jobs
        temporary = TemporaryDirectory(prefix="copy-transport-owned-receiver-")
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name).resolve()
        self.guards = ExitStack()
        self.addCleanup(self.guards.close)
        self.guards.enter_context(patch.object(subprocess, "Popen", side_effect=AssertionError("No child")))
        self.guards.enter_context(patch.object(socket, "create_connection", side_effect=AssertionError("No network")))
        self.root = self.home / "receiver"
        self.guards.enter_context(patch.multiple(jobs, ROOT=self.root, DATABASE=self.root / "jobs.sqlite3"))
        jobs.initialize()
        self.local, self.peer, self.authority = [str(uuid4()) for _ in range(3)]
        registry = node_registry.Registry(self.local, [node_registry.Node(value, value, "linux") for value in (self.local, self.peer, self.authority)])
        self.client = transport.Client(registry, jobs.LOCAL_RUNTIME)
        self.folder = self.home / "source"
        self.folder.mkdir()
        (self.folder / "input.bin").write_bytes(b"owned synthetic source")
        with jobs.transaction() as db:
            jobs.set_mode(db, "full")
            jobs.files.grant(db, "source", str(self.folder), False)
            jobs.transfer_state.set_policy(db, dict(jobs.transfer_state.DEFAULT_POLICY, enabled=True))
            self.state_id = jobs.resource_policy.state_id(db)

    def test_real_receiver_state_epoch_and_binding_sql_guards_are_not_bypassed_by_local_dispatch(self):
        jobs = self.jobs
        info, body = self.client.rpc(self.local, {"action": "large-files", "protocol_version": 2, "operation": "info"})
        self.assertEqual(body, b"")
        self.assertEqual(info["state_id"], self.state_id)
        spec = {"transfer_id": str(uuid4()), "authority_node_id": self.authority,
                "source": {"node_id": self.local, "root": "source", "path": "input.bin"},
                "destination": {"node_id": self.peer, "root": "target", "path": "output.bin"},
                "role": "export", "source_sha256": None, "max_bytes": 128,
                "expected_state_id": self.state_id, "expires_at": time.time() + 600}
        endpoint, body = self.client.rpc(self.local, {"action": "large-files", "protocol_version": 2, "operation": "request", "spec": spec})
        self.assertEqual(body, b"")
        request = {"action": "large-files", "protocol_version": 2, "operation": "status", "request_id": endpoint["id"], "expected_state_id": str(uuid4())}
        with self.assertRaisesRegex(ValueError, "history"):
            self.client.rpc(self.local, request)
        request.update(operation="reserve", expected_state_id=self.state_id, epoch=endpoint["epoch"] + 1)
        with self.assertRaisesRegex(ValueError, "epoch"):
            self.client.rpc(self.local, request)
        # This is the actual receiver's owner-only binding decision gate, not
        # an endpoint-shaped fake that grants authority based on input fields.
        before, _ = self.client.rpc(self.local, {"action": "copy-binding", "protocol_version": 1, "operation": "info"})
        self.assertFalse(before["policy"]["enabled"])
        with self.assertRaises(ValueError):
            self.client.rpc(self.local, {"action": "copy-binding", "protocol_version": 1, "operation": "approve", "endpoint_id": endpoint["id"]})
        with jobs.transaction() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM jobs").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM large_file_claims").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM large_file_endpoints").fetchone()[0], 1)
            self.assertEqual(jobs.copy_endpoint_bindings.info(db)["policy"], before["policy"])


if __name__ == "__main__":
    unittest.main()
