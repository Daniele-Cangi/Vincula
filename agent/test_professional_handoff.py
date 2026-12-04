# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

import base64
from contextlib import ExitStack, redirect_stdout
from dataclasses import replace
from io import BytesIO, StringIO
import json
from pathlib import Path
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import uuid4

import node_enrollment
import nodes
import professional_activation as activation
import professional_handoff as handoff


class DiscoveryFixture:
    def __init__(self):
        self.controller = uuid4()
        self.session = str(uuid4())
        self.node = str(uuid4())
        self.state = "waiting"

    def pairing(self, action, session=None):
        if action == "start":
            return {"controller_id": str(self.controller), "session_id": self.session,
                    "activation": {"qr_text": f"VD9.{self.controller.hex}.{'1' * 64}.{'A' * 43}"}}
        assert session == self.session
        if action == "cancel":
            self.state = "cancelled"
        return {"controller_id": str(self.controller), "state": self.state, "node_id": self.node}


class CoreHandoffTests(unittest.TestCase):
    def setUp(self):
        wire = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + bytes(range(32))
        self.encoded = base64.b64encode(wire).decode("ascii")
        self.public = f"ssh-ed25519 {self.encoded} local comment"
        self.origin = str(uuid4())
        self.discovery = DiscoveryFixture()
        self.receiver = {"state_id": str(uuid4()), "invitation": {
            "format": "vincula-node-invitation", "version": 1,
            "node": {"id": str(uuid4()), "family": "linux", "label": "Peer"},
            "endpoints": [{"host": "127.0.0.1", "port": 22, "user": "worker", "network": "Test"}],
            "ssh_host_key": node_enrollment.ed25519_public_key(self.public)}}

    def listen(self, discovery=None):
        return handoff.listen(discovery or self.discovery, "127.0.0.1", self.origin, self.public,
                              "1.0", "a" * 64)

    def peer(self):
        return handoff.DiscoveryPeer(str(self.discovery.controller), self.discovery.node, "127.0.0.1")

    def test_requires_association_and_accepts_only_the_same_offer_on_retry(self):
        with self.listen() as (ticket, exchange):
            with self.assertRaisesRegex(ValueError, "rejected"):
                handoff.request(ticket, "/controller", self.peer())
            self.discovery.state = "associated"
            for candidate, node in (
                ({**ticket, "token": "0" * 64}, self.discovery.node),
                (ticket, str(uuid4())),
                ({**ticket, "session_id": str(uuid4())}, self.discovery.node),
            ):
                with self.assertRaisesRegex(ValueError, "rejected"):
                    handoff.request(candidate, "/controller", replace(self.peer(), node_id=node))
            controller = handoff.request(ticket, "/controller", self.peer())
            self.assertEqual(controller["public_key"], f"ssh-ed25519 {self.encoded}")
            self.assertEqual(controller["profile"], "full")
            for _ in range(2):
                reply = handoff.request(ticket, "/offer", self.peer(), receiver_offer=self.receiver)
                self.assertEqual(reply, {"accepted": True})
            self.assertEqual(exchange.wait(), {"node_id": self.discovery.node, **self.receiver})
            different = {**self.receiver, "state_id": str(uuid4())}
            with self.assertRaisesRegex(ValueError, "rejected"):
                handoff.request(ticket, "/offer", self.peer(), receiver_offer=different)
            self.discovery.state = "revoked"
            with self.assertRaisesRegex(ValueError, "rejected"):
                handoff.request(ticket, "/offer", self.peer(), receiver_offer=self.receiver)

    def test_group_ticket_lists_all_valid_controllers_before_association(self):
        other = DiscoveryFixture()
        with self.listen() as (first, _), self.listen(other) as (second, _):
            envelope = {"format": handoff.GROUP_FORMAT, "version": 1, "tickets": [first, second]}
            self.assertEqual(handoff.join_tickets(envelope), [first, second])
            with self.assertRaisesRegex(ValueError, "once"):
                handoff.join_tickets({**envelope, "tickets": [first, first]})
            with self.assertRaisesRegex(ValueError, "D9 identity"):
                handoff.join_tickets({**envelope, "tickets": [first, {**second, "d9": first["d9"]}]})

    def test_offer_is_acknowledged_only_after_its_activation_record_is_saved(self):
        saved = []

        def save(_, candidate):
            if not saved:
                saved.append(None)
                raise OSError("Temporary storage failure")
            saved.append(candidate)

        with handoff.listen(self.discovery, "127.0.0.1", self.origin, self.public,
                            "1.0", "a" * 64, save_offer=save) as (ticket, exchange):
            self.discovery.state = "associated"
            with self.assertRaisesRegex(ValueError, "rejected"):
                handoff.request(ticket, "/offer", self.peer(), receiver_offer=self.receiver)
            self.assertIsNone(exchange.receiver)
            self.assertFalse(exchange.ready.is_set())
            for _ in range(2):
                reply = handoff.request(ticket, "/offer", self.peer(), receiver_offer=self.receiver)
                self.assertEqual(reply, {"accepted": True})
            self.assertEqual(saved, [None, exchange.wait()])

    def test_activation_recovery_reuses_saved_offer_and_original_grant(self):
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            self.discovery.python = root / "python"
            self.discovery.state = root / "discovery"
            catalog = root / "nodes.json"
            family = "windows" if sys.platform == "win32" else "linux"
            nodes.execute({"action": "add", "local": True,
                           "node": {"id": self.origin, "family": family, "label": "Origin"}}, catalog)
            session = self.discovery.session
            exchange = SimpleNamespace(association={"session_id": session,
                "controller_id": str(self.discovery.controller)}, origin=self.origin,
                discovery=self.discovery, release="1.0", approved_digest="a" * 64)
            receiver = {"node_id": self.discovery.node, **self.receiver}
            activation.prepare(catalog, exchange, receiver, {"identity_file": str(root / "identity")}, root, 0)
            pending = activation._directory(catalog) / (session + ".pending")
            pass_data = {"grant": {"expires_at": 200}, "signature": "fixture"}
            attempts = []

            def verify(registry, plan, plan_digest, *, grant, **kwargs):
                self.assertEqual(registry, catalog)
                self.assertEqual(plan["operation_id"], session)
                self.assertEqual(kwargs["session"], session)
                self.assertEqual(kwargs["state_id"], self.receiver["state_id"])
                self.assertEqual(json.loads(grant.read_bytes()), pass_data)
                self.assertEqual(activation._load(pending)["grant"], pass_data)
                attempts.append((plan, plan_digest))
                if len(attempts) == 1:
                    raise OSError("Activation response lost")
                return {"status": "active", "operation_id": session}

            provider = SimpleNamespace(
                pairing=lambda *_: {"state": "associated", "node_id": self.discovery.node,
                                    "controller_id": str(self.discovery.controller)},
                verify_destination=verify,
            )
            with patch.object(activation.professional, "Discovery", return_value=provider), \
                    patch.object(activation, "time", return_value=100), \
                    patch.object(provider, "runtime", return_value=pass_data, create=True) as prepare:
                with self.assertRaisesRegex(OSError, "response lost"):
                    activation.activate(catalog, session)
                self.assertTrue(pending.is_file())
                activation.reconcile(root / "another.json", lambda: False)
                activation.reconcile(catalog, lambda: True)
                self.assertEqual(len(attempts), 1)
                nodes.execute({"action": "add", "node": {"id": str(uuid4()), "family": "linux",
                                                        "label": "Another peer"}}, catalog)
                newer_revision = nodes.snapshot(catalog)["revision"]
                activation.reconcile(catalog, lambda: False)
                self.assertFalse(pending.exists())
                self.assertEqual(activation.activate(catalog, session), {"status": "active", "operation_id": session})
                first, second = attempts
                self.assertEqual(second[0], {**first[0], "expected_revision": newer_revision})
                self.assertNotEqual(first[1], second[1])
                prepare.assert_called_once()

    def test_rejects_another_tls_certificate_and_cancels_unused_pairing(self):
        with self.listen() as (ticket, _), self.listen(DiscoveryFixture()) as (other, _):
            substituted = {**ticket, "certificate": other["certificate"]}
            with self.assertRaises(ssl.SSLCertVerificationError):
                handoff.request(substituted, "/controller", self.peer())
        self.assertEqual(self.discovery.state, "cancelled")

    def test_pinned_connection_rejects_invalid_endpoints_before_any_socket(self):
        with self.listen() as (ticket, _), patch.object(handoff, "HTTPSConnection") as connector:
            for fields in ({"host": "look-up.invalid"}, {"host": "::ffff:0:0"}, {"host": "255.255.255.255"},
                           {"host": "::ffff:e000:1"}, {"host": "127.0.0.2"}, {"port": 65536}):
                with self.subTest(fields=fields), self.assertRaises(ValueError):
                    with handoff.pinned_connection({**ticket, **fields}, self.peer()):
                        self.fail("An invalid ticket reached HTTP.")
            connector.assert_not_called()

    def test_pinned_connection_requires_the_discovery_controller_and_address(self):
        with self.listen() as (ticket, _), patch.object(handoff, "HTTPSConnection") as connector:
            for peer in (replace(self.peer(), address="127.0.0.2"),
                         replace(self.peer(), controller_id=str(uuid4()))):
                with self.assertRaisesRegex(ValueError, "Discovery peer"):
                    with handoff.pinned_connection(ticket, peer):
                        self.fail("A different Discovery peer reached HTTP.")
            connector.assert_not_called()

    def test_join_discovery_never_connects_to_the_core_endpoint(self):
        with (TemporaryDirectory() as directory, self.listen() as (ticket, _),
              patch.object(handoff, "HTTPSConnection") as connector,
              patch.object(handoff.subprocess, "run") as invoke):
            proof = {"controller_id": str(self.discovery.controller), "node_id": self.discovery.node,
                     "address": "127.0.0.1"}
            invoke.return_value = SimpleNamespace(returncode=0, stdout=json.dumps(proof).encode())
            python, state = Path(directory) / "python", Path(directory) / "state"
            self.assertEqual(handoff.join_discovery(ticket, python, state, loopback=True), self.peer())
            args = invoke.call_args.args[0]
            self.assertEqual(args[-2:], [str(state.resolve()), "--loopback"])
            self.assertEqual(json.loads(invoke.call_args.kwargs["input"]), [ticket["host"], ticket["d9"]])
            self.assertNotIn(ticket["d9"], args)
            invoke.return_value.stdout = json.dumps({**proof, "address": "127.0.0.2"}).encode()
            with self.assertRaisesRegex(ValueError, "different controller or address"):
                handoff.join_discovery(ticket, python, state, loopback=True)
            connector.assert_not_called()

    def test_operator_cancel_removes_the_ticket_and_cancels_unused_discovery_pairing(self):
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            public = root / "identity.pub"
            public.write_text(self.public, encoding="ascii")
            output = root / "ticket.json"
            args = SimpleNamespace(registry=str(root / "nodes.json"), identity_file=str(root / "identity"),
                identity_agent=None, controller_public_key=str(public), release_dir=str(root),
                approved_sha256="a" * 64, ticket_output=str(output), release="1.0", bind="127.0.0.1",
                endpoint_index=0)
            cancelled = Event()
            def notify(state):
                self.assertEqual(state, "ticket")
                self.assertTrue(output.is_file())
                cancelled.set()

            with patch.object(handoff.nodes, "snapshot", return_value={"registry": {"local": self.origin}}), \
                    patch.object(handoff.professional, "verify_runtime_artifact"), \
                    patch.object(handoff.professional_activation, "activate", side_effect=AssertionError("Cancelled ticket reached activation")):
                with self.assertRaises(handoff.PairingCancelled):
                    handoff.pair_core(self.discovery, args, cancelled=cancelled, notify=notify)
            self.assertFalse(output.exists())
            self.assertEqual(self.discovery.state, "cancelled")


    def test_installed_receiver_reports_unavailable_presence_after_accepted_offer(self):
        import receiver_bootstrap as receiver

        with ExitStack() as stack:
            root = Path(stack.enter_context(TemporaryDirectory())).resolve()
            ticket, exchange = stack.enter_context(self.listen())
            output = stack.enter_context(redirect_stdout(StringIO()))
            self.discovery.state = "associated"
            args = SimpleNamespace(installed=True, discovery_python=root / "python", discovery_state=root / "d9")
            installed = SimpleNamespace(catalog=root / "catalog", release=root, pin="a" * 64,
                                        state_id=self.receiver["state_id"], discovery_node_id=None)
            profile = args.discovery_state / "core-receiver-profiles" / ticket["controller_id"]

            def presence(python, state, *, loopback):
                self.assertEqual(python, args.discovery_python)
                self.assertEqual(state, profile)
                self.assertTrue(loopback)
                self.assertEqual(exchange.receiver, {"node_id": self.discovery.node, **self.receiver})
                return "unavailable"

            stack.enter_context(patch.object(receiver.sys, "stdin",
                                             SimpleNamespace(buffer=BytesIO(json.dumps(ticket).encode("ascii")))))
            stack.enter_context(patch.object(receiver, "installed_receiver", return_value=installed))
            stack.enter_context(patch.object(receiver, "require_installed_worker",
                                             return_value={"worker": {"fresh": True}}))
            stack.enter_context(patch.object(receiver, "update_key"))
            stack.enter_context(patch.object(receiver.node_enrollment, "create_invitation",
                                             return_value=self.receiver["invitation"]))
            stack.enter_context(patch.object(receiver.subprocess, "run", return_value=SimpleNamespace(returncode=0)))
            enroll = stack.enter_context(patch.object(handoff, "join_discovery", return_value=self.peer()))
            stack.enter_context(patch.object(handoff, "start_presence", side_effect=presence))
            self.assertEqual(receiver.join(args, None, self.receiver["invitation"]["endpoints"], self.public,
                                           use_controller_profile=True), 0)
            enroll.assert_called_once_with(ticket, args.discovery_python, profile, loopback=True)
            self.assertTrue(profile.is_dir())
            self.assertEqual(json.loads(output.getvalue())["discovery_presence"], "unavailable")


class DiscoveryPresenceTests(unittest.TestCase):
    def setUp(self):
        private = TemporaryDirectory()
        self.addCleanup(private.cleanup)
        self.state = Path(private.name).resolve()
        self.python = self.state / "python.exe"
        self.python.touch()

    def test_running_presence_is_reused_and_denied_presence_is_not_started(self):
        with patch.object(handoff.sys, "platform", "linux"), \
                patch.object(handoff.local_process, "capture",
                             return_value=b'{"launcher":"active","status":"registered"}') as invoke:
            self.assertEqual(handoff.start_presence(self.python, self.state), "registered")
            invoke.assert_called_once()
            self.assertIn("status", invoke.call_args.args[0])

            invoke.reset_mock()
            invoke.return_value = b'{"launcher":"inactive","status":"authorization_failed"}'
            self.assertEqual(handoff.start_presence(self.python, self.state), "authorization_failed")
            invoke.assert_called_once()

    def test_windows_installs_the_console_free_interpreter_for_the_node(self):
        pythonw = self.python.with_name("pythonw.exe")
        pythonw.touch()
        with patch.object(handoff.sys, "platform", "win32"), \
                patch.object(handoff.local_process, "capture", side_effect=[
                    b'{"launcher":"unavailable","status":"associated"}',
                    b"",
                    b'{"launcher":"running","status":"registered"}',
                ]) as invoke:
            self.assertEqual(handoff.start_presence(self.python, self.state), "registered")
        status, install, confirmed = (call.args[0] for call in invoke.call_args_list)
        self.assertEqual(status, confirmed)
        self.assertEqual(status[0], str(self.python))
        self.assertEqual(install, [str(pythonw), "-I", "-B", "-m", "vincula_discovery", "service",
                                   "install", "--role=node", f"--state-dir={self.state}"])

    def test_linux_reobserves_a_timed_out_install_without_replaying_it(self):
        with patch.object(handoff.sys, "platform", "linux"), \
                patch.object(handoff.local_process, "capture", side_effect=[
                    b'{"launcher":"inactive","status":"service_inactive"}',
                    TimeoutError(),
                    b'{"launcher":"active","status":"registered"}',
                ]) as invoke:
            self.assertEqual(handoff.start_presence(self.python, self.state, loopback=True), "registered")
        commands = [call.args[0] for call in invoke.call_args_list]
        self.assertEqual([argv[6] for argv in commands], ["status", "install", "status"])
        self.assertEqual(commands[1][0], str(self.python))
        self.assertIn("--loopback", commands[1])

    def test_registered_diagnostics_without_a_running_launcher_cannot_confirm_presence(self):
        with patch.object(handoff.sys, "platform", "linux"), \
                patch.object(handoff.local_process, "capture", side_effect=[
                    b'{"launcher":"inactive","status":"registered"}',
                    subprocess.CalledProcessError(1, ["vincula_discovery", "service", "install"]),
                    b'{"launcher":"inactive","status":"registered"}',
                ]):
            self.assertEqual(handoff.start_presence(self.python, self.state), "unavailable")
