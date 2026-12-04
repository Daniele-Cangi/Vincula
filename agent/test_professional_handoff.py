# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

import base64
from pathlib import Path
import ssl
from tempfile import TemporaryDirectory
from threading import Event
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import uuid4

import node_enrollment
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

    def test_requires_association_and_accepts_only_the_same_offer_on_retry(self):
        with self.listen() as (ticket, exchange):
            with self.assertRaisesRegex(ValueError, "rejected"):
                handoff.request(ticket, "/controller", self.discovery.node)
            self.discovery.state = "associated"
            for candidate, node in (
                ({**ticket, "token": "0" * 64}, self.discovery.node),
                (ticket, str(uuid4())),
                ({**ticket, "session_id": str(uuid4())}, self.discovery.node),
            ):
                with self.assertRaisesRegex(ValueError, "rejected"):
                    handoff.request(candidate, "/controller", node)
            controller = handoff.request(ticket, "/controller", self.discovery.node)
            self.assertEqual(controller["public_key"], f"ssh-ed25519 {self.encoded}")
            self.assertEqual(controller["profile"], "full")
            for _ in range(2):
                reply = handoff.request(ticket, "/offer", self.discovery.node, receiver_offer=self.receiver)
                self.assertEqual(reply, {"accepted": True})
            self.assertEqual(exchange.wait(), {"node_id": self.discovery.node, **self.receiver})
            different = {**self.receiver, "state_id": str(uuid4())}
            with self.assertRaisesRegex(ValueError, "rejected"):
                handoff.request(ticket, "/offer", self.discovery.node, receiver_offer=different)
            self.discovery.state = "revoked"
            with self.assertRaisesRegex(ValueError, "rejected"):
                handoff.request(ticket, "/offer", self.discovery.node, receiver_offer=self.receiver)

    def test_rejects_another_tls_certificate_and_cancels_unused_pairing(self):
        with self.listen() as (ticket, _), self.listen(DiscoveryFixture()) as (other, _):
            substituted = {**ticket, "certificate": other["certificate"]}
            with self.assertRaises(ssl.SSLCertVerificationError):
                handoff.request(substituted, "/controller", self.discovery.node)
        self.assertEqual(self.discovery.state, "cancelled")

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
                    patch.object(handoff, "activate", side_effect=AssertionError("Cancelled ticket reached activation")):
                with self.assertRaises(handoff.PairingCancelled):
                    handoff.pair_core(self.discovery, args, cancelled=cancelled, notify=notify)
            self.assertFalse(output.exists())
            self.assertEqual(self.discovery.state, "cancelled")
