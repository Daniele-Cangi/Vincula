# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from uuid import uuid4

import nodes
import professional_revocation as revocation


class ProfessionalRevocationTests(TestCase):
    def setUp(self):
        private = TemporaryDirectory()
        self.addCleanup(private.cleanup)
        root = Path(private.name).resolve()
        self.catalog = root / "nodes.json"
        origin, peer, state, controller, discovery = (str(uuid4()) for _ in range(5))
        family = "windows" if sys.platform == "win32" else "linux"
        self.entry = {"id": peer, "label": "Professional", "family": family,
                      "ssh": {"host": "192.0.2.1", "user": "peer", "identity_file": str(root / "identity"),
                              "known_hosts_file": str(root / "known_hosts"), "core_state_id": state,
                              "discovery": {"node_id": discovery, "controller_id": controller,
                                            "python": str(Path(sys.executable).absolute()),
                                            "state_directory": str(root / "discovery")}}}
        self.local = {"id": origin, "label": "Controller", "family": family}
        self.catalog.write_text(json.dumps({"local": origin, "nodes": [self.local, self.entry]}))
        self.receipt = {"node_id": peer, "controller_id": origin, "state_id": state, "withdrawn": True}
        self.discovery = {"controller_id": controller,
                          "nodes": [{"node_id": discovery, "authorization": "revoked"}]}

    def test_retries_after_offline_and_reuses_the_receiver_receipt(self):
        with patch.object(revocation, "time", return_value=2000) as clock, \
                patch.object(revocation.node_ssh, "discovery_authorization", side_effect=["associated", "revoked"]), \
                patch.object(revocation, "Discovery") as client, \
                patch.object(revocation.node_ssh, "withdraw_core_route",
                             side_effect=[TimeoutError("offline"), self.receipt]) as withdraw:
            handle = self.entry["id"]
            discovery_id = self.entry["ssh"]["discovery"]["node_id"]
            client.return_value.read_snapshot.return_value = self.discovery
            client.return_value.call.return_value = {"status": "revoked", "node_id": discovery_id}
            catalog_bytes = self.catalog.read_bytes()
            self.assertEqual(revocation.revoke_route(self.catalog, handle)["status"], "withdrawal_unconfirmed")
            client.return_value.call.assert_called_once_with("revoke", **{"node-id": discovery_id})
            revocation.reconcile(self.catalog)
            self.assertEqual(withdraw.call_count, 1)
            clock.return_value += revocation.RETRY_SECONDS
            revocation.reconcile(self.catalog)
            self.assertEqual(withdraw.call_count, 2)
            revocation.reconcile(self.catalog)
            self.assertEqual(revocation.revoke_route(self.catalog, handle)["receipt"], self.receipt)
            self.assertEqual(withdraw.call_count, 2)
            self.assertEqual(self.catalog.read_bytes(), catalog_bytes)

    def test_reconciles_revocations_recorded_directly_in_discovery(self):
        with patch.object(revocation, "Discovery") as client, \
                patch.object(revocation.node_ssh, "withdraw_core_route", return_value=self.receipt) as withdraw:
            client.return_value.read_snapshot.return_value = {**self.discovery, "controller_id": str(uuid4())}
            revocation.reconcile(self.catalog)
            withdraw.assert_not_called()
            client.return_value.read_snapshot.return_value = self.discovery
            revocation.reconcile(self.catalog)
            withdraw.assert_called_once()
            client.return_value.call.assert_not_called()

    def test_changed_route_is_not_used_by_an_older_scan(self):
        def discovery_view():
            self.catalog.write_text(json.dumps({"local": self.local["id"], "nodes": [self.local]}))
            return self.discovery

        with patch.object(revocation, "Discovery") as client, \
                patch.object(revocation.node_ssh, "withdraw_core_route") as withdraw:
            client.return_value.read_snapshot.side_effect = discovery_view
            revocation.reconcile(self.catalog)
            withdraw.assert_not_called()
