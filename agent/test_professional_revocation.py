# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

from contextlib import ExitStack
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import time
from unittest import TestCase, skipUnless
from unittest.mock import patch
from uuid import uuid4

import nodes
import professional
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

    def prepare_move(self):
        ssh = self.entry["ssh"]
        Path(ssh["identity_file"]).write_text("test identity placeholder")
        self.pin = Path(ssh["known_hosts_file"])
        self.pin.write_bytes(b"test pin placeholder")
        ssh["port"] = 2222
        ssh["bind_address"] = "192.0.2.10"
        self.catalog.write_text(json.dumps({"local": self.local["id"], "nodes": [self.local, self.entry]}))
        observed = {
            "node_id": ssh["discovery"]["node_id"], "authorization": "associated",
            "presence": {"state": "available", "expires_at": int(time()) + 600},
            "endpoint": {"address": "192.0.2.2", "family": 4,
                         "source": "authenticated_discovery_connection", "usable_for_execution": False},
        }
        self.discovery["nodes"] = [observed]
        patches = ExitStack()
        self.addCleanup(patches.close)
        provider = patches.enter_context(patch.object(revocation, "Discovery"))
        provider.return_value.read_snapshot.return_value = self.discovery
        self.point = patches.enter_context(patch.object(professional, "Discovery")).return_value.node
        self.point.return_value = {**self.discovery, "node": observed}
        self.answer = {"result": {"protocol_version": 1, "node_id": self.entry["id"],
                                  "os_family": self.entry["family"], "state_id": ssh["core_state_id"]}}
        return observed

    def unlinked_route(self):
        ssh = self.entry["ssh"]
        ssh.pop("discovery")
        ssh.pop("core_state_id")
        original_pin = Path(ssh["known_hosts_file"])
        original_pin.write_bytes(b"existing pin")
        Path(ssh["identity_file"]).write_text("existing identity")
        self.catalog.write_text(json.dumps({"local": self.local["id"], "nodes": [self.local, self.entry]}))
        return ssh, original_pin

    def test_desktop_reconnect_checks_announcements_before_neighbor_cache(self):
        ssh, original_pin = self.unlinked_route()
        observed = []

        def verify(route, program, flags, command, stdout, *, timeout):
            self.assertEqual((program, flags, command), ("ssh", ("-nT",), ("exit 0",)))
            self.assertEqual(route.required_files[1].read_bytes(), b"existing pin")
            observed.append(route.destination)
            if route.destination != "192.0.2.3":
                raise subprocess.CalledProcessError(255, program)

        with patch.object(revocation, "_reconnect_addresses", return_value=("192.0.2.2", "192.0.2.3")) as candidates, \
                patch.object(revocation.node_ssh, "run", side_effect=verify):
            report = nodes.execute({"action": "reconnect"}, self.catalog)
        candidates.assert_called_once_with("presence")
        self.assertEqual(observed, ["192.0.2.1", "192.0.2.2", "192.0.2.3"])
        self.assertEqual(report["reconnect"][0]["state"], "reconnected")
        self.assertEqual(report["registry"]["nodes"][1]["ssh"], {**ssh, "host": "192.0.2.3"})
        self.assertEqual(original_pin.read_bytes(), b"existing pin")

    def test_desktop_reconnect_uses_neighbor_cache_when_announcements_do_not_authenticate(self):
        self.unlinked_route()
        observed = []

        def verify(route, *_args, **_kwargs):
            observed.append(route.destination)
            if route.destination != "192.0.2.4":
                raise TimeoutError("Not the paired node")

        sources = {"presence": ("192.0.2.2", "192.0.2.3"), "neighbors": ("192.0.2.3", "192.0.2.4")}
        with patch.object(revocation, "_reconnect_addresses", side_effect=sources.__getitem__), \
                patch.object(revocation.node_ssh, "run", side_effect=verify):
            report = nodes.execute({"action": "reconnect"}, self.catalog)
        self.assertEqual(report["reconnect"][0]["state"], "reconnected")
        self.assertEqual(observed, ["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"])

    def authorized_alternate(self):
        ssh, pin = self.unlinked_route()
        ssh.update(network="Ethernet", bind_address="192.0.2.10",
                   alternate={"network": "Wi-Fi", "host": "198.51.100.3", "port": 2222})
        nodes.validate({"local": self.local["id"], "nodes": [self.local, self.entry]})
        self.catalog.write_text(json.dumps({"local": self.local["id"], "nodes": [self.local, self.entry]}))
        return ssh, pin

    def test_approved_alternate_uses_same_pinned_peer_and_retains_bound_wired_route(self):
        original, pin = self.authorized_alternate()
        reachable = original["alternate"]["host"]
        observed = []

        def verify(route, *_args, **_kwargs):
            self.assertEqual(route.required_files[1].read_bytes(), b"existing pin")
            observed.append((route.destination, [opt for opt in route.options if opt.startswith("BindAddress=")]))
            if route.destination != reachable:
                raise TimeoutError("Route unavailable")

        with patch.object(revocation, "_reconnect_addresses") as discovery, \
                patch.object(revocation.node_ssh, "run", side_effect=verify):
            report = nodes.execute({"action": "reconnect"}, self.catalog)
            self.assertEqual(report["reconnect"][0]["state"], "reconnected")
            active = report["registry"]["nodes"][1]["ssh"]
            self.assertEqual(active, revocation.node_registry.alternate_ssh(original))
            self.assertIn("port", active)
            self.assertNotIn("bind_address", active)
            reachable = original["host"]
            report = nodes.execute({"action": "reconnect"}, self.catalog)
            self.assertEqual(report["reconnect"][0]["state"], "reconnected")
            self.assertEqual(report["registry"]["nodes"][1]["ssh"], original)
        discovery.assert_not_called()
        self.assertEqual(observed, [(original["host"], ["BindAddress=192.0.2.10"]),
                                    (original["alternate"]["host"], []), (original["alternate"]["host"], []),
                                    (original["host"], ["BindAddress=192.0.2.10"])])
        self.assertEqual(pin.read_bytes(), b"existing pin")

    def test_discovery_renumbers_only_the_authorized_wifi_leg(self):
        ssh, _ = self.authorized_alternate()
        new_host = "198.51.100.6"
        observed = []

        def verify(route, *_args, **_kwargs):
            observed.append(route.destination)
            if route.destination != new_host:
                raise TimeoutError("Route unavailable")
            self.assertEqual(route.network, "Wi-Fi")
            self.assertNotIn("BindAddress=192.0.2.10", route.options)
            self.assertIn("Port=2222", route.options)

        with patch.object(revocation, "_reconnect_addresses", return_value=(new_host,)), \
                patch.object(revocation.node_ssh, "run", side_effect=verify):
            report = nodes.execute({"action": "reconnect"}, self.catalog)
        self.assertEqual(observed, [ssh["host"], ssh["alternate"]["host"], new_host])
        active = report["registry"]["nodes"][1]["ssh"]
        self.assertEqual(active, {**revocation.node_registry.alternate_ssh(ssh), "host": new_host})

    def test_wrong_host_does_not_replace_catalog_and_alternate_cannot_replace_the_pin(self):
        ssh, _ = self.authorized_alternate()
        with patch.object(revocation, "_reconnect_addresses", return_value=("198.51.100.6",)), \
                patch.object(revocation.node_ssh, "run", side_effect=TimeoutError):
            report = nodes.execute({"action": "reconnect"}, self.catalog)
        self.assertEqual(report["reconnect"][0]["state"], "unreachable")
        self.assertEqual(report["registry"]["nodes"][1]["ssh"], ssh)
        ssh["alternate"]["known_hosts_file"] = ssh["known_hosts_file"]
        with self.assertRaisesRegex(ValueError, "alternate SSH endpoint"):
            nodes.validate({"local": self.local["id"], "nodes": [self.local, self.entry]})

    def test_core_reconciles_only_unbound_enrolled_wifi_without_active_arp(self):
        self.unlinked_route()
        ssh = self.entry["ssh"]
        ssh["network"] = "Wi-Fi"
        peers = [self.entry, {**self.entry, "id": str(uuid4()), "ssh": {**ssh, "bind_address": "192.0.2.10"}},
                 {**self.entry, "id": str(uuid4()), "ssh": {**ssh, "network": None}}]
        self.catalog.write_text(json.dumps({"local": self.local["id"], "nodes": [self.local, *peers]}))
        with patch.object(revocation, "reconnect") as reconnect:
            revocation.reconcile_wifi(self.catalog)
        self.assertEqual(reconnect.call_args.kwargs["targets"], {self.entry["id"]})
        self.assertEqual(reconnect.call_args.kwargs["sources"], ("presence", "neighbors"))

    @skipUnless(sys.platform.startswith("linux"), "Linux neighbor provider")
    def test_headless_core_reads_kernel_neighbors_without_discovery(self):
        rows = [{"dst": "192.0.2.3", "lladdr": "02:00:00:00:00:03"}, {"dst": "192.0.2.9"},
                {"dst": "127.0.0.1", "lladdr": "02:00:00:00:00:01"}]
        with patch("professional_desktop.discovery_client", side_effect=ValueError("No Discovery runtime")), \
                patch.object(revocation.local_process, "capture", return_value=json.dumps(rows)) as capture:
            self.assertEqual(revocation._reconnect_addresses("neighbors"), ("192.0.2.3",))
            with self.assertRaises(ValueError):
                revocation._reconnect_addresses("active")
        capture.assert_called_once_with(["/usr/sbin/ip", "-j", "-4", "neigh", "show"], timeout=5, max_output=65536)

    def test_move_updates_only_the_host_after_ssh_and_core_identity_proof(self):
        self.prepare_move()
        original_pin = self.pin.read_bytes()

        def verify(route, request, **_):
            self.assertEqual(request, {"action": "node-info"})
            if route.destination == self.entry["ssh"]["host"]:
                raise TimeoutError("previous endpoint offline")
            self.assertEqual(route.destination, "192.0.2.2")
            self.assertIn(f"HostKeyAlias=vincula-{self.entry['id']}", route.options)
            self.assertIn("Port=2222", route.options)
            self.assertIn("BindAddress=192.0.2.10", route.options)
            self.assertEqual(route.required_files[1].read_bytes(), original_pin)
            return self.answer

        with patch.object(professional.node_ssh, "core_json", side_effect=verify) as probe:
            revocation.reconcile(self.catalog)
            self.assertEqual(probe.call_count, 2)
            # An identical presence observation now matches the committed route.
            revocation.reconcile(self.catalog)
            self.assertEqual(probe.call_count, 2)
        expected = {**self.entry, "ssh": {**self.entry["ssh"], "host": "192.0.2.2"}}
        self.assertEqual(nodes.snapshot(self.catalog)["registry"]["nodes"], [self.local, expected])
        self.assertEqual(self.pin.read_bytes(), original_pin)

    def test_move_keeps_reachable_route_and_skips_stale_presence(self):
        observed = self.prepare_move()
        original = self.catalog.read_bytes()
        with patch.object(professional.node_ssh, "core_json", return_value=self.answer) as probe:
            revocation.reconcile(self.catalog)
            probe.assert_called_once()
            self.assertEqual(probe.call_args.args[0].destination, "192.0.2.1")
            observed["presence"]["expires_at"] = 0
            revocation.reconcile(self.catalog)
            probe.assert_called_once()
        self.point.assert_not_called()
        self.assertEqual(self.catalog.read_bytes(), original)

    def test_move_rejects_replaced_core_database_and_revoked_association(self):
        observed = self.prepare_move()
        original = self.catalog.read_bytes()
        replaced = {"result": {**self.answer["result"], "state_id": str(uuid4())}}
        with patch.object(professional.node_ssh, "core_json", side_effect=[TimeoutError(), replaced]):
            revocation.reconcile(self.catalog)
        self.point.assert_not_called()
        self.assertEqual(self.catalog.read_bytes(), original)
        self.point.return_value["node"] = {**observed, "authorization": "revoked"}
        with patch.object(professional.node_ssh, "core_json", side_effect=[TimeoutError(), self.answer]):
            revocation.reconcile(self.catalog)
        self.assertEqual(self.catalog.read_bytes(), original)

    def test_move_preserves_concurrent_pin_or_route_edit(self):
        self.prepare_move()
        original = self.catalog.read_bytes()

        def edited_pin(route, *_args, **_kwargs):
            if route.destination == "192.0.2.1":
                raise TimeoutError()
            self.pin.write_bytes(b"new operator pin")
            return self.answer

        with patch.object(professional.node_ssh, "core_json", side_effect=edited_pin):
            revocation.reconcile(self.catalog)
        self.assertEqual(self.catalog.read_bytes(), original)

        def edited_route(route, *_args, **_kwargs):
            if route.destination == "192.0.2.1":
                raise TimeoutError()
            request = {"action": "update", "node_id": self.entry["id"],
                       "changes": {"ssh": {**self.entry["ssh"], "host": "192.0.2.3"}}}
            nodes.execute(request, self.catalog)
            return self.answer

        with patch.object(professional.node_ssh, "core_json", side_effect=edited_route):
            revocation.reconcile(self.catalog)
        self.assertEqual(nodes.snapshot(self.catalog)["registry"]["nodes"][1]["ssh"]["host"], "192.0.2.3")
