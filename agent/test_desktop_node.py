# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later
"""Reject stale/foreign provisioning before opening a local TLS profile."""
from copy import deepcopy
import json
import os
from pathlib import Path
import socket
import subprocess
import unittest
from unittest.mock import patch
from uuid import uuid4

import desktop_node as node


class NodeTests(unittest.TestCase):
    def setUp(self):
        self.local, self.peer = str(uuid4()), str(uuid4())
        self.before = {"revision": "a" * 64, "registry": {"local": self.local,
                       "nodes": [{"id": self.local, "family": "linux", "label": "Local"},
                                 {"id": self.peer, "family": "windows", "label": "Peer"}]}}
        self.request = {"action": "provision", "node_id": self.local, "session_id": str(uuid4()),
                        "expected_revision": "b" * 64, "desktop": {"primary": self.peer,
                        "clipboard": True, "members": [{"node_id": self.local, "x": -1, "y": 0},
                                                       {"node_id": self.peer, "x": 0, "y": 0}]}}

    def test_stale_revision_never_provisions_or_edits_catalog(self):
        with patch.object(node, "catalog", return_value=deepcopy(self.before)), \
             patch.object(node, "deployment") as deployment, patch.object(node.nodes, "execute") as execute:
            with self.assertRaises(ValueError):
                node.execute(self.request)
            deployment.assert_not_called()
            execute.assert_not_called()

    def test_route_uuid_is_checked_before_any_desktop_artifact_access(self):
        with patch.object(node.nodes, "snapshot", return_value=deepcopy(self.before)), \
             patch.object(node, "deployment") as deployment:
            with self.assertRaises(ValueError):
                node.execute({"action": "inspect", "node_id": self.peer})
            deployment.assert_not_called()

    def test_caller_cannot_choose_executable_profile_path_or_private_credentials(self):
        for field in ("argv", "artifact_root", "profile", "certificate", "identity", "owner_consent"):
            with self.subTest(field=field), patch.object(node, "catalog") as catalog:
                with self.assertRaises(ValueError):
                    node.execute(dict(self.request, **{field: "caller-controlled"}))
                catalog.assert_not_called()

    def test_port_probe_skips_a_real_busy_socket(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as blocker:
            blocker.bind(("127.0.0.1", 0))
            blocker.listen()
            occupied = blocker.getsockname()[1]
            self.assertEqual(node.available_ports([occupied]), [])
        self.assertEqual(node.available_ports([occupied]), [occupied])

    def test_port_override_requires_a_private_policy(self):
        config = {"port": 24807}
        with patch.object(node, "private_read", side_effect=FileNotFoundError):
            self.assertEqual(node.session_port(config, {}), 24807)
            with self.assertRaisesRegex(ValueError, "outside the owner policy"):
                node.session_port(config, {"port": 31807})
        with patch.object(node, "private_read", return_value=b'{"version":1,"fallback_ports":[31807]}'):
            self.assertEqual(node.session_port(config, {"port": 31807}), 31807)
            with self.assertRaisesRegex(ValueError, "outside the owner policy"):
                node.session_port(config, {"port": 31808})

    def test_a_paired_primary_supplies_the_layout_and_uses_its_authenticated_address(self):
        registry = node.node_registry.Registry(self.local, (node.node_registry.Node(self.local, "Local", "linux"),))
        layout = self.request["desktop"]
        pairing = node.PairedOrigin(str(uuid4()), self.peer, Path("core-nodes.json"))
        address = "::ffff:192.0.2.90 45678 192.0.2.4 22"
        with patch.dict(os.environ, {"SSH_CONNECTION": address}), patch.object(node, "route_address") as route:
            self.assertEqual(node.paired_layout(layout, registry, pairing, self.local), "192.0.2.90")
            route.assert_not_called()
            self.assertIsNone(registry.desktop)
            self.assertEqual([entry.node_id for entry in registry.nodes], [self.local])
            with self.assertRaisesRegex(ValueError, "must be registered"):
                node.paired_layout(layout, registry,
                                   node.PairedOrigin(pairing.grant, str(uuid4()), pairing.catalog), self.local)

    def test_existing_desktop_data_route_precedes_the_observed_ssh_address(self):
        entries = (
            node.node_registry.Node(self.local, "Local", "linux"),
            node.node_registry.Node(self.peer, "Primary", "windows", route=node.node_registry.Route("peer.invalid", ())),
        )
        registry = node.node_registry.Registry(self.local, entries)
        pairing = node.PairedOrigin(str(uuid4()), self.peer, Path("core-nodes.json"))
        with patch.dict(os.environ, {"SSH_CONNECTION": "192.0.2.90 45678 192.0.2.4 22"}), \
                patch.object(node, "route_address", return_value="192.0.2.3") as route:
            self.assertEqual(node.paired_layout(self.request["desktop"], registry, pairing, self.local), "192.0.2.3")
            route.assert_called_once_with(registry, self.peer)

    def test_verified_alternate_keeps_the_desktop_data_channel_on_wifi(self):
        document = deepcopy(self.before["registry"])
        document["desktop"] = self.request["desktop"]
        entry = document["nodes"][1]
        entry["ssh"] = {
            "host": "192.0.2.3", "user": "peer", "port": 22, "network": "Ethernet", "bind_address": "192.0.2.4",
            "identity_file": str(Path.cwd() / "known-key"), "known_hosts_file": str(Path.cwd() / "known-host"),
            "alternate": {"host": "198.51.100.3", "network": "Wi-Fi", "port": 2222},
        }
        registry = node.node_registry.from_service_document(document, "linux", node.node_ssh.EMPTY_CONFIG)
        primary = registry.get(self.peer)
        paired = node.PairedOrigin(str(uuid4()), self.peer, Path("core-nodes.json"))
        for address in ("198.51.100.3", "198.51.100.9"):
            with self.subTest(address=address), \
                    patch.dict(os.environ, {"SSH_CONNECTION": f"{address} 45678 198.51.100.4 22"}), \
                    patch.object(node.node_registry.Route, "configured", return_value=True), \
                    patch.object(node.node_ssh, "run") as verify, \
                    patch.object(node, "route_address", return_value="192.0.2.3"):
                self.assertEqual(node.observed_primary_address(entry, primary, self.local), address)
                self.assertEqual(node.paired_layout(self.request["desktop"], registry, paired, self.local,
                                                    document=document), address)
                candidate = verify.call_args.args[0]
                self.assertEqual(candidate.destination, address)
                self.assertEqual(candidate.required_files, primary.route.required_files)
                self.assertIn("Port=2222", candidate.options)
                self.assertNotIn("BindAddress=192.0.2.4", candidate.options)
                verify.side_effect = subprocess.CalledProcessError(255, "ssh")
                self.assertIsNone(node.observed_primary_address(entry, primary, self.local))
                self.assertEqual(node.paired_layout(self.request["desktop"], registry, paired, self.local,
                                                    document=document), "192.0.2.3")

    def test_primary_address_rejects_missing_malformed_and_unsupported_source(self):
        for connection in ("", "192.0.2.9", "invalid 1 192.0.2.4 22", "224.1.1.1 1 192.0.2.4 22",
                           "0.0.0.0 1 192.0.2.4 22", "2001:db8::1 1 192.0.2.4 22"):
            with self.subTest(connection=connection), self.assertRaises(ValueError):
                node.authenticated_primary_address(connection)

    def test_legacy_client_uses_only_a_verified_primary_at_the_new_address(self):
        document = deepcopy(self.before["registry"])
        document["desktop"] = self.request["desktop"]
        document["nodes"][1]["ssh"] = {"host": "192.0.2.3", "user": "peer",
            "identity_file": str(Path.cwd() / "known-key"), "known_hosts_file": str(Path.cwd() / "known-host")}
        registry = node.node_registry.from_service_document(document, "linux", node.node_ssh.EMPTY_CONFIG)
        saved = registry.get(self.peer).route
        with patch.dict(os.environ, {"SSH_CONNECTION": "192.0.2.90 45678 192.0.2.4 22"}), \
                patch.object(node.node_registry.Route, "configured", return_value=True), \
                patch.object(node.node_ssh, "run") as verify:
            self.assertEqual(node.observed_primary_address(document["nodes"][1], registry.get(self.peer), self.local), "192.0.2.90")
            candidate, program, flags, argv, _ = verify.call_args.args
            self.assertEqual((program, flags, argv), ("ssh", ("-nT",), ("exit 0",)))
            self.assertEqual(candidate.options, saved.options)
            self.assertEqual(candidate.required_files, saved.required_files)
            verify.side_effect = subprocess.CalledProcessError(255, "ssh")
            self.assertIsNone(node.observed_primary_address(document["nodes"][1], registry.get(self.peer), self.local))
        self.assertEqual(document["nodes"][1]["ssh"]["host"], "192.0.2.3")

    def test_paired_command_is_scoped_to_session_node_revision_and_grant(self):
        binding = {"session_id": self.request["session_id"], "node_id": self.local, "revision": "a" * 64}
        grant = str(uuid4())
        command = {"name": "engine", "argv": ["managed"]}
        receipt = {"node_id": self.local, "revision": binding["revision"], "core_grant": grant, "command": command}
        with patch.object(node, "home", return_value=Path("fixture")), \
                patch.object(node, "private_read", return_value=json.dumps(receipt).encode("ascii")) as read:
            self.assertEqual(node.paired_session(binding, grant)["command"], command)
            self.assertEqual(read.call_args.args[0], Path("fixture/profiles") / binding["session_id"] / "paired-command.json")
            with self.assertRaisesRegex(ValueError, "another session or grant"):
                node.paired_session(binding, str(uuid4()))
            with self.assertRaisesRegex(ValueError, "another session or grant"):
                node.paired_session({**binding, "revision": "b" * 64}, grant)

    def test_operations_do_not_expose_arbitrary_execution(self):
        for action in ("shell", "stop", "install", "unknown", None):
            with self.subTest(action=action), self.assertRaises(ValueError):
                node.execute({"action": action})


if __name__ == "__main__":
    unittest.main()
