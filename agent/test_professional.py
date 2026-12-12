# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

import base64
from hashlib import sha256
from io import StringIO
from ipaddress import ip_interface
import json
from pathlib import Path
import sqlite3
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from uuid import uuid4

import node_enrollment
import node_setup
import node_ssh
import nodes
import local_process
import resource_policy
import wire_framing
from professional import CORE, Discovery, _read_setup_plan, update_mirror, verify_runtime_artifact
from professional_desktop import nearby_devices
from professional_inventory import (ActiveArpPreferences, _resolvectl_dns, combine_inventory, inventory_rows,
                                    inventory_segments, on_link_resolvers, ptr_name)
from professional_pair_window import device_rows, inventory_values


class ProfessionalTests(TestCase):
    def test_resolvectl_dns_only_uses_link_specific_servers(self):
        output = ("Global: 203.0.113.1\nLink 2 (eth0):\nLink 3 (wifi): 192.0.2.1 2001:db8::1\n"
                  "Link invalid (unused): 198.51.100.1\n")
        self.assertEqual(_resolvectl_dns(output), {"eth0": [], "wifi": ["192.0.2.1", "2001:db8::1"]})

    def test_inventory_scopes_shared_ipv4_and_keeps_ipv6_zones_separate(self):
        links = [("ethernet", ip_interface("192.168.1.3/24")),
                 ("wifi", ip_interface("192.168.1.70/25")),
                 ("wifi", ip_interface("fe80::31/64")), ("ethernet", ip_interface("fe80::20/64")),
                 ("loopback", ip_interface("127.0.0.1/8"))]
        scopes = inventory_segments(links)
        self.assertEqual([(row["cidr"], row["interfaces"]) for row in scopes], [
            ("192.168.1.0/24", ["ethernet", "wifi"]),
            ("fe80::/64", ["ethernet"]), ("fe80::/64", ["wifi"]),
        ])

    def test_inventory_names_use_only_configured_on_link_dns(self):
        links = [("wifi", ip_interface("192.168.1.117/24"))]
        self.assertEqual(on_link_resolvers(links, {"wifi": ["192.168.1.1", "8.8.8.8", None]}),
                         {"wifi": [(links[0][1].network, "192.168.1.1")]})
        pointer = "192.1.168.192.in-addr.arpa"
        self.assertEqual(ptr_name(f"Server: router\n{pointer} name = Galaxy-S21.\n", pointer), "Galaxy-S21")
        self.assertIsNone(ptr_name(f"wrong.{pointer} name = Galaxy-S21", pointer))

    def test_inventory_only_displays_validated_neighbor_observations(self):
        row = {"source": "arp", "address": "192.168.1.20", "mac": "02:00:00:00:00:01",
               "interface": {"name": "wifi"}, "status": "stale"}
        self.assertEqual(inventory_rows({"observations": [row, row, {**row, "mac": None},
                                                          {**row, "source": "cmdb"}]}), [
            {"address": "192.168.1.20", "mac": "02:00:00:00:00:01", "interface": "wifi", "status": "stale",
             "source": "arp"},
        ])

    def test_inventory_preserves_lease_provenance_without_labeling_device_online(self):
        lease = {"source": "dhcp", "address": "192.0.2.42", "mac": "02:00:00:00:00:04", "status": "unknown",
                 "hostname": "samsung-fixture", "lease_state": "active", "expires_at": "2090-01-01T10:00:00Z"}
        neighbor = {**lease, "source": "arp", "interface": {"name": "wifi"}, "status": "observed"}
        rows = inventory_rows({"observations": [lease, neighbor, lease]})
        self.assertEqual([row["source"] for row in rows], ["arp", "dhcp"])
        self.assertEqual(inventory_values(rows[1]),
                         ("samsung-fixture", "192.0.2.42", "02:00:00:00:00:04", "—", "DHCP", "Lease attivo"))

    def test_active_inventory_replaces_matching_cache_and_preserves_known_name(self):
        row = {"address": "192.0.2.3", "mac": "02:00:00:00:00:03", "interface": "wifi"}
        passive = {**row, "source": "arp", "name": "laptop", "status": "stale"}
        active = {**row, "source": "arp-active", "status": "observed", "collected_at": "2026-12-06T18:43:00Z"}
        result = combine_inventory([passive], [active])
        self.assertEqual(result, [{**active, "name": "laptop"}])
        self.assertEqual(inventory_values(result[0])[4], "ARP attivo")

    def test_automatic_arp_opt_in_is_bound_to_profile_and_subnet(self):
        scope = {"profile": "9e865350-69da-44fa-99e0-4512df9e369d", "network": "192.0.2.0/24"}
        with TemporaryDirectory() as scratch:
            preferences = ActiveArpPreferences(Path(scratch))
            self.assertFalse(preferences.enabled(scope))
            preferences.change(scope, True)
            self.assertTrue(preferences.enabled(scope))
            self.assertFalse(preferences.enabled({**scope, "profile": None}))
            self.assertFalse(preferences.enabled({**scope, "network": "198.51.100.0/24"}))
            preferences.change(scope, False)
            self.assertFalse(preferences.enabled(scope))

    def test_device_search_returns_unassociated_candidates_and_partial_failure(self):
        interface_rows = {"interfaces": [{"name": "Wi-Fi", "address": "192.168.10.2"},
                                         {"name": "Ethernet", "address": "192.168.77.1"},
                                         {"name": "Disconnected", "address": "169.254.1.1"}]}
        candidate = {"label": "Kali", "instance": "fixture._vincula-disc._udp.local.", "status": "compatible",
                     "endpoint": {"address": "192.168.10.3"},
                     "authorization": "not_associated"}

        def discover_links(names):
            self.assertEqual(names, ["Wi-Fi", "Ethernet"])
            return [{"schema_version": 1, "candidates": [candidate]}, None]

        from types import SimpleNamespace
        result = nearby_devices(SimpleNamespace(call=lambda _: interface_rows, discover_links=discover_links))
        self.assertEqual(result, {"inspected": 1, "failed": ["Ethernet"], "addresses": ["192.168.10.3"], "devices": [{
            "name": "Kali", "instance": candidate["instance"], "network": "Wi-Fi",
            "bind": "192.168.10.2", "compatible": True,
        }]})

    def test_device_search_stops_before_starting_another_batch(self):
        from types import SimpleNamespace
        interfaces = [{"name": f"Link {index}", "address": f"192.168.{index}.1"}
                      for index in range(local_process.BATCH_LIMIT + 1)]
        batches = []

        def discover_links(names):
            batches.append(names)
            return [{"schema_version": 1, "candidates": []} for _ in names]

        discovery = SimpleNamespace(call=lambda _: {"interfaces": interfaces}, discover_links=discover_links)
        result = nearby_devices(discovery, stopped=lambda: bool(batches))
        self.assertEqual(batches, [[row["name"] for row in interfaces[:-1]]])
        self.assertEqual(result["inspected"], local_process.BATCH_LIMIT)

    def test_batch_runs_two_queries_at_the_same_time_and_keeps_partial_results(self):
        source = ("from pathlib import Path; import sys, time\n"
                  "mine, other = map(Path, sys.argv[1:]); mine.touch()\n"
                  "end = time.monotonic() + 3\n"
                  "while not other.exists() and time.monotonic() < end: time.sleep(0.02)\n"
                  "assert other.exists(); print(mine.name)")
        with TemporaryDirectory() as directory:
            left, right = (str(Path(directory) / name) for name in ("left", "right"))
            commands = [[sys.executable, "-IB", "-c", source, left, right],
                        [sys.executable, "-IB", "-c", source, right, left],
                        [sys.executable, "-IB", "-c", "raise SystemExit(4)"],
                        [sys.executable, "-IB", "-c", "print('x' * 500)"]]
            outputs = local_process.capture_many(commands, timeout=5, max_output=200)
        self.assertEqual([item.strip() if item else None for item in outputs], [b"left", b"right", None, None])

    def test_windows_frontend_provider_starts_without_a_console(self):
        argv = ["python.exe", "-I", "-m", "vincula_discovery", "core-nodes"]
        with patch.object(sys, "platform", "win32"), patch.object(sys, "argv", ["local_process.py", "--launch"]), \
                patch.object(sys, "stdin", StringIO(json.dumps(argv))), \
                patch.object(local_process.subprocess, "CREATE_NO_WINDOW", 0x08000000, create=True), \
                patch.object(local_process.subprocess, "Popen") as start:
            start.return_value.wait.return_value = 0
            self.assertEqual(local_process.main(), 0)
        start.assert_called_once_with(argv, stdin=local_process.subprocess.DEVNULL, close_fds=True,
                                      creationflags=0x08000000)

    def test_device_window_projects_only_associated_and_fresh_presence(self):
        online, offline, revoked = (str(uuid4()) for _ in range(3))
        observed = {"address": "192.168.1.20", "source": "authenticated_discovery_connection",
                    "usable_for_execution": False}
        def row(node_id, authorization, expiry, capabilities=None):
            return {"node_id": node_id, "authorization": authorization, "endpoint": observed,
                    "presence": {"state": "available", "expires_at": expiry}, "capabilities": capabilities}
        snapshot = {"nodes": [row(online, "associated", 101, {"claims": {"os": "android"}}),
                              row(offline, "associated", 100), row(revoked, "revoked", 101)]}
        self.assertEqual(device_rows(snapshot, now=100),
                         [("Android " + online[:8], "Online", "192.168.1.20"),
                          ("Dispositivo " + offline[:8], "Non raggiungibile", "—")])

    def test_setup_plan_requires_a_bounded_regular_file_without_links(self):
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            plan = root / "plan.json"
            plan.write_text('{"operation_id":"reviewed"}')
            self.assertEqual(_read_setup_plan(plan), {"operation_id": "reviewed"})
            with self.assertRaisesRegex(ValueError, "parent traversal"):
                _read_setup_plan(root / ".." / root.name / plan.name)
            with self.assertRaisesRegex(ValueError, "regular"):
                _read_setup_plan(root)
            plan.write_bytes(b" " * 131073)
            with self.assertRaisesRegex(ValueError, "bound"):
                _read_setup_plan(plan)
            link = root / "linked-plan.json"
            try:
                link.symlink_to(plan)
            except OSError:
                return  # The other checks still run without Windows symlink privilege.
            with self.assertRaisesRegex(ValueError, "Links"):
                _read_setup_plan(link)

    def test_payload_is_checked_before_discovery_can_authorize(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            payload = root / "worker.py"
            payload.write_bytes(b"original release bytes")
            manifest = root / "_release-manifest.json"
            manifest.write_text(json.dumps({"files": {"worker.py": {
                "sha256": sha256(payload.read_bytes()).hexdigest()}}}))
            digest = sha256(manifest.read_bytes()).hexdigest()
            self.assertEqual(verify_runtime_artifact(root, digest)["verified_files"], 1)
            payload.write_bytes(b"changed executable bytes")
            client = Discovery(sys.executable, root / "controller")
            with patch.object(client, "call") as request:
                with self.assertRaisesRegex(ValueError, "payload"):
                    client.runtime(str(uuid4()), "test", root, digest)
            request.assert_not_called()

    def test_manifest_paths_and_duplicate_keys_are_rejected(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = root / "_release-manifest.json"
            for name in ("../outside", "/absolute", "C:/outside", "a\\b", "a//b", "./worker",
                         "worker.", "worker ", "CON", "aux.txt", "a/COM1.py", "a\nb"):
                with self.subTest(name=name):
                    manifest.write_text(json.dumps({"files": {name: {"sha256": "0" * 64}}}))
                    digest = sha256(manifest.read_bytes()).hexdigest()
                    with self.assertRaisesRegex(ValueError, "Noncanonical"):
                        verify_runtime_artifact(root, digest)
            manifest.write_bytes(b'{"files":{},"files":{}}')
            digest = sha256(manifest.read_bytes()).hexdigest()
            with self.assertRaisesRegex(ValueError, "Duplicate"):
                verify_runtime_artifact(root, digest)

    def test_case_aliases_and_hardlinks_are_rejected(self):
        import os
        with TemporaryDirectory() as directory:
            root = Path(directory)
            payload = root / "worker"
            payload.write_bytes(b"payload")
            entry = {"sha256": sha256(payload.read_bytes()).hexdigest()}
            manifest = root / "_release-manifest.json"
            manifest.write_text(json.dumps({"files": {"worker": entry, "WORKER": entry}}))
            digest = sha256(manifest.read_bytes()).hexdigest()
            with self.assertRaisesRegex(ValueError, "alias"):
                verify_runtime_artifact(root, digest)
            os.link(payload, root / "linked")
            manifest.write_text(json.dumps({"files": {"worker": entry}}))
            digest = sha256(manifest.read_bytes()).hexdigest()
            with self.assertRaisesRegex(ValueError, "unlinked"):
                verify_runtime_artifact(root, digest)

    def test_payload_parent_symlink_is_rejected(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            real = root / "real"
            real.mkdir()
            (real / "worker").write_bytes(b"original")
            try:
                (root / "linked").symlink_to(real, target_is_directory=True)
            except OSError:
                self.skipTest("Creating symlinks is unavailable on this host.")
            manifest = root / "_release-manifest.json"
            manifest.write_text(json.dumps({"files": {"linked/worker": {
                "sha256": sha256(b"original").hexdigest()}}}))
            digest = sha256(manifest.read_bytes()).hexdigest()
            with self.assertRaisesRegex(ValueError, "links"):
                verify_runtime_artifact(root, digest)

    def test_replay_cursor_and_refresh_presence_from_snapshot(self):
        with TemporaryDirectory() as directory:
            client = Discovery(sys.executable, Path(directory, "controller"))
            mirror = Path(directory, "mirror.sqlite")
            controller, stream, node = (str(uuid4()) for _ in range(3))
            base = {"schema_version": 1, "contract": CORE, "controller_id": controller, "stream_id": stream,
                    "next_after": None, "cursor": 3, "nodes": [{"node_id": node, "presence": {"expires_at": 20}}]}
            with patch.object(client, "read_snapshot", return_value=base):
                self.assertEqual(update_mirror(client, mirror)["cursor"], 3)
            event = {"sequence": 4, "type": "endpoint_changed", "node_id": node}
            delta = {"mode": "events", "cursor": 4, "events": [event], "has_more": False}
            fresh = {**base, "cursor": 4, "nodes": [{"node_id": node, "presence": {"expires_at": 45}}]}
            with patch.object(client, "synchronization", return_value=delta) as feed, patch.object(
                    client, "read_snapshot", return_value=fresh):
                view = update_mirror(client, mirror)
            feed.assert_called_once_with(stream, 3, controller)
            self.assertEqual(view["changes"], [event])
            self.assertEqual(view["nodes"][0]["presence"]["expires_at"], 45)
            with patch.object(client, "synchronization", return_value={**delta, "events": []}) as feed, patch.object(
                    client, "read_snapshot", return_value=fresh):
                self.assertEqual(update_mirror(client, mirror)["changes"], [])
            feed.assert_called_once_with(stream, 4, controller)

    def test_refuses_to_use_existing_database_as_mirror(self):
        with TemporaryDirectory() as directory:
            database = Path(directory, "foreign.sqlite")
            legacy = sqlite3.connect(database)
            with legacy:
                legacy.execute("CREATE TABLE existing (name TEXT)")
            legacy.close()
            before = database.read_bytes()
            client = Discovery(sys.executable, Path(directory, "controller"))
            with self.assertRaisesRegex(ValueError, "not a Professional mirror"):
                update_mirror(client, database)
            self.assertEqual(database.read_bytes(), before)

    def test_preserves_the_virtual_environment_launcher_path(self):
        with TemporaryDirectory() as directory:
            base = Path(directory)
            launcher = base / "venv-python"
            try:
                launcher.symlink_to(Path(sys.executable).absolute())
            except OSError:
                self.skipTest("Creating symlinks is unavailable on this host.")
            client = Discovery(launcher, base / "controller")
            self.assertEqual(client.python, launcher.absolute())
            self.assertNotEqual(client.python, launcher.resolve())

    def test_discovery_actions_are_fixed_and_options_bound(self):
        with TemporaryDirectory() as directory:
            client = Discovery(sys.executable, Path(directory))
            with patch("professional.local_process.capture") as launch:
                with self.assertRaisesRegex(ValueError, "Unsupported"):
                    client.call("core-nodes", unexpected="value")
                launch.assert_not_called()
                launch.return_value = b"{}"
                client.call("core-nodes", after="--example")
                self.assertIn("--after=--example", launch.call_args.args[0])

    def test_hash_mismatch_is_rejected_before_discovery(self):
        with TemporaryDirectory() as directory:
            artifact = Path(directory, "_release-manifest.json")
            artifact.write_bytes(b"reviewed manifest")
            client = Discovery(sys.executable, Path(directory, "controller"))
            with patch.object(client, "call") as request:
                with self.assertRaisesRegex(ValueError, "approved hash"):
                    client.runtime(str(uuid4()), "test", artifact.parent, "0" * 64)
            request.assert_not_called()


class ProfessionalDestinationTests(TestCase):
    def setUp(self):
        private = TemporaryDirectory()
        self.addCleanup(private.cleanup)
        root = Path(private.name).resolve()
        self.catalog = root / "nodes.json"
        self.client = Discovery(sys.executable, root / "discovery")
        origin, self.core_id, self.state_id, self.session, controller_id, discovery_id, operation_id = (
            str(uuid4()) for _ in range(7))
        family = "windows" if sys.platform == "win32" else "linux"
        nodes.execute({"action": "add", "local": True,
                       "node": {"id": origin, "label": "Origin", "family": family}}, self.catalog)
        wire = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + bytes(range(32))
        host_key = node_enrollment._host_key(base64.b64encode(wire).decode("ascii"))
        invitation = {"format": "vincula-node-invitation", "version": 1,
                      "node": {"id": self.core_id, "label": "Peer", "family": family},
                      "endpoints": [{"host": "192.0.2.44", "user": "worker", "port": 22, "network": "Test"}],
                      "ssh_host_key": host_key}
        self.before = nodes.snapshot(self.catalog)
        self.plan = node_setup.plan(
            self.catalog, operation_id=operation_id, expected_revision=self.before["revision"],
            invitation=invitation, expected_fingerprint=host_key["fingerprint"], endpoint_index=0,
            local_connection={"identity_file": str(root / "identity")}, requested_profile="full",
            authorized_roots=[])
        self.release = {"release": "1.0", "release_directory": root, "approved_digest": "0" * 64,
                        "grant": root / "grant.json"}
        self.associated = {"state": "associated", "controller_id": controller_id, "node_id": discovery_id}
        self.receipt = {"controller_id": controller_id, "artifact_sha256": self.release["approved_digest"]}
        self.info = {"protocol_version": 1, "node_id": self.core_id, "os_family": family,
                     "state_id": self.state_id, "mode": "full", "native_execution_enabled": True,
                     "worker": {"generation": str(uuid4()), "protocol_version": resource_policy.PROTOCOL_VERSION,
                                "fresh": True}}

    def verify(self, *, activate=False):
        return self.client.verify_destination(self.catalog, self.plan["plan"], self.plan["plan_sha256"],
                                              session=self.session, state_id=self.state_id, activate=activate,
                                              **self.release)

    def test_consumes_existing_grant_for_the_paired_node_and_probes_the_pinned_route(self):
        def ssh(route, command, *, input_data, output_limit):
            self.assertEqual(route.destination, "192.0.2.44")
            self.assertEqual(command, node_ssh.CORE_RPC_COMMAND)
            self.assertEqual(input_data, wire_framing.pack(b'{"action":"node-info"}', 4096))
            self.assertEqual(output_limit, 4096)
            self.assertIn(self.core_id, route.required_files[1].read_text())
            return {"result": self.info}

        with patch.object(self.client, "pairing", return_value=self.associated) as pairing, \
                patch.object(self.client, "runtime", return_value=self.receipt) as runtime, \
                patch.object(node_ssh, "json_command", side_effect=ssh) as probe:
            result = self.verify()
        self.assertEqual(result["status"], "worker_verified")
        self.assertEqual(result["discovery_node_id"], self.associated["node_id"])
        self.assertEqual(result["node_info"]["node_id"], self.core_id)
        self.assertEqual(result["operation_id"], self.plan["operation_id"])
        runtime.assert_called_once_with(self.associated["node_id"], self.release["release"],
                                        self.release["release_directory"], self.release["approved_digest"],
                                        grant=self.release["grant"], operation=self.plan["operation_id"])
        self.assertEqual(pairing.call_count, 2)
        probe.assert_called_once()
        self.assertEqual(nodes.snapshot(self.catalog), self.before)

    def test_rejects_mismatched_runtime_and_revocation_during_observation(self):
        for update in ({"state_id": str(uuid4())}, {"mode": "ask"},
                       {"native_execution_enabled": False}, {"worker": None}):
            with self.subTest(update=update), patch.object(self.client, "pairing", return_value=self.associated), \
                    patch.object(self.client, "runtime", return_value=self.receipt), \
                    patch.object(node_ssh, "json_command", return_value={"result": {**self.info, **update}}):
                with self.assertRaises(ValueError):
                    self.verify(activate=True)
        with patch.object(self.client, "pairing", side_effect=[self.associated, {"state": "revoked"}]), \
                patch.object(self.client, "runtime", return_value=self.receipt), \
                patch.object(node_ssh, "json_command", return_value={"result": self.info}):
            with self.assertRaisesRegex(ValueError, "association changed"):
                self.verify(activate=True)
        self.assertEqual(nodes.snapshot(self.catalog), self.before)

    def test_publishes_the_verified_state_and_retries_the_exact_entry(self):
        with patch.object(self.client, "pairing", return_value=self.associated), \
                patch.object(self.client, "runtime", return_value=self.receipt), \
                patch.object(node_ssh, "json_command", return_value={"result": self.info}):
            result = self.verify(activate=True)
            self.assertEqual(result["status"], "active")
            published = nodes.snapshot(self.catalog)
            peer = published["registry"]["nodes"][1]
            self.assertEqual(peer["ssh"]["core_state_id"], self.state_id)
            self.assertEqual(peer["ssh"]["discovery"], {
                "controller_id": self.associated["controller_id"], "node_id": self.associated["node_id"],
                "python": str(self.client.python), "state_directory": str(self.client.state)})
            self.assertEqual(peer["id"], self.core_id)
            self.assertEqual(self.verify(activate=True), result)
            self.assertEqual(nodes.snapshot(self.catalog), published)
