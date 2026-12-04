# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

import base64
from hashlib import sha256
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
import resource_policy
import wire_framing
from professional import CORE, Discovery, _read_setup_plan, update_mirror, verify_runtime_artifact


class ProfessionalTests(TestCase):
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
