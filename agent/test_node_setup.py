# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Common owner setup on temporary catalogs; no SSH, policy or job effects."""

import base64
from copy import deepcopy
from hashlib import sha256
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import uuid4

import node_enrollment as enrollment
import node_probe
import node_setup as setup
import nodes


class NodeSetupTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.ids = [str(uuid4()) for _ in range(4)]
        self.family = "windows" if sys.platform == "win32" else "linux"
        self.paths = [self.base / name / "nodes.json" for name in ("origin one", "origin two")]
        for path, origin in zip(self.paths, self.ids):
            for node in [origin, *(node for node in self.ids[:3] if node != origin)]:
                nodes.execute({"action": "add", "local": node == origin,
                               "node": {"id": node, "label": "PC " + node[:8], "family": self.family}}, path)
        wire = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + bytes(range(32))
        self.invitation = enrollment.validate_invitation({
            "format": "vincula-node-invitation", "version": 1,
            "node": {"id": self.ids[3], "label": "Fourth node", "family": "linux"},
            "endpoints": [{"host": "192.0.2.44", "user": "worker", "port": 22, "network": "Test"}],
            "ssh_host_key": {"type": "ssh-ed25519", "key": base64.b64encode(wire).decode("ascii"),
                             "fingerprint": "SHA256:" + base64.b64encode(sha256(wire).digest()).decode("ascii").rstrip("=")}})
        self.operation = str(uuid4())

    def plan(self, path=None, **changes):
        path = path or self.paths[0]
        request = dict(operation_id=self.operation, expected_revision=nodes.snapshot(path)["revision"],
                       invitation=self.invitation, expected_fingerprint=self.invitation["ssh_host_key"]["fingerprint"],
                       endpoint_index=0, local_connection={"identity_file": str(path.parent / "controller.pub")},
                       requested_profile="full", authorized_roots=[{"alias": "data", "path": "/srv/data", "writable": True}])
        request.update(changes)
        return setup.plan(path, **request)

    def apply(self, planned, path=None):
        return setup.apply(path or self.paths[0], plan=planned["plan"], expected_plan_sha256=planned["plan_sha256"])

    @staticmethod
    def observed():
        return {"ssh": {"state": "authenticated"}, "identity": {"state": "match"},
                "helper": {"state": "compatible_on_disk", "protocol_version": 1},
                "policy": {"state": "observed", "mode": "ask", "native_enabled": False},
                "worker": {"state": "unverified"}, "desktop": {"state": "unchecked"}}

    @staticmethod
    def files(path):
        return {str(item.relative_to(path)): item.read_bytes() for item in path.rglob("*") if item.is_file()}

    def test_plan_is_dry_and_independent_of_caller_objects(self):
        invitation, connection = deepcopy(self.invitation), {"identity_file": str(self.base / "identity.pub")}
        roots = [{"alias": "data", "path": "/srv/data", "writable": True}]
        before = self.files(self.base)
        with patch.object(subprocess, "Popen", side_effect=AssertionError("No process")), \
                patch.object(sqlite3, "connect", side_effect=AssertionError("No destination policy")), \
                patch.object(nodes, "save", side_effect=AssertionError("No registry write")), \
                patch.object(node_probe, "check_node", side_effect=AssertionError("No network probe")):
            planned = self.plan(invitation=invitation, local_connection=connection, authorized_roots=roots)
        invitation["node"]["label"] = "changed"; connection.clear(); roots[0]["writable"] = False
        self.assertEqual(self.files(self.base), before)
        self.assertEqual(planned["plan"]["invitation"]["node"]["label"], "Fourth node")
        self.assertTrue(planned["plan"]["requested_owner_configuration"]["authorized_roots"][0]["writable"])
        self.assertEqual(planned["state"], "planned"); self.assertFalse(planned["ready"])

    def test_fourth_node_two_origins_keep_local_routes_and_never_start_jobs_or_set_policy(self):
        with patch.object(node_probe, "_probe", return_value=self.observed()), \
                patch.object(subprocess, "Popen", side_effect=AssertionError("No job or transport process")), \
                patch.object(sqlite3, "connect", side_effect=AssertionError("No policy or job database")):
            for path, origin in zip(self.paths, self.ids):
                with self.subTest(origin=origin):
                    result = self.apply(self.plan(path), path)
                    self.assertEqual(result["state"], "checked"); self.assertFalse(result["ready"])
                    self.assertEqual(result["node_check"]["origin_id"], origin)
                    self.assertEqual(len(result["registry"]["nodes"]), 4)
                    saved = next(node for node in result["registry"]["nodes"] if node["id"] == self.ids[3])
                    self.assertEqual(saved["ssh"]["identity_file"], str(path.parent / "controller.pub"))
                    self.assertTrue(result["registration_retained"])
                    self.assertFalse(result["owner_configuration_applied"])
                    self.assertEqual(result["stages"]["permissions"], {"state": "requires_destination_owner", "applied": False})
                    self.assertEqual(result["stages"]["worker"], {"state": "unverified"})
                    self.assertEqual(result["node_check"]["checks"]["policy"]["mode"], "ask")

    def test_shared_setup_registers_sole_advertised_alternate_without_rewriting_pins(self):
        path = self.paths[0]
        alternate = {"host": "198.51.100.44", "user": "worker", "network": "Wi-Fi", "port": 2222}
        with patch.object(node_probe, "_probe", return_value=self.observed()):
            first = self.apply(self.plan())
            original = nodes.selected_node(first["registry"], self.ids[3])["ssh"]
            pin = Path(original["known_hosts_file"])
            pin_before = pin.read_bytes(), pin.stat().st_ino
            self.invitation["endpoints"].append(alternate)
            plan_before = path.read_bytes()
            planned = self.plan()
            self.assertEqual(planned["alternate_network"], "Wi-Fi")
            self.assertEqual(path.read_bytes(), plan_before)
            result = self.apply(planned)
            route = nodes.selected_node(result["registry"], self.ids[3])["ssh"]
            self.assertEqual(route, {**original, "alternate": {
                key: value for key, value in alternate.items() if key != "user"}})
            self.assertEqual((pin.read_bytes(), pin.stat().st_ino), pin_before)
            # A connectivity recovery may promote the Wi-Fi endpoint.
            document = deepcopy(result["registry"])
            selected = nodes.selected_node(document, self.ids[3])
            selected["ssh"] = enrollment.node_registry.alternate_ssh(route)
            swapped = nodes.save(path, document)
            replayed = self.apply(planned)
            self.assertEqual(replayed["revision"], swapped["revision"])
            self.assertEqual(replayed["registry"], swapped["registry"])

    def test_registration_respects_source_bind_and_leaves_ambiguous_alternates_unselected(self):
        alternatives = [{"host": "198.51.100.44", "user": "worker", "network": "Wi-Fi", "port": 22},
                        {"host": "198.51.100.55", "user": "worker", "network": "Wi-Fi", "port": 2222}]
        for index, extras in enumerate((alternatives, alternatives[:1])):
            path = self.paths[index]
            with self.subTest(path=path), patch.object(node_probe, "_probe", return_value=self.observed()):
                invitation = deepcopy(self.invitation)
                invitation["endpoints"].extend(extras)
                overrides = {}
                if index == 1:
                    overrides["local_connection"] = {"identity_file": str(path.parent / "controller.pub"),
                                                     "bind_address": "192.0.2.45"}
                result = self.apply(self.plan(path, invitation=invitation, **overrides), path)
                route = nodes.selected_node(result["registry"], self.ids[3])["ssh"]
                self.assertNotIn("alternate", route)
                if index == 1:
                    self.assertEqual(route["bind_address"], "192.0.2.45")

    def test_stale_plan_cannot_publish_pin_or_overwrite_other_edits(self):
        planned = self.plan()
        nodes.execute({"action": "update", "node_id": self.ids[0], "changes": {"label": "Another edit"}}, self.paths[0])
        before = self.files(self.base)
        with patch.object(node_probe, "check_node", side_effect=AssertionError("No probe")):
            with self.assertRaises(enrollment.EnrollmentConflict): self.apply(planned)
        self.assertEqual(self.files(self.base), before)
        self.assertFalse((self.paths[0].parent / "enrollment-known-hosts").exists())

    def test_partial_retry_keeps_import_and_original_pin_without_rewrite_or_new_trust(self):
        planned = self.plan()
        with patch.object(node_probe, "check_node", side_effect=OSError("private transport diagnostics")):
            first = self.apply(planned)
        self.assertEqual(first["state"], "partial"); self.assertTrue(first["registration_retained"])
        self.assertNotIn("private transport", str(first))
        pin = self.paths[0].parent / "enrollment-known-hosts" / (self.ids[3] + ".known_hosts")
        before = self.files(self.base)
        identities = [(p.stat().st_dev, p.stat().st_ino, p.stat().st_mtime_ns) for p in (self.paths[0], pin)]
        with patch.object(nodes, "save", side_effect=AssertionError("No rewrite on retry")), \
                patch.object(enrollment, "_publish_pin", side_effect=AssertionError("No new trust")), \
                patch.object(node_probe, "_probe", return_value=self.observed()):
            second = self.apply(planned)
        self.assertEqual(second["state"], "checked")
        self.assertEqual(second["operation_id"], first["operation_id"])
        self.assertEqual(second["revision"], first["revision"])
        self.assertEqual(self.files(self.base), before)
        self.assertEqual([(p.stat().st_dev, p.stat().st_ino, p.stat().st_mtime_ns) for p in (self.paths[0], pin)], identities)
        pin.write_bytes(b"foreign pin\n")
        with self.assertRaises(enrollment.EnrollmentConflict): self.apply(planned)
        self.assertEqual(pin.read_bytes(), b"foreign pin\n")

    def test_probe_failed_checks_remain_partial_and_do_not_claim_worker_or_desktop_ready(self):
        checks = self.observed(); checks["ssh"] = {"state": "failed", "reason": "probe_unavailable"}
        with patch.object(node_probe, "_probe", return_value=checks):
            result = self.apply(self.plan(requested_profile="ask", authorized_roots=[]))
        self.assertEqual(result["state"], "partial"); self.assertFalse(result["ready"])
        self.assertEqual(result["stages"]["ssh"], checks["ssh"])
        self.assertEqual(result["requested_owner_configuration"], {"profile": "ask", "authorized_roots": []})

    def test_probe_conflict_conserves_successful_import(self):
        planned = self.plan()
        with patch.object(node_probe, "check_node", side_effect=enrollment.EnrollmentConflict("Changed")):
            result = self.apply(planned)
        self.assertEqual(result["probe_error"]["code"], "conflict")
        self.assertEqual(result["state"], "partial")
        self.assertIn(self.ids[3], {node["id"] for node in nodes.snapshot(self.paths[0])["registry"]["nodes"]})

    def test_lost_import_confirmation_replays_the_same_plan_without_republishing(self):
        planned = self.plan(); original_save = nodes.save
        def lost(path, document):
            original_save(path, document)
            raise OSError("Synthetic lost confirmation after registry commit")
        with patch.object(nodes, "save", side_effect=lost), \
                patch.object(node_probe, "check_node", side_effect=AssertionError("No probe after lost import ACK")):
            with self.assertRaisesRegex(OSError, "lost confirmation"):
                self.apply(planned)
        before = self.files(self.base)
        with patch.object(nodes, "save", side_effect=AssertionError("No second registry commit")), \
                patch.object(enrollment, "_publish_pin", side_effect=AssertionError("No new trust")), \
                patch.object(node_probe, "_probe", return_value=self.observed()):
            result = self.apply(planned)
        self.assertEqual(result["state"], "checked"); self.assertEqual(result["operation_id"], self.operation)
        self.assertEqual(self.files(self.base), before)

    def test_plan_digest_origin_path_and_route_are_bound_before_import(self):
        planned = self.plan()
        with patch.object(enrollment, "import_invitation", side_effect=AssertionError("No mutation")):
            bad = deepcopy(planned); bad["plan"]["local_connection"]["identity_file"] = str(self.base / "foreign.pub")
            with self.assertRaisesRegex(ValueError, "reviewed setup plan changed"): self.apply(bad)
            with self.assertRaisesRegex(ValueError, "another origin, path"): self.apply(planned, self.paths[1])
        with patch.object(node_probe, "_probe", return_value=self.observed()): self.apply(planned)
        nodes.execute({"action": "update", "node_id": self.ids[3], "changes": {"label": "Changed peer"}}, self.paths[0])
        with self.assertRaises(enrollment.EnrollmentConflict): self.apply(planned)

    def test_destination_paths_are_validated_for_the_invitation_family_without_local_lookup(self):
        windows = deepcopy(self.invitation); windows["node"]["family"] = "windows"
        with patch.object(Path, "is_dir", side_effect=AssertionError("Never inspect a destination root locally")):
            value = self.plan(invitation=windows, authorized_roots=[{"alias": "data", "path": "C:/Data", "writable": False}])
        self.assertEqual(value["plan"]["requested_owner_configuration"]["authorized_roots"][0]["path"], "C:\\Data")
        for family, path in [("linux", "relative"), ("linux", "/srv/../private"), ("windows", "C:relative"),
                             ("windows", "/unix/root"), ("windows", "C:\\data:stream"),
                             ("windows", "C:\\NUL"), ("windows", "C:\\trailing."), ("windows", "C:\\wild*card")]:
            invitation = deepcopy(self.invitation); invitation["node"]["family"] = family
            with self.subTest(family=family, path=path), self.assertRaises(ValueError):
                self.plan(invitation=invitation, authorized_roots=[{"alias": "data", "path": path, "writable": False}])
        roots = [{"alias": "data", "path": "/data", "writable": True}]
        for invalid in (roots * 2, [{**roots[0], "writable": 1}], [{**roots[0], "path": "/data\nsecret"}]):
            with self.subTest(roots=invalid), self.assertRaises(ValueError): self.plan(authorized_roots=invalid)

    def test_requested_root_aliases_are_usable_by_destination_file_tools(self):
        for alias in ("data", "dataset_2-archive", "a" * 48):
            with self.subTest(alias=alias):
                result = self.plan(authorized_roots=[{"alias": alias, "path": "/srv/data", "writable": True}])
                self.assertEqual(result["plan"]["requested_owner_configuration"]["authorized_roots"][0]["alias"], alias)
        for alias in ("Data", "2data", "data.archive", "a" * 49):
            with self.subTest(alias=alias), self.assertRaises(ValueError):
                self.plan(authorized_roots=[{"alias": alias, "path": "/srv/data", "writable": True}])

    def test_invalid_trust_or_origin_connection_is_refused_by_dry_plan(self):
        before = self.files(self.base)
        for changes in ({"expected_fingerprint": "SHA256:wrong"}, {"endpoint_index": True},
                        {"local_connection": {"identity_file": "relative"}},
                        {"local_connection": {"identity_file": str(self.base / "key"), "password": "forbidden"}}):
            with self.subTest(changes=changes), self.assertRaises(ValueError): self.plan(**changes)
        self.assertEqual(self.files(self.base), before)


if __name__ == "__main__":
    unittest.main()
