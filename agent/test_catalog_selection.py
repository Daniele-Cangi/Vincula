# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""The catalog GUI and group controller must observe the same enrolled nodes."""

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import uuid4

import desktop_security
import desktop_ssh
import nodes


class CatalogSelectionTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name).resolve()
        self.environment = os.environ | {
            "HOME": str(self.home), "USERPROFILE": str(self.home),
            "LOCALAPPDATA": str(self.home / "local"), "XDG_CONFIG_HOME": str(self.home / "config"),
            "VINCULA_NODE_REGISTRY": "", "VINCULA_RUNTIME": str(Path(nodes.__file__).resolve().parent.parent),
            "VINCULA_PYTHON": sys.executable,
        }
        self.environment_patch = patch.dict(os.environ, self.environment, clear=True)
        self.environment_patch.start()
        self.addCleanup(self.environment_patch.stop)
        self.default = nodes.registry_path()
        self.selected = self.home / "core" / "nodes.json"
        self.selection = nodes.desktop_catalog_selection()
        self.selection.parent.mkdir(parents=True)
        self.selection.write_text(json.dumps({"registry": str(self.selected)}), encoding="utf-8")
        if sys.platform == "win32":
            desktop_security.protect_new_file(self.selection)
        else:
            self.selection.chmod(0o600)
        self.local = str(uuid4())
        self.document = {"local": self.local, "nodes": [{"id": self.local, "label": "Core origin",
            "family": "windows" if sys.platform == "win32" else "linux", "aliases": []}]}
        self.selected.parent.mkdir(parents=True)
        self.default.parent.mkdir(parents=True)
        nodes.save(self.selected, self.document)
        nodes.save(self.default, {**self.document, "nodes": [{**self.document["nodes"][0], "label": "Legacy origin"}]})

    def cli(self, request, *, desktop=True):
        command = [sys.executable, "-E", "-S", "-B", str(Path(nodes.__file__))]
        if desktop:
            command.append("--desktop-catalog")
        result = subprocess.run(command, input=json.dumps(request), capture_output=True, text=True,
                                encoding="utf-8", timeout=15)
        return result, json.loads(result.stdout)

    def test_cli_add_and_group_controller_share_selected_catalog(self):
        default_before = self.default.read_bytes()
        self.assertEqual(desktop_ssh.default_registry_path(), self.selected)
        result, before = self.cli({"action": "list"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(before["registry"], self.document)
        peer = {"id": str(uuid4()), "label": "New peer", "family": "linux", "aliases": []}
        result, after = self.cli({"action": "add", "node": peer, "expected_revision": before["revision"]})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        controller_catalog = nodes.snapshot(desktop_ssh.default_registry_path())
        self.assertEqual(controller_catalog, after)
        self.assertEqual(controller_catalog["registry"]["nodes"][-1], peer)
        self.assertEqual(self.default.read_bytes(), default_before)
        result, headless = self.cli({"action": "list"}, desktop=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(headless["registry"]["nodes"][0]["label"], "Legacy origin")

    def test_real_gtk_bridge_uses_same_cli_selection(self):
        path = Path(nodes.__file__).resolve().parent.parent / "outputs/Windows Dock/node_catalog.py"
        spec = importlib.util.spec_from_file_location("catalog_selection_bridge", path)
        bridge = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(bridge)
        reply = bridge.request({"action": "list"})
        self.assertEqual(reply, nodes.snapshot(self.selected))

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux desktop receiver")
    def test_gtk_join_sends_ticket_only_over_stdin_and_requires_an_offer(self):
        source = Path(nodes.__file__).resolve().parent.parent / "outputs/Windows Dock/node_catalog.py"
        spec = importlib.util.spec_from_file_location("catalog_join_bridge", source)
        bridge = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(bridge)
        path = self.home / "professional-ticket.json"
        controller = str(uuid4())
        ticket = json.dumps({"controller_id": controller, "host": "192.0.2.1",
                             "token": "temporary-fixture-secret"}).encode("ascii")
        path.write_bytes(ticket)
        preview = {"state": "preview", "controllers": [{"controller_id": controller, "host": "192.0.2.1"}]}
        command = ["/usr/bin/vincula-core", "professional", "join-preview"]
        response = subprocess.CompletedProcess(command, 0, json.dumps(preview).encode("ascii"))
        with patch.object(bridge.subprocess, "run", return_value=response) as run:
            approved, identities = bridge.professional_ticket(path)
        run.assert_called_once_with(command, input=ticket, capture_output=True, timeout=15, check=True)
        self.assertEqual((approved, identities), (ticket, [f"192.0.2.1 · {controller}"]))
        path.write_text('{"token":"replacement-ticket"}', encoding="ascii")
        command = ["/usr/bin/vincula-core", "join"]
        response = subprocess.CompletedProcess(command, 0,
            b'{"ok":true,"status":"offer_submitted","discovery_presence":"registered"}')
        with patch.object(bridge.subprocess, "run", return_value=response) as run:
            self.assertIn("Discovery sta pubblicando", bridge.join_professional(approved))
        run.assert_called_once_with(command, input=ticket, capture_output=True, timeout=240)
        response = subprocess.CompletedProcess(command, 1, b"", ticket)
        with patch.object(bridge.subprocess, "run", return_value=response):
            with self.assertRaises(bridge.CatalogError) as error:
                bridge.join_professional(approved)
        self.assertNotIn("temporary-fixture-secret", str(error.exception))
        response = subprocess.CompletedProcess(command, 0, b'{"ok":true,"status":"prepared"}')
        with patch.object(bridge.subprocess, "run", return_value=response), self.assertRaises(bridge.CatalogError):
            bridge.join_professional(approved)
        reply = b'{"ok":false,"status":"group_offer_results","submitted":1,"controllers":[{},{}]}'
        with patch.object(bridge.subprocess, "run", return_value=subprocess.CompletedProcess(command, 1, reply)):
            self.assertEqual(bridge.join_professional(approved), "1 di 2 controller hanno ricevuto i dati.")

    def test_explicit_override_wins_without_reading_broken_selection(self):
        self.selection.write_bytes(b"not-json")
        with patch.dict(os.environ, VINCULA_NODE_REGISTRY=str(self.default)):
            result, reply = self.cli({"action": "list"})
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(reply, nodes.snapshot(self.default))
            self.assertEqual(desktop_ssh.default_registry_path(), self.default)

    def test_invalid_selection_never_falls_back_or_mutates_either_catalog(self):
        selected_before, default_before = self.selected.read_bytes(), self.default.read_bytes()
        documents = [b"not-json", b'{"registry":"relative/nodes.json"}',
                     b'{"registry":"/one","registry":"/two"}', b'{"registry":NaN}',
                     b"x" * 16385, json.dumps({"registry": str(self.selected), "extra": True}).encode()]
        for raw in documents:
            with self.subTest(raw=raw[:100]):
                self.selection.write_bytes(raw)
                result, reply = self.cli({"action": "list"})
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertFalse(reply["ok"])
                with self.assertRaises(ValueError):
                    desktop_ssh.default_registry_path()
                self.assertEqual(self.selected.read_bytes(), selected_before)
                self.assertEqual(self.default.read_bytes(), default_before)

    def test_minimal_manual_runtime_keeps_desktop_flag_without_selection(self):
        import shutil
        runtime = self.home / "minimal"
        runtime.mkdir()
        for name in ("nodes.py", "node_registry.py", "desktop_layout.py"):
            shutil.copyfile(Path(nodes.__file__).with_name(name), runtime / name)
        self.selection.unlink()
        result = subprocess.run([sys.executable, "-E", "-S", "-B", str(runtime / "nodes.py"), "--desktop-catalog"],
                                input='{"action":"list"}', capture_output=True, text=True, encoding="utf-8", timeout=15)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(json.loads(result.stdout), nodes.snapshot(self.default))

        # A configured Core catalog must never be silently ignored because the
        # minimal runtime lacks the platform permission validator.
        self.selection.write_text(json.dumps({"registry": str(self.selected)}), encoding="utf-8")
        result = subprocess.run([sys.executable, "-E", "-S", "-B", str(runtime / "nodes.py"), "--desktop-catalog"],
                                input='{"action":"list"}', capture_output=True, text=True, encoding="utf-8", timeout=15)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(json.loads(result.stdout)["error"]["code"], "invalid_request")
        self.assertNotIn("Traceback", result.stderr)

    def test_linked_selection_is_rejected_before_catalog_access(self):
        held = self.selection.with_suffix(".original")
        self.selection.rename(held)
        os.link(held, self.selection)
        result, reply = self.cli({"action": "list"})
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertFalse(reply["ok"])
        with self.assertRaises(ValueError):
            desktop_ssh.default_registry_path()
        self.selection.unlink()
        try:
            self.selection.symlink_to(held)
        except OSError as error:
            if sys.platform == "win32" and getattr(error, "winerror", None) == 1314:
                self.skipTest("The Windows account cannot create symlinks; hard-link rejection passed.")
            raise
        result, reply = self.cli({"action": "list"})
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertFalse(reply["ok"])
        with self.assertRaises(ValueError):
            desktop_ssh.default_registry_path()


if __name__ == "__main__":
    unittest.main()
