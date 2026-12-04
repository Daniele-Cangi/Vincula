# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

import base64
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4


@unittest.skipUnless(sys.platform.startswith("linux") and os.getuid() != 0, "Linux worker account")
class ReceiverBootstrapTests(unittest.TestCase):
    def setUp(self):
        private = TemporaryDirectory()
        self.addCleanup(private.cleanup)
        self.home = Path(private.name).resolve()
        self.catalog = self.home / "nodes.json"
        self.runtime = self.home / ".local/share/vincula-jobs"
        self.keys = self.runtime / "core-authorized-keys"
        self.first, self.second = str(uuid4()), str(uuid4())
        self.key, self.other = self.home / "first.pub", self.home / "second.pub"
        prefix = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"
        for key, material in ((self.key, b"a" * 32), (self.other, b"b" * 32)):
            key.write_bytes(b"ssh-ed25519 " + base64.b64encode(prefix + material) + b" public comment\n")

    def cli(self, action, controller, public, *args, succeeds=True):
        child = subprocess.run(
            [sys.executable, "-I", "-B", str(Path(__file__).with_name("receiver_bootstrap.py")),
             action, "--catalog", str(self.catalog), "--controller", controller, "--public-key", str(public), *args],
            env={**os.environ, "HOME": str(self.home)}, capture_output=True, timeout=30)
        if succeeds:
            self.assertEqual(0, child.returncode, child.stderr.decode())
            return json.loads(child.stdout)
        self.assertNotEqual(0, child.returncode, child.stdout.decode())
        return child.stderr.decode()

    def test_prepare_retries_adds_and_revokes_exact_owner_entries(self):
        personal = self.home / "personal-authorized-keys"
        personal.write_text("# existing personal SSH config\n", encoding="ascii")
        offer_args = ("--host-key", str(self.other), "--endpoint", "192.0.2.23", "22", "Test")
        prepare = self.cli("prepare", self.first, self.key, "--profile", "full", *offer_args)
        self.assertTrue(prepare["ssh_authorization"]["changed"])
        state = prepare["state_id"]
        offer = prepare["receiver_offer"]
        self.assertEqual(state, offer["state_id"])
        self.assertEqual(prepare["node_id"], offer["invitation"]["node"]["id"])
        self.assertEqual("192.0.2.23", offer["invitation"]["endpoints"][0]["host"])
        self.assertNotIn(str(self.home), json.dumps(offer))
        before = self.keys.read_bytes()
        self.assertEqual(1, before.count(b"restrict,command="))
        self.assertIn(f"--state-id {state}".encode(), before)
        self.assertIn(b"core-stdin", before)
        self.assertEqual(self.keys.stat().st_mode & 0o777, 0o600)
        self.assertNotIn(b"public comment", before)
        replay = self.cli("prepare", self.first, self.key, "--profile", "full", *offer_args)
        self.assertFalse(replay["ssh_authorization"]["changed"])
        self.assertEqual(prepare["node_id"], replay["node_id"])
        self.assertEqual(state, replay["state_id"])
        self.assertEqual(before, self.keys.read_bytes())

        args = ("--state-id", state)
        self.assertIn("already recorded", self.cli("authorize", self.first, self.other, *args, succeeds=False))
        self.assertIn("another controller", self.cli("authorize", self.second, self.key, *args, succeeds=False))
        self.assertTrue(self.cli("authorize", self.second, self.other, *args)["changed"])
        self.assertIn("different controller key", self.cli("revoke", self.first, self.other, *args, succeeds=False))
        self.assertTrue(self.cli("revoke", self.first, self.key, *args)["changed"])
        self.assertFalse(self.cli("revoke", self.first, self.key, *args)["changed"])
        current = self.keys.read_bytes()
        self.assertNotIn(self.first.encode(), current)
        self.assertIn(self.second.encode(), current)
        self.assertEqual("# existing personal SSH config\n", personal.read_text(encoding="ascii"))

    def test_bad_key_is_refused_before_state_and_unrelated_file_is_preserved(self):
        invalid = self.home / "malformed.pub"
        invalid.write_text("command=\"other\" ssh-ed25519 invalid\n", encoding="ascii")
        self.cli("prepare", self.first, invalid, "--profile", "full", succeeds=False)
        self.assertFalse(self.runtime.exists())
        prepared = self.cli("prepare", self.first, self.key, "--profile", "ask")
        self.assertEqual("ask", prepared["profile"])
        unrelated = self.home / "untouched"
        unrelated.write_bytes(b"unrelated file")
        self.keys.unlink()
        self.keys.symlink_to(unrelated)
        self.cli("authorize", self.second, self.other, "--state-id", prepared["state_id"], succeeds=False)
        self.assertTrue(self.keys.is_symlink())
        self.assertEqual(b"unrelated file", unrelated.read_bytes())
