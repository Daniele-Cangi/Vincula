# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from uuid import uuid4
import sqlite3
import sys

from professional import CORE, Discovery, update_mirror


class ProfessionalTests(TestCase):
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
