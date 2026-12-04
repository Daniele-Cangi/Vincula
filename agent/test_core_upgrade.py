# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import stat
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import uuid4

import core_upgrade
import jobs
import linux_install
import transfer_storage as storage


class PrepareCoreUpgradeTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        base = Path(temporary.name).resolve()
        self.root, self.source, self.directory = (base / name for name in ("jobs", "source", "candidates"))
        self.catalog = base / "config/nodes.json"
        self.database = self.root / "jobs.sqlite3"
        for directory in (self.root, self.catalog.parent):
            storage._make_directory(directory)
        (self.source / "agent").mkdir(parents=True)
        self.node_id, self.state_id, self.job_id = (str(uuid4()) for _ in range(3))
        family = "windows" if jobs.WINDOWS else "linux"
        self.legacy_id = str(uuid4())
        peer_family, route = ("linux", "ubuntu") if jobs.WINDOWS else ("windows", "windows")
        self.catalog_bytes = json.dumps({"local": self.node_id, "nodes": [
            {"id": self.node_id, "label": "Owner", "family": family},
            {"id": self.legacy_id, "label": "Peer", "family": peer_family, "legacy_route": route}]}).encode()
        self.write(self.catalog, self.catalog_bytes)
        self.write(self.database, b"")
        runtime = patch.multiple(jobs, ROOT=self.root, DATABASE=self.database)
        runtime.start()
        self.addCleanup(runtime.stop)
        jobs.initialize_schema(self.database, state_id=self.state_id)
        with jobs.transaction() as db:
            jobs.set_mode(db, "full")
            jobs.direct_execution.set_enabled(db, True)
            db.execute("INSERT INTO jobs VALUES(?,?,?,?,?,?,?)",
                (self.job_id, "fixture", "[]", "running", None, 1, None))
            db.execute("DROP TABLE copy_io_workers")
            db.execute("DROP TABLE terminal_controls")
            db.execute("DROP TABLE terminal_worker")
        files = {}
        for name in linux_install.REQUIRED:
            raw = Path(jobs.__file__).with_name(name).read_bytes()
            (self.source / "agent" / name).write_bytes(raw)
            files["agent/" + name] = {"sha256": sha256(raw).hexdigest(), "bytes": len(raw)}
            if name in jobs.HELPERS:
                self.write(self.root / name, raw + b"\n# predecessor\n" if name == "jobs.py" else raw)
        self.manifest = json.dumps({"source_commit": "a" * 40, "files": files}).encode()
        self.pin = sha256(self.manifest).hexdigest()
        (self.source / "_release-manifest.json").write_bytes(self.manifest)

    def write(self, path, raw):
        with storage._open(path, private=True, create=True, write=True) as stream:
            stream.write(raw)

    def prepare(self):
        return core_upgrade.prepare(self.source, self.pin, self.catalog, self.directory)

    def assert_original(self, original_helper):
        self.assertEqual((self.root / "jobs.py").read_bytes(), original_helper)
        self.assertEqual(self.catalog.read_bytes(), self.catalog_bytes)
        self.assertFalse((self.root / "worker.stop").exists())
        with closing(sqlite3.connect(self.database.as_uri() + "?mode=ro", uri=True)) as db:
            self.assertEqual(db.execute("SELECT id,state FROM jobs").fetchall(), [(self.job_id, "running")])
            self.assertFalse(db.execute("SELECT name FROM sqlite_master WHERE name='copy_io_workers'").fetchall())
            self.assertFalse(db.execute("SELECT name FROM sqlite_master WHERE name IN "
                                        "('terminal_worker','terminal_controls','terminal_control_queue')").fetchall())
        self.assertFalse(list(self.directory.glob(".rehearsal-*")))

    def test_prepare_reuses_the_candidate_and_leaves_existing_work_untouched(self):
        original_helper = (self.root / "jobs.py").read_bytes()
        receipt = self.prepare()
        self.assertFalse(receipt["activated"])
        self.assertEqual(receipt["node_id"], self.node_id)
        self.assertEqual(receipt["legacy_route_nodes"], [self.legacy_id])
        self.assertEqual(receipt["changed_helpers"], ["jobs.py"])
        self.assertEqual(receipt["rehearsal"]["state_id"], self.state_id)
        self.assertEqual(receipt["rehearsal"]["mode"], "full")
        self.assertTrue(receipt["rehearsal"]["native_execution_enabled"])
        self.assertIn(["table", "copy_io_workers"], receipt["rehearsal"]["added_schema"])
        self.assertIn(["table", "terminal_worker"], receipt["rehearsal"]["added_schema"])
        self.assertIn(["table", "terminal_controls"], receipt["rehearsal"]["added_schema"])
        self.assertIn(["index", "terminal_control_queue"], receipt["rehearsal"]["added_schema"])
        self.assertEqual(receipt["rehearsal"]["activity"], {"running": 1})
        self.assertEqual(self.prepare(), receipt)
        self.assertEqual(core_upgrade.prepare(Path(receipt["staged_release"]), self.pin, self.catalog, self.directory),
                         receipt)
        with self.assertRaisesRegex(ValueError, "schema addition this activation does not support"):
            core_upgrade.additive_migration(receipt["rehearsal"], json.loads(self.manifest))
        self.assert_original(original_helper)

    def test_rehearsal_rejects_alterations_to_the_existing_data(self):
        original_helper = (self.root / "jobs.py").read_bytes()
        hostile = [*jobs.schema_statements(), "UPDATE policy SET mode = 'ask';"]
        with patch.object(jobs, "schema_statements", return_value=hostile):
            with self.assertRaisesRegex(ValueError, "existing database rows"):
                self.prepare()
        self.assert_original(original_helper)

    def test_additive_reservation_history_migration_preserves_existing_rows(self):
        with jobs.transaction() as db:
            for statement in jobs.schema_statements():
                db.execute(statement)
            db.execute("DROP TABLE copy_io_abandoned_reservations")
        rehearsal = self.prepare()["rehearsal"]
        self.assertEqual(rehearsal["added_schema"], [["table", "copy_io_abandoned_reservations"]])
        migration = core_upgrade.additive_migration(rehearsal, json.loads(self.manifest))
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            self.assertEqual(core_upgrade.apply_additive_migration(db, migration), rehearsal["added_schema"])
            self.assertEqual(db.execute("SELECT id,state FROM jobs").fetchall(), [(self.job_id, "running")])

    @unittest.skipIf(jobs.WINDOWS, "Legacy POSIX file permissions")
    def test_reads_legacy_linux_files_inside_a_private_runtime_without_changing_modes(self):
        helper = self.root / "jobs.py"
        helper.chmod(0o664)
        self.database.chmod(0o644)
        self.assertEqual(self.prepare()["changed_helpers"], ["jobs.py"])
        self.assertEqual(stat.S_IMODE(helper.stat().st_mode), 0o664)
        self.assertEqual(stat.S_IMODE(self.database.stat().st_mode), 0o644)
        self.root.chmod(0o750)
        with self.assertRaisesRegex(ValueError, "private"):
            self.prepare()

    @unittest.skipIf(jobs.WINDOWS, "POSIX hard links")
    def test_rejects_a_hard_link_to_an_installed_linux_helper(self):
        helper = self.root / "jobs.py"
        (self.root.parent / "other-link.py").hardlink_to(helper)
        with self.assertRaisesRegex(ValueError, "singly linked"):
            self.prepare()
