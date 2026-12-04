# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from types import SimpleNamespace
import unittest
from uuid import uuid4

import core_maintenance as maintenance
import jobs
import transfer_storage as storage


class CoreMaintenanceTests(unittest.TestCase):
    def setUp(self):
        private = TemporaryDirectory()
        self.addCleanup(private.cleanup)
        self.home = Path(private.name).resolve()
        self.env = {**os.environ, "HOME": str(self.home), "USERPROFILE": str(self.home),
                    "LOCALAPPDATA": str(self.home / "AppData")}
        self.root = self.home / ("AppData/Vincula-Jobs" if jobs.WINDOWS else ".local/share/vincula-jobs")
        storage._directory(self.root, private=True, create=True)
        self.receipts = self.home / "receipts"
        storage._make_directory(self.receipts)
        self.database = self.root / "jobs.sqlite3"
        with storage._open(self.database, private=True, create=True, write=True):
            pass
        self.state_id = str(uuid4())
        jobs.initialize_schema(self.database, state_id=self.state_id)
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("UPDATE policy SET mode='full'")
        self.original = Path(jobs.__file__).resolve()
        self.log = (self.home / "fixture-workers.log").open("w+b")
        self.addCleanup(self.log.close)

    def launch(self, argv):
        process = subprocess.Popen([sys.executable, "-I", "-B", *argv], env=self.env,
                                   stdout=self.log, stderr=self.log, stdin=subprocess.DEVNULL)
        self.addCleanup(self.cleanup_process, process)
        return process

    def cleanup_process(self, process):
        if process.poll() is None:
            (self.root / "worker.stop").touch()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)

    def observe(self, process):
        deadline = monotonic() + 30
        while process.poll() is None and monotonic() < deadline:
            with closing(sqlite3.connect(self.database, timeout=1)) as db:
                info = jobs.resource_policy.worker_status(db)
                if info and info["observation_fresh"]:
                    try:
                        maintenance._original_attestations(db, info["generation"])
                    except ValueError:
                        pass
                    else:
                        return info["generation"]
            sleep(0.05)
        self.fail((self.home / "fixture-workers.log").read_text(encoding="utf-8", errors="replace"))

    def gates(self):
        with closing(sqlite3.connect(self.database)) as db:
            return maintenance._gates(db)

    def create_job(self, db, state):
        db.execute("INSERT INTO jobs VALUES(?,?,?,?,?,?,?)", (str(uuid4()), "fixture", "[]", state, None, 1, None))

    def test_defers_for_existing_work_or_held_custody_and_reopens_for_original_worker(self):
        process = self.launch([str(self.original), "worker"])
        generation = self.observe(process)
        with closing(sqlite3.connect(self.database)) as db, db:
            self.create_job(db, "pending")
        with maintenance.AdmissionFence(self.root, self.receipts, str(uuid4())) as fence:
            with self.assertRaisesRegex(ValueError, "Active or queued"):
                fence.acquire(generation)
        self.assertEqual(self.gates(), {})
        self.assertIsNone(process.poll())
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("UPDATE jobs SET state='completed'")
        locks = storage._directory(self.root / "large-file-locks", create=True, private=True)
        key = locks / (str(uuid4()) + ".lock")
        with storage._open(key, create=True, write=True, private=True):
            pass
        with jobs.process_lock(key), maintenance.AdmissionFence(self.root, self.receipts, str(uuid4())) as fence:
            with self.assertRaises(OSError):
                fence.acquire(generation)
        self.assertEqual(self.gates(), {})
        with maintenance.AdmissionFence(self.root, self.receipts, str(uuid4())) as fence:
            record = fence.acquire(generation)
            self.assertEqual(self.gates(), record["gates"])
            with closing(sqlite3.connect(self.database)) as db, db:
                writes = ["UPDATE policy SET mode='ask'", "DELETE FROM jobs"]
                for sql in writes:
                    with self.assertRaisesRegex(sqlite3.IntegrityError, "VINCULA_MAINTENANCE"):
                        db.execute(sql)
                with self.assertRaisesRegex(sqlite3.IntegrityError, "VINCULA_MAINTENANCE"):
                    self.create_job(db, "queued")
            self.assertTrue(fence.release(generation)["admission_reopened"])
        self.assertIsNone(process.poll())
        self.assertEqual(self.gates(), {})

    def test_native_successor_or_restored_predecessor_must_prove_readiness(self):
        original = self.launch([str(self.original), "worker"])
        generation = self.observe(original)
        with maintenance.AdmissionFence(self.root, self.receipts, str(uuid4())) as fence:
            fence.acquire(generation)
            (self.root / "worker.stop").touch()
            self.assertEqual(original.wait(timeout=15), 0)
            with self.assertRaisesRegex(ValueError, "selected worker"):
                fence.release(generation)
            failed = self.launch(["-c", "raise SystemExit(4)"])
            self.assertEqual(failed.wait(timeout=15), 4)
            self.assertTrue(self.gates())
            restored = self.launch([str(self.original), "worker"])
            selected = self.observe(restored)
            self.assertNotEqual(selected, generation)
            capability = {"version": 1, "helpers_sha256":
                          jobs.copy_controller.helper_digest(SimpleNamespace(__file__=str(self.original)))}
            receipt = fence.release(selected, expected_capability=capability)
            self.assertEqual(receipt["state_id"], self.state_id)
            self.assertEqual(receipt["generation"], selected)
        self.assertEqual(self.gates(), {})
        with closing(sqlite3.connect(self.database)) as db, db:
            self.assertEqual(db.execute("SELECT mode FROM policy").fetchone(), ("full",))
            self.create_job(db, "pending")

    def test_candidate_worker_reports_its_own_generation_and_runs_after_reopening(self):
        candidate = self.home / "candidate"
        candidate.mkdir()
        for name in jobs.HELPERS:
            data = self.original.with_name(name).read_bytes()
            (candidate / name).write_bytes(data + b"\n# Candidate fixture\n" if name == "jobs.py" else data)
        helper = candidate / "jobs.py"
        capability = {"version": 1, "helpers_sha256":
                      jobs.copy_controller.helper_digest(SimpleNamespace(__file__=str(helper)))}
        original = self.launch([str(self.original), "worker"])
        generation = self.observe(original)
        with maintenance.AdmissionFence(self.root, self.receipts, str(uuid4())) as fence:
            fence.acquire(generation)
            (self.root / "worker.stop").touch()
            self.assertEqual(original.wait(timeout=15), 0)
            successor = self.launch([str(helper), "worker"])
            selected = self.observe(successor)
            self.assertNotEqual(selected, generation)
            if not jobs.WINDOWS:
                mismatched = {"version": 1, "helpers_sha256": "0" * 64}
                with self.assertRaisesRegex(ValueError, "attestation"):
                    fence.release(selected, expected_capability=mismatched)
                self.assertTrue(self.gates())
            self.assertTrue(fence.release(selected, expected_capability=capability)["admission_reopened"])
        job_id = str(uuid4())
        argv = json.dumps([sys.executable, "-c", "raise SystemExit(7)"])
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("INSERT INTO jobs VALUES(?,?,?,?,?,?,?)", (job_id, "fixture", argv, "queued", None, 1, None))
        deadline = monotonic() + 15
        while successor.poll() is None and monotonic() < deadline:
            with closing(sqlite3.connect(self.database)) as db:
                state, code = db.execute("SELECT state,exit_code FROM jobs WHERE id=?", (job_id,)).fetchone()
            if state == "completed":
                self.assertEqual(code, 7)
                return
            sleep(0.05)
        self.fail((self.home / "fixture-workers.log").read_text(encoding="utf-8", errors="replace"))
