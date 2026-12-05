# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later
"""Own TEMP, real file producer and old complete Git modules; no worker/SSH/GUI.

Running states are explicit SQL fixtures: no Popen or native cleanup is claimed.
Only a brand-new private ROOT is initialized. Old modules load before its creation.
"""
import ast
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
import sqlite3
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch
from uuid import uuid4

import jobs

OLD_REVISIONS = ("ed40e6fadf606c4a575abd0125ad95ec44848560", "6a6877cb9b9539c1e0892285c52699b9c74f265d")
# Exact shared GPL request_stop function from both pinned revisions; no runtime
# source fetch is needed for this deterministic shallow-checkout regression.
OLD_STOP_SOURCE = '''def request_stop(db, job_id):
    db.execute("UPDATE jobs SET state='cancelled',finished=? WHERE id=? AND state IN ('pending','queued')",
               (time.time(), job_id))
    db.execute("UPDATE jobs SET state='stopping' WHERE id=? AND state='running'", (job_id,))'''
OLD_STOP_SHA256 = "b9f65144fd541eed9bfcc638f03135f695f139cba11fdbf0ea318fc750001fb5"


class FileStopCompatibilityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.old_directory = TemporaryDirectory(prefix="vincula-old-stop-code-")
        cls.addClassCleanup(cls.old_directory.cleanup)
        cls.old_modules = []
        repository = Path(jobs.__file__).resolve().parent.parent
        for revision in OLD_REVISIONS:
            def source(name):
                return subprocess.check_output(["git", "show", revision + ":agent/" + name], cwd=repository, stderr=subprocess.DEVNULL)
            if not shutil.which("git"):
                break
            try:
                raw = source("jobs.py")
            except subprocess.CalledProcessError:
                continue  # Shallow CI: skip only the historical full-module tests.
            syntax = ast.parse(raw)
            stop = next(node for node in syntax.body if isinstance(node, ast.FunctionDef) and node.name == "request_stop")
            if ast.get_source_segment(raw.decode(), stop) != OLD_STOP_SOURCE:
                raise AssertionError("Pinned old Stop source differs from deterministic fixture")
            initialize = next(node for node in syntax.body if isinstance(node, ast.FunctionDef) and node.name == "initialize")
            helpers = next(ast.literal_eval(node.iter) for node in initialize.body
                           if isinstance(node, ast.For) and isinstance(node.target, ast.Name)
                           and node.target.id == "name" and isinstance(node.iter, ast.Tuple))
            directory = Path(cls.old_directory.name) / revision; directory.mkdir()
            for name in helpers:
                (directory / name).write_bytes(source(name))
            spec = spec_from_file_location("old_file_stop_" + revision, directory / "jobs.py")
            module = module_from_spec(spec)
            spec.loader.exec_module(module)
            # Old code is allowed to dispatch only; it must never copy helpers,
            # create/migrate an operational database or execute an old worker.
            def forbidden():
                raise AssertionError("Old initialize must never run")
            module.initialize = forbidden
            cls.old_modules.append(module)

    def setUp(self):
        temporary = TemporaryDirectory(prefix="vincula-new-stop-state-")
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name)
        self.root = self.home / "new-root"
        changed = patch.multiple(jobs, ROOT=self.root, DATABASE=self.root / "jobs.sqlite3")
        changed.start(); self.addCleanup(changed.stop)
        jobs.initialize()
        for module in self.old_modules:
            module.ROOT, module.DATABASE = self.root, jobs.DATABASE
        self.folder = self.home / "source"; self.folder.mkdir()
        (self.folder / "private.bin").write_bytes(b"private-test-only")
        self.generation = str(uuid4())
        with jobs.transaction() as db:
            jobs.set_mode(db, "full")
            jobs.files.grant(db, "source", str(self.folder), False)
            jobs.transfer_state.set_policy(db, dict(jobs.transfer_state.DEFAULT_POLICY, enabled=True, margin_bytes=0, max_active_endpoints=16))
            db.execute("INSERT INTO worker_environment VALUES(1,?,?)", (os.environ.get("PATH", "/usr/bin:/bin"), ".COM;.EXE;.BAT;.CMD"))
            self.state = jobs.resource_policy.state_id(db)
            jobs.resource_policy.worker_start(db, self.generation, "linux")

    def produce(self, state="queued", *, stopped=False, expires_in=600):
        spec = dict(transfer_id=str(uuid4()), authority_node_id=str(uuid4()),
                    source=dict(node_id=str(uuid4()), root="source", path="private.bin"),
                    destination=dict(node_id=str(uuid4()), root="unused", path="never-written.bin"),
                    role="export", expected_state_id=self.state, max_bytes=1024,
                    expires_at=time.time() + expires_in, source_sha256=None)
        def call(operation, **fields):
            return jobs.large_files.dispatch(jobs.LOCAL_RUNTIME, operation, **fields)[0]
        # This fixture does not run a heartbeat loop. Attest the file-aware
        # worker for each admission and keep that logical tick through queueing.
        with patch.object(time, "time", return_value=time.time()):
            with jobs.transaction() as db:
                jobs.resource_policy.heartbeat(db, self.generation)
                jobs.transfer_state.worker_seen(db, self.generation)
            endpoint = call("request", spec=spec)
            pins = dict(request_id=endpoint["id"], epoch=endpoint["epoch"], expected_state_id=self.state)
            reservation = call("reserve", **pins)["reservation"]
            self.assertTrue(reservation["reserved"], reservation)
            call("queue", **pins)
        with jobs.transaction() as db:
            key = db.execute("SELECT job_id FROM large_file_jobs WHERE endpoint_id=?", (endpoint["id"],)).fetchone()[0]
            if state != "queued":
                db.execute("UPDATE jobs SET state=? WHERE id=?", (state, key))
            if stopped:
                jobs.transfer_state.stop(db, endpoint["id"])
        return key, endpoint["id"]

    def snapshot(self):
        with jobs.transaction() as db:
            tables = [row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")]
            return {name: sorted([tuple(row) for row in db.execute('SELECT * FROM "' + name.replace('"', '""') + '"')], key=repr)
                    for name in tables}

    def assert_no_permit(self, db=None):
        if db is None:
            with jobs.transaction() as db: self.assert_no_permit(db)
        else:
            self.assertEqual(db.execute("SELECT count(*) FROM file_job_stop_permits").fetchone()[0], 0)

    def test_frozen_original_Stop_is_rejected_in_shallow_checkouts_too(self):
        self.assertEqual(sha256(OLD_STOP_SOURCE.encode()).hexdigest(), OLD_STOP_SHA256)
        namespace = {"time": time}
        exec(compile(OLD_STOP_SOURCE, "<pinned-original-stop>", "exec"), namespace)
        for state in ("pending", "queued", "running"):
            for stopped in (False, True):
                with self.subTest(state=state, stopped=stopped):
                    key, _ = self.produce(state, stopped=stopped)
                    before = self.snapshot()
                    with jobs.transaction() as db:
                        with self.assertRaisesRegex(sqlite3.IntegrityError, "current protocol hooks"):
                            namespace["request_stop"](db, key)
                    self.assertEqual(self.snapshot(), before)
                    self.assert_no_permit()

    def test_missing_schema_is_not_silently_bypassed_and_hook_changes_roll_back(self):
        key, _ = self.produce()
        with jobs.transaction() as db:
            db.execute("DROP TRIGGER file_job_stop_compatibility")
            db.execute("DROP TABLE file_job_stop_permits")
        before = self.snapshot()
        with jobs.transaction() as db:
            with self.assertRaisesRegex(sqlite3.OperationalError, "file_job_stop_permits"):
                jobs.request_stop(db, key)
        self.assertEqual(self.snapshot(), before)

    def test_full_old_dispatch_fails_with_every_row_unchanged_even_if_endpoint_stopped(self):
        if len(self.old_modules) != len(OLD_REVISIONS):
            self.skipTest("Historical full-module test requires both pinned Git revisions")
        for old in self.old_modules:
            for state in ("pending", "queued", "running"):
                for stopped in (False, True):
                    with self.subTest(revision=Path(old.__file__).parent.name, state=state, stopped=stopped):
                        key, _ = self.produce(state, stopped=stopped)
                        before = self.snapshot()
                        with self.assertRaisesRegex(sqlite3.IntegrityError, "current protocol hooks"):
                            old.dispatch(action="stop", job_id=key)
                        self.assertEqual(self.snapshot(), before)
                        self.assert_no_permit()

    def test_new_stop_consumes_one_exact_permit_and_preserves_disk_reservation(self):
        for state in ("pending", "queued", "running"):
            with self.subTest(state=state):
                key, endpoint = self.produce(state)
                jobs.rpc("stop", key)
                with jobs.transaction() as db:
                    self.assertEqual(jobs.job(db, key)["state"], "stopping" if state == "running" else "cancelled")
                    self.assertEqual(db.execute("SELECT phase FROM large_file_endpoints WHERE id=?", (endpoint,)).fetchone()[0],
                                     "stopping" if state == "running" else "stopped")
                    self.assertEqual(db.execute("SELECT cleanup_confirmed FROM large_file_attempts WHERE id=?", (key,)).fetchone()[0], int(state != "running"))
                    self.assertEqual(db.execute("SELECT count(*) FROM large_file_claims WHERE endpoint_id=? AND released IS NULL", (endpoint,)).fetchone()[0], 1)
                    self.assert_no_permit(db)
                # Replaying stop is harmless and never grants another permit.
                before = self.snapshot(); jobs.rpc("stop", key)
                self.assertEqual(self.snapshot(), before)

    def test_permit_is_issued_after_real_stop_hook_and_consumed_before_finish_hook(self):
        key, _ = self.produce()
        stop, finish = jobs.large_files.stop_job, jobs.large_files.finish_job
        events = []
        def before(db, job_id):
            self.assert_no_permit(db); events.append("before-stop")
            return stop(db, job_id)
        def after(db, job_id, *args):
            self.assert_no_permit(db)
            self.assertEqual(jobs.job(db, job_id)["state"], "cancelled")
            events.append("after-transition")
            return finish(db, job_id, *args)
        with patch.object(jobs.large_files, "stop_job", before), patch.object(jobs.large_files, "finish_job", after):
            jobs.rpc("stop", key)
        self.assertEqual(events, ["before-stop", "after-transition"])

    def test_hook_or_finish_exception_rolls_back_even_if_caller_catches_and_commits(self):
        for hook in ("stop_job", "finish_job"):
            with self.subTest(hook=hook):
                key, _ = self.produce()
                before = self.snapshot(); actual = getattr(jobs.large_files, hook)
                def failing(db, *args):
                    actual(db, *args)
                    raise RuntimeError("private injected failure")
                with jobs.transaction() as db:
                    with patch.object(jobs.large_files, hook, failing), self.assertRaisesRegex(RuntimeError, "private injected"):
                        jobs.request_stop(db, key)
                    self.assert_no_permit(db)
                self.assertEqual(self.snapshot(), before)

    def test_wrong_job_or_transition_permit_cannot_authorize_a_stop(self):
        key, _ = self.produce()
        with jobs.transaction() as db:
            for permit in ((str(uuid4()), "queued", "cancelled"), (key, "pending", "cancelled"), (key, "running", "stopping")):
                with self.subTest(permit=permit):
                    db.execute("SAVEPOINT wrong_permit")
                    db.execute("INSERT INTO file_job_stop_permits VALUES(?,?,?)", permit)
                    with self.assertRaisesRegex(sqlite3.IntegrityError, "current protocol hooks"):
                        db.execute("UPDATE jobs SET state='cancelled' WHERE id=?", (key,))
                    db.execute("ROLLBACK TO wrong_permit"); db.execute("RELEASE wrong_permit")
            self.assert_no_permit(db)

    def test_one_matching_permit_is_consumed_once_and_cannot_authorize_repeated_stop(self):
        key, _ = self.produce()
        with jobs.transaction() as db:
            db.execute("INSERT INTO file_job_stop_permits VALUES(?,'queued','cancelled')", (key,))
            db.execute("UPDATE jobs SET state='cancelled' WHERE id=?", (key,))
            self.assert_no_permit(db)
            db.execute("UPDATE jobs SET state='queued' WHERE id=?", (key,))
            with self.assertRaisesRegex(sqlite3.IntegrityError, "current protocol hooks"):
                db.execute("UPDATE jobs SET state='cancelled' WHERE id=?", (key,))

    def test_real_worker_expiry_path_still_finalizes_without_permit_or_process(self):
        # Complete admission before advancing the shared wall clock. A short
        # real-time expiry could elapse during reserve/queue on a busy runner.
        admitted_at = time.time()
        with patch.object(time, "time", return_value=admitted_at) as clock:
            key, _ = self.produce("running", expires_in=600)
            with jobs.transaction() as db:
                row = dict(db.execute("SELECT id,program,argv FROM jobs WHERE id=?", (key,)).fetchone())
            clock.return_value = admitted_at + 601
            with patch.object(jobs, "program_process", side_effect=AssertionError("Expired job must not launch")) as launch:
                jobs.run_one(row)
        launch.assert_not_called()
        with jobs.transaction() as db:
            self.assertEqual(jobs.job(db, key)["state"], "failed")
            self.assertEqual(db.execute("SELECT cleanup_confirmed FROM large_file_attempts WHERE id=?", (key,)).fetchone()[0], 1)
            self.assert_no_permit(db)
        self.assertIn("expired", jobs.tail(key, "err")["text"].lower())

    def test_deny_pending_file_uses_hooks_but_approve_and_expiry_failure_remain_compatible(self):
        key, endpoint = self.produce("pending")
        with jobs.transaction() as db:
            jobs.decide(db, key, False)
            self.assertEqual(jobs.job(db, key)["state"], "cancelled")
            self.assertEqual(db.execute("SELECT phase FROM large_file_endpoints WHERE id=?", (endpoint,)).fetchone()[0], "stopped")
            self.assert_no_permit(db)
        pending, _ = self.produce("pending")
        with jobs.transaction() as db:
            jobs.decide(db, pending, True)
            self.assertEqual(jobs.job(db, pending)["state"], "queued")
            # Worker expiry/admission failure is not a Stop transition and still
            # finalizes a never-launched failed attempt through its existing hook.
            db.execute("UPDATE jobs SET state='failed',finished=? WHERE id=?", (time.time(), pending))
            jobs.large_files.finish_job(db, pending, True, "failed", None)
            self.assert_no_permit(db)

    def test_old_registered_and_native_start_replay_read_stop_still_work(self):
        if len(self.old_modules) != len(OLD_REVISIONS):
            self.skipTest("Historical full-module test requires both pinned Git revisions")
        for old in self.old_modules:
            with self.subTest(revision=Path(old.__file__).parent.name):
                with jobs.transaction() as db:
                    jobs.set_mode(db, "ask")
                    db.execute("INSERT OR REPLACE INTO programs VALUES('fixture',?)", (json.dumps(["/DUMMY/never-executed"]),))
                    jobs.direct_execution.set_enabled(db, True)
                key = str(uuid4())
                first = old.dispatch(action="start", job_id=key, program="fixture")
                self.assertEqual(old.dispatch(action="start", job_id=key, program="fixture"), first)
                self.assertEqual(old.dispatch(action="read", job_id=key)["state"], "pending")
                self.assertEqual(old.dispatch(action="stop", job_id=key)["state"], "cancelled")
                native = str(uuid4())
                request = dict(action="process", operation="execute", protocol_version=1, job_id=native,
                               argv=[sys.executable, "-c", "raise SystemExit(0)"])
                first = old.dispatch(**request)
                self.assertEqual(old.dispatch(**request), first)
                self.assertEqual(old.dispatch(action="read", job_id=native)["state"], "pending")
                self.assertEqual(old.dispatch(action="stop", job_id=native)["state"], "cancelled")
                self.assert_no_permit()


if __name__ == "__main__":
    unittest.main()
