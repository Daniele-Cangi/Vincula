# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later
"""Executor/SQL lifecycle tests; fake guardians are not OS cleanup qualification."""
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event
import time
from types import SimpleNamespace as NS
import unittest
from unittest.mock import patch
from uuid import uuid4

import copy_io_state as state
import copy_io_worker as worker
import resource_policy
import large_copy_state as metadata
import jobs
import test_copy_io_state as sql_fixtures


@unittest.skipUnless(sys.platform == "linux", "Linux authority executor")
class WorkerTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory(prefix="vincula-io-pool-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.fixture = sql_fixtures.CopyIOStateTests("runTest")
        self.fixture.setUp(); self.addCleanup(self.fixture.doCleanups)
        self.fixture.db.commit()
        database = self.root / "state.sqlite3"
        self.db = sqlite3.connect(database)
        self.fixture.db.backup(self.db)
        self.db.row_factory = sqlite3.Row
        self.addCleanup(self.db.close)
        self.fixture.db = self.fixture.base.db = self.db
        self.db.execute("BEGIN IMMEDIATE")
        self.generation = self.fixture.generation
        self.entries, self.receipts, self.events, self.reconciled = [], {}, {}, []
        self.prepare_hook, self.unknown, self.positive_unknown = None, False, False
        self.guardian_cancel_code = 1
        self.ready_factory = io.BytesIO
        self.last_owner = None
        @contextmanager
        def transaction():
            connection = sqlite3.connect(database, timeout=5)
            connection.row_factory = sqlite3.Row
            try:
                connection.execute("BEGIN IMMEDIATE")
                yield connection
                connection.commit()
            except BaseException:
                connection.rollback()
                raise
            finally:
                connection.close()
        def prepare(claim):
            # This succeeds only when admission has released BEGIN IMMEDIATE.
            with transaction():
                pass
            if self.prepare_hook is not None:
                self.prepare_hook()
            return state.launch_ticket(claim)
        test = self
        @contextmanager
        def guardian(claim, out, err, worker_fd, controller_fd, *, intent_sha256):
            self.assertEqual((out, err), (subprocess.DEVNULL, subprocess.DEVNULL))
            self.assertNotEqual(os.fstat(worker_fd).st_ino, os.fstat(controller_fd).st_ino)
            key = claim["run_id"]
            self.entries.append(key)
            event = self.events.setdefault(key, Event())
            class Process:
                returncode = None
                def __init__(self):
                    self.stdin = io.BytesIO()
                def poll(self):
                    if event.is_set():
                        self.returncode = 0
                    return self.returncode
                def terminate(self):
                    self.returncode = 1
                def wait(self, timeout=None):
                    if self.returncode is None:
                        raise subprocess.TimeoutExpired("owned-fake", timeout)
                    return self.returncode
            process = Process()
            owner = {"process": process, "receipt": None, "guardian_waited": False,
                     "ready": self.ready_factory(), "writer": io.BytesIO()}
            process.io_owner = owner
            self.last_owner = owner
            if self.unknown:
                class Unknown(Exception):
                    def __init__(self):
                        self.owner = owner
                if self.positive_unknown:
                    process.returncode = 1
                    owner["receipt"] = test.receipt(claim, intent_sha256)
                    owner["guardian_waited"] = True
                    test.receipts[key] = owner["receipt"]
                raise Unknown()
            try:
                yield process
            finally:
                if process.returncode is None:
                    process.returncode = test.guardian_cancel_code
                owner["receipt"] = test.receipt(claim, intent_sha256)
                owner["guardian_waited"] = True
                test.receipts[key] = owner["receipt"]
                for channel in (owner["ready"], owner["writer"], process.stdin):
                    channel.close()
        module = NS(reconcile_completed=lambda runtime, ticket: self.reconciled.append(ticket["claim"]["run_id"]))
        self.runtime = NS(ROOT=self.root, WINDOWS=False, copy_io_state=state, resource_policy=resource_policy,
            transaction=transaction, prepare_io_launch=prepare, io_program_process=guardian,
            exited=lambda process: process.poll() is not None, private_directory=jobs.private_directory,
            process_lock=jobs.process_lock, load_adapter=lambda name: module,
            read_cleanup=lambda claim, **kw: self.receipts.get(claim["run_id"]))
        self.lock_manager = jobs.process_lock(self.root / "worker.lock")
        self.original_lock = self.lock_manager.__enter__()
        self.addCleanup(lambda: self.lock_manager.__exit__(None, None, None))
        self.owner = worker.Runtime(self.runtime, self.original_lock.fileno(), self.generation, "a" * 64)
        self.addCleanup(self.finish)

    def receipt(self, claim, pin):
        return dict(claim, kind="copy-io-cleanup", protocol_version=1, intent_sha256=pin,
                    proof="guardian-tree-quiescent")

    def enqueue(self):
        if not self.db.in_transaction:
            self.db.execute("BEGIN IMMEDIATE")
        value, context = self.fixture.controller()
        key = self.fixture.enqueue(value, context)
        self.db.commit()
        return key

    def pulse(self):
        self.db.commit()
        with self.runtime.transaction() as db:
            resource_policy.heartbeat(db, self.generation)
            metadata.worker_seen(db, self.generation, expected_authority_state_id=self.fixture.state)
        return self.owner.pulse()

    def wait(self, predicate):
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            if predicate():
                return
            time.sleep(.01)
        self.fail("Isolated I/O executor did not reach its barrier")

    def status(self, key):
        with self.runtime.transaction() as db:
            return state.status(db, key)

    def finish(self):
        self.db.commit()
        if self.last_owner is not None and self.last_owner["receipt"] is None:
            process = self.last_owner["process"]
            process.returncode = 1  # Fake actor; no real process exists.
            for record in self.owner.records.values():
                if record.owner is self.last_owner:
                    self.receipts[record.ticket["claim"]["run_id"]] = self.receipt(record.ticket["claim"], record.ticket["intent_sha256"])
        self.owner.shutdown()

    def test_policy_off_admits_nothing_and_shutdown_closes_owned_duplicate(self):
        key = self.enqueue()
        with self.runtime.transaction() as db:
            state.set_policy(db, state.DEFAULT_POLICY)
        duplicate = self.owner.worker_fd
        self.pulse()
        self.assertEqual(self.entries, [])
        self.assertFalse(self.status(key)["local_slot_held"])
        self.owner.shutdown()
        with self.assertRaises(OSError):
            os.fstat(duplicate)
        self.assertIsNotNone(os.fstat(self.original_lock.fileno()))

    def test_separate_admission_and_no_sql_lock_across_guardian(self):
        first, second = self.enqueue(), self.enqueue()
        self.pulse()
        self.wait(lambda: len(self.entries) == 1)
        active = self.entries[0]
        other = second if active == first else first
        with self.runtime.transaction() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM copy_io_claims WHERE released IS NULL").fetchone()[0], 1)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM resource_claims").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT held FROM quota_sentinel").fetchone()[0], 4096)
        self.assertEqual(self.status(other)["phase"], "queued")
        self.events[active].set()
        self.wait(lambda: self.status(active)["local_finished"])
        self.wait(lambda: (self.pulse(), len(self.entries) == 2)[1])
        self.assertIn(active, self.reconciled)
        self.assertFalse(self.status(active)["reconciled"])  # Callback stub asserts no remote proof.

    def test_stop_fences_guardian_before_join_and_does_not_reconcile_failure(self):
        key = self.enqueue(); self.pulse()
        self.wait(lambda: bool(self.entries))
        self.owner.stop()
        self.wait(lambda: self.status(key)["local_finished"])
        self.assertEqual(self.status(key)["outcome"], "cancelled")
        self.assertEqual(self.reconciled, [])
        self.assertFalse(self.status(key)["reconciled"])

    def stop_before_ticket_commit(self, code, expected_outcome):
        key = self.enqueue(); self.pulse()
        self.wait(lambda: bool(self.entries))
        self.guardian_cancel_code = code
        entered, release = Event(), Event()
        original = self.owner._stop_ticket
        def delayed(ticket):
            entered.set()
            if not release.wait(12):
                raise TimeoutError("The isolated Stop commit barrier was not released")
            return original(ticket)
        with patch.object(self.owner, "_stop_ticket", side_effect=delayed), ThreadPoolExecutor(max_workers=1) as executor:
            stopping = executor.submit(self.owner.stop)
            try:
                self.assertTrue(entered.wait(12))
                self.wait(lambda: self.status(key)["local_finished"])
                self.assertFalse(stopping.done())
                status = self.status(key)
                self.assertIsNone(status["stop_reason"])
                self.assertEqual(status["outcome"], expected_outcome)
                self.assertEqual(self.last_owner["process"].returncode, code)
                self.assertFalse(status["local_slot_held"])
                self.assertFalse(status["reconciled"])
            finally:
                release.set()  # Always unblock Stop before joining its owner.
            stopping.result(timeout=12)
        self.assertEqual(self.status(key)["stop_reason"], "stop")
        self.assertEqual(self.reconciled, [key] if code == 0 else [])

    def test_locally_observed_stop_is_cancelled_before_delayed_ticket_commit(self):
        self.stop_before_ticket_commit(1, "cancelled")

    def test_zero_exit_remains_completed_before_delayed_stop_ticket_commit(self):
        self.stop_before_ticket_commit(0, "completed")

    def test_policy_change_during_ticket_io_prevents_launch_and_drains_original_executor(self):
        key = self.enqueue()
        def revoke():
            with self.runtime.transaction() as db:
                state.set_policy(db, state.DEFAULT_POLICY)
        self.prepare_hook = revoke
        original_pool = self.owner.pool
        self.pulse()
        self.wait(lambda: any(record.future is not None and record.future.done() for record in self.owner.records.values()))
        self.pulse()
        self.assertEqual(self.entries, [])
        self.assertTrue(original_pool._shutdown)
        self.assertFalse(self.status(key)["local_slot_held"])
        self.assertTrue(self.status(key)["local_finished"])
        self.assertFalse(self.status(key)["reconciled"])

    def test_submit_enqueued_then_raised_keeps_whole_batch_until_original_drain(self):
        first, second = self.enqueue(), self.enqueue()
        with self.runtime.transaction() as db:
            state.set_policy(db, dict(state.DEFAULT_POLICY, enabled=True, max_active_controllers=2))
        entered, release = Event(), Event()
        run, submit = self.owner._run, self.owner.pool.submit
        def delayed(record):
            entered.set(); release.wait(5)
            return run(record)
        def failed_submit(*args):
            submit(*args)
            raise RuntimeError("Synthetic post-enqueue failure")
        try:
            with patch.object(self.owner, "_run", side_effect=delayed), patch.object(self.owner.pool, "submit", side_effect=failed_submit):
                with self.assertRaises(RuntimeError):
                    self.pulse()
            self.assertTrue(entered.wait(2))
            self.assertEqual(set(self.owner.records), {first, second})
            self.assertTrue(all(self.status(key)["local_slot_held"] for key in (first, second)))
        finally:
            release.set()
        self.owner.shutdown()
        self.assertEqual(self.entries, [])
        self.assertTrue(all(not self.status(key)["local_slot_held"] for key in (first, second)))

    def test_unknown_original_owner_is_retained_and_never_synthesizes_receipt(self):
        key = self.enqueue(); self.unknown = True; self.pulse()
        self.wait(lambda: self.last_owner is not None)
        # Make the original fake guardian remain alive even when asked to stop.
        self.last_owner["process"].terminate = lambda: None
        with self.assertRaises(worker.Unconfirmed) as raised:
            self.owner.shutdown()
        self.assertIs(raised.exception.runtime, self.owner)
        self.assertIs(self.owner.records[key].owner, self.last_owner)
        self.assertIsNotNone(self.owner.records[key].controller_manager)
        self.assertTrue(self.status(key)["local_slot_held"])
        self.assertIsNotNone(os.fstat(self.owner.worker_fd))

    def test_positive_receipt_cannot_release_slot_when_original_channel_close_fails(self):
        class RefusesClose:
            closed = False
            def close(self):
                raise OSError("Synthetic original channel close failure")
        key = self.enqueue()
        self.unknown = self.positive_unknown = True
        self.ready_factory = RefusesClose
        self.pulse()
        self.wait(lambda: self.last_owner is not None and any(record.future.done() for record in self.owner.records.values()))
        self.assertTrue(self.status(key)["local_slot_held"])
        self.assertFalse(self.last_owner["ready"].closed)
        self.assertTrue(self.last_owner["writer"].closed)
        self.assertTrue(self.last_owner["process"].stdin.closed)
        with self.assertRaises(worker.Unconfirmed) as raised:
            self.owner.shutdown()
        self.assertIs(raised.exception.runtime, self.owner)
        self.assertIsNotNone(self.owner.records[key].controller_manager)
        self.assertTrue(self.status(key)["local_slot_held"])
        # Only the synthetic sentinel is replaced; no real OS channel exists.
        self.last_owner["ready"] = io.BytesIO()

    def test_positive_receipt_finalizes_each_original_channel_once_before_finish(self):
        class Counted(io.BytesIO):
            calls = 0
            def close(self):
                self.calls += 1
                super().close()
        key = self.enqueue(); self.unknown = self.positive_unknown = True
        self.ready_factory = Counted
        self.pulse()
        self.wait(lambda: self.status(key)["local_finished"])
        self.assertEqual(self.last_owner["ready"].calls, 1)
        self.assertTrue(self.last_owner["writer"].closed)
        self.assertTrue(self.last_owner["process"].stdin.closed)
        self.assertFalse(self.status(key)["local_slot_held"])
        self.owner.shutdown()
        self.assertEqual(self.last_owner["ready"].calls, 1)

    def test_shutdown_envelope_retains_runtime_on_sql_or_stop_interruption(self):
        key = self.enqueue(); self.pulse()
        self.wait(lambda: bool(self.entries))
        with patch.object(self.owner, "_finish_zero", side_effect=sqlite3.OperationalError("Synthetic cleanup SQL failure")):
            with self.assertRaises(worker.Unconfirmed) as raised:
                self.owner.shutdown()
        self.assertIs(raised.exception.runtime, self.owner)
        self.assertFalse(self.owner.closed)
        self.assertFalse(self.owner.worker_stream.closed)
        with patch.object(self.owner, "stop", side_effect=KeyboardInterrupt()):
            with self.assertRaises(worker.Unconfirmed) as interrupted:
                self.owner.shutdown()
        self.assertIs(interrupted.exception.runtime, self.owner)
        self.assertFalse(self.owner.closed)
        self.assertIsNotNone(os.fstat(self.owner.worker_fd))


if __name__ == "__main__":
    unittest.main()
