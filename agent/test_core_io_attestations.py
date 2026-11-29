# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later
"""Actual SQL/API proofs; external service/process observations are simulated."""
from contextlib import closing
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import sqlite3
import sys
import unittest
from uuid import uuid4

import core_service as core
import copy_controller as controller
import copy_endpoint_bindings as bindings
import copy_io_state as io
import large_copy_state as copies
import resource_policy as resources
import transfer_state as files
import test_core_binding_attestations as binding_fixture
import test_copy_io_state as io_fixture

TABLE = "copy_io_workers"
CAPABILITY = {"version": 1, "helpers_sha256": "a" * 64}


def snapshot(db):
    return core.worker_attestation_snapshot(db, TABLE)


def preserve(before, after, **options):
    return core.preserve_worker_attestations(before, after, label="I/O", **options)


class IOAttestationTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(self.db.close)
        self.db.executescript(resources.SCHEMA + io.SCHEMA)
        self.db.execute("BEGIN IMMEDIATE")
        self.old, self.current = str(uuid4()), str(uuid4())
        self.state = resources.state_id(self.db)
        resources.worker_start(self.db, self.old, "linux", now=10)
        io.worker_seen(self.db, self.old, dict(CAPABILITY, helpers_sha256="b" * 64), expected_state_id=self.state, now=10)
        resources.worker_stopped(self.db, self.old, now=11)
        resources.worker_start(self.db, self.current, "linux", now=20)
        self.seen(self.current, now=20)
        self.before = snapshot(self.db)

    def seen(self, generation, *, now):
        io.worker_seen(self.db, generation, CAPABILITY, expected_state_id=self.state, now=now)

    def test_live_seen_preserves_generations_state_and_capability_in_digest(self):
        digest = core.table_digests(self.db)
        resources.heartbeat(self.db, self.current, now=21)
        self.seen(self.current, now=21)
        preserve(self.before, snapshot(self.db))
        self.assertEqual(core.table_digests(self.db), digest)
        self.assertTrue(core.file_worker_fresh(snapshot(self.db), now=21, expected_capability=CAPABILITY))
        self.assertFalse(core.file_worker_fresh(snapshot(self.db), now=21))
        self.assertFalse(io.policy(self.db)["enabled"])

    def test_retired_at_plan_seen_and_historical_capabilities_are_immutable(self):
        resources.worker_stopped(self.db, self.current, now=21)
        before = snapshot(self.db)
        self.db.execute("UPDATE copy_io_workers SET seen=999 WHERE generation=?", (self.current,))
        changed_seen = snapshot(self.db)
        with self.assertRaisesRegex(ValueError, "Historical"):
            preserve(before, changed_seen)
        self.db.execute("UPDATE copy_io_workers SET seen=20 WHERE generation=?", (self.current,))
        self.db.execute("UPDATE copy_io_workers SET capability=? WHERE generation=?", (io.canonical(CAPABILITY), self.old))
        changed_capability = snapshot(self.db)
        with self.assertRaisesRegex(ValueError, "identities changed"):
            preserve(before, changed_capability)
        self.assertEqual(self.db.execute("SELECT count(*) FROM copy_io_workers").fetchone()[0], 2)

    def test_live_generation_cannot_change_state_or_capability(self):
        for column, value in (("state_id", str(uuid4())), ("capability", io.canonical(dict(CAPABILITY, helpers_sha256="f" * 64)))):
            with self.subTest(column=column):
                self.db.execute("SAVEPOINT change")
                try:
                    self.db.execute("UPDATE copy_io_workers SET " + column + "=? WHERE generation=?", (value, self.current))
                    observed = snapshot(self.db)
                    with self.assertRaisesRegex(ValueError, "identities changed"):
                        preserve(self.before, observed)
                finally:
                    self.db.execute("ROLLBACK TO change"); self.db.execute("RELEASE change")

    def test_new_S_requires_exact_pinned_capability_and_same_state(self):
        resources.worker_stopped(self.db, self.current, now=21)
        before = snapshot(self.db)
        successor = str(uuid4())
        resources.worker_start(self.db, successor, "linux", now=22)
        self.seen(successor, now=22)
        after = snapshot(self.db)
        preserve(before, after, successor=True, expected_generation=successor, now=22, expected_capability=CAPABILITY)
        self.assertEqual([row for row in after["rows"] if row[0] != successor], before["rows"])
        for expected in (None, dict(CAPABILITY, helpers_sha256="f" * 64)):
            with self.subTest(expected=expected), self.assertRaisesRegex(ValueError, "not fresh"):
                preserve(before, after, successor=True, now=22, expected_capability=expected)
        self.db.execute("UPDATE copy_io_workers SET state_id=? WHERE generation=?", (str(uuid4()), successor))
        wrong_state = snapshot(self.db)
        with self.assertRaisesRegex(ValueError, "not fresh"):
            preserve(before, wrong_state, successor=True, now=22, expected_capability=CAPABILITY)

    def test_io_row_set_cannot_delete_insert_or_reassign_a_generation(self):
        for sql, args in (
            ("DELETE FROM copy_io_workers WHERE generation=?", (self.old,)),
            ("UPDATE copy_io_workers SET generation=? WHERE generation=?", (str(uuid4()), self.current)),
            ("INSERT INTO copy_io_workers VALUES(?,?,?,21)", (str(uuid4()), self.state, io.canonical(CAPABILITY))),
        ):
            with self.subTest(sql=sql):
                self.db.execute("SAVEPOINT change")
                try:
                    self.db.execute(sql, args)
                    observed = snapshot(self.db)
                    with self.assertRaisesRegex(ValueError, "identities changed"):
                        preserve(self.before, observed)
                finally:
                    self.db.execute("ROLLBACK TO change"); self.db.execute("RELEASE change")

    def test_capability_fields_types_case_and_canonical_form_fail_closed(self):
        for value in (dict(CAPABILITY, version=True), dict(CAPABILITY, version=1.0),
                      dict(CAPABILITY, version=2), dict(CAPABILITY, extra=True),
                      {"version": 1}, dict(CAPABILITY, helpers_sha256="A" * 64),
                      dict(CAPABILITY, helpers_sha256=1)):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "capability"):
                core.validate_io_capability(io.canonical(value))
        with self.assertRaisesRegex(ValueError, "capability"):
            core.validate_io_capability(json.dumps(CAPABILITY, indent=2))
        with self.assertRaises(ValueError):
            core.validate_io_capability('{"version":1,"version":1,"helpers_sha256":"' + "a" * 64 + '"}')
        self.db.execute("ALTER TABLE copy_io_workers ADD COLUMN unexpected TEXT")
        with self.assertRaisesRegex(ValueError, "Unknown I/O-worker"):
            snapshot(self.db)

    def test_manifest_algorithm_matches_27_helper_mapping_on_all_platforms(self):
        self.assertEqual(set(core.HELPERS), set(controller.HELPERS))
        self.assertEqual(len(core.HELPERS), 27)
        manifest = {"files": {"agent/" + name: {"sha256": core.sha(name.encode())} for name in core.HELPERS}}
        expected = io.digest({name: core.sha(name.encode()) for name in controller.HELPERS})
        self.assertEqual(core.release_io_capability(manifest), {"version": 1, "helpers_sha256": expected})
        manifest["files"]["agent/node_ssh.py"]["sha256"] = "f" * 64
        self.assertNotEqual(core.release_io_capability(manifest)["helpers_sha256"], expected)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux-only controller helper reader")
    def test_linux_helper_reader_matches_manifest_algorithm(self):
        manifest = {"files": {"agent/" + name: {"sha256": core.sha(name.encode())} for name in core.HELPERS}}
        expected = core.release_io_capability(manifest)["helpers_sha256"]
        with TemporaryDirectory() as directory:
            for name in core.HELPERS:
                (Path(directory) / name).write_bytes(name.encode())
            self.assertEqual(controller.helper_digest(SimpleNamespace(__file__=str(Path(directory) / "jobs.py"))), expected)


class FourAttestationDrainIntegrationTests(binding_fixture.ThreeAttestationDrainIntegrationTests):
    """Real APIs/four tables, first system installation; OS manager is simulated."""
    additional_schema = copies.SCHEMA + bindings.SCHEMA + io.SCHEMA

    def attest(self, db, generation):
        super().attest(db, generation)
        capability = core.release_io_capability(self.case.manifest)
        io.worker_seen(db, generation, capability, expected_state_id=resources.state_id(db))

    def setUp(self):
        super().setUp()
        with closing(sqlite3.connect(self.dbpath)) as db:
            self.io_before = snapshot(db)

    def test_live_G_drain_then_fresh_S_preserves_file_and_retirement_history(self):
        super().test_live_G_drain_then_fresh_S_preserves_file_and_retirement_history()
        with closing(sqlite3.connect(self.dbpath)) as db:
            after = snapshot(db)
            previous = {row[0]: row[1:] for row in self.io_before["rows"]}
            current = {row[0]: row[1:] for row in after["rows"]}
            self.assertEqual(current[self.historical], previous[self.historical])
            self.assertEqual(current[self.predecessor][:-1], previous[self.predecessor][:-1])
            self.assertGreaterEqual(current[self.predecessor][-1], previous[self.predecessor][-1])
            self.assertEqual(set(current), set(previous) | {after["generation"]})
            self.assertTrue(core.file_worker_fresh(after, expected_capability=core.release_io_capability(self.case.manifest)))
            db.execute("BEGIN")
            self.assertFalse(io.policy(db)["enabled"])

    def test_wrong_new_S_helper_digest_is_not_hidden_by_three_fresh_attestations(self):
        original = self.attest
        def wrong_successor(db, generation):
            if generation in {self.historical, self.predecessor}:
                original(db, generation)
            else:
                binding_fixture.ThreeAttestationDrainIntegrationTests.attest(self, db, generation)
                io.worker_seen(db, generation, CAPABILITY, expected_state_id=resources.state_id(db))
        self.attest = wrong_successor
        self.installer._wait_ready = lambda: core.require(self.installer.ready() and self.installer._file_ready(), "Wrong I/O S capability")
        result = self.case.apply()
        self.assertFalse(result["applied"], result)
        self.assertFalse(any("core_owner_setup" in item for argv, _ in self.case.commands.calls for item in argv))

    def test_queued_IO_blocks_install_before_any_drain_even_with_zero_CPU_jobs(self):
        key = str(uuid4())
        with closing(sqlite3.connect(self.dbpath)) as db, db:
            db.execute("INSERT INTO copy_io_runs(run_id,controller_id,definition,definition_sha256,phase,created) VALUES(?,?,?,?, 'queued',1)",
                       (key, str(uuid4()), "{}", io.digest({})))
        with self.assertRaisesRegex(ValueError, "Copy I/O work"):
            self.case.apply()
        self.assertFalse(any("shutdown" in argv or "disable" in argv for argv, _ in self.case.commands.calls))
        with closing(sqlite3.connect(self.dbpath)) as db:
            self.assertEqual(db.execute("SELECT phase FROM copy_io_runs WHERE run_id=?", (key,)).fetchone()[0], "queued")
            self.assertEqual(db.execute("SELECT count(*) FROM jobs").fetchone()[0], 0)

    def test_existing_controller_lock_blocks_plan_without_stopping_or_adopting_owner(self):
        import fcntl
        directory = self.case.state / "copy-io/controllers"
        directory.mkdir(parents=True, mode=0o700)
        directory.parent.chmod(0o700)
        path = directory / (str(uuid4()) + ".lock"); path.touch()
        with path.open("rb") as held:
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaisesRegex(ValueError, "I/O remains active"):
                self.installer.plan()
        self.assertFalse(any("shutdown" in argv or "disable" in argv for argv, _ in self.case.commands.calls))


class CopyIOIdleTests(unittest.TestCase):
    def setUp(self):
        self.case = io_fixture.CopyIOStateTests("runTest")
        self.case.setUp(); self.addCleanup(self.case.doCleanups)
        self.db = self.case.db

    def retire_controller(self, value):
        stopped = copies.emergency_stop(self.db, value["controller_id"], now=self.case.now)
        row = copies._row(self.db, value["controller_id"])
        evidence = dict(controller_id=value["controller_id"], controller_epoch=row["epoch"],
                        previous_controller_epoch=row["stopped_from_epoch"], worker_generation=row["worker_generation"], runtime_run_id=None)
        copies.confirm_cleanup(self.db, value["controller_id"], evidence, expected_controller_epoch=stopped["controller_epoch"],
                               expected_authority_state_id=self.case.state, now=self.case.now)

    def completed(self, *, called=False):
        key, value, context, ticket = self.case.start(copy=called)
        if called:
            io.begin_call(self.db, ticket, 1, self.case.descriptor(key, context), self.case.now)
        io.finish_local(self.db, self.case.receipt(ticket), "completed", self.case.now)
        io.reconcile_run(self.db, key, self.case.evidence(key, ticket, called=called), self.case.now)
        self.retire_controller(value)
        return key, ticket

    def test_queued_run_and_controller_are_busy_with_zero_cpu_jobs(self):
        value, context = self.case.controller()
        self.case.enqueue(value, context)
        self.assertGreater(core.copy_io_busy(self.db), 0)

    def test_local_finish_is_insufficient_without_reconciliation(self):
        key, _, _, ticket = self.case.start()
        io.finish_local(self.db, self.case.receipt(ticket), "completed", self.case.now)
        self.assertIsNotNone(self.db.execute("SELECT released FROM copy_io_claims WHERE run_id=?", (key,)).fetchone()[0])
        with self.assertRaisesRegex(ValueError, "reconciliation receipt missing"):
            core.copy_io_busy(self.db)

    def test_finished_reconciled_launch_history_is_preserved(self):
        self.completed()
        before = core.table_digests(self.db)
        self.assertEqual(core.copy_io_busy(self.db), 0)
        self.assertEqual(core.table_digests(self.db), before)
        self.assertEqual(self.db.execute("SELECT launch_possible FROM copy_io_launches").fetchone()[0], 1)

    def test_reconciled_possibly_sent_calls_are_durable_history_not_live_work(self):
        self.completed(called=True)
        before = core.table_digests(self.db)
        self.assertEqual(core.copy_io_busy(self.db), 0)
        self.assertEqual(self.db.execute("SELECT phase FROM copy_io_calls").fetchone()[0], "possibly_sent")
        self.assertEqual(core.table_digests(self.db), before)

    def test_never_claimed_never_called_auto_cancel_needs_no_fabricated_receipts(self):
        value, context = self.case.controller(True)
        key = self.case.enqueue(value, context, "copy")
        self.case.stop(key)
        self.retire_controller(value)
        self.assertEqual(self.db.execute("SELECT count(*) FROM copy_io_cleanup").fetchone()[0], 0)
        self.assertEqual(self.db.execute("SELECT count(*) FROM copy_io_reconciliations").fetchone()[0], 0)
        self.assertEqual(core.copy_io_busy(self.db), 0)

    def test_missing_corrupt_or_foreign_receipt_is_never_treated_as_idle(self):
        key, _ = self.completed()
        for sql, args, message in (
            ("DELETE FROM copy_io_cleanup WHERE run_id=?", (key,), "receipt missing"),
            ("UPDATE copy_io_reconciliations SET document_sha256=? WHERE run_id=?", ("f" * 64, key), "digest differs"),
        ):
            with self.subTest(sql=sql):
                self.db.execute("SAVEPOINT corrupt")
                try:
                    self.db.execute(sql, args)
                    with self.assertRaisesRegex(ValueError, message): core.copy_io_busy(self.db)
                finally:
                    self.db.execute("ROLLBACK TO corrupt"); self.db.execute("RELEASE corrupt")
        row = self.db.execute("SELECT document FROM copy_io_cleanup WHERE run_id=?", (key,)).fetchone()
        value = json.loads(row[0]); value["run_id"] = str(uuid4())
        self.db.execute("UPDATE copy_io_cleanup SET document=?,document_sha256=? WHERE run_id=?", (io.canonical(value), io.digest(value), key))
        with self.assertRaisesRegex(ValueError, "scope differs"): core.copy_io_busy(self.db)

    def test_incomplete_or_wrong_type_receipt_is_rejected_even_with_valid_new_hash(self):
        key, _ = self.completed()
        for table, changes in (("copy_io_cleanup", {"protocol_version": True}),
                               ("copy_io_cleanup", {"proof": "elapsed-time"}),
                               ("copy_io_reconciliations", {"version": 1.0}),
                               ("copy_io_reconciliations", {"intent_sha256": "f" * 64})):
            with self.subTest(table=table, changes=changes):
                self.db.execute("SAVEPOINT change")
                try:
                    raw = self.db.execute("SELECT document FROM " + table + " WHERE run_id=?", (key,)).fetchone()[0]
                    value = dict(json.loads(raw), **changes)
                    self.db.execute("UPDATE " + table + " SET document=?,document_sha256=? WHERE run_id=?",
                                    (io.canonical(value), io.digest(value), key))
                    with self.assertRaisesRegex(ValueError, "scope differs"):
                        core.copy_io_busy(self.db)
                finally:
                    self.db.execute("ROLLBACK TO change"); self.db.execute("RELEASE change")

    def test_run_claim_and_controller_activity_each_prevents_idle_without_changing_history(self):
        self.completed()
        for sql in ("UPDATE copy_io_runs SET phase='running'", "UPDATE copy_io_runs SET finished=NULL",
                    "UPDATE copy_io_runs SET reconciled=0", "UPDATE copy_io_claims SET released=NULL",
                    "UPDATE large_copy_controllers SET phase='stopping'",
                    "UPDATE large_copy_controllers SET cleanup_epoch=NULL",
                    "UPDATE large_copy_controllers SET cleanup_epoch=epoch+1",
                    "UPDATE large_copy_controllers SET runtime_run_id='remaining-reference'"):
            with self.subTest(sql=sql):
                self.db.execute("SAVEPOINT change")
                try:
                    self.db.execute(sql)
                    before = core.table_digests(self.db)
                    self.assertGreater(core.copy_io_busy(self.db), 0)
                    self.assertEqual(core.table_digests(self.db), before)
                finally:
                    self.db.execute("ROLLBACK TO change"); self.db.execute("RELEASE change")

    def test_held_orphan_claim_and_unretired_controller_refuse_idle(self):
        self.db.execute("INSERT INTO copy_io_claims VALUES(?,?,1,NULL)", (str(uuid4()), "{}"))
        with self.assertRaisesRegex(ValueError, "Orphan"): core.copy_io_busy(self.db)
        self.db.execute("DELETE FROM copy_io_claims")
        self.case.controller()
        self.assertGreater(core.copy_io_busy(self.db), 0)


if __name__ == "__main__":
    unittest.main()
