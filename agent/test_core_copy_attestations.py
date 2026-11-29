# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later
"""SQLite/API cutover proofs; service manager/process observations are simulated."""
from contextlib import closing
import math
import sqlite3
import unittest
from uuid import uuid4

import core_service as core
import large_copy_state as copies
import resource_policy as resources
import transfer_state as files
import test_core_file_attestations as file_fixture


class CopyAttestationProjectionTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(self.db.close)
        self.db.executescript(resources.SCHEMA + files.SCHEMA + copies.SCHEMA)
        self.db.execute("BEGIN IMMEDIATE")
        self.old, self.current = str(uuid4()), str(uuid4())
        self.state = resources.state_id(self.db)
        self.db.execute("INSERT INTO large_copy_worker_attestations VALUES(?,?,?)", (self.old, str(uuid4()), 10))
        resources.worker_start(self.db, self.current, "linux", now=20)
        self.seen(self.current, now=20)
        self.before = core.copy_worker_snapshot(self.db)

    def seen(self, generation, *, now):
        files.worker_seen(self.db, generation, now=now)
        copies.worker_seen(self.db, generation, expected_authority_state_id=self.state, now=now)

    def test_real_seen_does_not_change_identity_digest_or_enable_copy(self):
        before = core.table_digests(self.db)
        resources.heartbeat(self.db, self.current, now=21)
        self.seen(self.current, now=21)
        after = core.copy_worker_snapshot(self.db)
        self.assertEqual(core.table_digests(self.db), before)
        core.preserve_copy_attestations(self.before, after)
        self.assertTrue(core.file_worker_fresh(after, now=21))
        self.assertEqual(copies.DEFAULT_POLICY["enabled"], False)
        digest = core.file_worker_digest(after)
        self.db.row_factory = sqlite3.Row
        self.assertEqual(core.copy_worker_snapshot(self.db), after)
        self.assertEqual(core.file_worker_digest(core.copy_worker_snapshot(self.db)), digest)

    def test_mutation_of_current_state_historical_identity_or_row_set_is_rejected(self):
        for sql, args in (
            ("UPDATE large_copy_worker_attestations SET state_id=? WHERE generation=?", (str(uuid4()), self.current)),
            ("UPDATE large_copy_worker_attestations SET state_id=? WHERE generation=?", (str(uuid4()), self.old)),
            ("UPDATE large_copy_worker_attestations SET seen=11 WHERE generation=?", (self.old,)),
            ("DELETE FROM large_copy_worker_attestations WHERE generation=?", (self.old,)),
            ("UPDATE large_copy_worker_attestations SET generation=? WHERE generation=?", (str(uuid4()), self.current)),
            ("INSERT INTO large_copy_worker_attestations VALUES(?,?,?)", (str(uuid4()), self.state, 21)),
        ):
            with self.subTest(sql=sql, args=args):
                self.db.execute("SAVEPOINT change")
                try:
                    self.db.execute(sql, args)
                    with self.assertRaisesRegex(ValueError, "identities changed|Historical"):
                        core.preserve_copy_attestations(self.before, core.copy_worker_snapshot(self.db))
                finally:
                    self.db.execute("ROLLBACK TO change"); self.db.execute("RELEASE change")

    def test_already_retired_G_seen_is_history_even_before_first_snapshot(self):
        resources.worker_stopped(self.db, self.current, now=21)
        before = core.copy_worker_snapshot(self.db)
        self.assertTrue(before["retired"])
        self.db.execute("UPDATE large_copy_worker_attestations SET seen=999 WHERE generation=?", (self.current,))
        with self.assertRaisesRegex(ValueError, "Historical"):
            core.preserve_copy_attestations(before, core.copy_worker_snapshot(self.db))

    def test_new_S_is_same_state_fresh_and_preserves_both_tables(self):
        resources.heartbeat(self.db, self.current, now=21)
        self.seen(self.current, now=21)
        resources.worker_stopped(self.db, self.current, now=21)
        retired = core.attestation_snapshots(self.db)
        successor = str(uuid4())
        resources.worker_start(self.db, successor, "linux", now=22)
        self.seen(successor, now=22)
        observed = core.attestation_snapshots(self.db)
        for table, (label, _) in core.ATTESTATIONS.items():
            core.preserve_worker_attestations(retired[table], observed[table], successor=True,
                                             expected_generation=successor, now=22, label=label)
            if observed[table] is None:
                self.assertIsNone(retired[table]); continue
            self.assertEqual([row for row in observed[table]["rows"] if row[0] != successor],
                             retired[table]["rows"])
        self.assertEqual(observed["large_copy_worker_attestations"]["state_id"], self.state)
        self.db.execute("UPDATE large_copy_worker_attestations SET state_id=? WHERE generation=?", (str(uuid4()), successor))
        bad = core.copy_worker_snapshot(self.db)
        self.assertFalse(core.file_worker_fresh(bad, now=22))
        with self.assertRaisesRegex(ValueError, "not fresh"):
            core.preserve_copy_attestations(retired["large_copy_worker_attestations"], bad, successor=True, now=22)

    def test_successor_missing_stale_reused_or_wrong_generation_is_not_accepted(self):
        successor = str(uuid4())
        resources.worker_start(self.db, successor, "linux", now=22)
        self.assertFalse(core.file_worker_fresh(core.copy_worker_snapshot(self.db), now=22))
        self.seen(successor, now=22)
        observed = core.copy_worker_snapshot(self.db)
        for options, message in (({"now": 28}, "not fresh"),
                                 ({"now": 22, "expected_generation": str(uuid4())}, "generation changed")):
            with self.assertRaisesRegex(ValueError, message):
                core.preserve_copy_attestations(self.before, observed, successor=True, **options)
        resources.worker_start(self.db, self.old, "linux", now=23)
        self.seen(self.old, now=23)
        with self.assertRaisesRegex(ValueError, "fresh successor"):
            core.preserve_copy_attestations(self.before, core.copy_worker_snapshot(self.db), successor=True, now=23)

    def test_resource_state_cannot_be_rebound_during_cutover(self):
        self.db.execute("UPDATE resource_identity SET state_id=?", (str(uuid4()),))
        with self.assertRaisesRegex(ValueError, "state identity changed"):
            core.preserve_copy_attestations(self.before, core.copy_worker_snapshot(self.db))

    def test_unknown_schema_nonfinite_seen_and_noncanonical_state_fail_closed(self):
        self.db.execute("UPDATE large_copy_worker_attestations SET seen=? WHERE generation=?", (math.inf, self.current))
        with self.assertRaisesRegex(ValueError, "attestation time"):
            core.copy_worker_snapshot(self.db)
        self.db.execute("UPDATE large_copy_worker_attestations SET seen=20,state_id='invalid' WHERE generation=?", (self.current,))
        with self.assertRaisesRegex(ValueError, "identity|UUID"):
            core.copy_worker_snapshot(self.db)
        self.db.execute("UPDATE large_copy_worker_attestations SET state_id=? WHERE generation=?", (self.state, self.current))
        self.db.execute("ALTER TABLE large_copy_worker_attestations ADD COLUMN authority TEXT")
        with self.assertRaisesRegex(ValueError, "Unknown.*schema"):
            core.copy_worker_snapshot(self.db)

    def test_projection_is_explicit_not_a_worker_suffix_exclusion(self):
        self.db.execute("CREATE TABLE unrelated_workers(generation TEXT,seen REAL)")
        self.db.execute("INSERT INTO unrelated_workers VALUES('historical',1)")
        before = core.table_digests(self.db)
        self.db.execute("UPDATE unrelated_workers SET seen=2")
        self.assertNotEqual(before["unrelated_workers"], core.table_digests(self.db)["unrelated_workers"])
        self.db.execute("UPDATE large_copy_worker_attestations SET state_id=? WHERE generation=?", (str(uuid4()), self.current))
        self.assertNotEqual(before["large_copy_worker_attestations"], core.table_digests(self.db)["large_copy_worker_attestations"])


class FileAndCopyDrainIntegrationTests(file_fixture.FileResourceDrainIntegrationTests):
    """Two real attestation APIs; inherited fixture simulates only the OS manager."""
    additional_schema = copies.SCHEMA

    def attest(self, db, generation):
        super().attest(db, generation)
        copies.worker_seen(db, generation, expected_authority_state_id=resources.state_id(db))

    def setUp(self):
        super().setUp()
        with closing(sqlite3.connect(self.dbpath)) as db:
            self.copy_before = core.copy_worker_snapshot(db)
        original = self.installer.runner
        def refresh_during_policy(argv, **options):
            if "-c" in argv and "core_owner_setup" in argv[-1]:
                with closing(sqlite3.connect(self.dbpath)) as db, db:
                    db.execute("BEGIN IMMEDIATE")
                    generation = db.execute("SELECT generation FROM resource_worker WHERE id=1").fetchone()[0]
                    resources.heartbeat(db, generation)
                    self.attest(db, generation)
            return original(argv, **options)
        self.installer.runner = refresh_during_policy

    def test_live_G_drain_then_fresh_S_preserves_file_and_retirement_history(self):
        super().test_live_G_drain_then_fresh_S_preserves_file_and_retirement_history()
        with closing(sqlite3.connect(self.dbpath)) as db:
            snapshot = core.copy_worker_snapshot(db)
            rows = {row[0]: row[1:] for row in snapshot["rows"]}
            before = {row[0]: row[1:] for row in self.copy_before["rows"]}
            self.assertEqual(rows[self.historical], before[self.historical])
            self.assertEqual(rows[self.predecessor][0], before[self.predecessor][0])
            self.assertGreaterEqual(rows[self.predecessor][-1], before[self.predecessor][-1])
            self.assertEqual(set(rows), set(before) | {snapshot["generation"]})
            self.assertTrue(core.file_worker_fresh(snapshot))
            self.assertEqual(rows[snapshot["generation"]][0], snapshot["state_id"])
            db.execute("BEGIN")
            self.assertFalse(copies.policy(db)["enabled"])
            self.assertFalse(files.policy(db)["enabled"])

    def test_old_copy_seen_tamper_during_G_drain_fails_before_S(self):
        self.drain_mutation = lambda db: db.execute("UPDATE large_copy_worker_attestations SET seen=999 WHERE generation=?", (self.historical,))
        result = self.case.apply()
        self.assertFalse(result["applied"], result)
        self.assert_system_start_not_requested()
        with closing(sqlite3.connect(self.dbpath)) as db:
            self.assertEqual(db.execute("SELECT seen FROM large_copy_worker_attestations WHERE generation=?", (self.historical,)).fetchone()[0], 999)

    def test_current_copy_state_tamper_during_G_drain_fails_before_S(self):
        self.drain_mutation = lambda db: db.execute("UPDATE large_copy_worker_attestations SET state_id=? WHERE generation=?", (str(uuid4()), self.predecessor))
        result = self.case.apply()
        self.assertFalse(result["applied"], result)
        self.assert_system_start_not_requested()

    def test_missing_copy_S_cannot_be_hidden_by_fresh_file_S(self):
        original = self.attest
        def omit_successor(db, generation):
            if generation in {self.historical, self.predecessor}:
                original(db, generation)
            else:
                files.worker_seen(db, generation)
        self.attest = omit_successor
        # A single bounded observation replaces the production readiness wait.
        self.installer._wait_ready = lambda: core.require(self.installer.ready() and self.installer._file_ready(), "Missing successor attestation")
        result = self.case.apply()
        self.assertFalse(result["applied"], result)
        self.assertFalse(any("core_owner_setup" in item for argv, _ in self.case.commands.calls for item in argv))

    def test_post_policy_old_copy_history_mutation_is_detected_without_restoration(self):
        original = self.installer.runner
        def tamper(argv, **options):
            result = original(argv, **options)
            if "-c" in argv and "core_owner_setup" in argv[-1]:
                with closing(sqlite3.connect(self.dbpath)) as db, db:
                    db.execute("UPDATE large_copy_worker_attestations SET seen=999 WHERE generation=?", (self.historical,))
            return result
        self.installer.runner = tamper
        result = self.case.apply()
        self.assertFalse(result["applied"], result)
        self.assertTrue(result["policy_committed"], result)
        self.assertTrue(result["manual_review_required"], result)
        self.assertTrue(self.case.commands.system_active)
        with closing(sqlite3.connect(self.dbpath)) as db:
            self.assertEqual(db.execute("SELECT seen FROM large_copy_worker_attestations WHERE generation=?", (self.historical,)).fetchone()[0], 999)


if __name__ == "__main__":
    unittest.main()
