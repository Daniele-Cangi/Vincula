# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later
"""Real SQLite/binding APIs. Unit installation OS observations remain simulated."""
from contextlib import closing
import sqlite3
import unittest
from uuid import uuid4

import core_service as core
import copy_endpoint_bindings as bindings
import large_copy_state as copies
import resource_policy as resources
import transfer_state as files
import test_core_copy_attestations as copy_fixture

TABLE = "copy_binding_workers"


def snapshot(db):
    return core.worker_attestation_snapshot(db, TABLE)


def preserve(before, after, **options):
    return core.preserve_worker_attestations(before, after, label="binding", **options)


class BindingAttestationTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(self.db.close)
        self.db.executescript(resources.SCHEMA + files.SCHEMA + copies.SCHEMA + bindings.SCHEMA)
        self.db.execute("BEGIN IMMEDIATE")
        self.old, self.current = str(uuid4()), str(uuid4())
        self.state = resources.state_id(self.db)
        self.db.execute("INSERT INTO copy_binding_workers VALUES(?,?,?)", (self.old, str(uuid4()), 10))
        resources.worker_start(self.db, self.current, "linux", now=20)
        self.attest(self.current, now=20)
        self.before = snapshot(self.db)

    def attest(self, generation, *, now):
        files.worker_seen(self.db, generation, now=now)
        copies.worker_seen(self.db, generation, expected_authority_state_id=self.state, now=now)
        bindings.worker_seen(self.db, generation, expected_state_id=self.state, now=now)

    def test_only_live_seen_changes_while_identities_and_disabled_policy_remain(self):
        before = core.table_digests(self.db)
        resources.heartbeat(self.db, self.current, now=21)
        self.attest(self.current, now=21)
        after = snapshot(self.db)
        self.assertEqual(before, core.table_digests(self.db))
        preserve(self.before, after)
        previous = {row[0]: row[1:] for row in self.before["rows"]}
        current = {row[0]: row[1:] for row in after["rows"]}
        self.assertEqual(current[self.old], previous[self.old])
        self.assertEqual(current[self.current], [self.state, 21])
        self.assertFalse(bindings.policy(self.db)["enabled"])
        self.assertFalse(copies.policy(self.db)["enabled"])
        self.db.row_factory = sqlite3.Row
        self.assertEqual(snapshot(self.db), after)

    def test_identity_rows_and_history_are_not_mutable_telemetry(self):
        for sql, args in (
            ("UPDATE copy_binding_workers SET state_id=? WHERE generation=?", (str(uuid4()), self.current)),
            ("UPDATE copy_binding_workers SET state_id=? WHERE generation=?", (str(uuid4()), self.old)),
            ("UPDATE copy_binding_workers SET seen=999 WHERE generation=?", (self.old,)),
            ("DELETE FROM copy_binding_workers WHERE generation=?", (self.old,)),
            ("INSERT INTO copy_binding_workers VALUES(?,?,?)", (str(uuid4()), self.state, 21)),
        ):
            with self.subTest(sql=sql):
                self.db.execute("SAVEPOINT change")
                try:
                    self.db.execute(sql, args)
                    observed = snapshot(self.db)
                    with self.assertRaisesRegex(ValueError, "identities changed|Historical"):
                        preserve(self.before, observed)
                finally:
                    self.db.execute("ROLLBACK TO change"); self.db.execute("RELEASE change")

    def test_retired_before_snapshot_seen_is_history_and_rejection_never_clears_it(self):
        resources.worker_stopped(self.db, self.current, now=21)
        before = snapshot(self.db)
        self.assertTrue(before["retired"])
        self.db.execute("UPDATE copy_binding_workers SET seen=999 WHERE generation=?", (self.current,))
        observed = snapshot(self.db)
        with self.assertRaisesRegex(ValueError, "Historical"):
            preserve(before, observed)
        self.assertEqual(self.db.execute("SELECT seen FROM copy_binding_workers WHERE generation=?", (self.current,)).fetchone()[0], 999)
        self.assertEqual(self.db.execute("SELECT count(*) FROM resource_worker_stops WHERE generation=?", (self.current,)).fetchone()[0], 1)
        self.assertEqual(len(snapshot(self.db)["rows"]), 2)

    def test_G_drain_then_S_appends_exactly_one_same_state_row_in_all_three_tables(self):
        resources.heartbeat(self.db, self.current, now=21)
        self.attest(self.current, now=21)
        resources.worker_stopped(self.db, self.current, now=21)
        before = core.attestation_snapshots(self.db)
        successor = str(uuid4())
        resources.worker_start(self.db, successor, "linux", now=22)
        self.attest(successor, now=22)
        after = core.attestation_snapshots(self.db)
        for table, (label, _) in core.ATTESTATIONS.items():
            core.preserve_worker_attestations(before[table], after[table], successor=True,
                                             expected_generation=successor, now=22, label=label)
            if after[table] is None:
                self.assertIsNone(before[table]); continue
            self.assertEqual([row for row in after[table]["rows"] if row[0] != successor], before[table]["rows"])
            self.assertTrue(core.file_worker_fresh(after[table], now=22))
        self.assertEqual(next(row for row in after[TABLE]["rows"] if row[0] == successor), [successor, self.state, 22])
        self.db.execute("UPDATE copy_binding_workers SET state_id=? WHERE generation=?", (str(uuid4()), successor))
        wrong_state = snapshot(self.db)
        self.assertFalse(core.file_worker_fresh(wrong_state, now=22))
        with self.assertRaisesRegex(ValueError, "not fresh"):
            preserve(before[TABLE], wrong_state, successor=True, now=22)

    def test_missing_stale_wrong_or_historical_S_is_rejected(self):
        successor = str(uuid4())
        resources.worker_start(self.db, successor, "linux", now=22)
        self.assertFalse(core.file_worker_fresh(snapshot(self.db), now=22))
        self.attest(successor, now=22)
        observed = snapshot(self.db)
        for options, message in (({"now": 28}, "not fresh"),
                                 ({"now": 22, "expected_generation": str(uuid4())}, "generation changed")):
            with self.assertRaisesRegex(ValueError, message):
                preserve(self.before, observed, successor=True, **options)
        resources.worker_start(self.db, self.old, "linux", now=23)
        self.attest(self.old, now=23)
        historical = snapshot(self.db)
        with self.assertRaisesRegex(ValueError, "fresh successor"):
            preserve(self.before, historical, successor=True, now=23)

    def test_worker_API_attests_linux_and_windows_without_enabling_binding(self):
        for platform in ("linux", "windows"):
            with self.subTest(platform=platform):
                generation = str(uuid4())
                resources.worker_start(self.db, generation, platform, now=22)
                bindings.worker_seen(self.db, generation, expected_state_id=self.state, now=22)
                self.assertTrue(core.file_worker_fresh(snapshot(self.db), now=22))
                self.assertFalse(bindings.policy(self.db)["enabled"])

    def test_unknown_schema_fails_closed_and_owner_digest_keeps_state_identity(self):
        before = core.table_digests(self.db)[TABLE]
        self.db.execute("UPDATE copy_binding_workers SET state_id=? WHERE generation=?", (str(uuid4()), self.current))
        self.assertNotEqual(core.table_digests(self.db)[TABLE], before)
        self.db.execute("ALTER TABLE copy_binding_workers ADD COLUMN extra_authority TEXT")
        with self.assertRaisesRegex(ValueError, "Unknown binding-worker attestation schema"):
            snapshot(self.db)


class ThreeAttestationDrainIntegrationTests(copy_fixture.FileAndCopyDrainIntegrationTests):
    """Existing initialized runtime -> first system service; OS manager is a fake."""
    additional_schema = copies.SCHEMA + bindings.SCHEMA

    def attest(self, db, generation):
        super().attest(db, generation)
        bindings.worker_seen(db, generation, expected_state_id=resources.state_id(db))

    def setUp(self):
        super().setUp()
        with closing(sqlite3.connect(self.dbpath)) as db:
            self.binding_before = snapshot(db)

    def test_live_G_drain_then_fresh_S_preserves_file_and_retirement_history(self):
        super().test_live_G_drain_then_fresh_S_preserves_file_and_retirement_history()
        with closing(sqlite3.connect(self.dbpath)) as db:
            after = snapshot(db)
            old = {row[0]: row[1:] for row in self.binding_before["rows"]}
            current = {row[0]: row[1:] for row in after["rows"]}
            self.assertEqual(current[self.historical], old[self.historical])
            self.assertEqual(current[self.predecessor][0], old[self.predecessor][0])
            self.assertGreaterEqual(current[self.predecessor][-1], old[self.predecessor][-1])
            self.assertEqual(set(current), set(old) | {after["generation"]})
            self.assertTrue(core.file_worker_fresh(after))
            self.assertEqual(current[after["generation"]][0], after["state_id"])
            db.execute("BEGIN")
            self.assertFalse(bindings.policy(db)["enabled"])

    def test_binding_history_mutation_during_drain_fails_before_S_without_repair(self):
        self.drain_mutation = lambda db: db.execute("UPDATE copy_binding_workers SET seen=999 WHERE generation=?", (self.historical,))
        result = self.case.apply()
        self.assertFalse(result["applied"], result)
        self.assert_system_start_not_requested()
        with closing(sqlite3.connect(self.dbpath)) as db:
            self.assertEqual(db.execute("SELECT seen FROM copy_binding_workers WHERE generation=?", (self.historical,)).fetchone()[0], 999)

    def test_current_binding_state_tamper_during_drain_fails_before_S(self):
        self.drain_mutation = lambda db: db.execute("UPDATE copy_binding_workers SET state_id=? WHERE generation=?", (str(uuid4()), self.predecessor))
        result = self.case.apply()
        self.assertFalse(result["applied"], result)
        self.assert_system_start_not_requested()

    def test_missing_binding_S_is_not_hidden_by_two_other_fresh_attestations(self):
        def omit_binding_S(db, generation):
            copy_fixture.FileAndCopyDrainIntegrationTests.attest(self, db, generation)
            if generation in {self.historical, self.predecessor}:
                bindings.worker_seen(db, generation, expected_state_id=resources.state_id(db))
        self.attest = omit_binding_S
        self.installer._wait_ready = lambda: core.require(self.installer.ready() and self.installer._file_ready(), "Missing binding S")
        result = self.case.apply()
        self.assertFalse(result["applied"], result)
        self.assertFalse(any("core_owner_setup" in item for argv, _ in self.case.commands.calls for item in argv))

    def test_post_policy_binding_history_tamper_is_detected_without_rollback(self):
        original = self.installer.runner
        def tamper(argv, **options):
            result = original(argv, **options)
            if "-c" in argv and "core_owner_setup" in argv[-1]:
                with closing(sqlite3.connect(self.dbpath)) as db, db:
                    db.execute("UPDATE copy_binding_workers SET state_id=? WHERE generation=?", (str(uuid4()), self.historical))
            return result
        self.installer.runner = tamper
        result = self.case.apply()
        self.assertFalse(result["applied"], result)
        self.assertTrue(result["policy_committed"], result)
        self.assertTrue(result["manual_review_required"], result)
        self.assertTrue(self.case.commands.system_active)
        with closing(sqlite3.connect(self.dbpath)) as db:
            self.assertNotEqual(db.execute("SELECT state_id FROM copy_binding_workers WHERE generation=?", (self.historical,)).fetchone()[0],
                                next(row[1] for row in self.binding_before["rows"] if row[0] == self.historical))


if __name__ == "__main__":
    unittest.main()
