# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later
"""Real SQLite/resource/file APIs; OS service lifecycle is fixture-controlled."""
from contextlib import closing
import math
import sqlite3
import sys
import time
import unittest
from unittest.mock import patch
from uuid import uuid4

import core_service as core
import resource_policy as resources
import transfer_state as files
import test_core_service as service_fixture


class FileAttestationProjectionTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:", isolation_level=None)
        self.addCleanup(self.db.close)
        self.db.executescript(resources.SCHEMA + files.SCHEMA)
        self.db.execute("BEGIN IMMEDIATE")
        self.old, self.current = str(uuid4()), str(uuid4())
        self.db.execute("INSERT INTO large_file_workers VALUES(?,?)", (self.old, 10))
        resources.worker_start(self.db, self.current, "linux", now=20)
        files.worker_seen(self.db, self.current, now=20)
        self.before = core.file_worker_snapshot(self.db)

    def test_real_heartbeat_and_seen_change_only_live_metadata_digest(self):
        before = core.table_digests(self.db)
        resources.heartbeat(self.db, self.current, now=21)
        files.worker_seen(self.db, self.current, now=21)
        after = core.file_worker_snapshot(self.db)
        self.assertEqual(core.table_digests(self.db), before)
        core.preserve_file_attestations(self.before, after)
        self.assertEqual(dict(after["rows"])[self.old], 10)
        self.assertFalse(files.policy(self.db)["enabled"], "Attestation does not enable file access")

    def test_tuple_and_sqlite_row_projections_match(self):
        digest, snapshot = core.table_digests(self.db), core.file_worker_snapshot(self.db)
        self.db.row_factory = sqlite3.Row
        self.assertEqual(core.table_digests(self.db), digest)
        self.assertEqual(core.file_worker_snapshot(self.db), snapshot)

    def test_foreign_insert_delete_and_identity_change_are_not_telemetry(self):
        for sql, args in (
            ("INSERT INTO large_file_workers VALUES(?,?)", (str(uuid4()), 21)),
            ("DELETE FROM large_file_workers WHERE generation=?", (self.old,)),
            ("UPDATE large_file_workers SET generation=? WHERE generation=?", (str(uuid4()), self.current)),
        ):
            with self.subTest(sql=sql):
                self.db.execute("SAVEPOINT case_change")
                try:
                    self.db.execute(sql, args)
                    with self.assertRaisesRegex(ValueError, "identities changed"):
                        core.preserve_file_attestations(self.before, core.file_worker_snapshot(self.db))
                finally:
                    self.db.execute("ROLLBACK TO case_change"); self.db.execute("RELEASE case_change")

    def test_old_generation_timestamp_remains_immutable(self):
        self.db.execute("UPDATE large_file_workers SET seen=11 WHERE generation=?", (self.old,))
        with self.assertRaisesRegex(ValueError, "Historical"):
            core.preserve_file_attestations(self.before, core.file_worker_snapshot(self.db))

    def test_generation_retired_before_snapshot_has_no_mutable_seen(self):
        resources.worker_stopped(self.db, self.current, now=21)
        retired = core.file_worker_snapshot(self.db)
        self.assertTrue(retired["retired"])
        self.db.execute("UPDATE large_file_workers SET seen=999 WHERE generation=?", (self.current,))
        with self.assertRaisesRegex(ValueError, "Historical"):
            core.preserve_file_attestations(retired, core.file_worker_snapshot(self.db))

    def test_successor_appends_only_its_fresh_generation_preserving_old_rows(self):
        retired = core.file_worker_snapshot(self.db)
        successor = str(uuid4())
        resources.worker_start(self.db, successor, "linux", now=22)
        files.worker_seen(self.db, successor, now=22)
        observed = core.file_worker_snapshot(self.db)
        core.preserve_file_attestations(retired, observed, successor=True, now=22)
        files.worker_seen(self.db, successor, now=23)
        core.preserve_file_attestations(retired, core.file_worker_snapshot(self.db), successor=True,
                                        expected_generation=successor, now=23)
        self.assertEqual({g: t for g, t in observed["rows"] if g != successor}, dict(retired["rows"]))

    def test_reusing_a_historical_generation_is_not_a_successor(self):
        resources.worker_start(self.db, self.old, "linux", now=22)
        files.worker_seen(self.db, self.old, now=22)
        with self.assertRaisesRegex(ValueError, "fresh successor"):
            core.preserve_file_attestations(self.before, core.file_worker_snapshot(self.db), successor=True, now=22)

    def test_missing_stale_retired_or_replaced_successor_fails_readiness(self):
        successor = str(uuid4())
        resources.worker_start(self.db, successor, "linux", now=22)
        self.assertFalse(core.file_worker_fresh(core.file_worker_snapshot(self.db), now=22))
        files.worker_seen(self.db, successor, now=22)
        snapshot = core.file_worker_snapshot(self.db)
        with self.assertRaisesRegex(ValueError, "not fresh"):
            core.preserve_file_attestations(self.before, snapshot, successor=True, now=28)
        with self.assertRaisesRegex(ValueError, "generation changed"):
            core.preserve_file_attestations(self.before, snapshot, successor=True,
                                            expected_generation=str(uuid4()), now=22)
        resources.worker_stopped(self.db, successor, now=22)
        self.assertFalse(core.file_worker_fresh(core.file_worker_snapshot(self.db), now=22))

    def test_bad_time_and_unknown_schema_are_not_discarded_by_projection(self):
        self.db.execute("UPDATE large_file_workers SET seen=? WHERE generation=?", (math.inf, self.current))
        with self.assertRaisesRegex(ValueError, "attestation time"):
            core.file_worker_snapshot(self.db)
        self.db.execute("UPDATE large_file_workers SET seen=20 WHERE generation=?", (self.current,))
        self.db.execute("ALTER TABLE large_file_workers ADD COLUMN authority TEXT")
        with self.assertRaisesRegex(ValueError, "Unknown.*schema"):
            core.file_worker_snapshot(self.db)

    def test_generation_uniqueness_and_seen_nullability_are_part_of_the_schema(self):
        self.db.execute("DROP TABLE large_file_workers")
        self.db.execute("CREATE TABLE large_file_workers(generation TEXT,seen REAL)")
        with self.assertRaisesRegex(ValueError, "Unknown.*schema"):
            core.file_worker_snapshot(self.db)

    def test_retirement_and_authority_still_change_durable_digests(self):
        before = core.table_digests(self.db)
        resources.worker_stopped(self.db, self.current, now=21)
        after = core.table_digests(self.db)
        self.assertNotEqual(before["resource_worker_stops"], after["resource_worker_stops"])
        self.db.execute("UPDATE resource_identity SET state_id=?", (str(uuid4()),))
        self.assertNotEqual(after["resource_identity"], core.table_digests(self.db)["resource_identity"])


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux Core receiver fixture")
class FileAttestationInstallerTests(unittest.TestCase):
    def setUp(self):
        self.case = service_fixture.CoreServiceTests(methodName="runTest")
        self.case.setUp(); self.addCleanup(self.case.doCleanups)
        self.installer, self.dbpath = self.case.installer, self.case.database
        with closing(sqlite3.connect(self.dbpath)) as db:
            db.executescript(resources.SCHEMA + files.SCHEMA)
        self.old, self.successor = str(uuid4()), str(uuid4())
        self.mutate_old = False
        with closing(sqlite3.connect(self.dbpath)) as db, db:
            db.execute("INSERT INTO large_file_workers VALUES(?,?)", (self.old, 10))
        self.case.commands.old_active = False  # Fresh system install; no predecessor retirement is simulated.
        original = self.case.commands
        def command(argv, **options):
            if "-c" in argv and "core_owner_setup" in argv[-1]:
                self.publish()
                if self.mutate_old:
                    with closing(sqlite3.connect(self.dbpath)) as db, db:
                        db.execute("UPDATE large_file_workers SET seen=11 WHERE generation=?", (self.old,))
            result = original(argv, **options)
            if argv[0].endswith("systemctl") and "enable" in argv and core.UNIT in argv and not options.get("user"):
                self.publish(start=True)
            return result
        self.installer.runner = command

    def publish(self, *, start=False):
        now = time.time()
        with closing(sqlite3.connect(self.dbpath)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            if start: resources.worker_start(db, self.successor, "linux", now=now)
            else: resources.heartbeat(db, self.successor, now=now)
            files.worker_seen(db, self.successor, now=now)

    def assert_no_shutdown(self):
        self.assertFalse(any("shutdown" in argv or "disable" in argv for argv, _ in self.case.commands.calls))

    def test_new_worker_first_attestation_and_owner_command_heartbeat_preserve_history(self):
        result = self.case.apply()
        self.assertTrue(result["applied"], result)
        with closing(sqlite3.connect(self.dbpath)) as db:
            db.execute("BEGIN IMMEDIATE")
            rows = dict(db.execute("SELECT generation,seen FROM large_file_workers"))
            self.assertEqual(rows[self.old], 10)
            self.assertIn(self.successor, rows)
            self.assertFalse(files.policy(db)["enabled"])
        replay = self.case.apply()
        self.assertTrue(replay["already_configured"], replay)

    def test_heartbeat_projection_does_not_hide_old_history_tampering_during_policy(self):
        self.mutate_old = True
        result = self.case.apply()
        self.assertFalse(result["applied"], result)
        self.assertTrue(result["policy_committed"], result)
        self.assertTrue(result["manual_review_required"], result)
        self.assertTrue(self.case.commands.system_active, "Do not stop the new worker after an acknowledged policy commit")
        with closing(sqlite3.connect(self.dbpath)) as db:
            self.assertEqual(db.execute("SELECT seen FROM large_file_workers WHERE generation=?", (self.old,)).fetchone()[0], 11)

    def test_receiving_endpoint_blocks_setup_with_zero_cpu_jobs_before_any_stop(self):
        with closing(sqlite3.connect(self.dbpath)) as db, db:
            db.execute("DROP TABLE large_file_endpoints")
            db.execute("CREATE TABLE large_file_endpoints(id TEXT,phase TEXT)")
            db.execute("INSERT INTO large_file_endpoints VALUES(?, 'receiving')", (str(uuid4()),))
        with self.assertRaisesRegex(ValueError, "Large-file transfers"):
            self.installer.plan()
        self.assertEqual(self.installer.state_snapshot()["active"], 0)
        self.assert_no_shutdown(); self.assertFalse(self.installer.unit_file.exists())

    def test_unconfirmed_cleanup_blocks_setup_even_with_a_stopped_endpoint(self):
        with closing(sqlite3.connect(self.dbpath)) as db, db:
            db.execute("INSERT INTO large_file_attempts VALUES(?,?,1,'prepare',1,2,0,'unconfirmed')", (str(uuid4()), str(uuid4())))
        with self.assertRaisesRegex(ValueError, "unconfirmed endpoint cleanup"):
            self.installer.plan()
        self.assert_no_shutdown()

    def test_existing_endpoint_lock_custody_blocks_even_after_metadata_is_fenced(self):
        import fcntl
        locks = self.case.state / "large-file-locks"; locks.mkdir(mode=0o700)
        path = locks / (str(uuid4()) + ".lock"); path.touch()
        with path.open("rb") as held:
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaisesRegex(ValueError, "endpoint I/O remains active"):
                self.installer.plan()
        self.assert_no_shutdown(); self.assertFalse(self.installer.unit_file.exists())


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux Core receiver fixture")
class FileResourceDrainIntegrationTests(unittest.TestCase):
    """Existing initialized runtime -> first system service; OS calls simulated.

    Resource/transfer schemas, worker start/heartbeat/retirement APIs, setup
    transactions and preserved histories are real SQLite. This does not test
    OS-unit upgrades, install new runtime schemas or start a real service.
    """
    additional_schema = ""

    def attest(self, db, generation):
        files.worker_seen(db, generation)

    def setUp(self):
        self.case = service_fixture.CoreServiceTests(methodName="runTest")
        self.case.setUp(); self.addCleanup(self.case.doCleanups)
        self.installer, self.dbpath = self.case.installer, self.case.database
        with closing(sqlite3.connect(self.dbpath)) as db:
            db.executescript(resources.SCHEMA + files.SCHEMA + self.additional_schema)
        self.drain_mutation = None
        self.file_events = []
        commands = self.case.commands
        original_start, original_stop = commands.start_resource_worker, commands.stop_resource_worker
        def start():
            generation = original_start()
            with closing(sqlite3.connect(self.dbpath)) as db, db:
                db.execute("BEGIN IMMEDIATE")
                self.attest(db, generation)
            self.file_events.append(("start-attestation", generation))
            return generation
        def stop():
            with closing(sqlite3.connect(self.dbpath)) as db, db:
                db.execute("BEGIN IMMEDIATE")
                generation = db.execute("SELECT generation FROM resource_worker WHERE id=1").fetchone()[0]
                resources.heartbeat(db, generation)
                self.attest(db, generation)
                self.final_seen = db.execute("SELECT seen FROM large_file_workers WHERE generation=?", (generation,)).fetchone()[0]
                if self.drain_mutation is not None:
                    mutation, self.drain_mutation = self.drain_mutation, None
                    mutation(db)
            self.file_events.append(("drain-attestation", generation))
            original_stop()
        commands.start_resource_worker, commands.stop_resource_worker = start, stop
        original_retire = resources.worker_stopped
        def attest_historical(db, generation, **kwargs):
            self.attest(db, generation)
            return original_retire(db, generation, **kwargs)
        with patch.object(resources, "worker_stopped", side_effect=attest_historical):
            self.historical, self.predecessor = self.case.resource_fixture()
        with closing(sqlite3.connect(self.dbpath)) as db:
            self.before_seen = dict(db.execute("SELECT generation,seen FROM large_file_workers"))
            self.before_stops = dict(db.execute("SELECT generation,stopped FROM resource_worker_stops"))
        self.before = self.installer.state_snapshot()

    def assert_system_start_not_requested(self):
        self.assertFalse(any("enable" in argv and core.UNIT in argv and not options.get("user")
                             for argv, options in self.case.commands.calls))
        self.assertFalse(any("core_owner_setup" in item for argv, _ in self.case.commands.calls for item in argv))

    def test_live_G_drain_then_fresh_S_preserves_file_and_retirement_history(self):
        result = self.case.apply()
        self.assertTrue(result["applied"], result)
        with closing(sqlite3.connect(self.dbpath)) as db:
            db.execute("BEGIN")
            snapshot = core.file_worker_snapshot(db)
            seen = dict(snapshot["rows"])
            stops = dict(db.execute("SELECT generation,stopped FROM resource_worker_stops"))
        successor = snapshot["generation"]
        self.assertNotIn(successor, self.before_seen)
        self.assertEqual(set(seen), set(self.before_seen) | {successor})
        self.assertEqual(seen[self.historical], self.before_seen[self.historical])
        self.assertEqual(seen[self.predecessor], self.final_seen)
        self.assertEqual(stops[self.historical], self.before_stops[self.historical])
        self.assertEqual(set(stops), set(self.before_stops) | {self.predecessor})
        self.assertTrue(core.file_worker_fresh(snapshot))
        protected = set(self.before["tables"]) - {"resource_worker_stops", *core.ATTESTATIONS}
        after = self.installer.state_snapshot()
        self.assertEqual({key: after["tables"][key] for key in protected},
                         {key: self.before["tables"][key] for key in protected})
        self.assertIn(("stop", self.predecessor), self.case.commands.resource_events)
        self.assertIn(("start", successor), self.case.commands.resource_events)
        events = list(self.case.commands.resource_events), list(self.file_events)
        self.assertTrue(self.case.apply()["already_configured"])
        self.assertEqual((self.case.commands.resource_events, self.file_events), events)

    def test_foreign_retirement_during_G_drain_is_rejected_before_starting_S(self):
        foreign = str(uuid4())
        self.drain_mutation = lambda db: db.execute("INSERT INTO resource_worker_stops VALUES(?,?)", (foreign, time.time()))
        result = self.case.apply()
        self.assertFalse(result["applied"], result)
        self.assert_system_start_not_requested()
        with closing(sqlite3.connect(self.dbpath)) as db:
            stops = dict(db.execute("SELECT generation,stopped FROM resource_worker_stops"))
        self.assertIn(foreign, stops, "An integrity failure must not restore over actual history")
        self.assertEqual(stops[self.historical], self.before_stops[self.historical])

    def test_old_file_seen_tamper_during_G_drain_is_rejected_before_starting_S(self):
        altered = self.before_seen[self.historical] + 1
        self.drain_mutation = lambda db: db.execute("UPDATE large_file_workers SET seen=? WHERE generation=?", (altered, self.historical))
        result = self.case.apply()
        self.assertFalse(result["applied"], result)
        self.assert_system_start_not_requested()
        with closing(sqlite3.connect(self.dbpath)) as db:
            self.assertEqual(db.execute("SELECT seen FROM large_file_workers WHERE generation=?", (self.historical,)).fetchone()[0], altered)
            self.assertEqual(db.execute("SELECT stopped FROM resource_worker_stops WHERE generation=?", (self.historical,)).fetchone()[0], self.before_stops[self.historical])


if __name__ == "__main__":
    unittest.main()
