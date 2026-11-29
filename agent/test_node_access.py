# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later
"""Destination-owner access changes on isolated native files and SQLite only."""

from contextlib import closing, contextmanager
from copy import deepcopy
import json
import os
from pathlib import Path
import sqlite3
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

import jobs
import node_access as access


class NodeAccessTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory(prefix="vincula-owner-access-")
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.parent = self.base / "owner"
        jobs.transfer_storage._directory(self.parent, private=True, create=True)
        self.root = self.parent / "runtime"
        self.database = self.root / "jobs.sqlite3"
        # Initialization is fixture construction only. Neither operation under
        # test initializes or imports an installed user's default state.
        with patch.multiple(jobs, ROOT=self.root, DATABASE=self.database):
            jobs.initialize()
        self.runtime = SimpleNamespace(
            ROOT=self.root, DATABASE=self.database, WINDOWS=jobs.WINDOWS,
            files=jobs.files, private_existing=jobs.private_existing,
            set_mode=jobs.set_mode, direct_execution=jobs.direct_execution,
            transfer_state=jobs.transfer_state, large_copy_state=jobs.large_copy_state,
            copy_endpoint_bindings=jobs.copy_endpoint_bindings,
            copy_io_state=jobs.copy_io_state, resource_policy=jobs.resource_policy,
            initialize=Mock(side_effect=AssertionError("No initialization")))
        self.node_id = str(uuid4())
        self.catalog = self.parent / "nodes.json"
        self.catalog.touch(mode=0o600)
        self.catalog.write_bytes(json.dumps({"local": self.node_id, "nodes": [
            {"id": self.node_id, "label": "Destination", "family": "windows" if jobs.WINDOWS else "linux"},
            *[{"id": str(uuid4()), "label": "Peer " + str(index), "family": "linux"}
              for index in range(3)]
        ]}).encode())
        self.data = self.parent / "data"
        self.data.mkdir()
        self.operation_id = str(uuid4())

    @contextmanager
    def db(self):
        with closing(sqlite3.connect(self.database.as_uri() + "?mode=rw", uri=True)) as db, db:
            db.row_factory = sqlite3.Row
            db.execute("BEGIN IMMEDIATE")
            yield db

    def logical_state(self):
        with closing(sqlite3.connect(self.database.as_uri() + "?mode=ro", uri=True)) as db:
            return tuple(db.iterdump())

    def files(self):
        return {str(path.relative_to(self.parent)): path.read_bytes()
                for path in self.parent.rglob("*") if path.is_file()}

    def plan(self, **changes):
        values = {"operation_id": self.operation_id, "catalog_path": self.catalog,
                  "node_id": self.node_id, "profile": "full",
                  "authorized_roots": [{"alias": "data", "path": str(self.data), "writable": False}],
                  "file_access": True, "copy_metadata": True, "endpoint_binding": True}
        values.update(changes)
        return access.plan(self.runtime, **values)

    def apply(self, planned):
        return access.apply(self.runtime, plan=planned["plan"], expected_plan_sha256=planned["plan_sha256"])

    def queue_native(self, db, mode):
        jobs.direct_execution.set_enabled(db, True)
        db.execute("INSERT OR REPLACE INTO worker_environment VALUES(1,?,?)", (os.environ.get("PATH", ""), os.environ.get("PATHEXT", "")))
        key = str(uuid4())
        jobs.direct_execution.queue(db, mode, key, protocol_version=1,
            argv=[sys.executable, "-c", "pass"], cwd=str(self.root))
        return key

    def test_plan_is_read_only_and_binds_actual_four_node_catalog(self):
        before, original = self.logical_state(), self.files()
        with patch.object(jobs, "initialize", side_effect=AssertionError("No init")), \
                patch.object(jobs.subprocess, "Popen", side_effect=AssertionError("No process")):
            result = self.plan()
        self.assertEqual(self.logical_state(), before)
        self.assertEqual(self.files(), original)
        self.assertEqual(result["state"], "planned")
        self.assertFalse(result["ready"])
        self.assertEqual(result["plan"]["node_id"], self.node_id)
        self.assertEqual(result["plan"]["catalog"]["path"], str(self.catalog))
        self.assertEqual(result["plan"]["requested"]["authorized_roots"][0]["writable"], False)
        self.runtime.initialize.assert_not_called()

    def test_plan_native_ids_are_decimal_strings_matching_stat_and_open_descriptor(self):
        body = self.plan()["plan"]
        for name in ("root", "database", "catalog"):
            path = Path(body[name]["path"])
            info = path.stat()
            expected = {"dev": str(info.st_dev), "ino": str(info.st_ino)}
            self.assertEqual({key: body[name]["object"][key] for key in expected}, expected)
            self.assertTrue(all(type(body[name]["object"][key]) is str for key in expected))
        with self.catalog.open("rb") as stream:
            opened = os.fstat(stream.fileno())
            self.assertEqual(access._identity(opened),
                             {key: body["catalog"]["object"][key] for key in ("dev", "ino")})
        data = body["requested"]["authorized_roots"][0]["identity"]
        self.assertEqual(data, access._identity(self.data.stat()))
        self.assertEqual(json.loads(json.dumps(body)), body)

    def test_64_and_128_bit_native_ids_survive_numeric_json_clients_losslessly(self):
        fake = SimpleNamespace(st_dev=(1 << 64) - 17, st_ino=(1 << 127) + 123456789)
        expected = {"dev": str(fake.st_dev), "ino": str(fake.st_ino)}
        encoded = json.dumps(access._identity(fake))

        def reject_number(_value):
            raise AssertionError("Native object IDs must not be JSON numbers")

        result = json.loads(encoded, parse_int=reject_number, parse_float=reject_number)
        self.assertEqual(result, expected)
        self.assertNotEqual(str(int(float(fake.st_dev))), expected["dev"])
        self.assertNotEqual(str(int(float(fake.st_ino))), expected["ino"])

    def test_full_enables_requested_features_without_promoting_pending_native_job(self):
        with self.db() as db:
            pending = self.queue_native(db, "ask")
            pending_before = dict(db.execute("SELECT * FROM direct_process_jobs WHERE id=?", (pending,)).fetchone())
            resource_before = jobs.resource_policy.policy(db)
        planned = self.plan()
        result = self.apply(planned)
        self.assertEqual(result["state"], "applied")
        self.assertTrue(result["owner_configuration_applied"])
        self.assertFalse(result["ready"])
        with self.db() as db:
            self.assertEqual(db.execute("SELECT mode FROM policy").fetchone()[0], "full")
            self.assertEqual(db.execute("SELECT state FROM jobs WHERE id=?", (pending,)).fetchone()[0], "pending")
            self.assertEqual(dict(db.execute("SELECT * FROM direct_process_jobs WHERE id=?", (pending,)).fetchone()), pending_before)
            self.assertTrue(jobs.direct_execution.support(db)["enabled"])
            for module in (jobs.transfer_state, jobs.large_copy_state, jobs.copy_endpoint_bindings):
                self.assertTrue(module.policy(db)["enabled"])
            self.assertFalse(jobs.copy_io_state.policy(db)["enabled"])
            self.assertEqual(jobs.resource_policy.policy(db), resource_before)
            self.assertEqual([dict(row) for row in db.execute("SELECT * FROM file_roots")],
                             [{"alias": "data", "directory": str(self.data), "writable": 0}])
        self.assertFalse((self.root / "large-copy-controller.json").exists())
        self.assertEqual({value["code"] for value in result["remaining_steps"]},
                         {"controller_profile_not_written", "autonomous_io_not_enabled", "worker_not_attested",
                          "desktop_not_configured", "os_rights_unchanged"})

    def test_ask_downgrade_applies_only_declared_job_and_file_consent_effects(self):
        with self.db() as db:
            pending = self.queue_native(db, "ask")
            jobs.set_mode(db, "full")
            queued = self.queue_native(db, "full")
            jobs.files.grant(db, "existing", str(self.data), True)
            file_key = str(uuid4())
            jobs.files.request(db, file_key, "full", "export", "existing", "input.bin")
        planned = self.plan(profile="ask", authorized_roots=[])
        effects = planned["plan"]["effects"]
        self.assertEqual(effects["queued_to_pending"], [queued])
        self.assertEqual([row["id"] for row in effects["native_approvals_cleared"]], [queued])
        self.assertEqual(effects["auto_files_to_pending"], [file_key])
        self.apply(planned)
        with self.db() as db:
            self.assertEqual(db.execute("SELECT mode FROM policy").fetchone()[0], "ask")
            self.assertTrue(jobs.direct_execution.support(db)["enabled"])
            self.assertEqual({row["state"] for row in db.execute("SELECT state FROM jobs")}, {"pending"})
            self.assertEqual(db.execute("SELECT COUNT(*) FROM jobs").fetchone()[0], 2)
            self.assertEqual(tuple(db.execute("SELECT approved_sha256,approval_mode FROM direct_process_jobs WHERE id=?", (queued,)).fetchone()), (None, None))
            self.assertEqual(db.execute("SELECT state FROM file_requests WHERE id=?", (file_key,)).fetchone()[0], "pending")
            self.assertEqual(db.execute("SELECT state FROM jobs WHERE id=?", (pending,)).fetchone()[0], "pending")

    def test_identical_grant_skips_setter_and_preserves_existing_requests(self):
        with self.db() as db:
            jobs.files.grant(db, "data", str(self.data), False)
            key = str(uuid4())
            jobs.files.request(db, key, "ask", "export", "data", "input.bin")
            original = dict(db.execute("SELECT * FROM file_requests WHERE id=?", (key,)).fetchone())
        planned = self.plan()
        self.assertEqual(planned["plan"]["effects"]["new_grants"], [])
        with patch.object(jobs.files, "grant", side_effect=AssertionError("Existing grant must not be replaced")):
            self.apply(planned)
        with self.db() as db:
            self.assertEqual(dict(db.execute("SELECT * FROM file_requests WHERE id=?", (key,)).fetchone()), original)

    def test_conflicting_grant_and_orphan_request_are_refused_without_writes(self):
        with self.db() as db:
            jobs.files.grant(db, "data", str(self.data), True)
        before = self.logical_state()
        with self.assertRaisesRegex(access.AccessPrecondition, "cannot be overwritten"):
            self.plan()
        self.assertEqual(self.logical_state(), before)
        with self.db() as db:
            jobs.files.grant(db, "data", None, False)
            db.execute("INSERT INTO file_requests VALUES(?,?,?,?,?,?,?,?,NULL)",
                       (str(uuid4()), "export", "data", "old.bin", 0, "denied", 0, 0))
        before = self.logical_state()
        with self.assertRaisesRegex(access.AccessPrecondition, "invalidate existing"):
            self.plan()
        self.assertEqual(self.logical_state(), before)

    def test_stale_policy_and_foreign_profile_reject_before_any_setter(self):
        planned = self.plan()
        with self.db() as db:
            jobs.resource_policy.set_policy(db, {**jobs.resource_policy.policy(db), "max_jobs": 2})
        before = self.logical_state()
        with patch.object(self.runtime, "set_mode", side_effect=AssertionError("No write")):
            with self.assertRaises(access.AccessConflict):
                self.apply(planned)
        self.assertEqual(self.logical_state(), before)
        with self.assertRaisesRegex(access.AccessPrecondition, "another destination"):
            self.plan(node_id=str(uuid4()))

    def test_side_effect_changes_between_review_and_begin_immediate_are_refused(self):
        with self.db() as db:
            jobs.set_mode(db, "full")
        planned = self.plan(profile="ask", authorized_roots=[])
        database_context = access._database
        inserted = str(uuid4())

        @contextmanager
        def interleave(path, *, write):
            if write:
                with self.db() as db:
                    db.execute("INSERT INTO jobs(id,program,argv,state,created) VALUES(?,?,?,'queued',0)",
                               (inserted, "registered", "[]"))
            with database_context(path, write=write) as db:
                yield db

        with patch.object(access, "_database", side_effect=interleave):
            with self.assertRaises(access.AccessConflict):
                self.apply(planned)
        with self.db() as db:
            self.assertEqual(db.execute("SELECT mode FROM policy").fetchone()[0], "full")
            self.assertEqual(db.execute("SELECT state FROM jobs WHERE id=?", (inserted,)).fetchone()[0], "queued")
            self.assertFalse(jobs.direct_execution.support(db)["enabled"])

    def test_later_policy_failure_rolls_back_every_prior_db_effect(self):
        planned = self.plan()
        before = self.logical_state()
        with patch.object(jobs.copy_endpoint_bindings, "set_policy", side_effect=RuntimeError("Synthetic final policy failure")):
            with self.assertRaisesRegex(RuntimeError, "final policy failure"):
                self.apply(planned)
        self.assertEqual(self.logical_state(), before)

    def test_directory_replaced_during_grant_rolls_back_db_without_fs_repair(self):
        planned = self.plan()
        before = self.logical_state()
        grant = jobs.files.grant
        retained = self.data.with_name("original-data")

        def replace_then_grant(db, alias, directory, writable):
            self.data.rename(retained)
            self.data.mkdir()
            grant(db, alias, directory, writable)

        try:
            with patch.object(jobs.files, "grant", side_effect=replace_then_grant):
                with self.assertRaisesRegex(access.AccessConflict, "directory changed during apply"):
                    self.apply(planned)
            self.assertEqual(self.logical_state(), before)
            self.assertTrue(retained.is_dir())
            self.assertTrue(self.data.is_dir())
        finally:
            self.data.rmdir()
            retained.rename(self.data)

    def test_replaced_database_catalog_or_authorized_directory_is_refused(self):
        for target in (self.database, self.catalog, self.data):
            with self.subTest(target=target.name):
                planned = self.plan()
                retained = target.with_name(target.name + ".retained")
                target.rename(retained)
                if target.is_dir() or retained.is_dir():
                    target.mkdir()
                else:
                    target.touch(mode=0o600)
                    target.write_bytes(retained.read_bytes())
                try:
                    with self.assertRaises(access.AccessConflict):
                        self.apply(planned)
                finally:
                    target.rmdir() if target.is_dir() else target.unlink()
                    retained.rename(target)

    def test_plan_tampering_even_with_rehashed_extra_fields_is_rejected(self):
        for change in (lambda value: value.update(extra=True),
                       lambda value: value["requested"].update(extra=True)):
            planned = self.plan()
            altered = deepcopy(planned["plan"])
            change(altered)
            before = self.logical_state()
            with self.assertRaises(access.AccessConflict):
                access.apply(self.runtime, plan=altered, expected_plan_sha256=access._digest(altered))
            self.assertEqual(self.logical_state(), before)

    def test_first_enable_refuses_held_claim_without_stopping_or_cleaning_it(self):
        key = str(uuid4())
        with self.db() as db:
            db.execute("INSERT INTO large_file_claims VALUES(?,?,?,?,NULL)", (key, 4096, "[]", 0))
        before = self.logical_state()
        with self.assertRaisesRegex(access.AccessPrecondition, "held_file_claim"):
            self.plan()
        self.assertEqual(self.logical_state(), before)

    def test_invalid_os_optin_root_or_catalog_never_mutates_state(self):
        before = self.logical_state()
        bad_requests = [
            {"file_access": 1}, {"profile": "administrator"}, {"profile": []},
            {"authorized_roots": [{"alias": "data", "path": str(self.data), "writable": 1}]},
            {"authorized_roots": [{"alias": "data", "path": str(self.data / ".."), "writable": False}]},
            {"authorized_roots": [{"alias": "data", "path": str(self.data), "writable": False}] * 2},
        ]
        for values in bad_requests:
            with self.subTest(values=values):
                with self.assertRaises(access.AccessPrecondition):
                    self.plan(**values)
        wrong_runtime = SimpleNamespace(**{**vars(self.runtime), "WINDOWS": not jobs.WINDOWS})
        with self.assertRaises(access.AccessPrecondition):
            access.plan(wrong_runtime, operation_id=self.operation_id, catalog_path=self.catalog,
                        node_id=self.node_id, profile="full", authorized_roots=[], file_access=True,
                        copy_metadata=True, endpoint_binding=True)
        self.assertEqual(self.logical_state(), before)


if __name__ == "__main__":
    unittest.main()
