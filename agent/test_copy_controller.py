# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later
"""Reject counterfactual private success packets using the real SQL verifier.

Wire observations below are deliberately synthetic SQL data, not authenticated
endpoint/guardian proofs. They demonstrate that a result file cannot replace
missing cleanup or final ACKs. Three-worker end-to-end qualification is separate.
"""
from contextlib import contextmanager, ExitStack
from copy import deepcopy
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

import copy_controller as controller
import copy_io_state as state
import large_copy_state as metadata
import large_transfer_plans as plans
import test_copy_io_state as fixtures


@unittest.skipUnless(sys.platform == "linux", "Original result packets belong to the Linux Core authority")
class CopyResultTests(unittest.TestCase):
    def setUp(self):
        self.guards = ExitStack()
        self.addCleanup(self.guards.close)
        self.guards.enter_context(patch.object(subprocess, "Popen", side_effect=AssertionError("No process")))
        self.guards.enter_context(patch.object(socket, "create_connection", side_effect=AssertionError("No network")))
        self.f = fixtures.CopyIOStateTests("runTest")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.db = self.f.db
        self.key, self.value, self.context, self.ticket = self.f.start(True)
        self.row = state.details(self.db, self.key)
        self.manifest = self.value["manifest"]
        self.header = {"version": 2, "export_id": self.manifest["plan"]["source_id"], "request_sha256": "e" * 64,
            "size": 4 * 1024 * 1024 + 257, "sha256": "b" * 64, "block_size": plans.BLOCK_SIZE,
            "block_count": 2, "blocks_sha256": "c" * 64}
        self.receipt = dict(self.header, import_id=self.manifest["plan"]["destination_id"], published=True)
        self.sequence = 0
        self.db.commit()
        temporary = TemporaryDirectory(prefix="copy-result-private-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        @contextmanager
        def transaction():
            self.assertFalse(self.db.in_transaction)
            self.db.execute("BEGIN IMMEDIATE")
            try:
                yield self.db
                self.db.commit()
            except BaseException:
                self.db.rollback()
                raise
        def directory(path):
            path.mkdir(mode=0o700, exist_ok=True)
            return path
        self.runtime = SimpleNamespace(ROOT=self.root, transaction=transaction,
            _io_directory=Mock(side_effect=directory), private_existing=lambda path, **fields:path.stat())
        self.statuses, self.bindings = {}, {}
        for side in state.SIDES:
            endpoint = self.context["endpoints"][side]
            proposal = metadata._proposal(self._metadata_row(), side)
            preview = deepcopy(endpoint["binding"]["preview"])
            preview["request_sha256"] = self.header["request_sha256"]
            binding = {"version": 1, "phase": "active", "endpoint_id": endpoint["endpoint_id"], "state_id": endpoint["state_id"],
                "endpoint_epoch": endpoint["epoch"], "revision": 1, "token": proposal["proposal_sha256"],
                "intent_sha256": state.digest(preview), "preview": preview}
            # The initial SQL fixture preview uses the same e*64 request digest.
            self.assertEqual(binding["intent_sha256"], endpoint["binding"]["intent_sha256"])
            self.bindings[side] = binding
            self.statuses[side] = {"version": 2, "id": endpoint["endpoint_id"], "epoch": endpoint["epoch"],
                "spec": plans.endpoint_spec(self.manifest, "export" if side == "source" else "import",
                    self.header["request_sha256"] if side == "destination" else None),
                "header": self.header, "request_sha256": self.header["request_sha256"], "receipt": self.receipt if side == "destination" else None,
                "state": "cleaned", "reserved_bytes": 0, "job": None if side == "source" else {
                    "id": str(uuid4()), "kind": "commit", "cleanup_confirmed": True, "state": "completed", "exit_code": 0}}

    def _metadata_row(self):
        with self.runtime.transaction() as db:
            return metadata._row(db, self.value["controller_id"])

    def result(self):
        proofs = {}
        for side, endpoint in self.context["endpoints"].items():
            proofs[side] = {name: endpoint[name] for name in ("node_id", "endpoint_id", "state_id", "proposal_sha256")}
            proofs[side].update(epoch=endpoint["epoch"], token=endpoint["proposal_sha256"], revision=1, proof="endpoint-quiescent")
        return {"version": 1, "phase": "copy-completed", "run_id": self.key, "controller_id": self.value["controller_id"],
            **{name:self.row["definition"][name] for name in ("controller_epoch", "authority_state_id", "manifest_sha256", "intent_sha256")},
            "header": deepcopy(self.header), "receipt": deepcopy(self.receipt),
            "progress": {"blocks_checked": 0, "blocks_copied": 0, "bytes_copied": 0},
            "endpoints": {side:{"status":deepcopy(self.statuses[side]), "binding":deepcopy(self.bindings[side])} for side in state.SIDES},
            "endpoint_proofs": proofs}

    def ack(self, side, operation, value, *, namespace="large-files", cls="observe", extra=None):
        self.sequence += 1
        with self.runtime.transaction() as db:
            descriptor = self.f.descriptor(self.key, self.context, sequence=self.sequence, side=side,
                operation=operation, cls=cls, namespace=namespace, extra=extra)
            handle = state.begin_call(db, self.ticket, self.sequence, descriptor)
            state.record_call_result(db, handle, result_kind="ack", result=value)

    def observed(self):
        for side in state.SIDES:
            self.ack(side, "status", self.statuses[side])
            binding = self.bindings[side]
            actual = {"version": 1, "endpoint_id": binding["endpoint_id"], "history_matches": True,
                "endpoint_epoch": binding["endpoint_epoch"], "binding_revision": binding["revision"], "phase": binding["phase"],
                "token": binding["token"], "intent_sha256": binding["intent_sha256"], "preview": binding["preview"]}
            self.ack(side, "status", actual, namespace="copy-binding")
            with self.runtime.transaction() as db:
                state.observe_binding(db, self.ticket, side, binding)

    def packet(self, result):
        path = controller.result_path(self.runtime, self.ticket, create=True)
        raw = state.canonical({"version": 1, "ticket": self.ticket, "result": result}).encode()
        descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(raw)
        return path

    def test_result_path_creates_each_missing_parent_in_order(self):
        result = controller.result_path(self.runtime, self.ticket, create=True)
        self.assertTrue(result.parent.is_dir())
        self.assertFalse(result.exists())
        self.assertEqual([call.args[0] for call in self.runtime._io_directory.call_args_list],
            [self.root / "copy-io", self.root / "copy-io/results", self.root / "copy-io/results" / self.ticket["claim"]["generation"]])

    def test_crash_recovery_requires_the_original_cleanup_and_authenticated_result(self):
        receipt = dict(self.ticket["claim"], kind="copy-io-cleanup", protocol_version=1,
                       intent_sha256=self.ticket["intent_sha256"], proof="guardian-tree-quiescent")
        with self.assertRaisesRegex(ValueError, "exact original guardian cleanup"):
            controller.reconcile_completed(self.runtime, self.ticket, crash_receipt=dict(receipt, proof="never-launched"))
        self.assertFalse(controller.reconcile_completed(self.runtime, self.ticket, crash_receipt=receipt))
        self.packet(self.result())
        with self.assertRaisesRegex(ValueError, "authenticated source status"):
            controller.reconcile_completed(self.runtime, self.ticket, crash_receipt=receipt)
        with self.runtime.transaction() as db:
            status = state.status(db, self.key)
        self.assertTrue(status["local_slot_held"])
        self.assertIsNone(status["outcome"])
        self.assertFalse(status["reconciled"])

    def test_private_success_packet_cannot_invent_a_source_header(self):
        self.ack("source", "status", {"job": None})
        self.packet(self.result())
        with self.assertRaisesRegex(ValueError, "learned"):
            controller.load_result(self.runtime, self.ticket)
        with self.runtime.transaction() as db:
            self.assertTrue(state.status(db, self.key)["local_slot_held"])
            self.assertFalse(state.status(db, self.key)["reconciled"])

    def test_cleaned_status_flags_cannot_replace_actual_cleanup_ack(self):
        self.observed()
        self.packet(self.result())
        with self.assertRaisesRegex(ValueError, "cleanup"):
            controller.load_result(self.runtime, self.ticket)

    def test_result_status_must_equal_the_actual_last_status_ack(self):
        self.observed()
        value = deepcopy(self.statuses["source"])
        value.update(state="ready", reserved_bytes=4096)
        self.ack("source", "status", value)
        self.packet(self.result())
        with self.assertRaisesRegex(ValueError, "last actual"):
            controller.load_result(self.runtime, self.ticket)

    def test_closed_result_cannot_switch_export_or_forge_progress(self):
        changed = self.result()
        changed["header"]["export_id"] = str(uuid4())
        with self.assertRaises(ValueError):
            controller._validated_result(self.row, changed)
        self.observed()
        changed = self.result()
        changed["progress"]["bytes_copied"] = 1
        self.packet(changed)
        with self.assertRaisesRegex(ValueError, "progress"):
            controller.load_result(self.runtime, self.ticket)


class CompletedMetadataTests(unittest.TestCase):
    """SQL retirement only; trusted proof gates are seams, not OS qualification."""
    def setUp(self):
        self.guards = ExitStack()
        self.addCleanup(self.guards.close)
        self.guards.enter_context(patch.object(subprocess, "Popen", side_effect=AssertionError("No process")))
        self.guards.enter_context(patch.object(socket, "create_connection", side_effect=AssertionError("No network")))
        self.f = fixtures.CopyIOStateTests("runTest")
        self.f.setUp(); self.addCleanup(self.f.doCleanups)
        self.db = self.f.db
        self.key, self.value, self.context, self.ticket = self.f.start(True)
        handle = state.begin_call(self.db, self.ticket, 1, self.f.descriptor(self.key, self.context), self.f.now)
        state.record_call_result(self.db, handle, result_kind="ack", result={"job": None}, now=self.f.now)
        evidence = self.f.evidence(self.key, self.ticket, True)
        self.result = {"endpoint_proofs": evidence["endpoints"]}
        state.finish_local(self.db, self.f.receipt(self.ticket), "completed", self.f.now)
        self.db.commit()
        @contextmanager
        def transaction():
            self.db.execute("BEGIN IMMEDIATE")
            try:
                yield self.db
                self.db.commit()
            except BaseException:
                self.db.rollback()
                raise
        self.runtime = SimpleNamespace(transaction=transaction)

    def reconcile(self):
        # Actual receipt/WAL validation has its own negative tests above and
        # three-worker integration. Here isolate only the final SQL lifecycle.
        with patch.object(controller, "load_result", return_value=self.result), \
                patch.object(controller, "_authenticated_result", return_value=self.result):
            return controller.reconcile_completed(self.runtime, self.ticket)

    def test_completed_copy_retires_once_and_frees_the_enrollment_limit(self):
        with self.runtime.transaction() as db:
            metadata.set_policy(db, dict(metadata.DEFAULT_POLICY, enabled=True, max_pending_enrollments=1))
            with self.assertRaisesRegex(ValueError, "Too many"):
                self.f.controller()
        self.assertTrue(self.reconcile())
        with self.runtime.transaction() as db:
            row = metadata._row(db, self.value["controller_id"])
            self.assertEqual((row["phase"], row["epoch"], row["stopped_from_epoch"], row["cleanup_epoch"]), ("stopped", 2, 1, 2))
            self.assertIsNone(row["runtime_run_id"])
            self.assertTrue(state.status(db, self.key)["reconciled"])
            other, _ = self.f.controller()
            self.assertNotEqual(other["controller_id"], row["id"])
        with patch.object(metadata, "control", wraps=metadata.control) as stop, \
                patch.object(metadata, "confirm_cleanup", wraps=metadata.confirm_cleanup) as cleanup:
            self.assertTrue(self.reconcile())
            stop.assert_not_called(); cleanup.assert_not_called()

    def test_preexisting_original_stop_is_confirmed_without_another_epoch(self):
        with self.runtime.transaction() as db:
            metadata.control(db, self.value["controller_id"], "stop", expected_controller_epoch=1,
                expected_authority_state_id=self.f.state)
        with patch.object(metadata, "control", wraps=metadata.control) as stop:
            self.assertTrue(self.reconcile())
            stop.assert_not_called()
        with self.runtime.transaction() as db:
            row = metadata._row(db, self.value["controller_id"])
            self.assertEqual((row["phase"], row["epoch"], row["cleanup_epoch"]), ("stopped", 2, 2))

    def test_another_runtime_or_successor_cannot_be_retired_by_the_old_copy(self):
        foreign = str(uuid4())
        with self.runtime.transaction() as db:
            # Counterfactual old-version/concurrent-owner metadata must fail
            # closed even when its original completion proofs are still valid.
            db.execute("UPDATE large_copy_controllers SET runtime_run_id=? WHERE id=?", (foreign, self.value["controller_id"]))
        with self.assertRaises(ValueError):
            self.reconcile()
        with self.runtime.transaction() as db:
            self.assertEqual(metadata._row(db, self.value["controller_id"])["runtime_run_id"], foreign)
            self.assertFalse(state.status(db, self.key)["reconciled"])  # Same-TX rollback.
            db.execute("UPDATE large_copy_controllers SET runtime_run_id=? WHERE id=?", (self.key, self.value["controller_id"]))
        self.assertTrue(self.reconcile())
        with self.runtime.transaction() as db:
            metadata.control(db, self.value["controller_id"], "resume", expected_controller_epoch=2,
                expected_authority_state_id=self.f.state, endpoint_epochs={side:self.context["endpoints"][side]["epoch"] for side in state.SIDES})
            successor = metadata._row(db, self.value["controller_id"])
        with self.assertRaises(ValueError):
            self.reconcile()
        with self.runtime.transaction() as db:
            self.assertEqual(metadata._row(db, self.value["controller_id"]), successor)


if __name__ == "__main__":
    unittest.main()
