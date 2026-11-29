# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later
"""Real SQL enqueue/read/Stop boundaries; local context capture is a test seam.

These tests do not attest a provider, endpoint ACK, process, transport or cleanup.
They prove the facade cannot accept such assertions from wire callers. Actual
context capture and guardian/pool execution have separate integration tests.
"""
from contextlib import contextmanager, ExitStack
from copy import deepcopy
import json
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

import copy_runtime_api as api
import copy_io_state as state
import large_copy_state as metadata
import test_copy_io_state as fixtures


class CopyRuntimeAPITests(unittest.TestCase):
    def setUp(self):
        self.guards = ExitStack()
        self.addCleanup(self.guards.close)
        self.guards.enter_context(patch.object(subprocess, "Popen", side_effect=AssertionError("No process")))
        self.guards.enter_context(patch.object(socket, "create_connection", side_effect=AssertionError("No network")))
        self.base = fixtures.CopyIOStateTests("runTest")
        self.base.setUp()
        self.addCleanup(self.base.doCleanups)
        self.db = self.base.db
        self.controller, self.context = self.base.controller()
        self.db.commit()
        temporary = TemporaryDirectory(prefix="copy-runtime-api-private-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.calls = []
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
        def context(runtime, controller_id, purpose):
            self.assertFalse(self.db.in_transaction)
            self.calls.append((controller_id, purpose))
            return deepcopy(self.context)
        self.runtime = SimpleNamespace(WINDOWS=False, ROOT=self.root, transaction=transaction,
                                       copy_controller=SimpleNamespace(context=Mock(side_effect=context)))
        self.run_id = str(uuid4())
        self.arguments = {"run_id": self.run_id, "controller_id": self.controller["controller_id"], "purpose": "enrollment",
            "expected_controller_epoch": 1, "expected_authority_state_id": self.base.state,
            "expected_intent_sha256": self.controller["intent_sha256"]}
        # Linux-origin boundary tests are synthetic on other test platforms.
        self.guards.enter_context(patch.object(api.sys, "platform", "linux"))

    def call(self, operation, **fields):
        return api.dispatch(self.runtime, operation, **fields)

    def enqueue(self, **changes):
        return self.call("enqueue", **dict(self.arguments, **changes))

    def configure(self):
        registry = self.root / "nodes.json"
        node_ids = (self.base.base.authority, self.base.base.source, self.base.base.destination)
        registry.write_text(json.dumps({"local": node_ids[0], "nodes": [
            {"id": node_id, "label": node_id, "family": "linux"} for node_id in node_ids]}))
        (self.root / "large-copy-controller.json").write_text(json.dumps(
            {"version": 1, "node_id": node_ids[0], "registry_path": str(registry)}))

    def test_enqueue_captures_context_outside_sql_and_replay_never_calls_context_again(self):
        first = self.enqueue()
        self.assertEqual(first["phase"], "queued")
        self.assertEqual(self.calls, [(self.controller["controller_id"], "enrollment")])
        with self.runtime.transaction() as db:
            state.set_policy(db, state.DEFAULT_POLICY)  # Replay is a pinned read, not new admission.
        self.assertEqual(self.enqueue(), first)
        self.assertEqual(len(self.calls), 1)
        with self.runtime.transaction() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM copy_io_runs").fetchone()[0], 1)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM copy_io_claims").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM copy_io_calls").fetchone()[0], 0)

    def test_wire_cannot_supply_context_acks_policy_or_cleanup_proofs(self):
        for extra in ({"runtime_context": self.context}, {"verified": True}, {"receipt": {}}, {"policy": {"enabled": True}},
                      {"purpose": ["copy"]}, {"expected_controller_epoch": True}):
            with self.subTest(extra=next(iter(extra))), self.assertRaises(ValueError):
                self.enqueue(**extra)
        self.assertEqual(self.calls, [])
        for operation in ("set_policy", "approve", "worker_seen", "finish_local", "reconcile", "launch", "cleanup"):
            with self.subTest(operation=operation), self.assertRaises(ValueError):
                self.call(operation, run_id=self.run_id)

    def test_mismatched_replay_request_and_database_history_reject_without_context(self):
        self.enqueue()
        for extra in ({"purpose": "copy"}, {"expected_controller_epoch": 2}, {"expected_intent_sha256": "e" * 64},
                      {"controller_id": str(uuid4())}):
            with self.subTest(extra=next(iter(extra))), self.assertRaises(ValueError):
                self.enqueue(**extra)
        with self.runtime.transaction() as db:
            db.execute("UPDATE resource_identity SET state_id=? WHERE id=1", (str(uuid4()),))
        with self.assertRaisesRegex(ValueError, "history"):
            self.enqueue()
        self.assertEqual(len(self.calls), 1)

    def test_post_preflight_state_or_intent_change_cannot_enqueue(self):
        def changed(runtime, controller_id, purpose):
            self.assertFalse(self.db.in_transaction)
            with self.runtime.transaction() as db:
                db.execute("UPDATE resource_identity SET state_id=? WHERE id=1", (str(uuid4()),))
            return self.context
        self.runtime.copy_controller.context.side_effect = changed
        with self.assertRaisesRegex(ValueError, "history"):
            self.enqueue()
        with self.runtime.transaction() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM copy_io_runs").fetchone()[0], 0)

    def test_stop_and_read_use_original_scope_without_context_policy_worker_or_catalog(self):
        self.enqueue()
        self.runtime.copy_controller.context.side_effect = AssertionError("No context for reads/Stop")
        with self.runtime.transaction() as db:
            state.set_policy(db, state.DEFAULT_POLICY)
            db.execute("UPDATE copy_io_workers SET seen=0")
        stopped = self.call("stop", run_id=self.run_id, expected_controller_epoch=1, expected_authority_state_id=self.base.state)
        self.assertEqual(stopped["phase"], "finished")
        self.assertEqual(stopped["outcome"], "cancelled")  # Never claimed/launched, SQL proves it.
        self.assertEqual(self.call("read", run_id=self.run_id, expected_authority_state_id=self.base.state), stopped)
        self.assertEqual(self.enqueue(), stopped)  # Idempotent historical request, no replayed I/O.
        for change in ({"expected_controller_epoch": 2}, {"expected_authority_state_id": str(uuid4())}):
            fields = dict(run_id=self.run_id, expected_controller_epoch=1, expected_authority_state_id=self.base.state)
            fields.update(change)
            with self.assertRaises(ValueError):
                self.call("stop", **fields)

    def test_disabled_or_unsupported_new_admission_does_not_probe_endpoints(self):
        with self.runtime.transaction() as db:
            state.set_policy(db, state.DEFAULT_POLICY)
        with self.assertRaises(ValueError):
            self.enqueue()
        self.assertEqual(self.calls, [])
        with self.runtime.transaction() as db:
            state.set_policy(db, dict(state.DEFAULT_POLICY, enabled=True))
        self.runtime.WINDOWS = True
        with self.assertRaises(ValueError):
            self.enqueue()
        self.assertEqual(self.calls, [])

    def test_info_is_local_only_and_does_not_claim_endpoint_or_operational_readiness(self):
        missing = self.call("info")
        self.assertEqual(missing["configuration"], "configuration_missing")
        self.assertTrue(missing["runtime_implemented"])
        self.assertFalse(missing["operational"])
        self.assertFalse(missing["launchable"])
        self.assertTrue(missing["endpoint_preflight_required"])
        self.configure()
        configured = self.call("info")
        self.assertEqual(configured["configuration"], "configured")
        self.assertTrue(configured["local_worker_ready"])
        self.assertFalse(configured["automatic_crash_relaunch"])
        self.assertEqual(self.calls, [])
        self.assertNotIn(str(self.root), json.dumps(configured))


if __name__ == "__main__":
    unittest.main()
