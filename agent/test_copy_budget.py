# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later
"""Counterfactual approved small budgets: SQL only, no worker/process/peer."""
from contextlib import contextmanager, ExitStack
import socket
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import copy_controller
import copy_flow
import copy_io_state as state
import large_copy_state as metadata
import test_copy_io_state as fixtures


class CopyBudgetTests(unittest.TestCase):
    def setUp(self):
        guards = ExitStack()
        self.addCleanup(guards.close)
        guards.enter_context(patch.object(subprocess, 'Popen', side_effect=AssertionError('No process')))
        guards.enter_context(patch.object(socket, 'create_connection', side_effect=AssertionError('No peer')))
        self.fixture = fixtures.CopyIOStateTests('runTest')
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        original = self.fixture.base.enroll
        # This is an actually validated/approved metadata definition, not an
        # edited digest or an invalid context that fails before the budget gate.
        with patch.object(self.fixture.base, 'enroll', side_effect=lambda **fields: original(budget=1, **fields)):
            self.value, self.context = self.fixture.controller(ready=True)
        self.key = self.fixture.enqueue(self.value, self.context, 'copy')
        self.ticket = state.launch_ticket(state.claim_io(self.fixture.db, self.key,
            self.fixture.generation, state.digest(self.context), self.fixture.now))
        state.authorize_launch(self.fixture.db, self.ticket, self.fixture.now)
        row = metadata._row(self.fixture.db, self.value['controller_id'])
        self.assertEqual(row['definition']['relay_budget_bytes'], 1)
        self.assertEqual(row['approved_sha256'], row['intent_sha256'])
        self.assertEqual(state.guard_run(self.fixture.db, self.ticket, self.fixture.now)['run_id'], self.key)
        self.fixture.db.commit()

        @contextmanager
        def transaction():
            self.fixture.db.execute('BEGIN IMMEDIATE')
            try:
                yield self.fixture.db
                self.fixture.db.commit()
            except BaseException:
                self.fixture.db.rollback()
                raise
        self.runtime = SimpleNamespace(transaction=transaction, WINDOWS=False)
        self.client = SimpleNamespace(rpc=Mock(side_effect=AssertionError('Budget rejection must precede RPC')))

    def assert_no_effects(self):
        self.client.rpc.assert_not_called()
        with self.runtime.transaction() as db:
            self.assertEqual(state.calls(db, self.key), [])
            self.assertTrue(state.status(db, self.key)['local_slot_held'])
            self.assertFalse(state.status(db, self.key)['reconciled'])
            self.assertEqual(db.execute('SELECT held FROM quota_sentinel').fetchone()[0], 4096)

    def test_flow_rejects_valid_approved_one_byte_budget_before_wal_or_client(self):
        with patch.object(state, 'begin_call', side_effect=AssertionError('No WAL call')) as begin:
            with self.assertRaisesRegex(ValueError, 'logical copy window'):
                copy_flow.execute(self.runtime, self.ticket, self.client, pause=Mock())
            begin.assert_not_called()
        self.assert_no_effects()

    def test_preflight_rejects_small_budget_before_endpoint_probes(self):
        registry = SimpleNamespace(local_id=self.fixture.base.authority)
        with patch.object(copy_controller, 'load_profile', return_value=(registry, {})), \
                patch.object(copy_controller.copy_transport, 'Client', return_value=self.client):
            with self.assertRaisesRegex(ValueError, 'logical copy window'):
                copy_controller.context(self.runtime, self.value['controller_id'], 'copy')
        self.assert_no_effects()


if __name__ == '__main__':
    unittest.main()
