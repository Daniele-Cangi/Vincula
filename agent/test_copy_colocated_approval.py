# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later
"""Actual TEMP endpoint workers: authority/destination co-location in ask mode.

Direct flow invocation qualifies approval polling and endpoint data fences,
not SSH, a guardian, slot release or process recovery. No authority UUID or
endpoint history is rewritten after its immutable creation.
"""
from hashlib import sha256
import sys
import unittest

import copy_flow
import copy_io_state as state
import jobs
import large_copy_state as metadata
import test_copy_flow as fixtures


@unittest.skipUnless(sys.platform == "linux", "Initial Core copy authority is Linux only")
class ColocatedApprovalTests(unittest.TestCase):
    def setUp(self):
        self.h = fixtures.CopyFlowTests("runTest")
        self.h.co_located_destination = True
        self.h.bind_destination = False
        try:
            self.h.setUp()
        finally:
            self._cleanups.extend(self.h._cleanups)
            self.h._cleanups.clear()
        h = self.h
        self.assertEqual(h.manifest["origin"], h.manifest["request"]["destination"]["node_id"])
        self.assertIsNone(h.f.status(h.target)["header"])
        h.active_setup()
        with jobs.transaction() as db:
            jobs.set_mode(db, "ask")
            for endpoint in (h.export, h.target):
                while (value := jobs.transfer_state.status(db, endpoint["id"]))["approval_stage"] is not None:
                    jobs.transfer_state.decide(db, endpoint["id"], True, value["approval_sha256"])
                binding = jobs.copy_endpoint_bindings.status(db, endpoint["id"])
                jobs.copy_endpoint_bindings.decide(db, endpoint["id"], True,
                    expected_intent_sha256=binding["intent_sha256"], expected_binding_revision=binding["binding_revision"])
            controller = metadata._row(db, h.controller_id)
            metadata.decide(db, h.controller_id, True, controller["intent_sha256"],
                expected_controller_epoch=1, expected_authority_state_id=h.f.state_id)
        h.start("copy")
        self.waits = 0

    def pending(self):
        h = self.h
        with jobs.transaction() as db:
            status = jobs.transfer_state.status(db, h.target["id"])
            self.assertEqual(status["approval_stage"], "content")
            self.assertIsNotNone(status["header"])
            self.assertEqual(db.execute("SELECT COUNT(*) FROM large_file_blocks WHERE endpoint_id=?", (h.target["id"],)).fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM large_file_jobs WHERE endpoint_id=?", (h.target["id"],)).fetchone()[0], 0)
            self.assertEqual(state.status(db, h.run_id)["phase"], "running")
            with self.assertRaisesRegex(ValueError, "approval"):
                state.guard_run(db, h.ticket)  # The previous wait gate rejects this legitimate pause.
            state.guard_poll(db, h.ticket)  # Data authorization remains strict; polling is different.
        self.assertFalse((h.f.target / "received.bin").exists())
        self.assertFalse(any(request["operation"] == "block-write" for _, request, _, _ in h.recorded))
        self.waits += 1
        return status

    def test_waits_without_data_until_owner_approves_exact_new_content_then_completes(self):
        h = self.h
        def approve_after_multiple_polls(seconds):
            status = self.pending()
            if self.waits == 3:
                with jobs.transaction() as db:
                    jobs.transfer_state.decide(db, h.target["id"], True, status["approval_sha256"])
            elif self.waits > 3:
                # Later polls belong only to the known commit job, not consent.
                self.fail("The exact approved content remained pending unexpectedly")
            h.pause(seconds)
        # Approval polling and commit cleanup use the same bounded pause hook.
        def pause(seconds):
            with jobs.transaction() as db:
                pending = jobs.transfer_state.status(db, h.target["id"])["approval_stage"] is not None
            if pending:
                approve_after_multiple_polls(seconds)
            else:
                h.pause(seconds)
        result = copy_flow.execute(jobs.LOCAL_RUNTIME, h.ticket, h.client(), pause=pause)
        self.assertEqual(self.waits, 3)
        self.assertEqual(result["phase"], "copy-completed")
        self.assertEqual(result["receipt"]["sha256"], h.digest)
        self.assertEqual(sha256((h.f.target / "received.bin").read_bytes()).hexdigest(), h.digest)
        self.assertEqual(result["progress"]["bytes_copied"], h.size)
        with jobs.transaction() as db:
            self.assertTrue(state.status(db, h.run_id)["local_slot_held"])

    def test_stop_while_waiting_fences_poll_without_data_or_publication(self):
        h = self.h
        def stop_after_two_polls(seconds):
            self.pending()
            if self.waits == 2:
                with jobs.transaction() as db:
                    state.request_run_stop(db, h.run_id, expected_controller_epoch=1, expected_authority_state_id=h.f.state_id)
            h.pause(seconds)
        client = h.client()
        with self.assertRaises(ValueError):
            copy_flow.execute(jobs.LOCAL_RUNTIME, h.ticket, client, pause=stop_after_two_polls)
        self.assertEqual(self.waits, 2)
        self.assertFalse(any(request["operation"] in {"block-read", "block-write", "queue", "cleanup"} for _, request, _, _ in h.recorded))
        self.assertFalse((h.f.target / "received.bin").exists())
        with jobs.transaction() as db:
            value = state.status(db, h.run_id)
            self.assertEqual(value["phase"], "stopping")
            self.assertEqual(value["stop_reason"], "stop")
            self.assertTrue(value["local_slot_held"])
            self.assertGreater(jobs.transfer_state.status(db, h.export["id"])["reserved_bytes"], 0)
            self.assertIsNone(jobs.transfer_state.status(db, h.target["id"])["receipt"])


if __name__ == "__main__":
    unittest.main()
