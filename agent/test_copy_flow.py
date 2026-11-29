# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later
"""Direct flow algorithms with real TEMP endpoint workers, not SSH qualification.

The authority/endpoint UUIDs share a fixture database but remain distinct. Its
router invokes actual receiving facades and changes only the private endpoint
catalog for binding preparation. Direct execute does not certify a guardian:
the I/O slot intentionally remains held. Root pool integration tests own that
separate original-process/finish_local/reconciliation qualification.
"""
from hashlib import sha256
import json
from pathlib import Path
import sys
import time
import unittest
from uuid import uuid4

import copy_flow
import copy_io_exchange
import copy_io_state as state
import jobs
import large_copy_state as metadata
import test_large_files_runtime as fixtures


@unittest.skipUnless(sys.platform == "linux", "Initial Core copy authority is Linux only")
class CopyFlowTests(unittest.TestCase):
    def setUp(self):
        fixture = fixtures.LargeFilesRuntimeTests("runTest")
        self.f = fixture
        try:
            fixture.setUp()
        finally:
            self._cleanups.extend(fixture._cleanups)
            fixture._cleanups.clear()
        with jobs.transaction() as db:
            db.executescript(state.SCHEMA)
        fixture.start_worker()
        if getattr(self, "co_located_destination", False):
            fixture.authority = fixture.target_node
        self.export, self.target, self.size, self.digest = fixture.request_pair(size=4 * 1024 * 1024 + 257,
            bind_destination=getattr(self, "bind_destination", True))
        with jobs.transaction() as db:
            spec = jobs.transfer_state.details(db, self.export["id"])["spec"]
            self.manifest = jobs.large_transfer_plans.make_manifest(spec["transfer_id"], spec["authority_node_id"],
                {"source": spec["source"], "destination": spec["destination"], "max_bytes": spec["max_bytes"], "ttl_seconds": 600},
                fixture.state_id, fixture.state_id, spec["expires_at"] - 600)
            jobs.copy_endpoint_bindings.set_policy(db, dict(jobs.copy_endpoint_bindings.DEFAULT_POLICY, enabled=True))
            metadata.set_policy(db, dict(metadata.DEFAULT_POLICY, enabled=True))
            state.set_policy(db, dict(state.DEFAULT_POLICY, enabled=True))
            self.generation = jobs.resource_policy.status(db)["worker"]["generation"]
            # The installed worker now attests its actual helpers. This direct
            # flow fixture must reuse that immutable capability, not replace it.
            self.helpers = state.worker_info(db)["capability"]["helpers_sha256"]
            state.worker_seen(db, self.generation, {"version": 1, "helpers_sha256": self.helpers}, expected_state_id=fixture.state_id)
            value = metadata.enroll(db, self.manifest, fixture.authority, fixture.state_id,
                {"source": self.export["epoch"], "destination": self.target["epoch"]}, 8 * 1024 * 1024, "full")
            self.controller_id = value["controller_id"]
        self.nodes = {fixture.source_node: "source", fixture.target_node: "destination"}
        self.recorded, self.context, self.run_id, self.ticket = [], None, None, None
        self.hook = None

    def configure(self, side):
        node = self.manifest["request"][side]["node_id"]
        registry = self.f.home / "flow-endpoint-registry.json"
        registry.write_text(json.dumps({"local": node, "nodes": [
            {"id": value, "label": value, "family": "linux"}
            for value in dict.fromkeys((self.f.source_node, self.f.target_node, self.f.authority))]}))
        (self.f.root / "large-copy-controller.json").write_text(json.dumps(
            {"version": 1, "node_id": node, "registry_path": str(registry)}))

    def receive(self, side, request, payload=b""):
        # Another BEGIN IMMEDIATE succeeds only when flow released its TX.
        with jobs.transaction():
            pass
        request = dict(request)
        action = request.pop("action")
        if action == "copy-binding":
            if request["operation"] == "prepare":
                self.configure(side)
            return jobs.copy_endpoint_runtime.dispatch(jobs.LOCAL_RUNTIME, **request), b""
        self.assertEqual(action, "large-files")
        return jobs.large_files.dispatch(jobs.LOCAL_RUNTIME, payload=payload, **request)

    def client(self):
        fixture = self
        class Router:
            def rpc(self, node, request, payload=b""):
                side = fixture.nodes[node]
                with jobs.transaction() as db:
                    calls = state.calls(db, fixture.run_id, max(0, len(fixture.recorded) - 1), 128)
                    latest = calls[-1]
                    fixture.assertEqual(latest["phase"], "possibly_sent")
                    fixture.assertEqual(latest["descriptor"]["request"], request)
                    fixture.assertEqual(latest["descriptor"]["peer_node_id"], node)
                    fixture.assertEqual(sum(row["phase"] == "possibly_sent" for row in calls), 1)
                result, data = fixture.receive(side, request, payload)
                fixture.recorded.append((side, dict(request), len(payload), result))
                if fixture.hook is not None:
                    fixture.hook(side, request, result)
                return result, data
        return Router()

    def pause(self, seconds):
        self.assertGreater(seconds, 0)
        self.assertLessEqual(seconds, copy_flow.POLL_SECONDS)
        with jobs.transaction() as db:
            state.worker_seen(db, self.generation, {"version": 1, "helpers_sha256": self.helpers}, expected_state_id=self.f.state_id)
        time.sleep(min(seconds, .025))

    def active_setup(self):
        """Actual receiver ACKs, without an invented completed enrollment run."""
        for side in ("source", "destination"):
            with jobs.transaction() as db:
                row = metadata._row(db, self.controller_id)
                proposal = metadata.binding_request(db, self.controller_id, side,
                    expected_controller_epoch=1, expected_authority_state_id=self.f.state_id)
            prepared, _ = self.receive(side, {"action": "copy-binding", "protocol_version": 1, "operation": "prepare",
                "manifest": self.manifest, "proposal": proposal, "expected_binding_revision": 0})
            ack, _ = self.receive(side, {"action": "copy-binding", "protocol_version": 1, "operation": "bind",
                "endpoint_id": proposal["endpoint_id"], "expected_state_id": self.f.state_id,
                "expected_intent_sha256": prepared["intent_sha256"], "expected_binding_revision": 0})
            with jobs.transaction() as db:
                metadata.confirm_binding(db, self.controller_id, side, ack, worker_generation=self.generation,
                    expected_controller_epoch=1, expected_authority_state_id=self.f.state_id)

    def start(self, purpose):
        context = {"version": 1, "profile_sha256": "b" * 64, "catalog_sha256": "c" * 64,
                   "provider_sha256": "d" * 64, "helpers_sha256": self.helpers, "endpoints": {}}
        with jobs.transaction() as db:
            row = metadata._row(db, self.controller_id)
        for side in ("source", "destination"):
            proposal = metadata._proposal(row, side)
            binding = None
            if purpose == "copy":
                actual, _ = self.receive(side, {"action": "copy-binding", "protocol_version": 1, "operation": "status", "endpoint_id": proposal["endpoint_id"]})
                binding = {"revision": actual["binding_revision"], "token": actual["token"], "intent_sha256": actual["intent_sha256"], "preview": actual["preview"]}
            context["endpoints"][side] = {"node_id": self.manifest["request"][side]["node_id"], "endpoint_id": proposal["endpoint_id"],
                "state_id": proposal["endpoint_state_id"], "epoch": proposal["expected_endpoint_epoch"], "proposal_sha256": proposal["proposal_sha256"],
                "expected_binding_revision": 0, "binding": binding}
        self.context, self.run_id = context, str(uuid4())
        with jobs.transaction() as db:
            state.worker_seen(db, self.generation, {"version": 1, "helpers_sha256": self.helpers}, expected_state_id=self.f.state_id)
            state.enqueue_run(db, self.run_id, self.controller_id, purpose, expected_controller_epoch=1,
                expected_authority_state_id=self.f.state_id, expected_intent_sha256=row["intent_sha256"], runtime_context=context)
            claim = state.claim_io(db, self.run_id, self.generation, state.digest(context))
            self.ticket = state.launch_ticket(claim)
            state.authorize_launch(db, self.ticket)
        return self.ticket

    def run_flow(self, purpose):
        self.start(purpose)
        return copy_flow.execute(jobs.LOCAL_RUNTIME, self.ticket, self.client(), pause=self.pause)

    def test_copy_over_four_mib_real_workers_full_hash_and_closed_result(self):
        self.active_setup()
        (self.f.source / "source.bin").unlink()  # READY spool survives its original source.
        result = self.run_flow("copy")
        self.assertEqual(set(result), {"version", "phase", "run_id", "controller_id", "controller_epoch", "authority_state_id",
            "manifest_sha256", "intent_sha256", "header", "receipt", "progress", "endpoints", "endpoint_proofs"})
        self.assertEqual(result["phase"], "copy-completed")
        self.assertEqual(result["progress"], {"blocks_checked": 2, "blocks_copied": 2, "bytes_copied": self.size})
        self.assertEqual(sha256((self.f.target / "received.bin").read_bytes()).hexdigest(), self.digest)
        self.assertEqual(result["receipt"]["sha256"], self.digest)
        for side in ("source", "destination"):
            self.assertEqual(result["endpoint_proofs"][side]["proof"], "endpoint-quiescent")
            self.assertEqual(result["endpoints"][side]["status"]["reserved_bytes"], 0)
        with jobs.transaction() as db:
            self.assertTrue(state.status(db, self.run_id)["local_slot_held"])
            self.assertFalse(state.status(db, self.run_id)["local_finished"])
            self.assertEqual(jobs.resource_policy.status(db)["claims"], [])
            calls = state.calls(db, self.run_id)
            self.assertTrue(all(call["phase"] == "recorded" for call in calls))
            queued = [call for call in calls if call["descriptor"]["request"]["operation"] == "queue"]
            self.assertEqual(len(queued), 1)
            self.assertEqual(queued[0]["descriptor"]["queue"], {"kind": "commit", "previous_job_id": None})

    def test_enrollment_uses_actual_prepared_and_active_ack_without_releasing_io_slot(self):
        result = self.run_flow("enrollment")
        self.assertEqual(result["phase"], "enrollment-bound")
        self.assertIsNone(result["receipt"])
        with jobs.transaction() as db:
            self.assertTrue(metadata.status(db, self.controller_id)["enrollment_ready"])
            self.assertTrue(state.status(db, self.run_id)["local_slot_held"])
            self.assertEqual(db.execute("SELECT COUNT(*) FROM copy_io_bindings").fetchone()[0], 4)
        self.assertFalse(any(request["operation"] == "queue" for _, request, _, _ in self.recorded))

    def test_ask_enrollment_waits_for_exact_owner_decisions_and_never_approves_over_wire(self):
        with jobs.transaction() as db:
            jobs.set_mode(db, "ask")
            for endpoint in (self.export, self.target):
                while (value := jobs.transfer_state.status(db, endpoint["id"]))["approval_stage"] is not None:
                    jobs.transfer_state.decide(db, endpoint["id"], True, value["approval_sha256"])
            controller = metadata._row(db, self.controller_id)
            metadata.decide(db, self.controller_id, True, controller["intent_sha256"],
                expected_controller_epoch=1, expected_authority_state_id=self.f.state_id)
        approvals = []
        def approve_and_pause(seconds):
            with jobs.transaction() as db:
                for value in jobs.copy_endpoint_bindings.pending(db):
                    jobs.copy_endpoint_bindings.decide(db, value["endpoint_id"], True,
                        expected_intent_sha256=value["intent_sha256"], expected_binding_revision=value["binding_revision"])
                    approvals.append(value["endpoint_id"])
            self.pause(seconds)
        self.start("enrollment")
        result = copy_flow.execute(jobs.LOCAL_RUNTIME, self.ticket, self.client(), pause=approve_and_pause)
        self.assertEqual(result["phase"], "enrollment-bound")
        self.assertCountEqual(approvals, [self.export["id"], self.target["id"]])
        self.assertFalse(any(request["operation"] == "approve" for _, request, _, _ in self.recorded))

    def test_operator_fenced_revision_is_not_adopted_for_new_data(self):
        self.active_setup()
        self.start("copy")
        with jobs.transaction() as db:
            jobs.copy_endpoint_bindings.emergency_stop(db, self.export["id"])
        client = self.client()
        with self.assertRaises(ValueError):
            copy_flow.execute(jobs.LOCAL_RUNTIME, self.ticket, client, pause=self.pause)
        self.assertFalse(any(request["operation"] in {"reserve", "queue", "bind", "block-read", "block-write", "cleanup"}
                             for _, request, _, _ in self.recorded))
        with jobs.transaction() as db:
            self.assertEqual(state.status(db, self.run_id)["phase"], "stopping")

    def test_stop_during_actual_block_ack_records_ack_and_prevents_new_data_or_source_cleanup(self):
        self.active_setup()
        stopped = []
        def stop(side, request, result):
            if request["operation"] == "block-write" and not stopped:
                with jobs.transaction() as db:
                    state.request_run_stop(db, self.run_id, expected_controller_epoch=1, expected_authority_state_id=self.f.state_id)
                stopped.append(True)
        self.hook = stop
        with self.assertRaises(ValueError):
            self.run_flow("copy")
        self.assertEqual(stopped, [True])
        self.assertFalse((self.f.target / "received.bin").exists())
        self.assertFalse(any(request["operation"] in {"cleanup", "queue"} for _, request, _, _ in self.recorded))
        with jobs.transaction() as db:
            calls = state.calls(db, self.run_id)
            written = [row for row in calls if row["descriptor"]["request"]["operation"] == "block-write"]
            self.assertEqual(len(written), 1)
            self.assertEqual(written[0]["results"][0]["result"]["kind"], "ack")
            self.assertEqual(state.status(db, self.run_id)["phase"], "stopping")
            self.assertGreater(jobs.transfer_state.status(db, self.export["id"])["reserved_bytes"], 0)

    def test_lost_actual_block_ack_preserves_original_unconfirmed_and_never_replays(self):
        self.active_setup()
        attempt = copy_io_exchange.Attempt(("synthetic-owned-transport",), b"", {})
        failure = copy_io_exchange.Unconfirmed("synthetic lost actual ACK", attempt)
        def lose(side, request, result):
            if request["operation"] == "block-write":
                raise failure
        self.hook = lose
        with self.assertRaises(copy_io_exchange.Unconfirmed) as caught:
            self.run_flow("copy")
        self.assertIs(caught.exception, failure)
        self.assertIs(caught.exception.attempt, attempt)
        self.assertEqual(sum(request["operation"] == "block-write" for _, request, _, _ in self.recorded), 1)
        with jobs.transaction() as db:
            calls = state.calls(db, self.run_id)
            self.assertEqual(calls[-1]["results"][0]["result"]["kind"], "unknown")
            self.assertEqual(state.status(db, self.run_id)["phase"], "stopping")
        self.assertFalse(any(request["operation"] == "cleanup" for _, request, _, _ in self.recorded))

    def test_actual_publication_receipt_returning_after_stop_is_retained_and_only_safe_cleanup_runs(self):
        self.active_setup()
        source, _ = self.receive("source", {"action": "large-files", "protocol_version": 2, "operation": "status",
            "request_id": self.export["id"], "expected_state_id": self.f.state_id})
        for index in range(source["header"]["block_count"]):
            binding = {}
            for side in ("source", "destination"):
                proposal = metadata._proposal(self._controller(), side)
                value, _ = self.receive(side, {"action": "copy-binding", "protocol_version": 1, "operation": "status", "endpoint_id": proposal["endpoint_id"]})
                binding[side] = {"epoch": value["endpoint_epoch"], "binding_token": value["token"], "binding_revision": value["binding_revision"]}
            reply, data = self.receive("source", {"action": "large-files", "protocol_version": 2, "operation": "block-read", "request_id": self.export["id"],
                "expected_state_id": self.f.state_id, "index": index, **binding["source"]})
            self.receive("destination", {"action": "large-files", "protocol_version": 2, "operation": "block-write", "request_id": self.target["id"],
                "expected_state_id": self.f.state_id, "index": index, "expected": reply["block"], **binding["destination"]}, data)
        self.receive("destination", {"action": "large-files", "protocol_version": 2, "operation": "queue", "request_id": self.target["id"],
            "expected_state_id": self.f.state_id, **binding["destination"]})
        self.f.complete_attempt(self.target, "commit")
        stopped = []
        def stop(side, request, result):
            if side == "destination" and request["operation"] == "status" and result.get("receipt") and not stopped:
                with jobs.transaction() as db:
                    state.request_run_stop(db, self.run_id, expected_controller_epoch=1, expected_authority_state_id=self.f.state_id)
                stopped.append(True)
        self.hook = stop
        result = self.run_flow("copy")
        self.assertEqual(result["phase"], "copy-completed")
        self.assertEqual(result["receipt"]["sha256"], self.digest)
        self.assertEqual(result["progress"]["bytes_copied"], 0)
        self.assertFalse(any(request["operation"] in {"queue", "block-write"} for _, request, _, _ in self.recorded))
        with jobs.transaction() as db:
            self.assertEqual(state.status(db, self.run_id)["phase"], "stopping")

    def _controller(self):
        with jobs.transaction() as db:
            return metadata._row(db, self.controller_id)


if __name__ == "__main__":
    unittest.main()
