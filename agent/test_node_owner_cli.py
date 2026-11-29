# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later
"""Actual JSON CLI subprocesses; explicit disposable state and no HOME override."""

import json
from pathlib import Path
import subprocess
import sys
import unittest
from uuid import UUID

import jobs
import test_node_access as access_tests


class NodeOwnerCLITests(unittest.TestCase):
    def setUp(self):
        fixture = access_tests.NodeAccessTests("runTest")
        self.fixture = fixture
        try:
            fixture.setUp()
        finally:
            self._cleanups.extend(fixture._cleanups)
            fixture._cleanups.clear()
        self.script = Path(__file__).with_name("node_owner.py").resolve()

    def request(self, **changes):
        value = {"node_id": self.fixture.node_id, "profile": "full",
                 "authorized_roots": [{"alias": "data", "path": str(self.fixture.data), "writable": False}],
                 "file_access": True, "copy_metadata": True, "endpoint_binding": True}
        value.update(changes)
        return value

    def call(self, action, request=None, *, raw=None, state_root=None, catalog=None, extra=None):
        arguments = [sys.executable, "-I", "-B", "-W", "error", str(self.script), action,
                     "--catalog", str(catalog or self.fixture.catalog),
                     "--state-root", str(state_root or self.fixture.root), *(extra or [])]
        payload = json.dumps(request).encode() if raw is None else raw
        result = subprocess.run(arguments, input=payload, capture_output=True,
                                cwd=self.fixture.parent, timeout=45)
        self.assertEqual(result.stderr, b"", result.stderr.decode("utf-8", "replace"))
        reply = json.loads(result.stdout.decode("utf-8"))
        self.assertEqual(result.returncode, 0 if reply["ok"] else 1, reply)
        return reply

    @staticmethod
    def apply_request(planned):
        return {"plan": planned["plan"], "expected_plan_sha256": planned["plan_sha256"]}

    def test_read_only_plan_then_full_apply_with_explicit_local_catalog(self):
        before = self.fixture.logical_state()
        planned = self.call("plan", self.request())
        self.assertTrue(planned["ok"], planned)
        self.assertEqual(planned["state"], "planned")
        self.assertFalse(planned["ready"])
        operation = planned["plan"]["operation_id"]
        self.assertEqual(str(UUID(operation)), operation)
        self.assertEqual(self.fixture.logical_state(), before)
        applied = self.call("apply", self.apply_request(planned))
        self.assertTrue(applied["ok"], applied)
        self.assertTrue(applied["owner_configuration_applied"])
        self.assertFalse(applied["ready"])
        self.assertEqual(applied["operation_id"], operation)
        self.assertEqual(applied["policies"]["profile"], "full")
        self.assertTrue(applied["policies"]["native_enabled"])
        with self.fixture.db() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM jobs").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM programs").fetchone()[0], 0)
        self.assertFalse((self.fixture.root / "large-copy-controller.json").exists())

    def test_ask_apply_keeps_native_enabled_and_declares_pending_job_changes(self):
        with self.fixture.db() as db:
            jobs.set_mode(db, "full")
            queued = self.fixture.queue_native(db, "full")
        planned = self.call("plan", self.request(profile="ask", authorized_roots=[]))
        self.assertEqual(planned["plan"]["effects"]["queued_to_pending"], [queued])
        applied = self.call("apply", self.apply_request(planned))
        self.assertTrue(applied["ok"], applied)
        self.assertEqual(applied["policies"]["profile"], "ask")
        self.assertTrue(applied["policies"]["native_enabled"])
        with self.fixture.db() as db:
            self.assertEqual(db.execute("SELECT state FROM jobs WHERE id=?", (queued,)).fetchone()[0], "pending")

    def test_lost_ack_retry_is_rejected_and_fresh_plan_inspects_committed_state(self):
        planned = self.call("plan", self.request())
        apply_request = self.apply_request(planned)
        self.assertTrue(self.call("apply", apply_request)["ok"])
        committed = self.fixture.logical_state()
        replay = self.call("apply", apply_request)
        self.assertFalse(replay["ok"])
        self.assertEqual(replay["error"]["code"], "conflict")
        self.assertEqual(self.fixture.logical_state(), committed)
        inspected = self.call("plan", self.request())
        self.assertTrue(inspected["ok"], inspected)
        self.assertEqual(inspected["plan"]["before"]["profile"], "full")
        self.assertTrue(inspected["plan"]["before"]["native_enabled"])
        self.assertEqual(inspected["plan"]["effects"]["new_grants"], [])
        self.assertEqual(self.fixture.logical_state(), committed)

    def test_stale_digest_wrong_selected_root_and_grant_collision_have_no_extra_effects(self):
        planned = self.call("plan", self.request())
        invalid = self.apply_request(planned)
        invalid["expected_plan_sha256"] = "0" * 64
        before = self.fixture.logical_state()
        rejected = self.call("apply", invalid)
        self.assertEqual(rejected["error"]["code"], "conflict")
        other = self.fixture.parent / "other-runtime-not-created"
        rejected = self.call("apply", self.apply_request(planned), state_root=other)
        self.assertEqual(rejected["error"]["code"], "conflict")
        self.assertFalse(other.exists())
        self.assertEqual(self.fixture.logical_state(), before)
        with self.fixture.db() as db:
            jobs.files.grant(db, "data", str(self.fixture.data), True)
        before = self.fixture.logical_state()
        rejected = self.call("plan", self.request())
        self.assertEqual(rejected["error"]["code"], "precondition")
        self.assertEqual(self.fixture.logical_state(), before)

    def test_duplicate_nonfinite_oversize_and_double_encoded_inputs_are_invalid(self):
        before = self.fixture.logical_state()
        good = json.dumps(self.request())
        cases = [
            b'{"node_id":"first","node_id":"second"}', b'{"bad": NaN}',
            b'{"bad": Infinity}', b'{"bad": 1e999}', b'\xff',
            b' ' * (256 * 1024 + 4097), json.dumps(good).encode(),
            json.dumps(self.request(file_access="true")).encode(),
            json.dumps(self.request(authorized_roots="[]")).encode(),
        ]
        for raw in cases:
            with self.subTest(raw=raw[:60]):
                rejected = self.call("plan", raw=raw)
                self.assertFalse(rejected["ok"])
                self.assertEqual(rejected["error"]["code"], "invalid_request")
        self.assertEqual(self.fixture.logical_state(), before)

    def test_request_file_and_stdin_share_one_json_protocol(self):
        request_file = self.fixture.parent / "owner-request.json"
        request_file.touch(mode=0o600)
        request_file.write_text(json.dumps(self.request()), encoding="utf-8")
        planned = self.call("plan", raw=b"not used", extra=["--request", str(request_file)])
        self.assertTrue(planned["ok"], planned)
        request_file.write_text(json.dumps(self.apply_request(planned)), encoding="utf-8")
        applied = self.call("apply", raw=b"not used", extra=["--request", str(request_file)])
        self.assertTrue(applied["ok"], applied)

    def test_missing_core_and_bad_cli_arguments_return_json_without_initializing(self):
        missing = self.fixture.parent / "missing-core"
        rejected = self.call("plan", self.request(), state_root=missing)
        self.assertEqual(rejected["error"]["code"], "precondition")
        self.assertFalse(missing.exists())
        result = subprocess.run([sys.executable, "-I", "-B", str(self.script), "plan"],
                                input=b"{}", capture_output=True, cwd=self.fixture.parent, timeout=45)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr, b"")
        self.assertEqual(json.loads(result.stdout)["error"]["code"], "invalid_request")


if __name__ == "__main__":
    unittest.main()
