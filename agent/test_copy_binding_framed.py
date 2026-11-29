# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later
"""Actual disposable CLI: binding frames are separate from plan/process input."""
import json
import select
import subprocess
import sys
import unittest

import jobs
import test_large_files_runtime as fixtures


class BindingFramedTests(unittest.TestCase):
    def setUp(self):
        self.f = fixtures.LargeFilesRuntimeTests("runTest")
        try:
            self.f.setUp()
        finally:
            self._cleanups.extend(self.f._cleanups)
            self.f._cleanups.clear()

    def frame(self, raw):
        return jobs.wire_framing.pack(raw, jobs.plan_journal.MAX_REQUEST_BYTES)

    def call(self, entry, raw):
        result = subprocess.run(self.command(entry),
            input=raw, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10, check=True)
        self.assertEqual(result.stderr, b"")
        return json.loads(result.stdout)

    def command(self, entry):
        # A copied helper still defaults to the account's installed state.
        # Match the existing native fixture's explicit runpy state bootstrap.
        code = ("import runpy,sys;from pathlib import Path;"
                "m=runpy.run_path(" + repr(str(self.f.root / "jobs.py")) + ",run_name='private_binding_cli');"
                "g=m['main'].__globals__;g['ROOT']=Path(" + repr(str(self.f.root)) + ");"
                "g['DATABASE']=g['ROOT']/'jobs.sqlite3';"
                "sys.argv=['jobs.py'," + repr(entry) + "];m['main']()")
        return [sys.executable, "-I", "-B", "-c", code]

    def no_jobs(self):
        with jobs.transaction() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM jobs").fetchone()[0], 0)
            self.assertEqual(jobs.resource_policy.status(db)["claims"], [])
            self.assertFalse(jobs.copy_endpoint_bindings.policy(db)["enabled"])

    def test_real_cli_info_advertises_exact_entry_without_mutating_owner_policy(self):
        request = b'{"action":"copy-binding","operation":"info","protocol_version":1}'
        reply = self.call("copy-binding-framed-stdin", self.frame(request))
        self.assertIn("result", reply, reply)
        result = reply["result"]
        self.assertEqual(result["version"], 1)
        self.assertEqual(result["framed_binding_rpc_version"], 1)
        self.assertTrue(result["enforcement_implemented"])
        self.assertFalse(result["autonomous_copy_implemented"])
        self.no_jobs()

    def test_namespaces_and_owner_controls_remain_closed(self):
        for request in (
            {"action": "process", "operation": "info", "protocol_version": 1},
            {"action": "plan", "operation": "list", "kind": "batch"},
            {"action": "copy-binding", "operation": "set_policy", "protocol_version": 1},
            {"action": "copy-binding", "operation": "info", "protocol_version": True},
        ):
            with self.subTest(request=request):
                reply = self.call("copy-binding-framed-stdin", self.frame(json.dumps(request).encode()))
                self.assertEqual(set(reply), {"error"})
        binding = b'{"action":"copy-binding","operation":"info","protocol_version":1}'
        self.assertEqual(set(self.call("journal-framed-stdin", self.frame(binding))), {"error"})
        self.no_jobs()

    def test_ambiguous_nonfinite_and_truncated_requests_have_no_effects(self):
        for raw in (
            b'{"action":"plan","action":"copy-binding","operation":"info","protocol_version":1}',
            b'{"action":"copy-binding","operation":"info","protocol_version":NaN}',
            b'{"action":"copy-binding","operation":"info","protocol_version":1e999}',
        ):
            with self.subTest(raw=raw):
                self.assertEqual(set(self.call("copy-binding-framed-stdin", self.frame(raw))), {"error"})
        complete = self.frame(b'{"action":"copy-binding","operation":"info","protocol_version":1}')
        self.assertEqual(set(self.call("copy-binding-framed-stdin", complete[:-1])), {"error"})
        self.no_jobs()

    @unittest.skipUnless(sys.platform == "linux", "Anonymous-pipe select is POSIX-only")
    def test_reply_does_not_wait_for_stdin_eof(self):
        request = self.frame(b'{"action":"copy-binding","operation":"info","protocol_version":1}')
        child = subprocess.Popen(self.command("copy-binding-framed-stdin"),
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            child.stdin.write(request)
            child.stdin.flush()
            ready, _, _ = select.select([child.stdout], [], [], 5)
            self.assertTrue(ready, "A complete frame must reply while stdin is still open")
            reply = json.loads(child.stdout.readline())
            self.assertIn("result", reply, reply)
            self.assertEqual(reply["result"]["framed_binding_rpc_version"], 1)
            self.assertEqual(child.wait(timeout=5), 0)
        finally:
            if child.poll() is None:
                child.kill()
            child.wait(timeout=5)
            for stream in (child.stdin, child.stdout, child.stderr):
                stream.close()
        self.no_jobs()


if __name__ == "__main__":
    unittest.main()
