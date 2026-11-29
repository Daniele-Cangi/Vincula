# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Real MCP stdio execution, approvals and stop in a disposable HOME."""

import asyncio
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch
from uuid import uuid4

from mcp import Client, StdioServerParameters

import jobs


class ProcessMCPTests(unittest.IsolatedAsyncioTestCase):
    # Initialization includes imports, OS ACLs, SQLite schema and helper copies;
    # its preparation budget is separate from cli() and MCP operation deadlines.
    INIT_TIMEOUT_SECONDS = 60

    async def asyncSetUp(self):
        asyncio.get_running_loop().set_debug(False)

    def setUp(self):
        temporary = TemporaryDirectory(prefix="vincula-process-mcp-")
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name).resolve()
        self.env = dict(os.environ, HOME=str(self.home), USERPROFILE=str(self.home),
                        LOCALAPPDATA=str(self.home / "AppData"), XDG_CONFIG_HOME=str(self.home / ".config"))
        self.env.pop("VINCULA_NODE_REGISTRY", None)
        self.source = Path(jobs.__file__).resolve()
        self.root = self.home / ("AppData/Vincula-Jobs" if jobs.WINDOWS else ".local/share/vincula-jobs")
        started = time.monotonic()
        try:
            subprocess.run([sys.executable, str(self.source), "init"], env=self.env,
                           capture_output=True, timeout=self.INIT_TIMEOUT_SECONDS, check=True)
        except (subprocess.TimeoutExpired, subprocess.CalledProcessError) as error:
            try:
                print("Process MCP fixture: phase=init-cli elapsed={:.3f}s budget={}s exit_code={} "
                      "sdk_executable={!r} sdk_version={} root_exists={} database_exists={}".format(
                          time.monotonic() - started, self.INIT_TIMEOUT_SECONDS, getattr(error, "returncode", None),
                          sys.executable, ".".join(str(part) for part in sys.version_info[:3]),
                          self.root.is_dir(), (self.root / "jobs.sqlite3").is_file()), file=sys.stderr, flush=True)
            except Exception:
                pass  # A broken diagnostic stream must not replace init's error.
            raise  # Preserve the original child error/code and captured output.
        self.assertTrue(self.root.resolve().is_relative_to(self.home))
        self.assertEqual((self.root / "jobs.py").read_bytes(), self.source.read_bytes())
        with closing(sqlite3.connect((self.root / "jobs.sqlite3").as_uri() + "?mode=rw", uri=True)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM jobs").fetchone()[0], 0)
        self.node = "windows" if jobs.WINDOWS else "ubuntu"
        self.worker = subprocess.Popen([sys.executable, str(self.source), "worker"], env=self.env,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(self.stop_worker)
        deadline = time.monotonic() + 8
        while True:
            with closing(sqlite3.connect(self.root / "jobs.sqlite3")) as db:
                if db.execute("SELECT 1 FROM worker_environment").fetchone():
                    break
            if time.monotonic() > deadline:
                self.fail("The private worker did not start.")
            time.sleep(0.025)

    def cli(self, *args):
        answer = subprocess.run([sys.executable, str(self.source), *args], env=self.env,
                                capture_output=True, timeout=10)
        self.assertEqual(answer.returncode, 0, answer.stderr.decode("utf-8", "replace"))
        return answer.stdout

    def stop_worker(self):
        if self.worker.poll() is None:
            self.worker.terminate()
            self.worker.wait(timeout=10)

    async def call(self, client, tool, **values):
        reply = await client.call_tool(tool, dict(node_id=self.node, **values))
        self.assertFalse(reply.is_error, reply.content)
        return reply.structured_content

    async def terminal(self, client, key, state):
        deadline = time.monotonic() + 12
        while True:
            value = await self.call(client, "read_process", job_id=key)
            if value["state"] == state:
                return value
            if time.monotonic() > deadline:
                self.fail(str(value))
            await asyncio.sleep(0.05)

    async def test_native_tools_ask_full_retry_timeout_stop_and_owner_opt_in(self):
        params = StdioServerParameters(command=sys.executable, args=[str(self.source.with_name("server.py"))], env=self.env)
        async with Client(params, read_timeout_seconds=20) as client:
            tools = {tool.name for tool in (await client.list_tools()).tools}
            self.assertTrue({"get_process_execution_info", "execute_process", "read_process"} <= tools)
            info = await self.call(client, "get_process_execution_info")
            self.assertFalse(info["enabled"])
            self.cli("mode", "full")
            request = {"job_id": str(uuid4()), "argv": [sys.executable, "-c", "print('disabled')"]}
            blocked = await client.call_tool("execute_process", dict(node_id=self.node, **request))
            self.assertTrue(blocked.is_error)
            self.cli("process-access", "enable")
            self.cli("mode", "ask")
            request = {"job_id": str(uuid4()), "argv": [sys.executable, "-c",
                       "import sys; sys.stdout.reconfigure(encoding='utf-8'); "
                       "print(sys.argv[1]); print(sys.stdin.buffer.read().decode('utf-8')); sys.exit(7)", "é🙂"],
                       "cwd": str(self.home), "stdin_text": "é🙂 input"}
            pending = await self.call(client, "execute_process", **request)
            self.assertEqual(pending["state"], "pending")
            preview = json.loads(self.cli("pending"))
            self.assertEqual(json.loads(preview["argv"]), pending["manifest"])
            self.cli("approve", request["job_id"], "--sha256", pending["manifest"]["sha256"])
            completed = await self.terminal(client, request["job_id"], "completed")
            self.assertEqual(completed["exit_code"], 7)
            self.assertEqual(completed["stdout"]["text"].splitlines(), ["é🙂", "é🙂 input"])
            self.assertEqual((await self.call(client, "execute_process", **request))["outcome"], completed["outcome"])
            changed = await client.call_tool("execute_process", dict(node_id=self.node, **dict(request, stdin_text="changed")))
            self.assertTrue(changed.is_error)
            self.cli("mode", "full")
            full = await self.call(client, "execute_process", job_id=str(uuid4()),
                                   argv=[sys.executable, "-c", "print('new arguments, no registration')"])
            self.assertEqual((await self.terminal(client, full["id"], "completed"))["exit_code"], 0)
            timed = await self.call(client, "execute_process", job_id=str(uuid4()),
                                    argv=[sys.executable, "-c", "import time; time.sleep(120)"], timeout_seconds=1)
            self.assertEqual((await self.terminal(client, timed["id"], "failed"))["outcome"]["reason"], "timeout")
            stopped = await self.call(client, "execute_process", job_id=str(uuid4()),
                                      argv=[sys.executable, "-c", "import time; print('READY',flush=True); time.sleep(120)"])
            deadline = time.monotonic() + 8
            while "READY" not in (await self.call(client, "read_process", job_id=stopped["id"]))["stdout"]["text"]:
                self.assertLess(time.monotonic(), deadline)
                await asyncio.sleep(0.05)
            await self.call(client, "stop_job", job_id=stopped["id"])
            self.assertEqual((await self.terminal(client, stopped["id"], "cancelled"))["outcome"]["reason"], "stop")
            catalog = await self.call(client, "list_jobs")
            self.assertEqual(catalog["programs"], [])

    async def test_resource_plan_real_stdio_parallel_admission_ask_and_scoped_stop(self):
        """Real private worker/MCP, cooperative budgets; no network or OS hard caps."""
        self.cli("process-access", "enable")
        policy = self.home / "resource-policy.json"
        policy.write_text(json.dumps({"max_jobs": 2, "cpu_millis": 200, "memory_bytes": 128 * 2**20,
                                      "gpus": [], "legacy_defaults": None}), encoding="utf-8")
        self.cli("resource-policy", str(policy))
        params = StdioServerParameters(command=sys.executable, args=[str(self.source.with_name("server.py"))], env=self.env)
        async with Client(params, read_timeout_seconds=25) as client:
            async def invoke(name, **fields):
                reply = await client.call_tool(name, fields)
                self.assertFalse(reply.is_error, reply.content)
                return reply.structured_content

            deadline = time.monotonic() + 12
            while True:
                state = await self.call(client, "get_node_resources")
                if state["worker"] and state["worker"]["fresh"] and state["worker"]["observation_fresh"]:
                    break
                self.assertLess(time.monotonic(), deadline, state)
                await asyncio.sleep(0.05)
            demand = {"cpu_millis": 100, "memory_bytes": 32 * 2**20, "gpus": []}
            pending = await self.call(client, "execute_process", job_id=str(uuid4()),
                argv=[sys.executable, "-c", "print('resource-approved')"], resources=demand,
                expected_state_id=state["state_id"])
            self.assertEqual(pending["state"], "pending")
            self.assertEqual(pending["manifest"]["protocol_version"], 2)
            self.cli("approve", pending["id"], "--sha256", pending["manifest"]["sha256"])
            approved = await self.terminal(client, pending["id"], "completed")
            self.assertEqual(approved["exit_code"], 0)
            self.assertIn("resource-approved", approved["stdout"]["text"])
            self.cli("mode", "full")

            markers = [self.home / f"started-{index}.txt" for index in range(2)]
            tasks = [{"candidates": [{"node_id": self.node, "process": {
                "argv": [sys.executable, "-c", "from pathlib import Path; import sys,time; "
                         "p=Path(sys.argv[1]); p.write_text(p.read_text()+'X' if p.exists() else 'X'); time.sleep(40)",
                         str(marker)], "cwd": str(self.home), "resources": demand, "timeout_seconds": 50}}]}
                for marker in markers]
            handle = {"plan_id": str(uuid4()), "authority_node_id": self.node}
            plan = await invoke("submit_execution_plan", tasks=tasks, **handle)
            self.assertTrue(all(part["error"] is None for part in plan["parts"]), plan)
            deadline = time.monotonic() + 15
            while not all(marker.exists() for marker in markers):
                self.assertLess(time.monotonic(), deadline, plan)
                await asyncio.sleep(0.05)
            held = await self.call(client, "get_node_resources")
            self.assertEqual(len(held["claims"]), 2)
            self.assertEqual(held["declared_consumption"]["cpu_millis"], 200)
            self.assertEqual(held["hard_limits_enforced"], {"cpu": False, "memory": False, "gpu": False})
            third = await self.call(client, "execute_process", job_id=str(uuid4()), resources=demand,
                                    argv=[sys.executable, "-c", "print('capacity-released')"])
            await asyncio.sleep(0.3)
            self.assertEqual((await self.call(client, "read_process", job_id=third["id"]))["state"], "queued")
            stopped = await invoke("stop_execution_plan", **handle)
            self.assertTrue(all(part["error"] is None for part in stopped["parts"]), stopped)
            for part in plan["parts"]:
                value = await self.terminal(client, part["job_id"], "cancelled")
                self.assertEqual(value["outcome"]["reason"], "stop")
            completed = await self.terminal(client, third["id"], "completed")
            self.assertEqual(completed["exit_code"], 0)
            self.assertIn("capacity-released", completed["stdout"]["text"])
            resumed = await invoke("submit_execution_plan", tasks=tasks, **handle)
            self.assertEqual(resumed["manifest_sha256"], plan["manifest_sha256"])
            self.assertEqual([part["job"]["state"] for part in resumed["parts"]], ["cancelled", "cancelled"])
            self.assertEqual([marker.read_text() for marker in markers], ["X", "X"])
            self.assertEqual((await self.call(client, "list_jobs"))["programs"], [])


class ProcessMCPFixtureFailureTests(unittest.TestCase):
    def test_failed_diagnostics_preserve_original_init_error_without_starting_worker(self):
        for failure_type in (subprocess.TimeoutExpired, subprocess.CalledProcessError):
            for log_failure in (BrokenPipeError, OSError, ValueError):
                with self.subTest(init_error=failure_type.__name__, log_error=log_failure.__name__):
                    error = (subprocess.TimeoutExpired(["fixture-init"], 60, output=b"original-output", stderr=b"original-error")
                             if failure_type is subprocess.TimeoutExpired else
                             subprocess.CalledProcessError(23, ["fixture-init"], output=b"original-output", stderr=b"original-error"))
                    class BrokenDiagnostics:
                        def write(self, _text):
                            raise log_failure("diagnostic stream unavailable")
                        def flush(self):
                            raise log_failure("diagnostic stream unavailable")
                    class CaptureOriginalError(unittest.TestResult):
                        def addError(self, test, exception):
                            self.original_error = exception[1]
                            super().addError(test, exception)
                    case = ProcessMCPTests("test_resource_plan_real_stdio_parallel_admission_ask_and_scoped_stop")
                    result = CaptureOriginalError()
                    try:
                        with patch.object(subprocess, "run", side_effect=error) as initialize, \
                                patch.object(subprocess, "Popen") as start, \
                                patch.object(sys, "stderr", BrokenDiagnostics()):
                            # run() establishes the IsolatedAsyncio runner needed
                            # for its registered synchronous TEMP cleanup too.
                            case.run(result)
                            self.assertEqual(len(result.errors), 1)
                            self.assertIs(result.original_error, error)
                            self.assertEqual(error.output, b"original-output")
                            self.assertEqual(error.stderr, b"original-error")
                            self.assertEqual(initialize.call_count, 1)
                            self.assertEqual(initialize.call_args.args[0][-1], "init")
                            self.assertEqual(initialize.call_args.kwargs["timeout"], 60)
                            start.assert_not_called()
                    finally:
                        case.doCleanups()  # Also guard an unexpected runner failure.
                    self.assertFalse(case.home.exists())


if __name__ == "__main__":
    unittest.main()
