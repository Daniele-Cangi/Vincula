# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Real MCP stdio execution, approvals and stop in a disposable HOME."""

import asyncio
import base64
from contextlib import closing
import json
import os
from pathlib import Path
import shutil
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
        self.worker_log = self.home / "worker.log"
        with self.worker_log.open("wb") as stream:
            self.worker = subprocess.Popen([sys.executable, str(self.source), "worker"], env=self.env,
                                           stdout=stream, stderr=stream)
        self.addCleanup(self.stop_worker)
        deadline = time.monotonic() + 8
        while True:
            with closing(sqlite3.connect(self.root / "jobs.sqlite3")) as db:
                if db.execute("SELECT 1 FROM worker_environment").fetchone():
                    break
            if self.worker.poll() is not None or time.monotonic() > deadline:
                self.fail(f"The private worker did not start. {self.worker_diagnostics()}")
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

    def worker_diagnostics(self):
        try:
            with self.worker_log.open("rb") as stream:
                stream.seek(max(0, os.fstat(stream.fileno()).st_size - 4096))
                stderr = stream.read(4096).decode("utf-8", "replace")
        except OSError as error:
            stderr = repr(error)
        return {"worker_exit_code": self.worker.poll(), "worker_log": stderr}

    async def test_core_resources_include_worker_volume_capacity(self):
        params = StdioServerParameters(command=sys.executable,
                                       args=[str(self.source.with_name("server.py"))], env=self.env)
        async with Client(params, read_timeout_seconds=20) as client:
            resources = await self.call(client, "get_node_resources")
        storage = resources["core_storage"]
        self.assertEqual(storage["total_bytes"], shutil.disk_usage(self.root).total)
        self.assertGreaterEqual(storage["total_bytes"], storage["used_bytes"])
        self.assertGreaterEqual(storage["total_bytes"], storage["free_bytes"])
        self.assertNotIn(str(self.root), json.dumps(storage))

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

    @unittest.skipUnless(sys.platform == "win32", "Requires Windows ConPTY.")
    async def test_windows_terminal_ask_attach_resize_and_confirm_exit(self):
        self.addCleanup(self.cli, "shutdown")
        self.cli("process-access", "enable")
        self.cli("mode", "ask")
        params = StdioServerParameters(command=sys.executable, args=[str(self.source.with_name("server.py"))], env=self.env)
        program = """
import ctypes, os, sys, time
assert os.isatty(0) and os.isatty(1) and os.isatty(2)
console_window = ctypes.windll.kernel32.GetConsoleWindow
console_window.restype = ctypes.c_void_p
is_visible = ctypes.windll.user32.IsWindowVisible
is_visible.argtypes = [ctypes.c_void_p]
assert not is_visible(console_window())
size = os.get_terminal_size()
print(f'CONPTY READY {size.lines}x{size.columns}', flush=True)
deadline = time.monotonic() + 10
while os.get_terminal_size() != (101, 42):
    assert time.monotonic() < deadline, os.get_terminal_size()
    time.sleep(0.025)
line = sys.stdin.readline().rstrip()
print(f'CONPTY RESULT {line}', flush=True)
print('CONPTY STDERR', file=sys.stderr, flush=True)
sys.exit(23)
"""
        key, event = str(uuid4()), str(uuid4())
        payload = base64.b64encode(b"vincula interactive\r").decode("ascii")
        async with Client(params, read_timeout_seconds=20) as client:
            support = await self.call(client, "get_terminal_support")
            if not support["interactive"]:
                self.fail(str({"terminal": support, **self.worker_diagnostics()}))
            request = {"job_id": key, "argv": [sys.executable, "-c", program], "rows": 21, "columns": 90,
                       "expected_state_id": support["destination_state_id"]}
            pending = await self.call(client, "open_terminal", **request)
            self.assertEqual(pending["state"], "pending")
            refused = await client.call_tool("send_terminal_input", dict(node_id=self.node, job_id=key, event_id=event,
                                                                       data_base64=payload))
            self.assertTrue(refused.is_error)
            self.cli("approve", key, "--sha256", pending["manifest"]["sha256"])
            first = await self.wait_windows_terminal_output(client, key, b"CONPTY READY 21x90")

        async with Client(params, read_timeout_seconds=20) as resumed:
            self.assertEqual((await self.call(resumed, "open_terminal", **request))["manifest"], pending["manifest"])
            await self.call(resumed, "resize_terminal", job_id=key, event_id=str(uuid4()), rows=42, columns=101)
            accepted = await self.call(resumed, "send_terminal_input", job_id=key, event_id=event, data_base64=payload)
            duplicate = await self.call(resumed, "send_terminal_input", job_id=key, event_id=event, data_base64=payload)
            self.assertEqual(accepted["sequence"], duplicate["sequence"])
            finished = await self.terminal(resumed, key, "completed")
            page = await self.call(resumed, "read_terminal", job_id=key, offset=first["next_offset"])
            data = base64.b64decode(page["data_base64"])
            self.assertIn(b"CONPTY RESULT vincula interactive", data)
            self.assertIn(b"CONPTY STDERR", data)
            self.assertEqual(finished["stderr"]["text"], "")
            self.assertEqual(finished["exit_code"], 23)
            self.assertEqual(finished["outcome"]["program_exit_code"], 23)
            self.assertEqual(finished["outcome"]["reason"], "exit")
            status = await self.call(resumed, "send_terminal_input", job_id=key, event_id=event, data_base64=payload)
            self.assertEqual(status["state"], "applied")

    @unittest.skipUnless(sys.platform == "win32", "Requires Windows ConPTY.")
    async def test_windows_terminal_full_stop_cleans_up_descendant(self):
        import re
        import win32api
        import win32con
        import win32event

        self.addCleanup(self.cli, "shutdown")
        self.cli("process-access", "enable")
        self.cli("mode", "full")
        params = StdioServerParameters(command=sys.executable, args=[str(self.source.with_name("server.py"))], env=self.env)
        program = """
import subprocess, sys, time
child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(90)'])
print(f'CONPTY CHILD [{child.pid}]', flush=True)
time.sleep(90)
"""
        async with Client(params, read_timeout_seconds=20) as client:
            support = await self.call(client, "get_terminal_support")
            if not support["interactive"]:
                self.fail(str({"terminal": support, **self.worker_diagnostics()}))
            key = str(uuid4())
            launched = await self.call(client, "open_terminal", job_id=key, argv=[sys.executable, "-c", program],
                                       rows=24, columns=80, expected_state_id=support["destination_state_id"])
            self.assertIn(launched["state"], {"queued", "running"})
            marker = re.compile(rb"CONPTY CHILD \[(\d+)\]")
            page = await self.wait_windows_terminal_output(client, key, marker)
            pid = int(marker.search(base64.b64decode(page["data_base64"])).group(1))
            child = win32api.OpenProcess(win32con.SYNCHRONIZE, False, pid)
            try:
                self.assertEqual(win32event.WaitForSingleObject(child, 0), win32event.WAIT_TIMEOUT)
                await self.call(client, "stop_job", job_id=key)
                stopped = await self.terminal(client, key, "cancelled")
                self.assertEqual(stopped["outcome"]["reason"], "stop")
                self.assertEqual(win32event.WaitForSingleObject(child, 0), win32event.WAIT_OBJECT_0)
            finally:
                child.Close()

    async def wait_windows_terminal_output(self, client, key, marker):
        deadline = time.monotonic() + 12
        while True:
            page = await self.call(client, "read_terminal", job_id=key)
            data = base64.b64decode(page["data_base64"])
            found = marker in data if isinstance(marker, bytes) else marker.search(data)
            if found:
                return page
            if page["state"] not in {"queued", "running"} or time.monotonic() >= deadline:
                self.fail(str(await self.call(client, "read_process", job_id=key)))
            await asyncio.sleep(0.05)

    @unittest.skipUnless(sys.platform == "linux", "Requires a Linux PTY.")
    async def test_terminal_ask_attach_resize_and_retry_inputs(self):
        self.addCleanup(self.cli, "shutdown")
        self.cli("process-access", "enable")
        params = StdioServerParameters(command=sys.executable, args=[str(self.source.with_name("server.py"))], env=self.env)
        program = """
import os, sys, termios
assert os.isatty(0) and os.isatty(1) and os.isatty(2)
assert os.tcgetpgrp(0) == os.getpgrp()
attrs = termios.tcgetattr(0)
attrs[3] &= ~termios.ECHO
termios.tcsetattr(0, termios.TCSANOW, attrs)
rows, columns = os.get_terminal_size(0).lines, os.get_terminal_size(0).columns
print(f'PTY READY {rows}x{columns}', flush=True)
line = sys.stdin.readline().rstrip()
size = os.get_terminal_size(0)
print(f'PTY RESULT {size.lines}x{size.columns} {line}', flush=True)
sys.exit(23)
"""
        key, event = str(uuid4()), str(uuid4())
        payload = base64.b64encode("Ω input\n".encode()).decode("ascii")
        async with Client(params, read_timeout_seconds=20) as client:
            support = await self.call(client, "get_terminal_support")
            self.assertTrue(support["interactive"])
            request = {"job_id": key, "argv": [sys.executable, "-c", program], "rows": 21, "columns": 90,
                       "expected_state_id": support["destination_state_id"]}
            pending = await self.call(client, "open_terminal", **request)
            self.assertEqual(pending["state"], "pending")
            self.assertEqual(pending["manifest"]["original"]["terminal"], {"rows": 21, "columns": 90})
            refused = await client.call_tool("send_terminal_input", dict(node_id=self.node, job_id=key, event_id=event,
                                                                       data_base64=payload))
            self.assertTrue(refused.is_error)
            self.cli("approve", key, "--sha256", pending["manifest"]["sha256"])
            deadline = time.monotonic() + 10
            while True:
                first = await self.call(client, "read_terminal", job_id=key)
                if b"PTY READY 21x90" in base64.b64decode(first["data_base64"]):
                    break
                self.assertLess(time.monotonic(), deadline, first)
                await asyncio.sleep(0.05)

        async with Client(params, read_timeout_seconds=20) as resumed:
            self.assertEqual((await self.call(resumed, "open_terminal", **request))["manifest"], pending["manifest"])
            offset = first["next_offset"]
            await self.call(resumed, "resize_terminal", job_id=key, event_id=str(uuid4()), rows=42, columns=101)
            accepted = await self.call(resumed, "send_terminal_input", job_id=key, event_id=event, data_base64=payload)
            duplicate = await self.call(resumed, "send_terminal_input", job_id=key, event_id=event, data_base64=payload)
            self.assertEqual(accepted["sequence"], duplicate["sequence"])
            changed = await resumed.call_tool("send_terminal_input", dict(node_id=self.node, job_id=key,
                                                                          event_id=event, data_base64="YQo="))
            self.assertTrue(changed.is_error)
            text = bytearray()
            deadline = time.monotonic() + 10
            while True:
                page = await self.call(resumed, "read_terminal", job_id=key, offset=offset, limit=5)
                data = base64.b64decode(page["data_base64"])
                self.assertEqual(page["next_offset"], offset + len(data))
                text.extend(data)
                offset = page["next_offset"]
                if page["state"] == "completed" and not data:
                    break
                self.assertLess(time.monotonic(), deadline, page)
                if not data:
                    await asyncio.sleep(0.05)
            self.assertEqual(bytes(text), "PTY RESULT 42x101 Ω input\r\n".encode())
            self.assertEqual(page["exit_code"], 23)
            self.assertEqual(page["outcome"]["reason"], "exit")
            self.assertEqual(page["outcome"]["runtime_protocol_version"], 3)
            self.assertEqual((await self.call(resumed, "send_terminal_input", job_id=key, event_id=event,
                                              data_base64=payload))["state"], "applied")

    @unittest.skipUnless(sys.platform == "linux", "Requires a Linux PTY.")
    async def test_terminal_full_stop_and_revoke_input(self):
        self.addCleanup(self.cli, "shutdown")
        self.cli("process-access", "enable")
        self.cli("mode", "full")
        params = StdioServerParameters(command=sys.executable, args=[str(self.source.with_name("server.py"))], env=self.env)
        async with Client(params, read_timeout_seconds=20) as client:
            job_id = str(uuid4())
            deadline = time.monotonic() + 10
            while True:
                status = await self.call(client, "get_node_resources")
                if status["worker"] and status["worker"]["observation_fresh"]:
                    break
                self.assertLess(time.monotonic(), deadline, status)
                await asyncio.sleep(0.05)
            terminal = await self.call(client, "open_terminal", job_id=job_id, argv=[
                sys.executable, "-c", "import time; print('FULL READY', flush=True); time.sleep(120)"],
                resources={"cpu_millis": 100, "memory_bytes": 64 * 1024})
            self.assertIn(terminal["state"], {"queued", "running"})
            deadline = time.monotonic() + 10
            while True:
                page = await self.call(client, "read_terminal", job_id=job_id)
                if b"FULL READY" in base64.b64decode(page["data_base64"]):
                    break
                self.assertLess(time.monotonic(), deadline, page)
                await asyncio.sleep(0.05)
            self.cli("mode", "ask")
            refused = await client.call_tool("resize_terminal", dict(node_id=self.node, job_id=job_id,
                                                                     event_id=str(uuid4()), rows=42, columns=101))
            self.assertTrue(refused.is_error)
            await self.call(client, "stop_job", job_id=job_id)
            finished = await self.terminal(client, job_id, "cancelled")
            self.assertEqual(finished["outcome"]["reason"], "stop")

            self.cli("mode", "full")
            crash_id = str(uuid4())
            request = {"job_id": crash_id, "argv": [sys.executable, "-c",
                       "import time; print('CRASH READY', flush=True); time.sleep(120)"]}
            await self.call(client, "open_terminal", **request)
            deadline = time.monotonic() + 10
            while True:
                page = await self.call(client, "read_terminal", job_id=crash_id)
                if b"CRASH READY" in base64.b64decode(page["data_base64"]):
                    break
                self.assertLess(time.monotonic(), deadline, page)
                await asyncio.sleep(0.05)
            self.worker.kill()
            self.worker.wait(timeout=10)
            root_lock = self.root / "worker.lock"
            deadline = time.monotonic() + 10
            while True:
                try:
                    with jobs.process_lock(root_lock):
                        break
                except BlockingIOError:
                    self.assertLess(time.monotonic(), deadline)
                    await asyncio.sleep(0.05)
            self.worker = subprocess.Popen([sys.executable, str(self.source), "worker"], env=self.env,
                                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            lost = await self.terminal(client, crash_id, "unconfirmed")
            self.assertIn("CRASH READY", lost["stdout"]["text"])
            self.assertEqual((await self.call(client, "open_terminal", **request))["state"], "unconfirmed")
            deadline = time.monotonic() + 10
            while True:
                state = await self.call(client, "get_node_resources")
                if all(claim["job_id"] != crash_id for claim in state["claims"]):
                    break
                self.assertLess(time.monotonic(), deadline, state)
                await asyncio.sleep(0.05)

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
            preview = await invoke("preview_execution_plan", tasks=tasks, **handle)
            submission = preview["submission"]
            self.assertEqual(submission["expected_destination_states"],
                             {preview["parts"][0]["node_id"]: state["state_id"]})
            rejected = await client.call_tool("submit_execution_plan", {
                **submission, "expected_destination_states": {preview["parts"][0]["node_id"]: str(uuid4())}})
            self.assertTrue(rejected.is_error)
            self.assertIn("do not match the preview", str(rejected.content))
            self.assertFalse(any(marker.exists() for marker in markers))
            plan = await invoke("submit_execution_plan", **submission)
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
