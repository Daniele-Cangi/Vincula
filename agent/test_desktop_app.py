# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later
"""App lifecycle with synthetic node replies. No desktop, SSH or credentials."""
import asyncio
from contextlib import ExitStack
from copy import deepcopy
import json
import os
from pathlib import Path
from queue import Queue
import shlex
import sys
import subprocess
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import uuid4

import desktop_app as app
from test_desktop_coordinator import Network


class Output:
    def __init__(self):
        self.events = []
        self.queue = Queue()

    def send(self, state, message, complete=False):
        self.events.append((state, message, complete))


class AppPipeTests(unittest.TestCase):
    def fixture(self, source):
        # Keep both pipes open while waiting for exit: communicate() would close
        # stdin and hide a daemon holding CPython's BufferedReader lock.
        prefix = "import sys;sys.path.insert(0," + repr(str(Path(app.__file__).parent)) + ");"
        child = subprocess.Popen([sys.executable, "-B", "-W", "error", "-c", prefix + source],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            child.wait(timeout=4)
            errors = child.stderr.read()
            self.assertEqual(child.returncode, 0, errors.decode("utf-8", "replace"))
            self.assertNotIn(b"_enter_buffered_busy", errors)
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=3)
            child.stdin.close()
            child.stdout.close()
            child.stderr.close()

    def test_packaged_controller_uses_support_catalog_and_local_node_helper(self):
        support = Path(app.__file__).resolve().parent
        with TemporaryDirectory() as temporary:
            gui = Path(temporary)
            entry = gui / "desktop_app.py"
            entry.write_bytes((support / "desktop_app.py").read_bytes())
            (gui / "desktop_coordinator.py").write_bytes((support / "desktop_coordinator.py").read_bytes())
            (gui / "nodes.py").write_text("raise AssertionError('GUI catalog loaded by group')", encoding="utf-8")
            probe = """import asyncio, runpy, sys
from pathlib import Path
from types import SimpleNamespace
entry, support = (Path(argument).resolve() for argument in sys.argv[1:])
sys.path.insert(0, str(entry.parent))
app = runpy.run_path(str(entry))
assert Path(app["nodes"].__file__).resolve().parent == support
assert Path(app["desktop_ssh"].__file__).resolve().parent == support
assert Path(app["desktop_coordinator"].__file__).resolve().parent == entry.parent
requests = app["NodeRequests"](SimpleNamespace(local_id="local", get=lambda _: None))
async def exchange(argv, raw):
    assert Path(argv[-1]) == support / "desktop_node.py"
requests.exchange = exchange
asyncio.run(requests("local", {"action": "inspect"}))
"""
            result = subprocess.run([sys.executable, "-IB", "-c", probe, str(entry), str(support)],
                                    env=dict(os.environ, VINCULA_DESKTOP_RUNTIME=str(support)),
                                    capture_output=True, timeout=8)
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))

    def test_exit_with_gui_stdin_still_open_does_not_hold_a_buffered_lock(self):
        self.fixture("from desktop_app import watch_input;from threading import Event,Thread;"
                     "import time;Thread(target=watch_input,args=(Event(),),daemon=True).start();time.sleep(.15)")

    def test_exit_with_blocked_gui_stdout_does_not_hold_a_buffered_lock(self):
        self.fixture("from desktop_app import StatusOutput;from threading import Event;import time;"
                     "o=StatusOutput(Event());o.queue.put({'payload':'x'*1048576});time.sleep(.15)")

    def test_legacy_linux_node_gets_exact_request_without_ssh_stdin(self):
        payload = json.dumps({"node": "aè", "value": "literal ' ; ` $ words"}, ensure_ascii=True).encode("ascii")
        argv = shlex.split(app.legacy_linux_node_command(payload))
        with TemporaryDirectory() as home:
            path = Path(home) / ".local/share/vincula-desktop/desktop_node.py"
            path.parent.mkdir(parents=True)
            path.write_text("import sys\nsys.stdout.buffer.write(sys.stdin.buffer.read())\n", encoding="utf-8")
            run = subprocess.run([sys.executable, *argv[1:]], stdin=subprocess.DEVNULL,
                env=dict(os.environ, HOME=home, USERPROFILE=home), capture_output=True, timeout=5)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout, payload)


class AppTests(unittest.IsolatedAsyncioTestCase):
    async def test_pinned_desktop_bundle_accepts_the_old_ssh_route_shape(self):
        route = SimpleNamespace(configured=lambda: True, options=(), destination="linux-dock")
        catalog = SimpleNamespace(local_id="windows",
                                  get=lambda _node: SimpleNamespace(route=route, family="linux"))
        requests = app.NodeRequests(catalog)
        with patch.object(app.sys, "platform", "win32"), \
                patch.object(app.node_ssh, "executable", return_value="ssh.exe"), \
                patch.object(requests, "exchange", return_value={"ready": True}) as exchange:
            self.assertEqual(await requests("ubuntu", {"action": "inspect"}), {"ready": True})
        argv, payload, response = exchange.call_args.args
        self.assertEqual(argv[:2], ["ssh.exe", "-nT"])
        self.assertEqual(argv[-2], "linux-dock")
        self.assertIsNone(payload)
        self.assertTrue(response.closed)

    async def test_desktop_reply_spool_bounds_the_legacy_subprocess_output(self):
        requests = app.NodeRequests(None)
        with await asyncio.to_thread(app.TemporaryFile) as response:
            answer = await requests.exchange(
                [sys.executable, "-c", 'print(\'{"ok":true,"result":{"accepted":true}}\')'], None, response)
        self.assertEqual(answer, {"accepted": True})
        with await asyncio.to_thread(app.TemporaryFile) as response, \
                self.assertRaisesRegex(ValueError, "response too large"):
            await requests.exchange([sys.executable, "-c", 'print("x" * 65537)'], None, response)
        self.assertFalse(requests.children)

    def setUp(self):
        self.ids = [str(uuid4()) for _ in range(3)]
        family = "windows" if sys.platform == "win32" else "linux"
        self.document = {"local": self.ids[0], "nodes": [
            {"id": node, "label": "Synthetic", "family": family if index == 0 else "windows" if index == 1 else "linux"}
            for index, node in enumerate(self.ids)], "desktop": {"primary": self.ids[1], "clipboard": True,
                "members": [{"node_id": node, "x": index, "y": 0} for index, node in enumerate(self.ids)]}}
        self.stopped, self.output = Event(), Output()
        self.calls, self.transports = [], []
        self.gate = asyncio.Event()
        self.release = asyncio.Event()

    def patches(self, stack, *, block_heartbeat=False, inspect_failure=False, delay_terminal=False,
                lost_desktop=None, occupied_port=False, legacy_client=False):
        owner = self
        class Requests:
            def __init__(self, catalog):
                pass

            async def __call__(self, node, payload):
                owner.calls.append((node, deepcopy(payload)))
                action = payload["action"]
                if action == "inspect":
                    if inspect_failure is True or callable(inspect_failure) and inspect_failure(node):
                        raise ValueError("Synthetic unavailable")
                    result = {"node_id": node, "helper_sha256": "b" * 64, "port": 24807, "revision": "c" * 64}
                    if occupied_port and (not legacy_client or node != owner.ids[2]):
                        result["allowed_ports"] = [24807, 31807]
                        if node == owner.ids[1]:
                            result["available_ports"] = [31807]
                    return result
                if action == "provision":
                    return {"node_id": node, "session_id": payload["session_id"], "revision": "c" * 64,
                            "helper_sha256": "b" * 64, "pin": str(owner.ids.index(node) + 1) * 64,
                            **({"port": payload["port"]} if "port" in payload else {})}
                group = payload["group"]
                settings = str(Path.cwd() / (node + ".conf"))
                config = {"group": group, "node_id": node, "owner_consent": True,
                          "settings_file": settings, "state_file": settings + ".state", "binary_sha256": "d" * 64}
                return {"node_id": node, "command": {"name": "engine", "argv": [sys.executable,
                    "server" if node == group["primary"] else "client", "--settings", settings], "managed": config}}

        class Transport(Network):
            def __init__(self, catalog, session, revisions, pins):
                super().__init__(owner.ids, monotonic)
                self.closed, self.stops = False, {}
                owner.transports.append(self)
                if block_heartbeat:
                    self.gates[(owner.ids[0], "heartbeat")] = owner.gate, owner.release

            async def __call__(self, node, request):
                if (lost_desktop and node == owner.ids[2] and request["action"] == "heartbeat"
                        and any(state == "ready" for state, _, _ in owner.output.events)):
                    if lost_desktop == "timeout":
                        raise asyncio.TimeoutError("Synthetic private transport detail.")
                    self.ready[node] = False
                response = await super().__call__(node, request)
                state = response["session"]
                state["desktop_ready_remaining"] = 1.5 if state.get("desktop_ready") else 0
                if delay_terminal and request["action"] == "stop_session":
                    self.stops[node] = monotonic()
                    state.update(state="stopping", desktop_ready=False)
                elif delay_terminal and request["action"] == "status" and node in self.stops:
                    if monotonic() - self.stops[node] < 0.15:
                        state.update(state="stopping", desktop_ready=False)
                return response

            async def close(self):
                self.closed = True

        stack.enter_context(patch.object(app.nodes, "snapshot", return_value={"registry": self.document, "revision": "c" * 64}))
        stack.enter_context(patch.object(app.desktop_ssh, "implementation_digest", return_value="b" * 64))
        stack.enter_context(patch.object(app, "NodeRequests", Requests))
        stack.enter_context(patch.object(app.desktop_ssh, "DesktopSSHTransport", Transport))

    async def test_stop_before_start_does_not_provision_or_contact_nodes(self):
        self.stopped.set()
        with ExitStack() as stack:
            self.patches(stack)
            await app.run(self.stopped, self.output)
        self.assertEqual(self.calls, [])
        self.assertTrue(self.output.events[-1][2])
        self.assertEqual(self.output.events[-1][0], "stopped")
        self.assertFalse(self.transports)

    async def test_unavailable_runtime_does_not_provision_or_claim_ready(self):
        with ExitStack() as stack:
            self.patches(stack, inspect_failure=True)
            await app.run(self.stopped, self.output)
        self.assertEqual({payload["action"] for _, payload in self.calls}, {"inspect"})
        self.assertFalse(any(state == "ready" for state, _, _ in self.output.events))
        self.assertTrue(self.output.events[-1][2])
        self.assertEqual(self.output.events[-1][0], "failed")
        self.assertIn("Gruppo non disponibile", self.output.events[-1][1])

    async def test_group_reconnects_failed_route_before_any_provision(self):
        node = self.ids[-1]
        ssh = {"host": "192.0.2.2", "user": "test", "identity_file": str(Path.cwd() / "test-key"),
               "known_hosts_file": str(Path.cwd() / "test-host")}
        self.document["nodes"][-1]["ssh"] = ssh

        async def recover(_path, targets, _stop):
            self.assertEqual(targets, [node])
            self.assertEqual({payload["action"] for _, payload in self.calls}, {"inspect"})
            ssh["host"] = "192.0.2.3"
            return {"reconnect": [{"id": node, "state": "reconnected"}]}

        with ExitStack() as stack:
            self.patches(stack, inspect_failure=lambda target: target == node and ssh["host"] == "192.0.2.2",
                         lost_desktop="timeout")
            stack.enter_context(patch.object(app, "reconnect_nodes", side_effect=recover))
            await asyncio.wait_for(app.run(self.stopped, self.output), 3)
        self.assertEqual([payload["action"] for target, payload in self.calls if target == node][:3],
                         ["inspect", "inspect", "provision"])
        self.assertTrue(any(state == "ready" for state, _, _ in self.output.events))

    async def test_occupied_primary_port_is_replaced_for_all_three_members(self):
        with ExitStack() as stack:
            self.patches(stack, occupied_port=True, lost_desktop="timeout")
            await asyncio.wait_for(app.run(self.stopped, self.output), 3)
        requests = {node: payload["port"] for node, payload in self.calls if payload["action"] == "provision"}
        self.assertEqual(requests, dict.fromkeys(self.ids, 31807))
        self.assertTrue(any(state == "ready" for state, _, _ in self.output.events))

    async def test_occupied_primary_port_requires_an_alternative_allowed_by_each_member(self):
        with ExitStack() as stack:
            self.patches(stack, occupied_port=True, legacy_client=True)
            await app.run(self.stopped, self.output)
        self.assertEqual({payload["action"] for _, payload in self.calls}, {"inspect"})
        self.assertIn("Nessuna porta Deskflow libera", self.output.events[-1][1])

    async def test_group_reports_the_node_that_lost_control_or_readiness(self):
        self.document["nodes"][2]["label"] = "Kali di prova"
        for failure, detail in (("timeout", "canale di controllo"), ("readiness", "motore desktop")):
            with self.subTest(failure=failure), ExitStack() as stack:
                self.stopped, self.output = Event(), Output()
                self.patches(stack, lost_desktop=failure)
                await asyncio.wait_for(app.run(self.stopped, self.output), 3)
                state, message, complete = self.output.events[-1]
                self.assertEqual(state, "failed")
                self.assertIn("Kali di prova", message)
                self.assertIn(detail, message)
                self.assertNotIn("Synthetic private", message)
                self.assertTrue(complete)
                self.assertTrue(any(event[0] == "ready" for event in self.output.events))

    def test_group_prefers_reported_peer_loss_over_a_later_control_failure(self):
        failed, primary, peer = self.ids
        for node, name in zip(self.document["nodes"], ("Ubuntu", "Lenovo", "Kali")):
            node["label"] = name
        report = {"members": self.ids, "nodes": {
            failed: {"error": {"kind": "timeout"}, "status": None},
            primary: {"error": {"kind": "inactive"},
                      "status": {"reason": "failed: engine_peer_unavailable:" + peer}},
            peer: {"error": None, "status": {"reason": "stopped"}},
        }}
        message = app.group_failure_message(app.registry(self.document), report)
        self.assertIn("Lenovo", message)
        self.assertIn("Kali", message)
        self.assertNotIn("Ubuntu", message)

    async def test_stop_is_independent_of_pending_heartbeat_and_waits_for_terminal_cleanup(self):
        with ExitStack() as stack:
            self.patches(stack, block_heartbeat=True, delay_terminal=True)
            runner = asyncio.create_task(app.run(self.stopped, self.output))
            try:
                await asyncio.wait_for(self.gate.wait(), 2)
                before = monotonic()
                self.stopped.set()
                while not self.transports[0].stops:
                    await asyncio.sleep(0.005)
                    self.assertLess(monotonic() - before, 0.5)
                self.assertFalse(self.release.is_set(), "Stop must not wait for the pending heartbeat")
                self.release.set()
                await asyncio.wait_for(runner, 3)
            finally:
                self.stopped.set()
                self.release.set()
                await asyncio.wait_for(runner, 3)
        self.assertTrue(self.transports[0].closed)
        self.assertFalse(runner.cancelled())
        self.assertEqual(self.output.events[-1][0], "stopped")
        self.assertTrue(self.output.events[-1][2])
        self.assertFalse(any(payload["action"] in {"stop", "shutdown"} for _, payload in self.transports[0].calls))

    async def test_external_cancellation_propagates_after_scoped_cleanup(self):
        with ExitStack() as stack:
            self.patches(stack, block_heartbeat=True, delay_terminal=True)
            runner = asyncio.create_task(app.run(self.stopped, self.output))
            try:
                await asyncio.wait_for(self.gate.wait(), 2)
                runner.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await asyncio.wait_for(runner, 3)
            finally:
                self.stopped.set()
                self.release.set()
                if not runner.done():
                    runner.cancel()
                await asyncio.gather(runner, return_exceptions=True)
        self.assertTrue(runner.cancelled())
        self.assertTrue(self.transports[0].closed)
        stopped_nodes = {node for node, payload in self.transports[0].calls
                         if payload["action"] == "stop_session"}
        self.assertEqual(stopped_nodes, set(self.ids))
        self.assertEqual(self.output.events[-1][0], "stopped")
        self.assertTrue(self.output.events[-1][2])

    async def test_external_cancellation_during_inspect_cancels_pending_requests(self):
        cancelled = set()
        owner = self
        class BlockedRequests:
            def __init__(self, catalog):
                pass

            async def __call__(self, node, payload):
                owner.calls.append((node, payload))
                owner.gate.set()
                try:
                    await owner.release.wait()
                finally:
                    cancelled.add(node)

        with ExitStack() as stack:
            self.patches(stack)
            stack.enter_context(patch.object(app, "NodeRequests", BlockedRequests))
            runner = asyncio.create_task(app.run(self.stopped, self.output))
            try:
                await asyncio.wait_for(self.gate.wait(), 2)
                runner.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await asyncio.wait_for(runner, 3)
            finally:
                self.release.set()
                if not runner.done():
                    runner.cancel()
                await asyncio.gather(runner, return_exceptions=True)
        self.assertTrue(runner.cancelled())
        self.assertEqual(cancelled, set(self.ids))
        self.assertEqual({payload["action"] for _, payload in self.calls}, {"inspect"})
        self.assertFalse(self.transports)
        self.assertTrue(self.output.events[-1][2])


if __name__ == "__main__":
    unittest.main()
