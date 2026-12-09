# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

import asyncio
from contextlib import ExitStack
from copy import deepcopy
import json
from pathlib import Path
import secrets
import socket
import sys
from tempfile import TemporaryDirectory
from threading import Event, Lock, Thread
from time import monotonic
import unittest
from unittest.mock import patch
from uuid import uuid4

import desktop_coordinator as coordinator
import desktop_supervisor
import node_registry


def topology():
    ids = [str(uuid4()) for _ in range(3)]
    registry = node_registry.Registry(ids[0], [node_registry.Node(node, "Synthetic node", "linux") for node in ids])
    registry.desktop = node_registry.Desktop(ids[0], tuple(node_registry.DesktopMember(node, index, 0)
                                                          for index, node in enumerate(ids)), True)
    revisions = {node: str(index + 1) * 64 for index, node in enumerate(ids)}
    commands = {node: [{"name": "synthetic", "argv": [sys.executable, "-c", "import time;time.sleep(30)"]}] for node in ids}
    return ids, registry, revisions, commands


class Clock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now


class Network:
    """Future readiness is synthetic here; this does not attest actual desktop input."""

    def __init__(self, ids, clock):
        self.clock, self.ids = clock, ids
        self.instances = {node: str(uuid4()) for node in ids}
        self.plans, self.states, self.deadlines = {}, {}, {}
        self.ready = dict.fromkeys(ids, True)
        self.calls, self.offline, self.failures, self.gates, self.corrupt = [], set(), {}, {}, {}

    def status(self, node):
        plan = self.plans.get(node)
        if plan is None:
            return {"instance": self.instances[node], "session_id": None, "state": "idle", "desktop_ready": False}
        if self.states[node] in coordinator.ACTIVE and self.clock() >= self.deadlines[node]:
            self.states[node] = "expired"
        active = self.states[node] in coordinator.ACTIVE
        return {key: deepcopy(plan[key]) for key in ("session_id", "revision", "local_id", "primary", "members")} | {
            "instance": self.instances[node], "state": self.states[node],
            "desktop_ready": self.states[node] == "running" and self.ready[node],
            "lease_remaining": max(0, self.deadlines[node] - self.clock()) if active else None}

    async def __call__(self, node, request):
        action = request["action"]
        self.calls.append((node, deepcopy(request)))
        if node in self.offline:
            raise OSError("synthetic unavailable")
        failure = self.failures.get((node, action))
        if failure == "reject":
            return {"ok": False, "error": "Synthetic approval or operation rejected."}
        if action == "prepare":
            self.plans[node] = deepcopy(request["plan"])
            self.states[node], self.deadlines[node] = "prepared", self.clock() + 5
        elif action == "stop_session":
            if self.plans.get(node, {}).get("session_id") != request["session_id"]:
                return {"ok": False, "error": "The session ID does not match."}
            self.states[node] = "stopped"
        elif action != "status":
            current = self.status(node)
            if current.get("session_id") != request["session_id"] or current["state"] not in coordinator.ACTIVE:
                return {"ok": False, "error": "Session mismatch or expired lease."}
            if action == "commit":
                if self.states[node] != "prepared":
                    return {"ok": False, "error": "Not prepared."}
                self.states[node] = "running"
            elif action == "heartbeat":
                self.deadlines[node] = self.clock() + 5
            else:
                raise AssertionError("No global stop/shutdown belongs in the coordinator.")
        response = {"ok": True, "session": self.status(node)}
        if (node, action) in self.gates:
            entered, release = self.gates[(node, action)]
            entered.set()
            await release.wait()
        if failure == "lost_ack":
            raise asyncio.TimeoutError()
        response["session"].update(self.corrupt.get((node, action), {}))
        return response


class CoordinatorTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.ids, self.registry, self.revisions, self.commands = topology()
        self.clock = Clock()
        self.network = Network(self.ids, self.clock)

    def controller(self, *, timeout=2, **options):
        return coordinator.DesktopCoordinator(self.registry, self.revisions, self.commands, self.network,
                                             clock=self.clock, timeout=timeout, **options)

    async def until(self, predicate):
        for _ in range(100):
            if predicate():
                return
            await asyncio.sleep(0)
        self.fail("The controlled async operation did not reach its barrier.")

    def assert_scoped_cleanup(self, controller):
        stops = [(node, request) for node, request in self.network.calls if request["action"] == "stop_session"]
        self.assertEqual({node for node, _ in stops}, set(self.ids))
        self.assertTrue(all(request == {"action": "stop_session", "session_id": controller.session_id}
                            for _, request in stops))
        self.assertFalse(any(request["action"] in {"stop", "shutdown"} for _, request in self.network.calls))

    async def test_prepare_barrier_fresh_status_and_effective_readiness(self):
        controller = self.controller()
        self.network.ready[self.ids[-1]] = False
        report = await controller.start()
        self.assertEqual(report["state"], "waiting_ready")
        actions = [request["action"] for _, request in self.network.calls]
        self.assertEqual(actions[:3], ["prepare"] * 3)
        self.assertEqual(actions[3:6], ["commit"] * 3)
        self.assertEqual(actions[6:9], ["status"] * 3)
        self.network.ready[self.ids[-1]] = True
        self.assertTrue((await controller.status())["ready"])
        with self.assertRaises(ValueError):
            await controller.start()

    async def test_cached_report_stops_claiming_ready_when_known_lease_expires(self):
        controller = self.controller()
        self.assertTrue((await controller.start())["ready"])
        before = deepcopy(self.network.calls)
        self.clock.now += 5
        report = controller.report()
        self.assertFalse(report["ready"])
        self.assertEqual(report["state"], "waiting_ready")
        self.assertFalse(controller._failed, "A cache read must not perform async failure/cleanup.")
        self.assertEqual(self.network.calls, before)

    async def test_readiness_expires_before_the_control_lease(self):
        for node in self.ids:
            for action in ("commit", "status", "heartbeat"):
                self.network.corrupt[(node, action)] = {"desktop_ready_remaining": 0.8}
        controller = self.controller()
        self.assertTrue((await controller.start())["ready"])
        self.clock.now += 0.81
        self.assertFalse(controller.report()["ready"])
        self.assertTrue(all(row["lease_deadline"] > self.clock() for row in controller._records.values()))
        self.assertTrue((await controller.status())["ready"])

    async def test_expired_or_invalid_readiness_ttl_cannot_confirm_ready(self):
        for ttl in (0, -1, True, float("nan"), float("inf"), 2.01):
            with self.subTest(ttl=ttl):
                self.network = Network(self.ids, self.clock)
                self.network.corrupt[(self.ids[0], "commit")] = {"desktop_ready_remaining": ttl}
                report = await self.controller().start()
                self.assertFalse(report["ready"])
                self.assertEqual(report["state"], "failed")

    async def test_cached_report_is_not_ready_during_partially_completed_status(self):
        controller = self.controller()
        await controller.start()
        node, blocked = self.ids[:2]
        self.network.ready[node] = False
        entered, release = asyncio.Event(), asyncio.Event()
        self.network.gates[(blocked, "status")] = entered, release
        refreshing = asyncio.create_task(controller.status())
        try:
            await entered.wait()
            await self.until(lambda: controller._records[node]["status"]["desktop_ready"] is False)
            report = controller.report()
            self.assertFalse(report["ready"])
            self.assertEqual(report["state"], "waiting_ready")
            self.assertFalse(controller._failed)
            self.assertFalse(any(request["action"] == "stop_session" for _, request in self.network.calls))
        finally:
            release.set()
        self.assertEqual((await refreshing)["state"], "failed")

    async def test_status_calls_cannot_overtake_one_peers_older_readiness_reply(self):
        node = self.ids[0]
        self.network.ready[node] = False
        controller = self.controller()
        self.assertEqual((await controller.start())["state"], "waiting_ready")
        entered, release = asyncio.Event(), asyncio.Event()
        self.network.gates[(node, "status")] = entered, release
        older = asyncio.create_task(controller.status())
        await entered.wait()
        calls_before = sum(peer == node and request["action"] == "status" for peer, request in self.network.calls)
        self.network.ready[node] = True
        newer = asyncio.create_task(controller.status())
        try:
            await self.until(lambda: sum(peer == self.ids[1] and request["action"] == "status"
                                        for peer, request in self.network.calls) >= 3)
            self.assertEqual(sum(peer == node and request["action"] == "status" for peer, request in self.network.calls), calls_before)
        finally:
            release.set()
        self.assertNotEqual((await older)["state"], "failed")
        self.assertTrue((await newer)["ready"])
        self.assertFalse(any(request["action"] == "stop_session" for _, request in self.network.calls))

    async def test_old_status_cannot_overwrite_a_later_confirmed_heartbeat(self):
        node = self.ids[0]
        controller = self.controller()
        await controller.start()
        entered, release = asyncio.Event(), asyncio.Event()
        self.network.gates[(node, "status")] = entered, release
        refreshing = asyncio.create_task(controller.status())
        await entered.wait()
        self.clock.now += 1
        renewing = asyncio.create_task(controller.heartbeat())
        try:
            await self.until(lambda: all(self.network.deadlines[peer] == 106 for peer in self.ids[1:]))
            self.assertEqual(self.network.deadlines[node], 105)
            self.assertFalse(any(peer == node and request["action"] == "heartbeat" for peer, request in self.network.calls))
        finally:
            release.set()
        self.assertNotEqual((await refreshing)["state"], "failed")
        self.assertTrue((await renewing)["ready"])
        self.assertEqual(controller._records[node]["lease_deadline"], 106)
        self.clock.now = 105.1
        self.assertTrue(controller.report()["ready"])
        self.assertFalse(any(request["action"] == "stop_session" for _, request in self.network.calls))

    async def test_rejected_prepare_and_lost_commit_ack_rollback_every_peer(self):
        for action, failure in (("prepare", "reject"), ("commit", "lost_ack")):
            self.network = Network(self.ids, self.clock)
            self.network.failures[(self.ids[1], action)] = failure
            controller = self.controller()
            report = await controller.start()
            self.assertEqual(report["state"], "failed")
            self.assertEqual(report["nodes"][self.ids[1]]["error"]["phase"], action)
            self.assert_scoped_cleanup(controller)
            if action == "prepare":
                self.assertFalse(any(request["action"] == "commit" for _, request in self.network.calls))
            self.assertTrue(all(state == "stopped" for state in self.network.states.values()))

    async def test_offline_peer_does_not_short_circuit_cleanup_or_hide_errors(self):
        self.network.offline.add(self.ids[1])
        controller = self.controller()
        report = await controller.start()
        self.assertEqual(report["state"], "failed")
        self.assertFalse(report["cleanup_complete"])
        self.assertIsNotNone(report["nodes"][self.ids[1]]["stop_error"])
        self.assert_scoped_cleanup(controller)
        self.assertTrue(all(state == "stopped" for state in self.network.states.values()))

    async def test_delayed_heartbeat_requires_fresh_readiness_for_all_running_peers(self):
        for elapsed, recovered, all_ready in ((2, True, True), (5, False, True), (2, True, False)):
            with self.subTest(elapsed=elapsed, all_ready=all_ready):
                self.clock.now = 100
                self.network = Network(self.ids, self.clock)
                self.network.ready[self.ids[-1]] = all_ready
                original = self.network.status

                def status(node):
                    reply = original(node)
                    if reply["desktop_ready"]:
                        reply["desktop_ready_remaining"] = 1.5
                    return reply

                self.network.status = status
                controller = self.controller(timeout=0.25)
                self.assertEqual((await controller.start())["ready"], all_ready)
                node, *peers = self.ids
                entered, release = asyncio.Event(), asyncio.Event()
                self.network.gates[(node, "heartbeat")] = entered, release
                self.network.calls.clear()
                task = asyncio.create_task(controller.heartbeat())
                try:
                    await entered.wait()
                    await self.until(lambda: all(any(peer == other and request["action"] == "heartbeat"
                                                     for peer, request in self.network.calls) for other in peers))
                    await asyncio.sleep(0.30)
                    self.clock.now += elapsed
                    self.assertFalse(controller.report()["ready"])
                    del self.network.gates[(node, "heartbeat")]
                finally:
                    release.set()

                report = await task
                self.assertEqual(report["ready"], recovered and all_ready)
                self.assertEqual(report["state"], ("ready" if all_ready else "waiting_ready") if recovered else "failed")
                self.assertEqual([request["action"] for peer, request in self.network.calls
                                  if peer == node and request["action"] != "stop_session"],
                                 ["heartbeat", "heartbeat"] if recovered else ["heartbeat"])
                self.assertEqual({peer for peer, request in self.network.calls if request["action"] == "status"},
                                 set(peers) if recovered and all_ready else set())
                if not recovered:
                    self.assert_scoped_cleanup(controller)

    async def test_heartbeat_failure_expiry_and_readiness_loss_never_resume(self):
        for failure in ("expiry", "offline", "readiness"):
            self.network = Network(self.ids, self.clock)
            controller = self.controller()
            self.assertTrue((await controller.start())["ready"])
            if failure == "expiry":
                self.clock.now += 5
                report = await controller.heartbeat()
            elif failure == "offline":
                self.network.offline.add(self.ids[0])
                report = await controller.heartbeat()
            else:
                self.network.ready[self.ids[0]] = False
                report = await controller.status()
            self.assertEqual(report["state"], "failed")
            self.assert_scoped_cleanup(controller)
            self.network.offline.clear()
            self.network.ready = dict.fromkeys(self.ids, True)
            self.assertFalse((await controller.status())["ready"])
            with self.assertRaises(ValueError):
                await controller.heartbeat()

    async def test_session_instance_revision_and_local_identity_are_bound_to_acks(self):
        for field, value in (("session_id", str(uuid4())), ("instance", str(uuid4())),
                             ("revision", "f" * 64), ("local_id", str(uuid4()))):
            self.network = Network(self.ids, self.clock)
            self.network.corrupt[(self.ids[1], "commit")] = {field: value}
            controller = self.controller()
            self.assertEqual((await controller.start())["state"], "failed")
            self.assert_scoped_cleanup(controller)

    async def test_expired_delayed_reply_cannot_report_ready(self):
        entered, release = asyncio.Event(), asyncio.Event()
        self.network.gates[(self.ids[1], "status")] = entered, release
        controller = self.controller()
        starting = asyncio.create_task(controller.start())
        await entered.wait()
        self.clock.now += 6
        release.set()
        self.assertEqual((await starting)["state"], "failed")
        self.assert_scoped_cleanup(controller)

    async def test_heartbeat_and_stop_are_independent_of_blocked_startup(self):
        entered, release = asyncio.Event(), asyncio.Event()
        self.network.gates[(self.ids[1], "prepare")] = entered, release
        controller = self.controller()
        starting = asyncio.create_task(controller.start())
        await entered.wait()
        await self.until(lambda: sum(record["prepared"] for record in controller._records.values()) == 2)
        await controller.heartbeat()
        self.assertTrue(any(request["action"] == "heartbeat" for _, request in self.network.calls))
        stopped = await controller.stop()
        self.assertEqual(stopped["state"], "stopped")
        release.set()
        self.assertFalse((await starting)["ready"])
        self.assertFalse(any(request["action"] == "commit" for _, request in self.network.calls))

    async def test_timeout_or_task_cancel_rolls_back_without_retrying_start(self):
        for cancel in (False, True):
            self.network = Network(self.ids, self.clock)
            entered, release = asyncio.Event(), asyncio.Event()
            self.network.gates[(self.ids[1], "prepare")] = entered, release
            controller = self.controller(timeout=0.1)
            task = asyncio.create_task(controller.start())
            await entered.wait()
            if cancel:
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
            else:
                self.assertEqual((await task)["state"], "failed")
            self.assert_scoped_cleanup(controller)
            self.assertEqual(sum(request["action"] == "prepare" for _, request in self.network.calls), 3)
            self.assertFalse(any(request["action"] == "commit" for _, request in self.network.calls))

    async def test_old_origin_stop_cannot_stop_a_new_session(self):
        controller = self.controller()
        await controller.start()
        node = self.ids[0]
        other = str(uuid4())
        self.network.plans[node]["session_id"] = other
        self.network.states[node] = "prepared"
        report = await controller.stop()
        self.assertFalse(report["ready"])
        self.assertIsNotNone(report["nodes"][node]["stop_error"])
        self.assertEqual(self.network.plans[node]["session_id"], other)
        self.assertEqual(self.network.states[node], "prepared")
        self.assert_scoped_cleanup(controller)

    async def test_stop_does_not_wait_for_heartbeat_or_adopt_its_late_active_ack(self):
        controller = self.controller()
        await controller.start()
        entered, release = asyncio.Event(), asyncio.Event()
        self.network.gates[(self.ids[0], "heartbeat")] = entered, release
        renewing = asyncio.create_task(controller.heartbeat())
        await entered.wait()
        self.assertEqual((await controller.stop())["state"], "stopped")
        release.set()
        report = await renewing
        self.assertEqual(report["state"], "stopped")
        self.assertFalse(report["ready"])
        self.assertTrue(all(record["status"]["state"] == "stopped" for record in report["nodes"].values()))

    async def test_stop_bypasses_status_lock_and_queued_heartbeat_on_that_peer(self):
        node = self.ids[0]
        controller = self.controller(timeout=5)
        await controller.start()
        entered, release = asyncio.Event(), asyncio.Event()
        self.network.gates[(node, "status")] = entered, release
        refreshing = asyncio.create_task(controller.status())
        await entered.wait()
        renewing = asyncio.create_task(controller.heartbeat())
        try:
            await self.until(lambda: all(any(peer == other and request["action"] == "heartbeat"
                                            for peer, request in self.network.calls) for other in self.ids[1:]))
            self.assertFalse(any(peer == node and request["action"] == "heartbeat" for peer, request in self.network.calls))
            # Stop must reach the peer while the status RPC still holds its lock.
            stopped = await asyncio.wait_for(controller.stop(), timeout=2)
            self.assertEqual(stopped["state"], "stopped")
            self.assert_scoped_cleanup(controller)
            self.assertFalse(refreshing.done())
            self.assertFalse(renewing.done())
        finally:
            release.set()
        self.assertEqual((await refreshing)["state"], "stopped")
        self.assertEqual((await renewing)["state"], "stopped")

    async def test_control_budget_includes_waiting_for_one_peer_lock(self):
        node = self.ids[0]
        controller = self.controller(timeout=0.1)
        await controller.start()
        lock = controller._node_locks[node]
        await lock.acquire()
        try:
            report = await controller.heartbeat()
            self.assertEqual(report["state"], "failed")
            self.assertIn("queue timeout", report["nodes"][node]["error"]["message"])
            self.assertFalse(any(peer == node and request["action"] == "heartbeat" for peer, request in self.network.calls))
            self.assert_scoped_cleanup(controller)
        finally:
            lock.release()

    async def test_plan_is_frozen_and_remote_platform_paths_are_not_probed(self):
        self.commands[self.ids[1]] = [{"name": "input", "argv": [r"C:\external\engine.exe"], "cwd": r"C:\external"}]
        controller = self.controller()
        planned = controller.prepared_plan()
        planned["nodes"][self.ids[1]]["commands"].clear()
        self.commands[self.ids[0]].clear()
        self.assertTrue(controller.prepared_plan()["nodes"][self.ids[0]]["commands"])
        self.assertTrue(controller.prepared_plan()["nodes"][self.ids[1]]["commands"])
        self.assertEqual(self.network.calls, [])


class FaultableHandler(desktop_supervisor.Handler):
    """Run the real handler; optionally lose only an accepted commit's reply."""

    def handle(self):
        reader, writer = self.rfile, self.wfile
        handler = self
        action, dropping = None, False

        class Reader:
            def __getattr__(self, name):
                return getattr(reader, name)

            def readline(self, *args):
                nonlocal action
                line = reader.readline(*args)
                try:
                    request = json.loads(line)
                    action = request.get("action") if isinstance(request, dict) else None
                except ValueError:
                    pass
                return line

        class Writer:
            def __getattr__(self, name):
                return getattr(writer, name)

            def write(self, data):
                nonlocal dropping
                delay = getattr(handler.server, "status_reply_delay", 0)
                if action == "status" and delay:
                    handler.server.status_reply_delay = 0
                    Event().wait(delay)  # Test-only latency after the real handler accepts a request.
                if action == "commit" and handler.server.drop_commit_ack and json.loads(data).get("ok") is True:
                    handler.server.drop_commit_ack = False
                    handler.server.commit_ack_lost.set()
                    dropping = True
                if dropping:
                    raise BrokenPipeError("Synthetic lost commit acknowledgment")
                return writer.write(data)

        self.rfile, self.wfile = Reader(), Writer()
        super().handle()


class LocalIpcCluster:
    """Three authenticated loopback endpoints, with all files below one TEMP root."""

    # These are startup/control tests, not guardian wall-clock expiry tests.
    # Hosted Windows scheduling must not consume a separate subsecond OS lease.
    CONTROL_TIMEOUT = 5

    def __init__(self, ids):
        self.stack = ExitStack()
        self.root = Path(self.stack.enter_context(TemporaryDirectory(prefix="vincula-coordinator-ipc-")))
        self.supervisors, self.servers, self.threads, self.directories, self.calls = {}, {}, {}, {}, []
        try:
            for node in ids:
                directory = self.root / node
                self.stack.enter_context(desktop_supervisor.owner_lock(directory))
                supervisor = desktop_supervisor.Supervisor(directory, lease_seconds=2.5, guardian_lease=5)
                self.supervisors[node] = supervisor
                self.stack.callback(supervisor.close)
                server = desktop_supervisor.Server(("127.0.0.1", 0), FaultableHandler)
                self.servers[node] = server
                server.token, server.supervisor = secrets.token_hex(32), supervisor
                server.drop_commit_ack, server.commit_ack_lost = False, Event()
                desktop_supervisor.atomic_json(directory / "endpoint.json", {
                    "port": server.server_address[1], "token": server.token, "instance": supervisor.instance})
                self.directories[node] = directory
                self.stack.callback(server.server_close)
                thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
                self.threads[node] = thread
                thread.start()
                self.stack.callback(thread.join, timeout=2)
                self.stack.callback(server.shutdown)
        except BaseException:
            self.stack.close()
            raise

    async def rpc(self, node, request):
        # The standard local client reads the private token on its destination.
        # No token, pin or endpoint secret is passed to the coordinator.
        return await asyncio.to_thread(desktop_supervisor.request, self.directories[node], request,
                                       timeout=self.CONTROL_TIMEOUT)

    async def transport(self, node, request):
        self.calls.append((node, deepcopy(request)))
        return await self.rpc(node, request)

    async def disconnect(self, node):
        await asyncio.to_thread(self.servers[node].shutdown)
        self.servers[node].server_close()
        self.threads[node].join(timeout=2)

    async def close(self):
        await asyncio.to_thread(self.stack.close)
        if any(thread.is_alive() for thread in self.threads.values()):
            raise AssertionError("A temporary IPC server thread survived cleanup.")
        if self.root.exists():
            raise AssertionError("The temporary IPC namespace survived cleanup.")


class IpcClock:
    """Control in-process supervisor/coordinator time, never guardian OS time.

    Supervisor startup/readiness clocks share this frozen time as well as leases.
    TCP, asyncio timeouts, monitor threads and child processes remain real; these
    tests qualify expiry ordering, not wall-clock startup/lease timing. Resume
    monotonic progress before cleanup so bounded supervisor close still expires.
    """

    def __init__(self):
        self.lock = Lock()
        self.now, self.resumed_at = 100.0, None

    def __call__(self):
        with self.lock:
            return self.now + (monotonic() - self.resumed_at if self.resumed_at is not None else 0)

    def advance(self, seconds):
        with self.lock:
            if self.resumed_at is not None or seconds < 0:
                raise ValueError("Advance only a frozen clock forwards.")
            self.now += seconds

    def resume(self):
        with self.lock:
            if self.resumed_at is None:
                self.resumed_at = monotonic()


class RealSupervisorTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.ids, self.registry, self.revisions, self.commands = topology()
        self.clock = IpcClock()
        clock_patch = patch.object(desktop_supervisor, "monotonic", self.clock)
        clock_patch.start()
        self.addCleanup(clock_patch.stop)
        self.cluster = LocalIpcCluster(self.ids)
        self.addAsyncCleanup(self.close_cluster)
        self.controller = coordinator.DesktopCoordinator(self.registry, self.revisions, self.commands,
                                                         self.cluster.transport, timeout=self.cluster.CONTROL_TIMEOUT,
                                                         clock=self.clock)

    async def close_cluster(self):
        self.clock.resume()
        await self.cluster.close()

    async def until(self, predicate, attempts=200):
        for _ in range(attempts):
            if predicate():
                return
            await asyncio.sleep(0.02)
        self.fail("The isolated IPC session did not reach its expected terminal state.")

    def startup_diagnostics(self, report, phase):
        observed = {}
        for node, supervisor in self.cluster.supervisors.items():
            if not supervisor.lock.acquire(timeout=0.2):
                observed[node] = {"status": "Local supervisor lock remained busy."}
                continue
            try:
                observed[node] = {"status": supervisor.status(),
                                  "component_errors": [str(job.get("error"))[:1000] for job in supervisor.jobs]}
            finally:
                supervisor.lock.release()
            logs = {}
            for path in self.cluster.directories[node].glob("*/synthetic/guardian.log"):
                with path.open("rb") as stream:
                    stream.seek(0, 2)
                    stream.seek(max(0, stream.tell() - 2048))
                    logs[path.name] = stream.read(2048).decode("utf-8", errors="replace")
            observed[node]["guardian_logs"] = logs
        # Do not dump endpoint/specification files or heartbeat tokens.
        return json.dumps({"phase": phase, "coordinator": report, "supervisors": observed}, ensure_ascii=True)

    def assert_startup_live(self, report, phase):
        if report["state"] == "failed":
            self.fail("Original IPC startup failure: " + self.startup_diagnostics(report, phase))
        self.assertFalse(report["ready"], "Actual supervisors always report desktop_ready=False here.")

    async def start_running(self):
        report = await self.controller.start()
        self.assert_startup_live(report, "start")
        deadline = monotonic() + 10
        while not all(record["status"]["state"] == "running" for record in report["nodes"].values()):
            if monotonic() >= deadline:
                self.fail("IPC startup did not complete: " + self.startup_diagnostics(report, "running"))
            await asyncio.sleep(0.02)
            report = await self.controller.status()
            self.assert_startup_live(report, "status")
            # The shared clock is frozen. A startup heartbeat cannot extend its
            # lease, and would add unrelated real control/ACL work to readiness.
        self.assertTrue(all(supervisor.status()["state"] == "running" for supervisor in self.cluster.supervisors.values()))
        self.assertEqual([request["action"] for _, request in self.cluster.calls[:3]], ["prepare"] * 3)
        self.assertTrue(all("token" not in request for _, request in self.cluster.calls))

    async def test_fixture_startup_allows_slow_control_without_changing_expiry_or_renewing(self):
        # Delay an actual TCP status reply beyond the old 1s RPC budget.
        self.cluster.servers[self.ids[0]].status_reply_delay = 1.1
        delayed = []
        class DelayedFirstHeartbeat:
            def __init__(self, stream):
                self.stream, self.sent = stream, False

            def sendto(self, *args):
                if not self.sent:
                    self.sent = True
                    started = monotonic()
                    # The guardian is already running and its OS clock is real.
                    # Exceed the previous 0.7s lease before the first datagram.
                    Event().wait(1.1)
                    delayed.append(monotonic() - started)
                return self.stream.sendto(*args)

            def close(self):
                self.stream.close()

        for supervisor in self.cluster.supervisors.values():
            supervisor.heartbeat_socket = DelayedFirstHeartbeat(supervisor.heartbeat_socket)
        await self.start_running()
        self.assertEqual(self.clock(), 100)
        self.assertEqual(len(delayed), 3)
        self.assertTrue(all(seconds >= 1 for seconds in delayed))
        self.assertEqual(self.cluster.servers[self.ids[0]].status_reply_delay, 0)
        self.assertTrue(all(supervisor.status()["lease_remaining"] == 2.5 for supervisor in self.cluster.supervisors.values()))
        self.assertTrue(all(job["process"].poll() is None and not job["finished"]
                            for supervisor in self.cluster.supervisors.values() for job in supervisor.jobs),
                        "Every original guardian must survive the delayed first heartbeat.")
        self.assertFalse(any(request["action"] == "heartbeat" for _, request in self.cluster.calls))
        await self.finish_stop()

    async def test_fixture_reports_original_start_failure_without_attempting_heartbeat_resume(self):
        transport = self.controller.transport
        rejected = self.ids[0]
        async def rejected_control(node, request):
            if node == rejected and request["action"] == "prepare":
                return {"ok": False, "error": "deliberate original prepare rejection"}
            return await transport(node, request)
        self.controller.transport = rejected_control
        with self.assertRaisesRegex(AssertionError, "deliberate original prepare rejection") as failure:
            await self.start_running()
        self.assertIn('"phase": "prepare"', str(failure.exception))
        self.assertIn('"supervisors"', str(failure.exception))
        self.assertFalse(any(request["action"] == "heartbeat" for _, request in self.cluster.calls))

    async def finish_stop(self):
        await self.controller.stop()
        for _ in range(100):
            report = await self.controller.status()
            if report["cleanup_complete"]:
                return report
            await asyncio.sleep(0.02)
        self.fail("IPC cleanup remained unconfirmed.")

    async def test_three_real_supervisors_never_infer_ready_and_stop_is_scoped(self):
        await self.start_running()
        self.assertEqual((await self.finish_stop())["state"], "stopped")
        node = self.ids[0]
        replacement = self.controller.prepared_plan()["nodes"][node]
        replacement["session_id"] = str(uuid4())
        self.assertTrue((await self.cluster.rpc(node, {"action": "prepare", "plan": replacement}))["ok"])
        old = await self.cluster.rpc(node, {"action": "stop_session", "session_id": self.controller.session_id})
        self.assertFalse(old["ok"])
        await self.controller.stop()
        current = await self.cluster.rpc(node, {"action": "status"})
        self.assertEqual(current["session"]["state"], "prepared")
        self.assertEqual(current["session"]["session_id"], replacement["session_id"])
        self.assertFalse(self.cluster.supervisors[node].stop_event.is_set())
        self.assertFalse(any(request["action"] in {"stop", "shutdown"} for _, request in self.cluster.calls))

    async def test_origin_loss_expires_three_real_supervisors_without_resume(self):
        await self.start_running()
        instances = {node: supervisor.instance for node, supervisor in self.cluster.supervisors.items()}
        calls = deepcopy(self.cluster.calls)
        # No caller heartbeat task remains. Only autonomous destination monitors run.
        self.clock.advance(2.49)
        self.assertTrue(all(supervisor.status()["state"] == "running"
                            and supervisor.status()["lease_remaining"] > 0
                            for supervisor in self.cluster.supervisors.values()))
        self.assertEqual(self.cluster.calls, calls)
        self.clock.advance(0.02)
        await self.until(lambda: all(supervisor.status()["state"] == "expired"
                                    for supervisor in self.cluster.supervisors.values()))
        self.assertEqual(self.cluster.calls, calls, "Expiry must not depend on a caller status or Stop request.")
        self.assertEqual((await self.controller.status())["state"], "failed")
        with self.assertRaisesRegex(ValueError, "cannot renew leases or resume"):
            await self.controller.heartbeat()
        for node in self.ids:
            reply = await self.cluster.rpc(node, {"action": "heartbeat", "session_id": self.controller.session_id})
            self.assertFalse(reply["ok"], "An expired destination must reject renewal of the old session.")
            status = self.cluster.supervisors[node].status()
            self.assertEqual(status["instance"], instances[node])
            self.assertEqual(status["session_id"], self.controller.session_id)
            self.assertEqual(status["state"], "expired")
        self.assertEqual(sum(request["action"] == "prepare" for _, request in self.cluster.calls), 3)
        self.assertEqual(sum(request["action"] == "commit" for _, request in self.cluster.calls), 3)

    async def test_three_real_handlers_reject_unauthenticated_control(self):
        def wrong_token(node):
            port = json.loads((self.cluster.directories[node] / "endpoint.json").read_text())["port"]
            with socket.create_connection(("127.0.0.1", port), timeout=1) as connection:
                connection.sendall(b'{"action":"status","token":"incorrect-test-token"}\n')
                with connection.makefile("rb") as reader:
                    return json.loads(reader.readline())

        for node in self.ids:
            self.assertTrue((await self.cluster.rpc(node, {"action": "status"}))["ok"])
            self.assertFalse((await asyncio.to_thread(wrong_token, node))["ok"])

    async def test_real_commit_ack_loss_rolls_back_all_three_network_endpoints(self):
        node = self.ids[1]
        self.cluster.servers[node].drop_commit_ack = True
        report = await self.controller.start()
        self.assertTrue(self.cluster.servers[node].commit_ack_lost.is_set())
        self.assertEqual(report["state"], "failed")
        self.assertEqual(report["nodes"][node]["error"]["phase"], "commit")
        self.assertEqual({peer for peer, request in self.cluster.calls if request["action"] == "stop_session"}, set(self.ids))
        await self.until(lambda: all(supervisor.status()["state"] == "stopped" for supervisor in self.cluster.supervisors.values()))
        report = await self.controller.status()
        self.assertTrue(report["cleanup_complete"])
        self.assertFalse(report["ready"])

    async def test_network_loss_stops_reachable_peers_and_offline_peer_expires(self):
        await self.start_running()
        offline = self.ids[1]
        await self.cluster.disconnect(offline)
        report = await self.controller.heartbeat()
        self.assertEqual(report["state"], "failed")
        self.assertIsNotNone(report["nodes"][offline]["stop_error"])
        self.assertFalse(report["cleanup_complete"])
        self.clock.advance(2.51)
        await self.until(lambda: all(self.cluster.supervisors[node].status()["state"] in coordinator.TERMINAL for node in self.ids))
        self.assertEqual(self.cluster.supervisors[offline].status()["state"], "expired")
        self.assertEqual({peer for peer, request in self.cluster.calls if request["action"] == "stop_session"}, set(self.ids))


if __name__ == "__main__":
    unittest.main()
