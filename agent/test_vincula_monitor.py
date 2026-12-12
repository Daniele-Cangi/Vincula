import asyncio
from http.client import HTTPConnection
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event, Thread
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import vincula_monitor as monitor


class MonitorTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "win32", "requires a Windows process handle")
    def test_owner_exit_shuts_down_only_after_the_launcher_exits(self):
        stop, shutdown = Event(), Event()
        command = [sys.executable, "-IB", "-c", "import sys; sys.stdin.buffer.read(1)"]
        with subprocess.Popen(command, stdin=subprocess.PIPE, creationflags=subprocess.CREATE_NO_WINDOW) as parent:
            watcher = Thread(target=monitor.watch_windows_owner, args=(parent.pid, stop, shutdown.set))
            watcher.start()
            try:
                self.assertFalse(shutdown.wait(.3))
                parent.stdin.close()
                self.assertEqual(parent.wait(6), 0)
                self.assertTrue(shutdown.wait(6))
            finally:
                stop.set()
                watcher.join(6)
            self.assertFalse(watcher.is_alive())

    def test_history_rejects_an_unverified_executable_before_starting_it(self):
        with TemporaryDirectory() as temporary, patch.object(monitor.subprocess, "Popen") as start:
            assets = Path(temporary).resolve()
            executable = assets / "prometheus" / "prometheus.exe"
            executable.parent.mkdir()
            executable.write_bytes(b"Unverified executable")
            with self.assertRaisesRegex(ValueError, "differs from the offline Monitor package"):
                monitor.start_history(assets, None, None, monitor.History(), "test", 12345, None)
            start.assert_not_called()

    def test_history_queries_the_stable_instance(self):
        history = monitor.History()
        history.port = 19090
        history.credential = "Basic test"
        history.process = SimpleNamespace(poll=lambda: None)

        def capture(request, timeout):
            query = parse_qs(urlsplit(request.full_url).query)["query"]
            self.assertEqual(query, ['vincula_node_cpu_percent{instance="vincula-monitor"}'])
            self.assertEqual(request.get_header("Authorization"), "Basic test")
            from io import BytesIO

            return BytesIO(b'{"status":"success","data":{"result":[]}}')

        history.http = SimpleNamespace(open=capture)
        self.assertTrue(history.read("cpu", 900)["available"])

    def test_reads_existing_core_once_and_distinguishes_zero_stale_and_unreachable(self):
        state = SimpleNamespace(
            request_round_trip_seconds=0.1, job_counts={"running": 2},
            mode="full", native_execution_enabled=True,
            declared_consumption={"jobs": 3, "cpu_millis": 1250, "memory_bytes": 2048},
            policy=SimpleNamespace(max_jobs=4),
            network_counters=None,
            core_storage=SimpleNamespace(model_dump=lambda: {"total_bytes": 2048, "free_bytes": 512, "used_bytes": 1024}),
            worker=SimpleNamespace(fresh=True, observation_fresh=True, observation=SimpleNamespace(
                memory_total_bytes=1024, memory_available_bytes=512, observed_at=10, cpu_percent=0,
                gpus=[SimpleNamespace(vram_total_bytes=8192, vram_available_bytes=6144)])),
        )
        stale = SimpleNamespace(**vars(state))
        stale.worker = SimpleNamespace(**vars(state.worker))
        stale.worker.observation_fresh = False
        stale.core_storage = None
        route = SimpleNamespace(configured=lambda: True)
        ids = ["fresh", "stale", "offline"]
        rows = [SimpleNamespace(node_id=node, label=node, family="linux", route=route) for node in ids]
        seen = []

        class Error(Exception):
            pass

        async def sample(node):
            seen.append(node)
            if node == "offline":
                raise Error("internal SSH detail")
            return state if node == "fresh" else stale

        core = SimpleNamespace(
            ToolError=Error, registry=lambda: SimpleNamespace(nodes=rows, local_id="fresh"),
            node_resources=sample,
        )
        current = asyncio.run(monitor.collect(core))
        self.assertCountEqual(seen, ids)
        self.assertEqual([row["state"] for row in current], ["fresh", "stale", "unreachable"])
        self.assertEqual(current[0]["access_mode"], "full")
        self.assertTrue(current[0]["native_execution"])
        self.assertTrue(current[1]["worker_fresh"])
        self.assertNotIn("worker_fresh", current[2])
        lines = list(monitor.sample_lines({"nodes": current}))
        self.assertIn('vincula_node_cpu_percent{node_id="fresh"} 0', lines)
        self.assertIn('vincula_node_memory_used_bytes{node_id="fresh"} 512', lines)
        self.assertIn('vincula_node_gpu_observed_devices{node_id="fresh"} 1', lines)
        self.assertIn('vincula_node_vram_used_bytes{node_id="fresh"} 2048', lines)
        self.assertIn('vincula_node_core_round_trip_seconds{node_id="fresh"} 0.1', lines)
        self.assertIn('vincula_node_core_storage_used_bytes{node_id="fresh"} 1024', lines)
        self.assertIn('vincula_node_reserved_jobs{node_id="fresh"} 3', lines)
        self.assertIn('vincula_node_reserved_cpu_millis{node_id="fresh"} 1250', lines)
        self.assertIn('vincula_node_reserved_memory_bytes{node_id="fresh"} 2048', lines)
        self.assertIn('vincula_job_count{node_id="stale",state="queued"} 0', lines)
        self.assertFalse(any('core_storage' in line and 'node_id="stale"' in line for line in lines))
        self.assertIn('vincula_node_reachable{node_id="offline"} 0', lines)
        self.assertFalse(any("internal SSH detail" in line for line in lines))
        self.assertFalse(any('cpu_percent{node_id="stale"}' in line for line in lines))
        cache = monitor.Snapshot(15)
        cache.publish(current)
        cache.publish([], error=True)
        aged = cache.read()
        for field in ("cpu", "gpu", "rtt", "storage", "jobs", "reserved", "worker_fresh",
                      "access_mode", "native_execution"):
            self.assertIsNone(aged["nodes"][0][field])
        self.assertFalse(any("vram_" in line or "round_trip" in line or "reserved_" in line
                             for line in monitor.sample_lines(aged)))

    def test_network_rates_discard_resets_missing_samples_and_interface_changes(self):
        cache = monitor.Snapshot(15)

        def sample(rx, tx, errors, scope="a"):
            return {"id": "test", "state": "fresh", "network_counters": {
                "interface_set": scope, "rx_bytes": rx, "tx_bytes": tx, "rx_errors": errors, "tx_errors": 0}}

        with patch.object(monitor, "monotonic", side_effect=[10, 25, 40, 55, 70, 85, 100, 145, 160]):
            cache.publish([sample(100, 200, 1)])
            self.assertIsNone(cache.read()["nodes"][0].get("network"))
            cache.publish([sample(400, 800, 4)])
            snapshot = cache.read()
            self.assertNotIn("network_counters", snapshot["nodes"][0])
            self.assertEqual(snapshot["nodes"][0]["network"], {
                "rx_bytes_per_second": 20.0, "tx_bytes_per_second": 40.0, "errors_per_second": 0.2})
            self.assertIn('vincula_node_network_rx_bytes_per_second{node_id="test"} 20.0',
                          list(monitor.sample_lines(snapshot)))
            for row in (sample(0, 0, 0), sample(400, 800, 3, "b"),
                        {"id": "test", "state": "unreachable"}, sample(900, 1100, 7, "b")):
                cache.publish([row])
                self.assertIsNone(cache.read()["nodes"][0].get("network"))
            cache.publish([sample(1050, 1250, 7, "b")])
            self.assertEqual(cache.read()["nodes"][0]["network"]["rx_bytes_per_second"], 10.0)
            cache.publish([sample(1200, 1400, 7, "b")])
            self.assertIsNone(cache.read()["nodes"][0].get("network"))
            cache.publish([], error=True)
            cache.publish([sample(1350, 1550, 7, "b")])
            self.assertIsNone(cache.read()["nodes"][0].get("network"))

    def test_missing_gpu_memory_keeps_a_device_count_without_fake_vram(self):
        self.assertIsNone(monitor.gpu_summary(None))
        self.assertEqual(monitor.gpu_summary([]), {"observed_devices": 0, "vram_total": None, "vram_used": None})
        devices = [SimpleNamespace(vram_total_bytes=8192, vram_available_bytes=4096),
                   SimpleNamespace(vram_total_bytes=None, vram_available_bytes=None)]
        gpu = monitor.gpu_summary(devices)
        self.assertEqual(gpu, {"observed_devices": 2, "vram_total": None, "vram_used": None})
        self.assertEqual(list(monitor.sample_lines({"nodes": [{"id": "test", "state": "fresh", "gpu": gpu}]}))[-1],
                         'vincula_node_gpu_observed_devices{node_id="test"} 2')

    def test_snapshot_uses_bearer_and_remains_available_without_history(self):
        state = monitor.Snapshot(15)
        state.publish([{"id": "test", "state": "fresh", "cpu": 12}])
        token = "pilot-token"
        with monitor.MonitorServer(0, Path.cwd(), state, monitor.History(), token) as server:
            worker = Thread(target=server.serve_forever)
            worker.start()
            try:
                with self._connection(server) as client:
                    client.request("GET", "/api/snapshot")
                    response = client.getresponse()
                    self.assertEqual(response.status, 401)
                    response.read()
                    auth = {"Authorization": f"Bearer {token}"}
                    client.request("GET", "/api/snapshot", headers={**auth, "Host": "example.org"})
                    response = client.getresponse()
                    self.assertEqual(response.status, 403)
                    response.read()
                    client.request("GET", "/api/history?metric=cpu", headers=auth)
                    response = client.getresponse()
                    self.assertIn(b'"available": false', response.read())
                    client.request("GET", "/api/snapshot", headers=auth)
                    self.assertIn(b'"cpu": 12', client.getresponse().read())
            finally:
                server.shutdown()
                worker.join()

    @staticmethod
    def _connection(server):
        from contextlib import closing

        return closing(HTTPConnection("127.0.0.1", server.server_port, timeout=2))
