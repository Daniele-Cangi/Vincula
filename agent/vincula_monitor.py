# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later
"""Poll existing Core resource snapshots and expose a local operator dashboard."""

import argparse
import asyncio
from base64 import b64encode
from hashlib import sha256
from hmac import compare_digest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
from threading import Event, Lock, Thread
from time import monotonic, time
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
from uuid import uuid4


PAGE_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/dashboard.css": ("dashboard.css", "text/css; charset=utf-8"),
    "/dashboard.js": ("dashboard.js", "text/javascript; charset=utf-8"),
    "/vendor/echarts.min.js": ("vendor/echarts.min.js", "text/javascript; charset=utf-8"),
}
MEASUREMENTS = {
    "cpu": "vincula_node_cpu_percent",
    "memory": "vincula_node_memory_used_bytes",
    "vram": "vincula_node_vram_used_bytes",
    "rtt": "vincula_node_core_round_trip_seconds",
    "storage": "vincula_node_core_storage_used_bytes",
    "reserved": "vincula_node_reserved_jobs",
    "rx": "vincula_node_network_rx_bytes_per_second",
    "tx": "vincula_node_network_tx_bytes_per_second",
    "network_errors": "vincula_node_network_errors_per_second",
}
NETWORK_FIELDS = ("rx_bytes", "tx_bytes", "rx_errors", "tx_errors")
INTERVALS = {"15m": 900, "1h": 3600, "6h": 21600, "24h": 86400}
SCRAPE_INSTANCE = "vincula-monitor"
LOOPBACK = "127.0.0.1"
PROMETHEUS_SHA256 = "4713ba0da649481215bce0da364c947d480c24bd11f89c7ca4319c0181e83896"
JOB_STATES = ("pending", "queued", "running", "completed", "failed", "cancelled", "stopping", "unconfirmed")
LOG = logging.getLogger(__name__)


def local_origin(port):
    # Both servers are loopback-only and authenticate requests with local credentials.
    return urlunsplit(("http", f"{LOOPBACK}:{port}", "", "", ""))


class Snapshot:
    def __init__(self, interval):
        self.interval = interval
        self.lock = Lock()
        self.nodes = []
        self.updated = None
        self.error = False
        self.network_baselines = {}
        self.sample_time = None

    def publish(self, nodes, error=False):
        with self.lock:
            self.error = error
            if error:
                self.network_baselines.clear()
                self.sample_time = None
                return
            now = monotonic()
            elapsed = None if self.sample_time is None else now - self.sample_time
            baselines, rows = {}, []
            for node in nodes:
                row = node.copy()
                counters = row.pop("network_counters", None)
                if counters is not None:
                    baselines[node["id"]] = counters
                    previous = self.network_baselines.get(node["id"])
                    if elapsed is not None and 0 < elapsed <= self.interval * 2:
                        row["network"] = network_rates(previous, counters, elapsed)
                rows.append(row)
            self.network_baselines, self.sample_time = baselines, now
            self.nodes, self.updated = rows, time()

    def read(self):
        with self.lock:
            old = self.error or self.updated is None or time() - self.updated > self.interval * 2
            return {"updated_at": self.updated, "interval": self.interval, "collection_error": self.error,
                    "nodes": [{**node, "state": "stale", "cpu": None, "memory_total": None,
                               "memory_used": None, "gpu": None, "rtt": None, "storage": None, "jobs": None,
                               "access_mode": None, "native_execution": None, "worker_fresh": None, "network": None,
                               "reserved": None, "reserved_cpu_millis": None, "reserved_memory_bytes": None}
                              if old and node["state"] in {"fresh", "worker_unavailable", "stale"}
                              else node for node in self.nodes]}


def network_rates(previous, current, elapsed):
    if previous is None or previous["interface_set"] != current["interface_set"]:
        return None
    rx, tx, rx_errors, tx_errors = (current[field] - previous[field] for field in NETWORK_FIELDS)
    if min(rx, tx, rx_errors, tx_errors) < 0:
        return None
    return {"rx_bytes_per_second": rx / elapsed, "tx_bytes_per_second": tx / elapsed,
            "errors_per_second": (rx_errors + tx_errors) / elapsed}


def gpu_summary(devices):
    if devices is None:
        return None
    result = {"observed_devices": len(devices), "vram_total": None, "vram_used": None}
    if devices and all(device.vram_total_bytes is not None and device.vram_available_bytes is not None
                       for device in devices):
        result["vram_total"] = sum(device.vram_total_bytes for device in devices)
        result["vram_used"] = result["vram_total"] - sum(device.vram_available_bytes for device in devices)
    return result


async def collect(core):
    catalog = core.registry()
    limit = asyncio.Semaphore(4)

    async def observe(node):
        row = {"id": node.node_id, "label": node.label, "os": node.family, "state": "unreachable"}
        if node.node_id != catalog.local_id and (node.route is None or not node.route.configured()):
            return {**row, "state": "not_configured"}
        async with limit:
            try:
                status = await core.node_resources(node.node_id)
            except (core.ToolError, OSError, ValueError):
                return row
        return {**row, **resource_fields(status)}

    return await asyncio.gather(*(observe(node) for node in catalog.nodes))


def resource_fields(status):
    worker = status.worker
    usage = status.declared_consumption
    fields = {"rtt": status.request_round_trip_seconds, "jobs": status.job_counts,
              "access_mode": status.mode, "native_execution": status.native_execution_enabled,
              "worker_fresh": bool(worker and worker.fresh),
              "reserved": usage.get("jobs"), "max_jobs": status.policy.max_jobs,
              "reserved_cpu_millis": usage.get("cpu_millis"), "reserved_memory_bytes": usage.get("memory_bytes"),
              "storage": status.core_storage.model_dump() if status.core_storage else None,
              "network_counters": status.network_counters.model_dump() if status.network_counters else None,
              "state": "worker_unavailable"}
    if not worker or not worker.fresh:
        return fields
    sample = worker.observation
    if not sample or not worker.observation_fresh:
        return {**fields, "state": "stale"}
    ram = sample.memory_total_bytes
    available = sample.memory_available_bytes
    return {**fields, "state": "fresh", "observed_at": sample.observed_at, "cpu": sample.cpu_percent,
            "gpu": gpu_summary(sample.gpus), "memory_total": ram,
            "memory_used": ram - available if ram is not None and available is not None else None}


def poll(core, snapshots, stop):
    while not stop.is_set():
        started = monotonic()
        try:
            snapshots.publish(asyncio.run(collect(core)))
        except (OSError, ValueError):
            snapshots.publish([], error=True)
        stop.wait(max(1, snapshots.interval - (monotonic() - started)))


def sample_lines(snapshot):
    for row in snapshot["nodes"]:
        identifier = row["id"].replace("\\", "\\\\").replace('"', '\\"')
        label = f'node_id="{identifier}"'
        ready = row["state"] == "fresh"
        yield f"vincula_node_reachable{{{label}}} {int(row['state'] not in {'unreachable', 'not_configured'})}"
        yield f"vincula_node_sample_fresh{{{label}}} {int(ready)}"
        if ready:
            yield from hardware_sample_lines(row, label)
        if row.get("rtt") is not None:
            yield f"vincula_node_core_round_trip_seconds{{{label}}} {row['rtt']}"
        for field, value in (row.get("storage") or {}).items():
            yield f"vincula_node_core_storage_{field}{{{label}}} {value}"
        for field, value in (row.get("network") or {}).items():
            yield f"vincula_node_network_{field}{{{label}}} {value}"
        yield from workload_sample_lines(row, label)


def workload_sample_lines(row, label):
    jobs = row.get("jobs")
    if jobs is not None:
        for state in JOB_STATES:
            yield f'vincula_job_count{{{label},state="{state}"}} {jobs.get(state, 0)}'
    for metric, field in (("reserved_jobs", "reserved"), ("job_slots", "max_jobs"),
                          ("reserved_cpu_millis", "reserved_cpu_millis"),
                          ("reserved_memory_bytes", "reserved_memory_bytes")):
        value = row.get(field) if jobs is not None else None
        if value is not None:
            yield f"vincula_node_{metric}{{{label}}} {value}"


def hardware_sample_lines(row, label):
    gpu = row.get("gpu") or {}
    metrics = {"cpu_percent": row.get("cpu"), "memory_used_bytes": row.get("memory_used"),
               "memory_total_bytes": row.get("memory_total"), "gpu_observed_devices": gpu.get("observed_devices"),
               "vram_used_bytes": gpu.get("vram_used"), "vram_total_bytes": gpu.get("vram_total")}
    for metric, value in metrics.items():
        if value is not None:
            yield f"vincula_node_{metric}{{{label}}} {value}"


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class History:
    def __init__(self):
        self.port = None
        self.credential = None
        self.process = None
        self.http = build_opener(ProxyHandler({}), NoRedirect())

    def read(self, metric, interval):
        if not self.port or self.process is None or self.process.poll() is not None:
            return {"available": False, "series": []}
        end = int(time())
        step = max(15, interval // 180)
        series = f'{MEASUREMENTS[metric]}{{instance="{SCRAPE_INSTANCE}"}}'
        query = urlencode({"query": series, "start": end - interval,
                           "end": end, "step": step})
        try:
            request = Request(f"{local_origin(self.port)}/api/v1/query_range?{query}",
                              headers={"Authorization": self.credential})
            with self.http.open(request, timeout=3) as reply:
                raw = reply.read(2_000_001)
            payload = json.loads(raw) if len(raw) <= 2_000_000 else {}
            if payload.get("status") == "success":
                return {"available": True, "series": payload["data"]["result"], "step": step}
        except (OSError, ValueError, KeyError):
            pass
        return {"available": False, "series": []}


class MonitorServer(ThreadingHTTPServer):
    def __init__(self, port, assets, snapshots, history, token):
        self.assets, self.snapshots, self.history, self.token = assets, snapshots, history, token
        super().__init__((LOOPBACK, port), Handler)


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(4)

    def log_message(self, _format, *_args):
        # Request logging could include the dashboard route or private query data.
        return None

    def reply(self, body, content_type="application/json", status=200):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; "
                         "object-src 'none'; base-uri 'none'; form-action 'none'")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        port = self.server.server_port
        if self.headers.get("Host") != f"{LOOPBACK}:{port}" or self.headers.get("Origin") not in (None, local_origin(port)):
            self.reply(b"{}", status=403)
            return
        target = urlsplit(self.path)
        if target.path in PAGE_FILES:
            name, content_type = PAGE_FILES[target.path]
            asset = self.server.assets / name
            try:
                self.reply(asset.read_bytes(), content_type)
            except FileNotFoundError:
                self.reply(b"{}", status=404)
            return
        credential = self.headers.get("Authorization", "").encode("latin-1")
        if not compare_digest(credential, b"Bearer " + self.server.token.encode("ascii")):
            self.reply(b"{}", status=401)
            return
        if target.path == "/metrics":
            lines = sample_lines(self.server.snapshots.read())
            self.reply(("\n".join(lines) + "\n").encode(), "text/plain; version=0.0.4; charset=utf-8")
        elif target.path == "/api/snapshot":
            self.reply(json.dumps(self.server.snapshots.read()).encode())
        elif target.path == "/api/history":
            params = parse_qs(target.query, max_num_fields=4) if target.query.count("&") < 4 else {}
            metric, span = params.get("metric", ["cpu"])[0], params.get("span", ["1h"])[0]
            if metric not in MEASUREMENTS or span not in INTERVALS:
                self.reply(b"{}", status=400)
                return
            self.reply(json.dumps(self.server.history.read(metric, INTERVALS[span])).encode())
        else:
            self.reply(b"{}", status=404)


def write_owner_file(storage, path, text):
    temporary = path.with_name(uuid4().hex)
    try:
        with storage._open(temporary, write=True, create=True, private=True) as stream:
            stream.write(text.encode("utf-8"))
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def own_windows_child(child):
    import win32api
    import win32con
    import win32job

    job = win32job.CreateJobObject(None, "Vincula-Monitor-" + uuid4().hex)
    try:
        limits = win32job.QueryInformationJobObject(job, win32job.JobObjectExtendedLimitInformation)
        limits["BasicLimitInformation"]["LimitFlags"] |= win32job.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        win32job.SetInformationJobObject(job, win32job.JobObjectExtendedLimitInformation, limits)
        process = win32api.OpenProcess(win32con.PROCESS_SET_QUOTA | win32con.PROCESS_TERMINATE, False, child.pid)
        try:
            win32job.AssignProcessToJobObject(job, process)
        finally:
            process.Close()
        return job
    except Exception:
        job.Close()
        raise


def start_history(assets, state, storage, history, token, server_port, args):
    executable = assets / "prometheus" / "prometheus.exe"
    if executable.is_symlink() or executable.resolve() != executable:
        raise ValueError("The Prometheus executable must be the installed Monitor asset.")
    digest = sha256()
    with executable.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    if digest.hexdigest() != PROMETHEUS_SHA256:
        raise ValueError("The Prometheus executable differs from the offline Monitor package.")
    import bcrypt

    configuration = state / "prometheus.json"
    web_config = state / "prometheus-web.json"
    credential = state / "scrape.token"
    password = secrets.token_urlsafe(32).encode("ascii")
    hashed_password = bcrypt.hashpw(password, bcrypt.gensalt()).decode("ascii")
    write_owner_file(storage, web_config, json.dumps({"basic_auth_users": {"vincula": hashed_password}}))
    write_owner_file(storage, credential, token)
    write_owner_file(storage, configuration, json.dumps({"scrape_configs": [{
        "job_name": "vincula", "scrape_interval": f"{args.interval}s", "scrape_timeout": "4s",
        "sample_limit": 4096, "authorization": {"credentials_file": str(credential)},
        "static_configs": [{"targets": [f"{LOOPBACK}:{server_port}"], "labels": {"instance": SCRAPE_INSTANCE}}],
    }]}))
    history.credential = "Basic " + b64encode(b"vincula:" + password).decode("ascii")
    process = subprocess.Popen([str(executable), f"--config.file={configuration}",
        f"--web.config.file={web_config}", f"--storage.tsdb.path={state / 'history'}",
        "--storage.tsdb.retention.time=15d", f"--storage.tsdb.retention.size={args.retention_size}",
        f"--web.listen-address={LOOPBACK}:{args.prometheus_port}"],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
    try:
        job = own_windows_child(process) if os.name == "nt" else None
    except Exception:
        stop_history(process, None)
        raise OSError("Unable to own the Prometheus process.") from None
    history.process, history.port = process, args.prometheus_port
    return job


def stop_history(process, job):
    try:
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
    finally:
        if job is not None:
            job.Close()


def watch_windows_owner(pid, stop, shutdown):
    import pywintypes
    import win32api
    import win32con
    import win32event

    try:
        owner = win32api.OpenProcess(win32con.SYNCHRONIZE, False, pid)
    except pywintypes.error:
        shutdown()
        return
    try:
        while not stop.is_set():
            if win32event.WaitForSingleObject(owner, 250) == win32event.WAIT_OBJECT_0:
                shutdown()
                return
    finally:
        owner.Close()


def serve(args, core, storage, owner_lock):
    state = storage._directory(args.state_dir, private=True, create=True)
    assets = args.assets.resolve()
    history = History()
    snapshots = Snapshot(args.interval)
    stop = Event()
    token = secrets.token_urlsafe(32)
    with owner_lock(state), MonitorServer(0, assets, snapshots, history, token) as http:
        endpoint = state / "endpoint.json"
        prom_job = None
        try:
            if args.history:
                try:
                    prom_job = start_history(assets, state, storage, history, token, http.server_port, args)
                except (OSError, ImportError, ValueError) as error:
                    LOG.warning("Prometheus could not start (%s).", type(error).__name__)
            write_owner_file(storage, endpoint, json.dumps({"port": http.server_port, "token": token}))
            Thread(target=poll, args=(core, snapshots, stop), daemon=True).start()
            if args.owner_pid is not None:
                Thread(target=watch_windows_owner, args=(args.owner_pid, stop, http.shutdown), daemon=True).start()
            http.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            stop.set()
            stop_history(history.process, prom_job)
            if endpoint.exists() and json.loads(endpoint.read_bytes()).get("token") == token:
                endpoint.unlink()


def main():
    default_home = (Path(os.environ["LOCALAPPDATA"]) / "Vincula-Monitor" if os.name == "nt"
                    else Path.home() / ".local/share/vincula-monitor")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir", type=Path, default=default_home)
    parser.add_argument("--assets", type=Path, default=Path(__file__).resolve().parents[1] / "monitor")
    parser.add_argument("--core-agent", type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument("--interval", type=int, default=15)
    parser.add_argument("--history", action="store_true", help="Start the packaged Prometheus executable.")
    parser.add_argument("--prometheus-port", type=int, default=9090)
    parser.add_argument("--retention-size", default="512MB")
    parser.add_argument("--owner-pid", type=int, help="Stop with the Windows task launcher.")
    args = parser.parse_args()
    if args.owner_pid is not None and (os.name != "nt" or not 1 <= args.owner_pid <= 0xFFFFFFFF):
        parser.error("Choose a valid Windows task launcher PID.")
    if not 10 <= args.interval <= 300:
        parser.error("Choose an interval of 10 to 300 seconds.")
    if not 1024 <= args.prometheus_port <= 65535:
        parser.error("Choose a non-privileged Prometheus port.")
    if not re.fullmatch(r"[1-9]\d{0,5}(?:MB|GB)", args.retention_size, re.ASCII):
        parser.error("Choose a positive retention size in MB or GB.")
    sys.path.insert(0, str(args.core_agent.resolve()))
    import server as core
    import transfer_storage as storage
    from desktop_supervisor import owner_lock

    serve(args, core, storage, owner_lock)


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    main()
