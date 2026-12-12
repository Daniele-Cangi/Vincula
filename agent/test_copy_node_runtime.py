# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later
"""Real three-worker Core flow, with a disposable local SSH-process substitute.

This qualifies fixed helper/guardian/ledger/endpoint interaction, not network,
OpenSSH authentication, physical machines, Windows or production installation.
"""
from contextlib import ExitStack, closing
import asyncio
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import signal
import site
import sqlite3
import subprocess
import sys
import sysconfig
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch
from uuid import uuid4

import jobs


COPY_WORKER_BARRIERS = """
import runpy
import sys
import time
from pathlib import Path

module = runpy.run_path(sys.argv[1])
home = Path(sys.argv[2])
worker = module["copy_io_worker"].Runtime
finish = worker._finish
prepare = module["prepare_io_launch"]

def hold(name):
    gate = home / name
    if gate.exists():
        gate.with_suffix(".entered").touch()
        while gate.exists():
            time.sleep(.025)

def paused_prepare(claim):
    ticket = prepare(claim)
    hold("copy-launch-hold")
    return ticket

def paused_finish(self, ticket, receipt, outcome):
    if outcome == "completed":
        hold("copy-finish-hold")
    return finish(self, ticket, receipt, outcome)

worker._finish = paused_finish
module["work"].__globals__["prepare_io_launch"] = paused_prepare
module["work"]()
"""

COPY_ACK_BARRIERS = """
import os
from pathlib import Path

original_call = Flow.call

def hold_after_rpc(self, side, action, operation, **fields):
    home = Path(os.environ["VINCULA_QA_GATE"]).parent
    before_ack = home / "copy-unacknowledged-queue-hold"
    before_send = None
    first_block = operation == "block-write" and fields["index"] == 0
    if first_block:
        before_ack = home / "copy-unacknowledged-block-hold"
        before_send = home / "copy-unsent-block-hold"
    if operation == "cleanup":
        before_ack = home / ("copy-unacknowledged-" + side + "-cleanup-hold")
        before_send = home / ("copy-unsent-" + side + "-cleanup-hold")
    rpc = self.client.rpc
    intercepted = operation == "cleanup" or side == "destination" and (operation == "queue" or first_block)
    if action == "large-files" and intercepted and (
            before_ack.exists() or before_send is not None and before_send.exists()):
        def park(gate):
            gate.with_suffix(".entered").touch()
            while gate.exists():
                time.sleep(.025)
        def park_reply(*args, **kwargs):
            if before_send is not None and before_send.exists():
                park(before_send)
            output = rpc(*args, **kwargs)
            if before_ack.exists():
                park(before_ack)
            return output
        self.client.rpc = park_reply
    try:
        result = original_call(self, side, action, operation, **fields)
    finally:
        self.client.rpc = rpc
    stage = {("destination", "block-write"): "block", ("destination", "queue"): "queue",
             ("source", "cleanup"): "cleanup"}.get((side, operation))
    if action == "large-files" and stage and (stage != "block" or fields["index"] == 0):
        gate = Path(os.environ["VINCULA_QA_GATE"]).with_name("copy-" + stage + "-hold")
        if gate.exists():
            gate.with_suffix(".entered").touch()
            while gate.exists():
                time.sleep(.025)
    return result

Flow.call = hold_after_rpc
"""


def parent_sdk_package_roots():
    """Only active package directories configured by this SDK's site module.

    A .pth in the private site directory adds these roots without processing
    their own .pth files. Arbitrary sys.path/PYTHONPATH sources are not copied.
    """
    recognized = set()
    for value in site.getsitepackages():
        path = Path(value)
        if (not path.is_absolute() or value.splitlines() != [value] or value.rstrip() != value
                or any(ord(char) < 32 or ord(char) == 127 for char in value)):
            raise ValueError("SDK package roots must be absolute single-line paths without trailing whitespace.")
        if path.is_dir():
            recognized.add(path.resolve(strict=True))
    excluded = {Path.cwd().resolve(), Path(__file__).resolve().parent}
    excluded.update(Path(value).resolve() for value in os.environ.get("PYTHONPATH", "").split(os.pathsep) if value)
    roots = []
    for value in sys.path:
        path = Path(value)
        if value and path.is_absolute() and path.is_dir():
            resolved = path.resolve(strict=True)
            if resolved in recognized and resolved not in excluded and resolved not in roots:
                roots.append(resolved)
    if not roots:
        raise ValueError("The parent SDK has no active package roots outside source paths.")
    if (any(str(root).splitlines() != [str(root)] or str(root).rstrip() != str(root) for root in roots)
            or any(ord(char) < 32 or ord(char) == 127 for root in roots for char in str(root))):
        raise ValueError("Resolved SDK package roots must be single-line paths without trailing whitespace.")
    return roots


@unittest.skipUnless(sys.platform == "linux", "Initial Core copy authority is Linux only")
class CopyNodeRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory(prefix="vincula-copy-nodes-")
        self.home = Path(self.temp.name)
        self.quiescent, self.preserve, self.workers, self.handles = False, False, [], ExitStack()
        self.addCleanup(self.cleanup)
        self.python = self.private_python()
        self.ids = {side: str(uuid4()) for side in ("authority", "source", "destination")}
        self.homes = {side: self.home / side for side in self.ids}
        self.roots = {side: folder / ".local/share/vincula-jobs" for side, folder in self.homes.items()}
        self.states = {}
        self.bin = self.home / "bin"
        self.bin.mkdir()
        # This is not an SSH client: it execs the fixed receiver CLI locally.
        # There is no listening socket, key read, system config or network edit.
        fake = self.bin / "ssh"
        fake.write_text("#!" + str(self.python) + " -B\nimport os,sys,json,time\nfrom pathlib import Path\n"
            "routes=json.loads(os.environ['VINCULA_QA_ROUTES'])\n"
            "host,command=sys.argv[-2:]\n"
            "assert host in routes\n"
            "assert command.endswith((' large-files-stdin',' copy-binding-framed-stdin'))\n"
            "gate=Path(os.environ['VINCULA_QA_GATE'])\n"
            "if command.endswith(' large-files-stdin') and gate.exists():\n"
            " gate.with_suffix('.entered').touch()\n"
            " while gate.exists(): time.sleep(.02)\n"
            "env=dict(os.environ,HOME=routes[host])\n"
            "os.execve('/bin/sh',['sh','-c',command],env)\n")
        fake.chmod(0o700)
        self.path = os.pathsep.join((str(self.python.parent), str(self.bin), os.environ.get("PATH", "")))
        self.env = self.handles.enter_context(patch.dict(os.environ, {
            "PATH": self.path, "VINCULA_QA_GATE": str(self.home / "copy-hold"),
            "VINCULA_QA_ROUTES": json.dumps({side: str(folder) for side, folder in self.homes.items()})}))
        for side, root in self.roots.items():
            with patch.multiple(jobs, ROOT=root, DATABASE=root / "jobs.sqlite3"):
                jobs.initialize()
                data = self.homes[side] / "data"
                data.mkdir()
                with jobs.transaction() as db:
                    jobs.set_mode(db, "full")
                    jobs.files.grant(db, "data", str(data), side == "destination")
                    self.states[side] = jobs.resource_policy.state_id(db)
                    jobs.transfer_state.set_policy(db, dict(jobs.transfer_state.DEFAULT_POLICY, enabled=True,
                        max_file_bytes=128 * 1024 * 1024, max_reserved_bytes=512 * 1024 * 1024, margin_bytes=0))
                    jobs.copy_endpoint_bindings.set_policy(db, dict(jobs.copy_endpoint_bindings.DEFAULT_POLICY, enabled=True))
                    if side == "authority":
                        jobs.large_copy_state.set_policy(db, dict(jobs.large_copy_state.DEFAULT_POLICY,
                            enabled=True, max_pending_enrollments=1))
                        jobs.copy_io_state.set_policy(db, dict(jobs.copy_io_state.DEFAULT_POLICY, enabled=True))
            identity, known = self.homes[side] / "identity-not-a-key", self.homes[side] / "known-not-a-host"
            identity.touch(); known.touch()
            document = {"local": self.ids[side], "nodes": [dict(id=node, label=peer, family="linux", **({} if peer == side else
                {"ssh": {"host": peer, "user": "qa", "identity_file": str(identity), "known_hosts_file": str(known)}}))
                for peer, node in self.ids.items()]}
            catalog = self.homes[side] / "nodes.json"
            catalog.write_text(json.dumps(document))
            catalog.chmod(0o600)
            (root / "large-copy-controller.json").write_text(json.dumps(
                {"version": 1, "node_id": self.ids[side], "registry_path": str(catalog)}))
            (root / "large-copy-controller.json").chmod(0o600)
        root = self.roots["authority"]
        self.handles.enter_context(patch.multiple(jobs, ROOT=root, DATABASE=root / "jobs.sqlite3"))
        # Parent CI Python may legitimately be group-writable. Only the real
        # protected children perform provider validation; parent needs catalog.
        self.registry = jobs.large_copy_runtime.catalog(jobs.LOCAL_RUNTIME)
        self.client = jobs.copy_transport.Client(self.registry, jobs.LOCAL_RUNTIME)
        self.size = 64 * 1024 * 1024 + 257
        digest = sha256()
        with (self.homes["source"] / "data/source.bin").open("xb") as output:
            block = bytes(range(256)) * (4 * 1024 * 1024 // 256)
            remaining = self.size
            while remaining:
                data = block[:min(remaining, len(block))]
                output.write(data); digest.update(data); remaining -= len(data)
        self.digest = digest.hexdigest()
        for side in self.roots:
            self.start_worker(side)
        self.wait(lambda: self.ready())

    def start_worker(self, side, *, barriers=False):
        root = self.roots[side]
        command = [str(self.python), "-I", "-B"]
        if barriers:
            command.extend(("-c", COPY_WORKER_BARRIERS, str(root / "jobs.py"), str(self.home)))
        else:
            command.extend((str(root / "jobs.py"), "worker"))
        output = self.handles.enter_context((self.homes[side] / "worker.log").open("ab"))
        child = subprocess.Popen(command, cwd=root, env=dict(os.environ, HOME=str(self.homes[side])),
                                 stdout=output, stderr=output)
        self.workers.append((side, child))
        return child

    def private_python(self):
        prefix = self.home / "python-prefix"
        binary, library = prefix / "bin", prefix / "lib"
        binary.mkdir(parents=True); library.mkdir()
        executable = Path(sys.executable).resolve(strict=True)
        python = binary / "python"
        shutil.copyfile(executable, python)
        python.chmod(0o700)
        (binary / "python3").symlink_to(python.name)
        stdlib = Path(sysconfig.get_path("stdlib"))
        private_stdlib = library / ("python" + ".".join(map(str, sys.version_info[:2])))
        private_stdlib.mkdir()
        for entry in stdlib.iterdir():
            if entry.name not in {"site-packages", "dist-packages"}:
                (private_stdlib / entry.name).symlink_to(entry, target_is_directory=entry.is_dir())
        packages = private_stdlib / "site-packages"
        packages.mkdir(mode=0o700)
        (packages / "parent-sdk.pth").write_text(
            "".join(str(root) + "\n" for root in parent_sdk_package_roots()), encoding="utf-8")
        for shared in (Path(sys.base_prefix) / "lib").glob("libpython*.so*"):
            (library / shared.name).symlink_to(shared.resolve(strict=True))
        # Retain the actual base stdlib while making the private prefix a venv;
        # this also selects site-packages on Debian's patched site.py.
        (prefix / "pyvenv.cfg").write_text("home = " + str(executable.parent) + "\ninclude-system-site-packages = false\n")
        self.assertEqual(python.stat().st_mode & 0o777, 0o700)
        return python

    def ready(self):
        for side, root in self.roots.items():
            with closing(sqlite3.connect(root / "jobs.sqlite3")) as db:
                db.row_factory = sqlite3.Row
                db.execute("BEGIN IMMEDIATE")
                value = jobs.resource_policy.status(db)
                if not value["worker"] or not value["worker"]["fresh"]:
                    return False
                if side == "authority" and not jobs.copy_io_state.worker_info(db)["fresh"]:
                    return False
        return True

    def wait(self, check, seconds=90):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            result = check()
            if result:
                return result
            if any(child.poll() is not None for _, child in self.workers):
                break
            time.sleep(.025)
        logs = {side: (self.homes[side] / "worker.log").read_text(errors="replace")[-4096:] for side in self.homes}
        self.fail("Private Core flow timed out: " + json.dumps(logs))

    def rpc(self, side, operation, **fields):
        return self.client.rpc(self.ids[side], {"action": "large-files", "protocol_version": 2,
            "operation": operation, **fields})[0]

    def prepare(self):
        self.transfer = str(uuid4())
        request = {"source": {"node_id": self.ids["source"], "root": "data", "path": "source.bin"},
            "destination": {"node_id": self.ids["destination"], "root": "data", "path": "received.bin"},
            "max_bytes": self.size, "ttl_seconds": 600}
        self.manifest = jobs.large_transfer_plans.make_manifest(self.transfer, self.ids["authority"], request,
            self.states["source"], self.states["destination"], time.time())
        self.endpoints = {}
        for side, role in (("source", "export"), ("destination", "import")):
            spec = jobs.large_transfer_plans.endpoint_spec(self.manifest, role,
                self.endpoints["source"]["request_sha256"] if role == "import" else None)
            endpoint = self.rpc(side, "request", spec=spec)
            self.endpoints[side] = endpoint
            if side == "source":
                self.rpc(side, "reserve", request_id=endpoint["id"], expected_state_id=self.states[side], epoch=endpoint["epoch"])
                self.rpc(side, "queue", request_id=endpoint["id"], expected_state_id=self.states[side], epoch=endpoint["epoch"])
        with jobs.transaction() as db:
            saved = jobs.plan_journal.store(db, self.manifest)
        value = jobs.large_copy_runtime.dispatch(jobs.LOCAL_RUNTIME, "prepare", transfer_id=self.transfer,
            expected_authority_state_id=self.states["authority"], expected_manifest_sha256=saved["sha256"],
            proposed_endpoint_epochs={side: value["epoch"] for side, value in self.endpoints.items()}, relay_budget_bytes=8 * 1024 * 1024)
        self.controller = value
        return value

    def enqueue(self, purpose):
        run_id = str(uuid4())
        request = dict(operation="enqueue", run_id=run_id, controller_id=self.controller["controller_id"], purpose=purpose,
            expected_controller_epoch=self.controller["controller_epoch"], expected_authority_state_id=self.states["authority"],
            expected_intent_sha256=self.controller["intent_sha256"])
        path = self.homes["authority"] / ("enqueue-" + run_id + ".json")
        path.write_text(json.dumps(request)); path.chmod(0o600)
        reply = subprocess.run([str(self.python), "-I", "-B", str(self.roots["authority"] / "jobs.py"), "copy-runtime", str(path)],
            cwd=self.roots["authority"], env=dict(os.environ, HOME=str(self.homes["authority"])),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True, timeout=15)
        result = json.loads(reply.stdout)
        self.assertEqual(result["run_id"], run_id)
        return run_id

    def finished(self, run_id):
        with jobs.transaction() as db:
            value = jobs.copy_io_state.status(db, run_id)
        if value["local_finished"] and value["outcome"] != "completed":
            self.preserve = True
            self.fail("Failed private flow in " + self.temp.name + ": " + json.dumps(value))
        return value if value["reconciled"] else None

    def test_copy_continues_after_client_closed_with_cpu_slot_one_and_exact_receipt(self):
        self.prepare()
        enrollment = self.enqueue("enrollment")
        bound = self.wait(lambda: self.finished(enrollment))
        self.assertEqual(bound["outcome"], "completed")
        with jobs.transaction() as db:
            self.assertEqual(jobs.resource_policy.policy(db)["max_jobs"], 1)
            self.assertFalse(jobs.copy_io_state.status(db, enrollment)["local_slot_held"])
        gate = self.home / "copy-hold"
        gate.touch()
        copying = str(uuid4())
        async def start_and_close_original_mcp():
            from mcp import Client, StdioServerParameters
            env = dict(os.environ, HOME=str(self.homes["authority"]),
                       VINCULA_NODE_REGISTRY=str(self.homes["authority"] / "nodes.json"))
            params = StdioServerParameters(command=str(self.python),
                args=["-B", str(Path(jobs.__file__).with_name("server.py"))], env=env)
            async with Client(params, read_timeout_seconds=20) as client:
                reply = await client.call_tool("start_large_copy_run", {
                    "run_id": copying, "authority_node_id": self.ids["authority"],
                    "controller_id": self.controller["controller_id"], "purpose": "copy",
                    "expected_controller_epoch": self.controller["controller_epoch"],
                    "expected_authority_state_id": self.states["authority"],
                    "expected_intent_sha256": self.controller["intent_sha256"]})
                self.assertFalse(reply.is_error, reply.content)
                self.assertEqual(reply.structured_content["run_id"], copying)
                deadline = time.monotonic() + 10
                while not gate.with_suffix(".entered").exists():
                    self.assertLess(time.monotonic(), deadline)
                    await asyncio.sleep(.025)
            # SDK context closes the original stdio client/server while Core is
            # gated before its first data RPC. No fake journal/cursor reset.
        asyncio.run(start_and_close_original_mcp())
        self.assertFalse((self.homes["destination"] / "data/received.bin").exists())
        gate.unlink()
        final = self.wait(lambda: self.finished(copying))
        self.assertEqual(final["outcome"], "completed")
        target = self.homes["destination"] / "data/received.bin"
        self.assertEqual(target.stat().st_size, self.size)
        self.assertEqual(sha256(target.read_bytes()).hexdigest(), self.digest)
        with jobs.transaction() as db:
            row = db.execute("SELECT document FROM copy_io_claims WHERE run_id=?", (copying,)).fetchone()
            ticket = jobs.copy_io_state.launch_ticket(json.loads(row[0]))
            self.assertEqual(jobs.resource_policy.status(db)["claims"], [])
            self.assertEqual(jobs.copy_io_state.info(db)["held_slots"], 0)
        receipt = jobs.read_cleanup(ticket["claim"], intent_sha256=ticket["intent_sha256"])
        self.assertEqual(receipt["proof"], "guardian-tree-quiescent")
        result = jobs.copy_controller.load_result(jobs.LOCAL_RUNTIME, ticket)
        self.assertTrue(result["receipt"]["published"])
        self.assertEqual(result["receipt"]["sha256"], self.digest)
        self.assertEqual(result["progress"]["blocks_copied"], 17)
        with jobs.transaction() as db:
            original = jobs.large_copy_state.status(db, self.controller["controller_id"])
            self.assertEqual(original["phase"], "stopped")
            self.assertEqual(jobs.large_copy_state.policy(db)["max_pending_enrollments"], 1)
            request = dict(self.manifest["request"])
            request["destination"] = dict(request["destination"], path="next-copy.bin")
            next_manifest = jobs.large_transfer_plans.make_manifest(str(uuid4()), self.ids["authority"], request,
                self.states["source"], self.states["destination"], time.time())
            saved = jobs.plan_journal.store(db, next_manifest)
        # This is metadata admission only: no new endpoints, jobs, reservations
        # or fabricated remote observations are needed to test the bound.
        prepared = jobs.large_copy_runtime.dispatch(jobs.LOCAL_RUNTIME, "prepare", transfer_id=next_manifest["id"],
            expected_authority_state_id=self.states["authority"], expected_manifest_sha256=saved["sha256"],
            proposed_endpoint_epochs={"source": 1, "destination": 1}, relay_budget_bytes=8 * 1024 * 1024)
        self.assertEqual(prepared["phase"], "enrolling")
        with jobs.transaction() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM large_copy_controllers").fetchone()[0], 2)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM large_copy_controllers WHERE phase='enrolling'").fetchone()[0], 1)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM jobs").fetchone()[0], 0)

    def start_small_copy_with_authority_barrier(self, stage, *, colocated_source=False):
        source = self.homes["source"] / "data/source.bin"
        self.size = jobs.large_transfer_plans.BLOCK_SIZE + 257
        os.truncate(source, self.size)
        self.digest = sha256(source.read_bytes()).hexdigest()
        if colocated_source:
            shutil.copyfile(source, self.homes["authority"] / "data/source.bin")
            self.ids["source"] = self.ids["authority"]
            self.states["source"] = self.states["authority"]
        original = next(child for side, child in self.workers if side == "authority")
        (self.roots["authority"] / "worker.stop").touch()
        self.assertEqual(original.wait(timeout=15), 0)
        self.workers.remove(("authority", original))
        if stage in {"block", "queue", "cleanup", "unacknowledged-queue", "unacknowledged-block", "unsent-block",
                     "unacknowledged-source-cleanup", "unsent-source-cleanup"}:
            with (self.roots["authority"] / "copy_flow.py").open("a", encoding="utf-8") as helper:
                helper.write(COPY_ACK_BARRIERS)
        authority = self.start_worker("authority", barriers=True)
        self.wait(self.ready)
        self.prepare()
        enrollment = self.enqueue("enrollment")
        self.wait(lambda: self.finished(enrollment))
        gate = self.home / ("copy-" + stage + "-hold")
        gate.touch()
        copying = self.enqueue("copy")
        self.wait(gate.with_suffix(".entered").exists)
        with jobs.transaction() as db:
            raw, = db.execute("SELECT document FROM copy_io_claims WHERE run_id=?", (copying,)).fetchone()
            ticket = jobs.copy_io_state.launch_ticket(json.loads(raw))
            self.assertTrue(jobs.copy_io_state.status(db, copying)["local_slot_held"])
        return authority, gate, copying, ticket

    def restart_crashed_authority(self, authority, gate):
        def generation():
            with jobs.transaction() as db:
                return jobs.resource_policy.status(db)["worker"]["generation"]

        previous = generation()
        authority.kill()
        self.assertEqual(authority.wait(timeout=10), -signal.SIGKILL)
        self.workers.remove(("authority", authority))
        successor = self.start_worker("authority")
        self.wait(lambda: generation() != previous)
        gate.unlink()
        return successor

    def test_worker_crash_recovers_the_original_completed_copy_from_persisted_evidence(self):
        authority, gate, copying, ticket = self.start_small_copy_with_authority_barrier("finish")
        with jobs.transaction() as db:
            calls = jobs.copy_io_state.calls_sha256(db, copying)
        receipt = jobs.read_cleanup(ticket["claim"], intent_sha256=ticket["intent_sha256"])
        self.assertEqual(receipt["proof"], "guardian-tree-quiescent")
        self.assertEqual(jobs.copy_controller.load_result(jobs.LOCAL_RUNTIME, ticket)["receipt"]["sha256"], self.digest)
        self.restart_crashed_authority(authority, gate)
        result = self.wait(lambda: self.finished(copying))
        self.assertEqual(result["outcome"], "completed")
        self.assertFalse(result["local_slot_held"])
        target = self.homes["destination"] / "data/received.bin"
        self.assertEqual(sha256(target.read_bytes()).hexdigest(), self.digest)
        with jobs.transaction() as db:
            worker = jobs.resource_policy.status(db)["worker"]
            self.assertNotEqual(worker["generation"], ticket["claim"]["generation"])
            self.assertEqual(jobs.copy_io_state.calls_sha256(db, copying), calls)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM copy_io_claims WHERE run_id=?", (copying,)).fetchone()[0], 1)
            self.assertEqual(jobs.large_copy_state.status(db, self.controller["controller_id"])["phase"], "stopped")

    def test_worker_crash_before_launch_requeues_the_same_run_with_a_new_ticket(self):
        authority, gate, copying, ticket = self.start_small_copy_with_authority_barrier("launch")
        target = self.homes["destination"] / "data/received.bin"
        self.assertFalse(target.exists())
        with jobs.transaction() as db:
            self.assertFalse(jobs.copy_io_state.status(db, copying)["launch_possible"])
            self.assertFalse(jobs.copy_io_state.calls(db, copying))
        self.restart_crashed_authority(authority, gate)
        result = self.wait(lambda: self.finished(copying))
        self.assertEqual(result["outcome"], "completed")
        self.assertFalse(result["local_slot_held"])
        self.assertEqual(sha256(target.read_bytes()).hexdigest(), self.digest)
        with jobs.transaction() as db:
            raw, pin = db.execute("SELECT document,document_sha256 FROM copy_io_abandoned_reservations "
                                  "WHERE run_id=?", (copying,)).fetchone()
            archived = json.loads(raw)
            self.assertEqual(jobs.copy_io_state.digest(archived), pin)
            self.assertEqual(archived["ticket"], ticket)
            current, = db.execute("SELECT document FROM copy_io_claims WHERE run_id=?", (copying,)).fetchone()
            claim = json.loads(current)
            self.assertEqual(claim["generation"], archived["recovered_by_generation"])
            self.assertNotEqual(claim["cleanup_nonce"], ticket["claim"]["cleanup_nonce"])

    def test_worker_crash_after_acknowledged_block_resumes_without_rewriting_it(self):
        authority, gate, copying, ticket = self.start_small_copy_with_authority_barrier("block")
        target = self.homes["destination"] / "data/received.bin"
        self.assertFalse(target.exists())
        state = jobs.copy_io_state
        with jobs.transaction() as db:
            original = state.calls(db, copying)
            self.assertEqual(original[-1]["descriptor"]["request"]["operation"], "block-write")
            self.assertEqual(original[-1]["descriptor"]["request"]["index"], 0)
            self.assertEqual(original[-1]["results"][0]["result"]["kind"], "ack")
            original_digest = state.calls_sha256(db, copying)
        self.restart_crashed_authority(authority, gate)
        result = self.wait(lambda: self.finished(copying))
        self.assertFalse(result["local_slot_held"])
        self.assertEqual(sha256(target.read_bytes()).hexdigest(), self.digest)
        with jobs.transaction() as db:
            calls = state.calls(db, copying)
            self.assertEqual(calls[:len(original)], original)
            requests = [item["descriptor"]["request"] for item in calls]
            self.assertEqual([request["index"] for request in requests if request["operation"] == "block-write"], [0, 1])
            self.assertEqual(sum(request["operation"] == "queue" for request in requests), 1)
            raw, = db.execute("SELECT document FROM copy_io_abandoned_reservations WHERE run_id=?", (copying,)).fetchone()
            saved = json.loads(raw)
            self.assertEqual(saved["ticket"], ticket)
            self.assertEqual(saved["checkpoint"], {"sequence": len(original), "calls_sha256": original_digest})

    def test_worker_crashes_recover_the_original_commit_and_acknowledged_cleanup(self):
        authority, queue_gate, copying, ticket = self.start_small_copy_with_authority_barrier(
            "queue", colocated_source=True)
        state = jobs.copy_io_state
        with jobs.transaction() as db:
            original = state.calls(db, copying)
            self.assertEqual(original[-1]["descriptor"]["request"]["operation"], "queue")
            job_id = original[-1]["results"][0]["result"]["result"]["job_id"]
        cleanup_gate = self.home / "copy-cleanup-hold"
        cleanup_gate.touch()
        successor = self.restart_crashed_authority(authority, queue_gate)
        self.wait(cleanup_gate.with_suffix(".entered").exists)
        with jobs.transaction() as db:
            first_recovery = state.calls(db, copying)
            self.assertEqual(first_recovery[:len(original)], original)
            self.assertEqual(first_recovery[-1]["descriptor"]["request"]["operation"], "cleanup")
            self.assertEqual(first_recovery[-1]["descriptor"]["peer_node_id"], self.ids["source"])
        self.restart_crashed_authority(successor, cleanup_gate)
        self.assertEqual(self.wait(lambda: self.finished(copying))["outcome"], "completed")
        target = self.homes["destination"] / "data/received.bin"
        self.assertEqual(sha256(target.read_bytes()).hexdigest(), self.digest)
        with jobs.transaction() as db:
            final = state.calls(db, copying)
            self.assertEqual(final[:len(first_recovery)], first_recovery)
            self.assertEqual(sum(call["descriptor"]["request"]["operation"] == "queue" for call in final), 1)
            self.assertEqual([call["descriptor"]["peer_node_id"] for call in final
                              if call["descriptor"]["request"]["operation"] == "cleanup"],
                             [self.ids["source"], self.ids["destination"]])
            archives = [json.loads(raw) for raw, in db.execute(
                "SELECT document FROM copy_io_abandoned_reservations WHERE run_id=?", (copying,))]
            self.assertEqual(len(archives), 2)
            self.assertIn(ticket, [item["ticket"] for item in archives])
            self.assertEqual({item["checkpoint"]["commit_job_id"] for item in archives}, {job_id})
        with closing(sqlite3.connect(self.roots["destination"] / "jobs.sqlite3")) as db:
            self.assertEqual(db.execute("SELECT job_id FROM large_file_jobs WHERE kind='commit'").fetchall(), [(job_id,)])

    def test_worker_crashes_observe_cleanup_on_both_endpoints_without_replaying(self):
        authority, source_gate, copying, _ = self.start_small_copy_with_authority_barrier(
            "unacknowledged-source-cleanup")
        destination_gate = self.home / "copy-unacknowledged-destination-cleanup-hold"
        destination_gate.touch()
        state = jobs.copy_io_state
        unsettled = []
        for side, gate in (("source", source_gate), ("destination", destination_gate)):
            self.wait(gate.with_suffix(".entered").exists)
            with jobs.transaction() as db:
                original = state.calls(db, copying)[-1]
            self.assertEqual(original["descriptor"]["request"]["operation"], "cleanup")
            self.assertEqual(original["descriptor"]["peer_node_id"], self.ids[side])
            self.assertEqual(original["phase"], "possibly_sent")
            self.assertEqual(original["results"], [])
            observed = self.rpc(side, "status", request_id=self.endpoints[side]["id"],
                                expected_state_id=self.states[side])
            self.assertEqual(observed["state"], "cleaned")
            self.assertEqual(observed["reserved_bytes"], 0)
            unsettled.append((original["handle"], observed))
            authority = self.restart_crashed_authority(authority, gate)
        final = self.wait(lambda: self.finished(copying))
        self.assertEqual(final["outcome"], "completed")
        self.assertFalse(final["local_slot_held"])
        target = self.homes["destination"] / "data/received.bin"
        self.assertEqual(sha256(target.read_bytes()).hexdigest(), self.digest)
        with jobs.transaction() as db:
            calls = state.calls(db, copying)
            cleanups = [call for call in calls if call["descriptor"]["request"]["operation"] == "cleanup"]
            self.assertEqual([call["handle"] for call in cleanups], [handle for handle, _ in unsettled])
            self.assertEqual([call["results"][0]["result"] for call in cleanups],
                             [{"kind": "cleanup_observed", "result": value} for _, value in unsettled])
            self.assertEqual(sum(call["descriptor"]["request"]["operation"] == "queue" for call in calls), 1)

    def test_worker_crash_preserves_uncertainty_when_cleanup_did_not_execute(self):
        authority, gate, copying, _ = self.start_small_copy_with_authority_barrier("unsent-source-cleanup")
        state = jobs.copy_io_state
        with jobs.transaction() as db:
            original = state.calls(db, copying)
        tail = original[-1]
        self.assertEqual(tail["descriptor"]["request"]["operation"], "cleanup")
        self.assertEqual(tail["phase"], "possibly_sent")
        self.restart_crashed_authority(authority, gate)

        def locally_closed():
            with jobs.transaction() as db:
                report = state.status(db, copying)
            return report if report["local_finished"] else None

        final = self.wait(locally_closed)
        self.assertFalse(final["reconciled"])
        self.assertFalse(final["local_slot_held"])
        self.assertEqual(final["unresolved_calls"], 1)
        with jobs.transaction() as db:
            self.assertEqual(state.calls(db, copying), original)
        source = self.rpc("source", "status", request_id=self.endpoints["source"]["id"],
                          expected_state_id=self.states["source"])
        self.assertNotEqual(source["state"], "cleaned")
        self.assertGreater(source["reserved_bytes"], 0)

    def test_worker_crash_recovers_a_commit_after_the_receiver_accepted_it_without_an_ack(self):
        authority, gate, copying, _ = self.start_small_copy_with_authority_barrier("unacknowledged-queue")
        state = jobs.copy_io_state
        with jobs.transaction() as db:
            original = state.calls(db, copying)
            tail = original[-1]
            self.assertEqual(tail["phase"], "possibly_sent")
            self.assertFalse(tail["results"])
            job_id = state.commit_request_job(copying, tail["descriptor"]["request"])
            self.assertIsNotNone(job_id)
        with closing(sqlite3.connect(self.roots["destination"] / "jobs.sqlite3")) as db:
            self.assertEqual(db.execute("SELECT job_id FROM large_file_jobs WHERE kind='commit'").fetchall(), [(job_id,)])
        self.restart_crashed_authority(authority, gate)
        self.assertEqual(self.wait(lambda: self.finished(copying))["outcome"], "completed")
        target = self.homes["destination"] / "data/received.bin"
        self.assertEqual(sha256(target.read_bytes()).hexdigest(), self.digest)
        with jobs.transaction() as db:
            final = state.calls(db, copying)
            self.assertEqual(final[:len(original) - 1], original[:-1])
            self.assertEqual(final[len(original) - 1]["handle"], tail["handle"])
            proof, = final[len(original) - 1]["results"]
            self.assertEqual(proof["result"]["kind"], "commit_observed")
            self.assertEqual(proof["result"]["result"]["job"]["id"], job_id)
            self.assertEqual(sum(call["descriptor"]["request"]["operation"] == "queue" for call in final), 1)
        with closing(sqlite3.connect(self.roots["destination"] / "jobs.sqlite3")) as db:
            self.assertEqual(db.execute("SELECT job_id FROM large_file_jobs WHERE kind='commit'").fetchall(), [(job_id,)])

    def recover_unsettled_block(self, stage, *, present):
        authority, gate, copying, _ = self.start_small_copy_with_authority_barrier(stage)
        state = jobs.copy_io_state
        with jobs.transaction() as db:
            original = state.calls(db, copying)
            tail = original[-1]
            self.assertEqual(tail["phase"], "possibly_sent")
            self.assertEqual(tail["descriptor"]["request"]["operation"], "block-write")
            self.assertFalse(tail["results"])
        target = self.rpc("destination", "status", request_id=self.endpoints["destination"]["id"],
                          expected_state_id=self.states["destination"])
        self.assertEqual(target["verified_blocks"], int(present))
        self.restart_crashed_authority(authority, gate)
        self.assertEqual(self.wait(lambda: self.finished(copying))["outcome"], "completed")
        target_file = self.homes["destination"] / "data/received.bin"
        self.assertEqual(sha256(target_file.read_bytes()).hexdigest(), self.digest)
        with jobs.transaction() as db:
            final = state.calls(db, copying)
            self.assertEqual(final[:len(original) - 1], original[:-1])
            self.assertEqual(final[len(original) - 1]["handle"], tail["handle"])
            proof, = final[len(original) - 1]["results"]
            self.assertEqual(proof["result"], {"kind": "block_observed",
                "result": {"block": tail["descriptor"]["body"]["block"], "valid": present}})
            requests = [item["descriptor"]["request"] for item in final]
            self.assertEqual([request["index"] for request in requests if request["operation"] == "block-write"],
                             [0, 1] if present else [0, 0, 1])
            self.assertEqual(sum(request["operation"] == "queue" for request in requests), 1)

    def test_worker_crash_verifies_a_written_block_without_resending_it(self):
        self.recover_unsettled_block("unacknowledged-block", present=True)

    def test_worker_crash_verifies_a_missing_block_before_sending_it(self):
        self.recover_unsettled_block("unsent-block", present=False)

    def cleanup(self):
        try:
            (self.home / "copy-hold").unlink(missing_ok=True)
            (self.home / "copy-finish-hold").unlink(missing_ok=True)
            (self.home / "copy-launch-hold").unlink(missing_ok=True)
            (self.home / "copy-block-hold").unlink(missing_ok=True)
            (self.home / "copy-queue-hold").unlink(missing_ok=True)
            (self.home / "copy-cleanup-hold").unlink(missing_ok=True)
            (self.home / "copy-unacknowledged-queue-hold").unlink(missing_ok=True)
            (self.home / "copy-unacknowledged-block-hold").unlink(missing_ok=True)
            (self.home / "copy-unsent-block-hold").unlink(missing_ok=True)
            for root in self.roots.values():
                if root.exists():
                    (root / "worker.stop").touch()
            codes = []
            for side, child in self.workers:
                try:
                    codes.append((side, child.wait(timeout=30)))
                except subprocess.TimeoutExpired:
                    codes.append((side, None))
            self.assertTrue(all(code == 0 for _, code in codes), "Private worker exits: " + repr(codes))
            for root in self.roots.values():
                with closing(sqlite3.connect(root / "jobs.sqlite3")) as db:
                    self.assertEqual(db.execute("SELECT COUNT(*) FROM resource_claims WHERE released IS NULL").fetchone()[0], 0)
                    self.assertEqual(db.execute("SELECT COUNT(*) FROM copy_io_claims WHERE released IS NULL").fetchone()[0], 0)
            self.quiescent = True
        finally:
            self.handles.close()
            if self.quiescent and not self.preserve:
                self.temp.cleanup()
            else:
                self.temp._finalizer.detach()
                if not self.quiescent:
                    self.fail("Preserved unconfirmed original TEMP owners: " + self.temp.name)


@unittest.skipUnless(sys.platform == "linux", "Private Linux interpreter fixture")
class PrivatePythonDependencyTests(unittest.TestCase):
    def test_mixed_venv_and_debian_dist_packages_without_source_or_pth_execution(self):
        with TemporaryDirectory(prefix="vincula-sdk-roots-") as directory:
            home = Path(directory)
            venv = home / "venv/lib/python3/site-packages"
            distro = home / "usr/lib/python3/dist-packages"
            injected = home / "injected/site-packages"
            source = home / "source"
            for path in (venv, distro, injected, source):
                path.mkdir(parents=True)
            (venv / "vincula_fixture_sdk.py").write_text(
                "from vincula_fixture_distro import VALUE\nVALUE = 'venv:' + VALUE\n")
            (distro / "vincula_fixture_distro.py").write_text("VALUE = 'apt'\n")
            for path in (injected, source):
                (path / "vincula_fixture_unwanted.py").write_text("VALUE = 'source'\n")
            marker = home / "parent-pth-executed"
            (venv / "unexpected.pth").write_text(
                "import pathlib; pathlib.Path(" + repr(str(marker)) + ").touch()\n")
            with patch.object(site, "getsitepackages", return_value=[str(venv), str(distro), str(source)]), \
                    patch.object(sys, "path", [str(venv), str(distro), str(injected), str(source), str(venv)]), \
                    patch.object(Path, "cwd", return_value=source), \
                    patch.dict(os.environ, {"PYTHONPATH": str(injected)}):
                roots = parent_sdk_package_roots()
            self.assertEqual(roots, [venv, distro])
            fixture = CopyNodeRuntimeTests("test_copy_continues_after_client_closed_with_cpu_slot_one_and_exact_receipt")
            fixture.home = home
            with patch(__name__ + ".parent_sdk_package_roots", return_value=roots):
                python = fixture.private_python()
            script = ("import importlib.util,json; import vincula_fixture_sdk as sdk, vincula_fixture_distro as distro; "
                      "assert importlib.util.find_spec('vincula_fixture_unwanted') is None; "
                      "print(json.dumps({'value':sdk.VALUE,'sdk':sdk.__file__,'distro':distro.__file__}))")
            child = subprocess.run([str(python), "-I", "-B", "-c", script], cwd=source,
                                   env=dict(os.environ, PYTHONPATH=str(injected)),
                                   capture_output=True, check=True, timeout=15)
            result = json.loads(child.stdout)
            self.assertEqual(result, {"value": "venv:apt", "sdk": str(venv / "vincula_fixture_sdk.py"),
                                      "distro": str(distro / "vincula_fixture_distro.py")})
            self.assertFalse(marker.exists(), "Parent SDK .pth code must not be processed")
            self.assertEqual(python.stat().st_mode & 0o777, 0o700)
            self.assertIn("include-system-site-packages = false", (python.parent.parent / "pyvenv.cfg").read_text())

    def test_line_separators_in_recognized_or_resolved_roots_cannot_inject_pth_code(self):
        with TemporaryDirectory(prefix="vincula-sdk-pth-") as directory:
            root = Path(directory)
            for index, separator in enumerate(("\n", "\x85", "\u2028", "\u2029")):
                unsafe = root / ("packages" + separator + "import injected")
                unsafe.mkdir()
                alias = root / ("site-packages-" + str(index))
                alias.symlink_to(unsafe, target_is_directory=True)
                for candidate in (unsafe, alias):
                    with self.subTest(separator=separator, candidate=candidate), \
                            patch.object(site, "getsitepackages", return_value=[str(candidate)]), \
                            patch.object(sys, "path", [str(candidate)]):
                        with self.assertRaisesRegex(ValueError, "single-line"):
                            parent_sdk_package_roots()

    def test_trailing_whitespace_cannot_select_a_different_package_directory(self):
        with TemporaryDirectory(prefix="vincula-sdk-whitespace-") as directory:
            root = Path(directory)
            marker = root / "trimmed-package-executed"
            for index, suffix in enumerate((" ", "\t", "\u00a0", "\u2007", "\u202f")):
                trimmed = root / ("packages-" + str(index))
                trimmed.mkdir()
                (trimmed / "injected.py").write_text(
                    "from pathlib import Path\nPath(" + repr(str(marker)) + ").touch()\n")
                unsafe = root / (trimmed.name + suffix)
                unsafe.mkdir()
                alias = root / ("site-packages-" + str(index))
                alias.symlink_to(unsafe, target_is_directory=True)
                for candidate in (unsafe, alias):
                    with self.subTest(suffix=suffix, candidate=candidate), \
                            patch.object(site, "getsitepackages", return_value=[str(candidate)]), \
                            patch.object(sys, "path", [str(candidate)]):
                        with self.assertRaisesRegex(ValueError, "trailing whitespace"):
                            parent_sdk_package_roots()
                if suffix == " ":
                    fixture = CopyNodeRuntimeTests("test_copy_continues_after_client_closed_with_cpu_slot_one_and_exact_receipt")
                    fixture.home = root
                    collect = parent_sdk_package_roots
                    def invalid_roots(candidate=alias):
                        # Limit the fake SDK paths to collection; stdlib
                        # discovery keeps the actual interpreter's paths.
                        with patch.object(site, "getsitepackages", return_value=[str(candidate)]), \
                                patch.object(sys, "path", [str(candidate)]):
                            return collect()
                    with patch(__name__ + ".parent_sdk_package_roots", side_effect=invalid_roots), \
                            patch.object(subprocess, "Popen", side_effect=AssertionError("Invalid roots must not start Python")) as start:
                        with self.assertRaisesRegex(ValueError, "trailing whitespace"):
                            fixture.private_python()
                    start.assert_not_called()
                    self.assertFalse(any(root.glob("python-prefix/lib/*/site-packages/parent-sdk.pth")))
                self.assertFalse(marker.exists())


if __name__ == "__main__":
    unittest.main()
