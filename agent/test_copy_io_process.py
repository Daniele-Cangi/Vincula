# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later
"""Disjoint I/O guardian evidence and actual Linux owner-local TEMP children."""
from contextlib import ExitStack
import io
import inspect
import dis
import json
import os
from pathlib import Path
import select
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace as NS
import time
import unittest
from unittest.mock import patch
from uuid import uuid4

import jobs


def claim():
    return {"kind": "copy-io", "run_id": str(uuid4()), "controller_id": str(uuid4()),
            "controller_epoch": 1, "authority_state_id": str(uuid4()), "generation": str(uuid4()),
            "cleanup_nonce": str(uuid4()), "context_sha256": "a" * 64}


class ClaimTests(unittest.TestCase):
    def test_cpu_document_remains_byte_exact_and_cannot_accept_io_fields(self):
        value = {"job_id": str(uuid4()), "generation": str(uuid4()), "cleanup_nonce": str(uuid4())}
        expected = dict(protocol_version=2, **value, cleanup_confirmed=True)
        self.assertEqual(jobs.claim_document(value), expected)
        self.assertEqual(json.dumps(jobs.claim_document(value), sort_keys=True), json.dumps(expected, sort_keys=True))
        with self.assertRaises(ValueError):
            jobs.claim_document(value, intent_sha256="a" * 64)
        with self.assertRaises(ValueError):
            jobs.claim_document(dict(value, kind="copy-io"))

    def test_io_document_has_exact_scope_and_proof_not_cpu_boolean(self):
        value = claim()
        document = jobs.claim_document(value, intent_sha256="b" * 64, proof="never-launched")
        self.assertEqual(document["kind"], "copy-io-cleanup")
        self.assertEqual(document["run_id"], value["run_id"])
        self.assertNotIn("job_id", document)
        self.assertNotIn("cleanup_confirmed", document)
        for changed in (dict(value, controller_epoch=True), dict(value, run_id="../outside"),
                        dict(value, context_sha256="not-a-pin"), dict(value, job_id=str(uuid4()))):
            with self.assertRaises(ValueError):
                jobs.claim_document(changed, intent_sha256="b" * 64, proof="never-launched")
        with self.assertRaises(ValueError):
            jobs.claim_document(value, intent_sha256="b" * 64, proof=True)

    def test_windows_rejects_io_before_popen_or_ticket_io(self):
        value, entered = claim(), False
        with patch.object(jobs, "WINDOWS", True), patch.object(jobs, "read_io_launch", side_effect=AssertionError("No I/O")), \
                patch.object(subprocess, "Popen", side_effect=AssertionError("No process")):
            with self.assertRaises(ValueError):
                with jobs.io_program_process(value, None, None, 1, 2, intent_sha256="b" * 64):
                    entered = True
        self.assertFalse(entered, "Unsupported launcher yielded")

    @unittest.skipUnless(sys.platform == "linux", "Linux guardian instruction boundary")
    def test_constructor_return_before_proc_store_cannot_publish_never_launched(self):
        value, pin = claim(), "b" * 64
        ticket = {"claim": value, "intent_sha256": pin}
        instructions = list(dis.get_instructions(jobs.supervise_io_linux))
        target = next(item.offset for index, item in enumerate(instructions)
                      if item.opname == "STORE_FAST" and item.argval == "proc"
                      and any(previous.opname.startswith("CALL") for previous in instructions[max(0, index - 2):index]))
        interruption, returned, injected = KeyboardInterrupt(), [], []
        def trace(frame, event, arg):
            if event == "call" and frame.f_code is jobs.supervise_io_linux.__code__:
                frame.f_trace_opcodes = True
            if (frame.f_code is jobs.supervise_io_linux.__code__ and event == "opcode"
                    and frame.f_lasti == target and not injected):
                injected.append(True)
                raise interruption
            return trace
        fake_libc = type("Libc", (), {"prctl": lambda self, *args: 0})()
        reader, writer = os.pipe()
        previous = sys.gettrace()
        monitoring = getattr(sys, "monitoring", None)
        monitor_id = None
        try:
            with patch.object(jobs, "read_io_launch", return_value=ticket), patch("ctypes.CDLL", return_value=fake_libc), \
                    patch.object(jobs.signal, "signal"), patch.object(jobs.os, "getppid", return_value=123), \
                    patch.object(jobs.sys, "stdin", NS(buffer=io.BytesIO(b'{"launch":true}\n'))), \
                    patch.object(subprocess, "Popen", side_effect=lambda *a, **kw: (returned.append(object()), returned[-1])[1]), \
                    patch.object(jobs, "write_cleanup") as write, patch.object(jobs, "_finish_unknown_io_launch") as unknown:
                if monitoring is None:
                    sys.settrace(trace)
                else:
                    monitor_id = next(value for value in range(5, -1, -1) if monitoring.get_tool(value) is None)
                    monitoring.use_tool_id(monitor_id, "owned-io-store-interruption")
                    def instruction(code, offset):
                        if code is jobs.supervise_io_linux.__code__ and offset == target and not injected:
                            injected.append(True)
                            raise interruption
                    monitoring.register_callback(monitor_id, monitoring.events.INSTRUCTION, instruction)
                    monitoring.set_local_events(monitor_id, jobs.supervise_io_linux.__code__, monitoring.events.INSTRUCTION)
                with self.assertRaises(KeyboardInterrupt) as raised:
                    jobs.supervise_io_linux(123, writer, value["generation"], value["run_id"], value["cleanup_nonce"])
                self.assertIs(raised.exception, interruption)
                self.assertEqual(len(returned), 1)
                self.assertEqual(injected, [True])
                unknown.assert_called_once_with(value, pin)
                write.assert_not_called()
        finally:
            if monitor_id is not None:
                monitoring.set_local_events(monitor_id, jobs.supervise_io_linux.__code__, 0)
                monitoring.register_callback(monitor_id, monitoring.events.INSTRUCTION, None)
                monitoring.free_tool_id(monitor_id)
            sys.settrace(previous)
            os.close(reader)

    def test_unknown_cleanup_retries_same_kernel_scope_before_receipt(self):
        value, pin = claim(), "b" * 64
        error = OSError("Synthetic kernel inspection failure")
        with patch.object(jobs, "_drain_unknown_io_children", side_effect=[error, None]) as drain, \
                patch.object(jobs, "write_cleanup") as write, patch.object(jobs.time, "sleep"):
            jobs._finish_unknown_io_launch(value, pin)
        self.assertEqual(drain.call_count, 2)
        write.assert_called_once_with(value, intent_sha256=pin, proof="guardian-tree-quiescent")

    def test_unstarted_guardian_holds_until_durable_never_launch_receipt(self):
        value, pin = claim(), "b" * 64
        with patch.object(jobs, "write_cleanup", side_effect=[OSError("Synthetic disk failure"), None]) as write, \
                patch.object(jobs.time, "sleep"), patch.object(jobs, "_drain_unknown_io_children") as drain:
            jobs._finish_io_unstarted_launch(value, pin)
        self.assertEqual(write.call_count, 2)
        self.assertTrue(all(call.kwargs == {"intent_sha256": pin, "proof": "never-launched"}
                            for call in write.call_args_list))
        drain.assert_not_called()  # No launch was attempted; the proof is not inferred from TTL/PID.

    @unittest.skipUnless(sys.platform == "linux", "Linux guardian cleanup boundary")
    def test_normal_cleanup_error_uses_current_kernel_fallback_before_exit(self):
        value, pin = claim(), "b" * 64
        fake_libc = NS(prctl=lambda *args: 0)
        for failure in ("stop", "receipt"):
            with self.subTest(failure=failure):
                reader, writer = os.pipe()
                error = OSError("Synthetic owned cleanup failure")
                process = NS(returncode=7)
                try:
                    with patch.object(jobs, "read_io_launch", return_value={"claim": value, "intent_sha256": pin}), \
                            patch("ctypes.CDLL", return_value=fake_libc), patch.object(jobs.signal, "signal"), \
                            patch.object(jobs.os, "getppid", return_value=123), \
                            patch.object(jobs.sys, "stdin", NS(buffer=io.BytesIO(b'{"launch":true}\n'))), \
                            patch.object(subprocess, "Popen", return_value=process), patch.object(jobs, "exited", return_value=True), \
                            patch.object(jobs, "stop_linux_program", side_effect=error if failure == "stop" else None) as stop, \
                            patch.object(jobs, "write_cleanup", side_effect=error if failure == "receipt" else None), \
                            patch.object(jobs, "_finish_unknown_io_launch") as fallback:
                        with self.assertRaises(OSError) as raised:
                            jobs.supervise_io_linux(123, writer, value["generation"], value["run_id"], value["cleanup_nonce"])
                        self.assertIs(raised.exception, error)
                        stop.assert_called_once_with(process)  # No retry of an already reaped PID/group.
                        fallback.assert_called_once_with(value, pin)
                    with self.assertRaises(OSError):
                        os.fstat(writer)
                finally:
                    os.close(reader)

    def test_fixture_namespace_is_retained_until_original_barriers_are_confirmed(self):
        events = []
        fixture = LinuxProcessTests("test_normal_fixed_helper_preserves_exit_and_does_not_inherit_locks")
        fixture.temporary = NS(name="private-synthetic-only", cleanup=lambda: events.append("remove"),
                               _finalizer=NS(detach=lambda: events.append("retain")))
        fixture.quiescent = False
        with self.assertRaises(AssertionError):
            fixture.cleanup_if_confirmed()
        self.assertEqual(events, ["retain"])
        fixture.quiescent = True
        fixture.cleanup_if_confirmed()
        self.assertEqual(events, ["retain", "remove"])


@unittest.skipUnless(sys.platform == "linux", "Linux owner-private I/O launch storage")
class TicketTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory(prefix="vincula-io-ticket-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        change = patch.object(jobs, "ROOT", self.root)
        change.start(); self.addCleanup(change.stop)
        self.value = claim()

    def test_durable_ticket_retry_and_cpu_path_are_disjoint(self):
        with patch.object(os, "fsync", wraps=os.fsync) as sync:
            ticket = jobs.prepare_io_launch(self.value)
        self.assertGreaterEqual(sync.call_count, 5)  # Ancestors, file and final directory.
        self.assertEqual(jobs.prepare_io_launch(self.value), ticket)
        self.assertEqual(jobs.read_io_launch(self.value["generation"], self.value["run_id"], self.value["cleanup_nonce"],
                                            ticket["intent_sha256"]), ticket)
        cpu = {"job_id": self.value["run_id"], "generation": self.value["generation"],
               "cleanup_nonce": self.value["cleanup_nonce"]}
        self.assertEqual(jobs.cleanup_path(cpu, create=True), self.root / "cleanup" / cpu["generation"] /
                         (cpu["job_id"] + "-" + cpu["cleanup_nonce"] + ".json"))
        self.assertNotEqual(jobs.cleanup_path(cpu), jobs.cleanup_path(self.value, create=True))

    def test_ticket_conflict_tamper_links_and_unknown_identity_reject(self):
        ticket = jobs.prepare_io_launch(self.value)
        with self.assertRaises(ValueError):
            jobs.prepare_io_launch(dict(self.value, context_sha256="b" * 64))
        with self.assertRaises(ValueError):
            jobs.read_io_launch(self.value["generation"], self.value["run_id"], self.value["cleanup_nonce"], "c" * 64)
        with self.assertRaises(FileNotFoundError):
            jobs.read_io_launch(self.value["generation"], str(uuid4()), self.value["cleanup_nonce"])
        path = jobs._io_launch_path(self.value["generation"], self.value["run_id"], self.value["cleanup_nonce"])
        raw = path.read_bytes()
        path.write_bytes(raw + b" ")
        with self.assertRaises(ValueError):
            jobs.read_io_launch(self.value["generation"], self.value["run_id"], self.value["cleanup_nonce"])
        path.unlink(); (self.root / "same-bytes").write_bytes(raw)
        path.symlink_to(self.root / "same-bytes")
        with self.assertRaises(ValueError):
            jobs.read_io_launch(self.value["generation"], self.value["run_id"], self.value["cleanup_nonce"])

    def test_receipt_requires_every_original_pin_and_exact_enum(self):
        pin = jobs.prepare_io_launch(self.value)["intent_sha256"]
        jobs.write_cleanup(self.value, intent_sha256=pin, proof="never-launched")
        result = jobs.read_cleanup(self.value, intent_sha256=pin)
        self.assertEqual(result, jobs.claim_document(self.value, intent_sha256=pin, proof="never-launched"))
        with self.assertRaises(ValueError):
            jobs.read_cleanup(dict(self.value, controller_epoch=2), intent_sha256=pin)
        with self.assertRaises(ValueError):
            jobs.read_cleanup(self.value, intent_sha256="b" * 64)
        path = jobs.cleanup_path(self.value)
        path.write_bytes(json.dumps(dict(result, proof=True), sort_keys=True, separators=(",", ":")).encode())
        with self.assertRaises(ValueError):
            jobs.read_cleanup(self.value, intent_sha256=pin)

    def test_wrong_ticket_pin_rejects_before_process_creation(self):
        jobs.prepare_io_launch(self.value)
        entered = False
        with patch.object(subprocess, "Popen", side_effect=AssertionError("No process")) as create:
            with self.assertRaises(ValueError):
                with jobs.io_program_process(self.value, None, None, 0, 1, intent_sha256="b" * 64):
                    entered = True
            self.assertFalse(entered, "Wrong pin launched")
            create.assert_not_called()

    def fake_process(self):
        class Process:
            def __init__(self):
                self.stdin, self.returncode, self.waits = io.BytesIO(), None, 0
            def wait(self):
                self.waits += 1
                self.returncode = 0
                return 0
        return Process()

    def test_missing_cleanup_retains_original_guardian_channels_and_claim(self):
        pin = jobs.prepare_io_launch(self.value)["intent_sha256"]
        process, out, err = self.fake_process(), io.BytesIO(), io.BytesIO()
        entered = False
        with (self.root / "worker.lock").open("a+b") as worker, (self.root / "controller.lock").open("a+b") as controller:
            worker_fd, controller_fd = worker.fileno(), controller.fileno()
            with patch.object(subprocess, "Popen", return_value=process), patch.object(jobs, "exited", return_value=True), \
                    patch.object(jobs, "confirm_linux_launch", side_effect=jobs.UnconfirmedLaunchError("Synthetic lost ACK")):
                with self.assertRaises(jobs.IOProcessUnconfirmed) as raised:
                    with jobs.io_program_process(self.value, out, err, worker_fd, controller_fd, intent_sha256=pin):
                        entered = True
        owner = raised.exception.owner
        try:
            self.assertFalse(entered, "No ACK")
            self.assertIs(owner["process"], process)
            self.assertEqual(process.waits, 1)
            self.assertEqual(owner["claim"], self.value)
            self.assertIs(owner["stdout"], out)
            self.assertIs(owner["stderr"], err)
            self.assertFalse(owner["ready"].closed)
            self.assertTrue(owner["writer"].closed)
            self.assertIsNone(owner["receipt"])
        finally:
            owner["ready"].close()  # Fake guardian has no OS child.
            out.close(); err.close()

    def test_interruption_after_popen_reaps_exact_original_and_closes_channels(self):
        pin = jobs.prepare_io_launch(self.value)["intent_sha256"]
        process, interruption = self.fake_process(), KeyboardInterrupt()
        receipt = jobs.claim_document(self.value, intent_sha256=pin, proof="never-launched")
        function = jobs.io_program_process.__wrapped__
        source, first = inspect.getsourcelines(function)
        target = first + next(index for index, line in enumerate(source) if 'owner["writer"].close()' in line)
        injected = []
        def trace(frame, event, arg):
            if frame.f_code is function.__code__ and event == "line" and frame.f_lineno == target and not injected:
                injected.append(True)
                self.assertIs(frame.f_locals["owner"]["process"], process)
                raise interruption
            return trace
        entered = False
        with (self.root / "worker.lock").open("a+b") as worker, (self.root / "controller.lock").open("a+b") as controller:
            worker_fd, controller_fd = worker.fileno(), controller.fileno()
            previous = sys.gettrace()
            try:
                sys.settrace(trace)
                with patch.object(subprocess, "Popen", return_value=process), patch.object(jobs, "exited", return_value=True), \
                        patch.object(jobs, "read_cleanup", return_value=receipt):
                    with self.assertRaises(KeyboardInterrupt) as raised:
                        with jobs.io_program_process(self.value, None, None, worker_fd, controller_fd, intent_sha256=pin):
                            entered = True
            finally:
                sys.settrace(previous)
        self.assertFalse(entered, "Interrupted before ACK")
        self.assertIs(raised.exception, interruption)
        self.assertEqual(process.waits, 1)
        self.assertEqual(interruption.io_owner["receipt"], receipt)
        self.assertTrue(interruption.io_owner["ready"].closed)
        self.assertTrue(interruption.io_owner["writer"].closed)


@unittest.skipUnless(sys.platform == "linux", "Actual Linux I/O guardian containment")
class LinuxProcessTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory(prefix="vincula-copy-io-process-")
        self.temporary, self.quiescent = temporary, False
        self.addCleanup(self.cleanup_if_confirmed)
        self.root = Path(temporary.name) / "runtime"
        change = patch.multiple(jobs, ROOT=self.root, DATABASE=self.root / "jobs.sqlite3")
        change.start(); self.addCleanup(change.stop)
        jobs.initialize()
        self.workers, self.guardians, self.handles, self.acquired = [], [], ExitStack(), {}
        self.addCleanup(self.handles.close)
        self.addCleanup(self.drain)
        self.value = claim()
        with jobs.transaction() as db:
            self.value["authority_state_id"] = jobs.resource_policy.state_id(db)
        self.pin = jobs.prepare_io_launch(self.value)["intent_sha256"]
        self.controller = self.root / "controller.lock"
        self.worker = self.root / "worker.lock"
        self.helper = self.root / "copy_controller.py"
        self.helper.write_text(
            "import json,os,subprocess,sys,time\nfrom pathlib import Path\n"
            "def run_local(root,run,state,context):\n"
            " child=None\n"
            " if (root/'escaped').exists():child=subprocess.Popen([sys.executable,'-IB','-c','import time;time.sleep(120)'],start_new_session=True)\n"
            " descriptors=[]\n"
            " for leaf in Path('/proc/self/fd').iterdir():\n"
            "  try:s=os.fstat(int(leaf.name));descriptors.append([s.st_dev,s.st_ino])\n"
            "  except OSError:pass\n"
            " stage=root/'helper-ready.tmp'\n"
            " stage.write_text(json.dumps({'args':[run,state,context],'pids':[os.getpid()]+([child.pid] if child else []),'fds':descriptors}))\n"
            " stage.replace(root/'helper-ready.json')\n"
            " while (root/'hold').exists() and not (root/'release').exists():time.sleep(.025)\n"
            " return 7\n", encoding="utf-8")

    def wait(self, predicate):
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            result = predicate()
            if result:
                return result
            time.sleep(.025)
        self.fail("Owned I/O fixture did not reach its barrier")

    def cleanup_if_confirmed(self):
        if self.quiescent:
            self.temporary.cleanup()
        else:
            self.temporary._finalizer.detach()
            self.fail("Retained unconfirmed owned I/O fixture: " + self.temporary.name)

    def acquire(self, path):
        import fcntl
        if path in self.acquired:
            return self.acquired[path]
        stream = path.open("a+b")
        try:
            fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.handles.enter_context(stream)
            self.acquired[path] = stream
            return stream
        except BlockingIOError:
            stream.close()
            return None

    def drain(self):
        (self.root / "release").touch()
        (self.root / "publish-receipt").touch()
        (self.root / "exit-guardian").touch()
        for worker in self.workers:
            if worker.poll() is None:
                worker.terminate()
            worker.wait(timeout=10)
        for guardian in self.guardians:
            if guardian.stdin is not None:
                try:
                    guardian.stdin.close()
                except BrokenPipeError:
                    pass
            if guardian.poll() is None:
                guardian.terminate()
            guardian.wait(timeout=10)
        self.wait(lambda: self.acquire(self.worker))
        self.wait(lambda: self.acquire(self.controller))
        self.quiescent = True

    def test_normal_fixed_helper_preserves_exit_and_does_not_inherit_locks(self):
        self.assertEqual(list(self.root.rglob("__pycache__")), [])
        with jobs.process_lock(self.worker) as worker, jobs.process_lock(self.controller) as controller:
            with (self.root / "out").open("xb") as out, (self.root / "err").open("xb") as err:
                with jobs.io_program_process(self.value, out, err, worker.fileno(), controller.fileno(),
                                             intent_sha256=self.pin) as process:
                    self.wait(lambda: jobs.exited(process))
                self.assertEqual(process.returncode, 7)
                self.assertEqual(process.io_owner["receipt"]["proof"], "guardian-tree-quiescent")
            observed = json.loads((self.root / "helper-ready.json").read_text())
            self.assertEqual(observed["args"], [self.value["run_id"], self.value["authority_state_id"], self.value["context_sha256"]])
            for path in (self.worker, self.controller):
                info = path.stat()
                self.assertNotIn([info.st_dev, info.st_ino], observed["fds"])
        with jobs.transaction() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM jobs").fetchone()[0], 0)
            self.assertEqual(jobs.resource_policy.status(db)["claims"], [])
        self.assertEqual(list(self.root.rglob("__pycache__")), [])

    def test_eof_before_consent_publishes_never_launched_from_durable_ticket(self):
        reader, writer = os.pipe()
        with jobs.process_lock(self.worker) as worker, jobs.process_lock(self.controller) as controller:
            process = subprocess.Popen([sys.executable, "-IB", str(self.root / "jobs.py"), "_supervise_io",
                str(os.getpid()), str(writer), self.value["generation"], self.value["run_id"], self.value["cleanup_nonce"]],
                cwd=self.root, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                pass_fds=(writer, worker.fileno(), controller.fileno()))
            self.guardians.append(process)
            os.close(writer)
            try:
                process.stdin.close()
                self.assertEqual(process.wait(timeout=10), 0)
            finally:
                os.close(reader)
            receipt = jobs.read_cleanup(self.value, intent_sha256=self.pin)
            self.assertEqual(receipt["proof"], "never-launched")
            self.assertFalse((self.root / "helper-ready.json").exists())

    def test_worker_crash_cleans_escaped_child_and_releases_inherited_controller_lock(self):
        (self.root / "hold").touch(); (self.root / "escaped").touch()
        guardian = ("import runpy,time\nfrom pathlib import Path\n"
                    "m=runpy.run_path(" + repr(str(self.root / "jobs.py")) + ",run_name='owned_io_guardian');g=m['supervise_io_linux'].__globals__\n"
                    "g['ROOT']=Path(" + repr(str(self.root)) + ");original=g['write_cleanup']\n"
                    "def held(claim,**options):\n"
                    " (g['ROOT']/'guardian-before-receipt').touch()\n"
                    " while not (g['ROOT']/'publish-receipt').exists():time.sleep(.025)\n"
                    " original(claim,**options)\n"
                    " (g['ROOT']/'guardian-after-receipt').touch()\n"
                    " while not (g['ROOT']/'exit-guardian').exists():time.sleep(.025)\n"
                    "g['write_cleanup']=held\n"
                    "raise SystemExit(g['supervise_io_linux'](int(PARAMS[0]),int(PARAMS[1]),*PARAMS[2:]))\n")
        code = ("import runpy,time,sys\nfrom pathlib import Path\n"
                "m=runpy.run_path(" + repr(str(self.root / "jobs.py")) + ",run_name='owned_io_worker');g=m['supervise_io_linux'].__globals__\n"
                "g['ROOT']=Path(" + repr(str(self.root)) + ");g['DATABASE']=g['ROOT']/'jobs.sqlite3'\n"
                "original=g['subprocess'].Popen\n"
                "def fixture_popen(args,**options):\n"
                " if len(args)>4 and args[4]=='_supervise_io':\n"
                "  bootstrap='PARAMS='+repr(args[5:])+'\\n'+" + repr(guardian) + "\n"
                "  args=[sys.executable,'-IB','-c',bootstrap]\n"
                " return original(args,**options)\n"
                "g['subprocess'].Popen=fixture_popen\n"
                "with g['process_lock'](g['ROOT']/'worker.lock') as w,g['process_lock'](g['ROOT']/'controller.lock') as c:\n"
                " with open(g['ROOT']/'out','xb') as out,open(g['ROOT']/'err','xb') as err:\n"
                "  with g['io_program_process'](" + repr(self.value) + ",out,err,w.fileno(),c.fileno(),intent_sha256=" + repr(self.pin) + ") as p:\n"
                "   while not g['exited'](p):time.sleep(.025)\n")
        log = self.handles.enter_context((self.root / "worker.log").open("xb"))
        worker = subprocess.Popen([sys.executable, "-IB", "-c", code], stdout=log, stderr=log)
        self.workers.append(worker)
        def ready():
            if worker.poll() is not None:
                self.fail((self.root / "worker.log").read_text(errors="replace")[-8192:])
            return (self.root / "helper-ready.json").exists()
        self.wait(ready)
        pids = json.loads((self.root / "helper-ready.json").read_text())["pids"]
        handles = [os.pidfd_open(pid) for pid in pids]
        for handle in handles:
            self.handles.callback(os.close, handle)
        self.assertIsNone(self.acquire(self.controller))
        worker.kill(); worker.wait(timeout=5)  # Exact original worker, never adopted PID.
        self.wait((self.root / "guardian-before-receipt").exists)
        self.assertIsNone(jobs.read_cleanup(self.value, intent_sha256=self.pin))
        self.assertIsNone(self.acquire(self.controller))  # Now only the guardian owns it.
        self.assertIsNone(self.acquire(self.worker))
        self.wait(lambda: all(select.select([handle], [], [], 0)[0] for handle in handles))
        (self.root / "publish-receipt").touch()
        self.wait((self.root / "guardian-after-receipt").exists)
        receipt = self.wait(lambda: jobs.read_cleanup(self.value, intent_sha256=self.pin))
        self.assertEqual(receipt["proof"], "guardian-tree-quiescent")
        self.assertIsNone(self.acquire(self.controller))  # Receipt alone cannot release the lock.
        (self.root / "exit-guardian").touch()
        self.wait(lambda: self.acquire(self.controller))
        self.wait(lambda: self.acquire(self.worker))
        with jobs.transaction() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM jobs").fetchone()[0], 0)
            self.assertEqual(jobs.resource_policy.status(db)["claims"], [])

    def test_constructor_created_child_then_interrupted_uses_kernel_owned_cleanup(self):
        (self.root / "hold").touch(); (self.root / "escaped").touch()
        reader, writer = os.pipe()
        bootstrap = ("import runpy,time\nfrom pathlib import Path\n"
            "m=runpy.run_path(" + repr(str(self.root / "jobs.py")) + ",run_name='owned_ambiguous_guardian');g=m['supervise_io_linux'].__globals__\n"
            "g['ROOT']=Path(" + repr(str(self.root)) + ");original=g['subprocess'].Popen\n"
            "def ambiguous(*args,**options):\n"
            " child=original(*args,**options)\n"
            " (g['ROOT']/'constructor-returned').touch()\n"
            " while not (g['ROOT']/'throw-constructor').exists():time.sleep(.025)\n"
            " raise KeyboardInterrupt()\n"
            "g['subprocess'].Popen=ambiguous\n"
            "raise SystemExit(g['supervise_io_linux'](" + repr(os.getpid()) + "," + repr(writer) + ","
            + repr(self.value["generation"]) + "," + repr(self.value["run_id"]) + "," + repr(self.value["cleanup_nonce"]) + "))\n")
        with jobs.process_lock(self.worker) as worker, jobs.process_lock(self.controller) as controller:
            guardian = subprocess.Popen([sys.executable, "-IB", "-c", bootstrap], cwd=self.root,
                stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                pass_fds=(writer, worker.fileno(), controller.fileno()))
            self.guardians.append(guardian)
            os.close(writer)
            try:
                guardian.stdin.write(b'{"launch":true}\n'); guardian.stdin.close()
                self.wait((self.root / "helper-ready.json").exists)
                self.assertTrue((self.root / "constructor-returned").exists())
                pids = json.loads((self.root / "helper-ready.json").read_text())["pids"]
                handles = [os.pidfd_open(pid) for pid in pids]
                for handle in handles:
                    self.handles.callback(os.close, handle)
                (self.root / "throw-constructor").touch()
                self.assertNotEqual(guardian.wait(timeout=10), 0)
                receipt = jobs.read_cleanup(self.value, intent_sha256=self.pin)
                self.assertEqual(receipt["proof"], "guardian-tree-quiescent")
                self.assertNotEqual(receipt["proof"], "never-launched")
                self.wait(lambda: all(select.select([handle], [], [], 0)[0] for handle in handles))
            finally:
                (self.root / "throw-constructor").touch()
                os.close(reader)


if __name__ == "__main__":
    unittest.main()
