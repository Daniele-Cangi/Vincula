# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

from contextlib import closing
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import uuid4

import core_maintenance as maintenance
import core_publication as publication
import core_service
import core_systemd
import core_task_scheduler
import core_upgrade
import jobs
import linux_install
import transfer_storage as storage
import windows_worker_migration


class SystemdAuthorizationTests(unittest.TestCase):
    def test_explicit_sudo_checks_each_command_and_elevates_only_start_and_reset(self):
        manager = core_systemd.SystemdWorker(Path("fixture"), "system", "vincula-core-fixture.service", use_sudo=True)
        sudo = ["/usr/bin/sudo", "-n"]
        systemctl = ["/usr/bin/systemctl", "--system", "--no-pager", "--no-ask-password"]
        start = ["start", "--no-block", manager.unit]
        reset = ["reset-failed", manager.unit]
        with patch.object(core_systemd.subprocess, "run", return_value=SimpleNamespace(returncode=0)) as run:
            self.assertTrue(manager.authorize())
            for args in (("show", manager.unit), ("start", "--no-block", "other.service"), start, reset):
                manager._systemctl(*args)
            self.assertEqual([call.args[0] for call in run.call_args_list], [
                [*sudo, "-v"], [*sudo, "-l", "--", *systemctl, *start], [*sudo, "-l", "--", *systemctl, *reset],
                [*systemctl, "show", manager.unit], [*systemctl, "start", "--no-block", "other.service"],
                [*sudo, "--", *systemctl, *start], [*sudo, "--", *systemctl, *reset],
            ])
            self.assertTrue(all(call.kwargs["stdin"] == subprocess.DEVNULL for call in run.call_args_list))

    def test_explicit_sudo_refuses_missing_local_authorization_before_start(self):
        manager = core_systemd.SystemdWorker(Path("fixture"), "system", "vincula-core-fixture.service", use_sudo=True)
        with patch.object(core_systemd.subprocess, "run", return_value=SimpleNamespace(returncode=1)) as run:
            self.assertFalse(manager.authorize())
            run.assert_called_once()
            self.assertEqual(run.call_args.args[0], ["/usr/bin/sudo", "-n", "-v"])
        with self.assertRaisesRegex(ValueError, "only to the Core system service"):
            core_systemd.SystemdWorker(Path("fixture"), "user", manager.unit, use_sudo=True)

    def test_selector_preview_refuses_a_release_missing_launcher_dependencies(self):
        manager = core_systemd.SystemdWorker(Path("fixture"), "system", "vincula-core-fixture.service")
        manager.baseline = None
        manager.original = {"argv": ["/usr/bin/python3", "-I", "-B", "/old/core/jobs.py", "worker"]}
        incomplete = {"files": {f"agent/{name}": {} for name in core_service.SELECTOR_FILES - {"linux_install.py"}}}
        with self.assertRaisesRegex(ValueError, "lacks systemd selector files: agent/linux_install.py"):
            manager.selector_unit_preview(Path("/candidate/core"), incomplete)


class WindowsTaskDefinitionTests(unittest.TestCase):
    def test_migration_recognizes_only_the_recorded_task_definitions_and_acl(self):
        interactive = "<Task><Logon>interactive</Logon><Command>command.exe</Command></Task>"
        boot = "<Task><Logon>boot</Logon><Command>command.exe</Command></Task>"
        task = SimpleNamespace(Xml=boot, Definition=SimpleNamespace(Principal=SimpleNamespace(LogonType=2, RunLevel=0)),
                               GetSecurityDescriptor=lambda _flags: "original-acl")
        manager = SimpleNamespace(unit="Fixture", folder=SimpleNamespace(GetTask=lambda _name: task))
        record = {"original": {"xml": interactive, "logon": 3},
                  "boot": {"xml": boot, "logon": 2}, "sddl": "original-acl"}
        self.assertEqual(windows_worker_migration._definition(manager, record)[1], "boot")
        task.Xml = interactive.replace("><", ">\n  <")
        task.Definition.Principal.LogonType = 3
        self.assertEqual(windows_worker_migration._definition(manager, record)[1], "original")
        task.Xml = interactive.replace("command.exe", "command.exe ")
        with self.assertRaisesRegex(ValueError, "both recorded definitions"):
            windows_worker_migration._definition(manager, record)
        task.Xml = interactive
        task.GetSecurityDescriptor = lambda _flags: "different-acl"
        with self.assertRaisesRegex(ValueError, "permissions changed"):
            windows_worker_migration._definition(manager, record)

    def test_migration_normalizes_only_native_defaults_and_the_verified_duplicate_acl(self):
        explicit = """
          <Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task" version="1.2">
            <RegistrationInfo><SecurityDescriptor>acl</SecurityDescriptor><URI>worker</URI></RegistrationInfo>
            <Settings><Hidden>false</Hidden><ExecutionTimeLimit>PT0S</ExecutionTimeLimit></Settings>
            <Principals><Principal><RunLevel>LeastPrivilege</RunLevel><LogonType>S4U</LogonType></Principal></Principals>
            <Triggers><BootTrigger>
              <Enabled>true</Enabled>
            </BootTrigger></Triggers>
          </Task>
        """
        defaults = """
          <Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task" version="1.2">
            <RegistrationInfo><URI>worker</URI></RegistrationInfo>
            <Triggers><BootTrigger/></Triggers>
            <Principals><Principal><LogonType>S4U</LogonType></Principal></Principals>
            <Settings><ExecutionTimeLimit>PT0S</ExecutionTimeLimit></Settings>
          </Task>
        """
        self.assertEqual(windows_worker_migration._xml(explicit, "acl"), windows_worker_migration._xml(defaults, "acl"))
        self.assertNotEqual(windows_worker_migration._xml(explicit, "other-acl"),
                            windows_worker_migration._xml(defaults, "other-acl"))
        self.assertNotEqual(windows_worker_migration._xml(explicit.replace(">true<", ">false<"), "acl"),
                            windows_worker_migration._xml(defaults, "acl"))

    def test_readiness_waits_for_a_sample_from_the_same_task_generation(self):
        manager = core_task_scheduler.TaskSchedulerWorker(Path("fixture"))
        process, generation = object(), str(uuid4())
        stale = {"generation": generation, "stopped": False, "fresh": True, "observation_fresh": False}
        fresh = dict(stale, observation_fresh=True)
        with patch.object(manager, "_verify_processes") as verify, \
                patch.object(manager, "_worker", side_effect=[stale, fresh]), \
                patch.object(core_task_scheduler, "sleep"):
            manager._verify_generation(process, generation)
            self.assertEqual(verify.call_count, 2)
        with patch.object(manager, "_verify_processes"), \
                patch.object(manager, "_worker", return_value=dict(fresh, generation=str(uuid4()))), \
                self.assertRaisesRegex(ValueError, "changed or stopped"):
            manager._verify_generation(process, generation)

    def test_boot_definition_uses_a_limited_owner_and_direct_python_action(self):
        created = {}

        def append(kind, flag):
            entry = SimpleNamespace(type=flag)
            created[kind] = entry
            return entry

        task = SimpleNamespace(Principal=SimpleNamespace(), Settings=SimpleNamespace(),
                               Triggers=SimpleNamespace(Create=lambda flag: append("trigger", flag)),
                               Actions=SimpleNamespace(Create=lambda flag: append("action", flag)))
        scheduler = SimpleNamespace(NewTask=lambda _flags: task)
        root, interpreter = Path("Core State"), Path("Python/python.exe")
        for logon in (core_task_scheduler.PASSWORD_LOGON, core_task_scheduler.S4U_LOGON):
            result = core_task_scheduler.worker_definition(scheduler, root, interpreter, "fixture-owner", logon,
                                                            at_startup=True)
            self.assertEqual((result.Principal.UserId, result.Principal.RunLevel), ("fixture-owner", 0))
            self.assertTrue(result.Settings.AllowDemandStart)
            self.assertEqual((created["trigger"].type, created["trigger"].Enabled), (8, True))
            self.assertEqual(created["action"].Path, str(interpreter))
            self.assertEqual(created["action"].Arguments,
                             subprocess.list2cmdline(["-I", "-B", str(root / "jobs.py"), "worker"]))
        with self.assertRaisesRegex(ValueError, "background owner logon"):
            core_task_scheduler.worker_definition(scheduler, root, interpreter, "fixture-owner",
                                                   core_task_scheduler.INTERACTIVE_LOGON, at_startup=True)

    def test_hidden_instances_are_filtered_by_full_scheduler_path(self):
        class ComError(Exception):
            def __init__(self, code):
                self.hresult = -2147352567
                self.excepinfo = (0, None, None, None, 0, code)

        class ExpiredInstance:
            code = -2147216629  # SCHED_E_TASK_NOT_RUNNING.

            @property
            def Path(self):
                raise ComError(self.code)

        target = SimpleNamespace(Path=r"\Vincula\worker")
        other = SimpleNamespace(Path=r"\Other\worker")
        expired = ExpiredInstance()
        instances = (expired, other, target)
        task = SimpleNamespace(Path=r"\vincula\Worker",
                               Definition=SimpleNamespace(Settings=SimpleNamespace(Hidden=True)))
        scheduler = SimpleNamespace(GetRunningTasks=lambda _flags:
                                   SimpleNamespace(Count=len(instances), Item=lambda index: instances[index - 1]))
        with patch.dict(sys.modules, {"pywintypes": SimpleNamespace(com_error=ComError)}), \
                patch.object(scheduler, "GetRunningTasks", wraps=scheduler.GetRunningTasks) as running:
            self.assertEqual(core_task_scheduler.task_instances(scheduler, task), [target])
            running.assert_called_once_with(core_task_scheduler.ENUM_HIDDEN)
            expired.code = -2147024891  # E_ACCESSDENIED.
            with self.assertRaises(ComError):
                core_task_scheduler.task_instances(scheduler, task)

    def test_owner_logons_preserve_least_privilege_and_task_limits(self):
        manager = core_task_scheduler.TaskSchedulerWorker(Path("fixture"))
        settings = SimpleNamespace(AllowDemandStart=True, RestartCount=0, MultipleInstances=2,
                                   ExecutionTimeLimit="PT0S")
        principal = SimpleNamespace(LogonType=3, RunLevel=0)
        task = SimpleNamespace(Enabled=True, Definition=SimpleNamespace(Settings=settings, Principal=principal))
        manager.folder = SimpleNamespace(GetTask=lambda _name: task)
        for logon in (1, 2, 3):
            with self.subTest(logon=logon):
                principal.LogonType = logon
                self.assertIs(manager._task(), task)
        for logon, level in ((0, 0), (4, 0), (5, 0), (6, 0), (1, 1), (2, 1), (3, 1)):
            with self.subTest(logon=logon, level=level), self.assertRaises(ValueError):
                principal.LogonType, principal.RunLevel = logon, level
                manager._task()


class CoreMaintenanceTests(unittest.TestCase):
    def setUp(self):
        private = TemporaryDirectory()
        self.addCleanup(private.cleanup)
        self.home = Path(private.name).resolve()
        self.env = {**os.environ, "HOME": str(self.home), "USERPROFILE": str(self.home),
                    "LOCALAPPDATA": str(self.home / "AppData")}
        self.root = self.home / ("AppData/Vincula-Jobs" if jobs.WINDOWS else ".local/share/vincula-jobs")
        storage._directory(self.root, private=True, create=True)
        self.receipts = self.home / "receipts"
        storage._make_directory(self.receipts)
        self.database = self.root / "jobs.sqlite3"
        with storage._open(self.database, private=True, create=True, write=True):
            pass
        self.state_id = str(uuid4())
        jobs.initialize_schema(self.database, state_id=self.state_id)
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("UPDATE policy SET mode='full'")
        self.original = Path(jobs.__file__).resolve()
        self.log = (self.home / "fixture-workers.log").open("w+b")
        self.addCleanup(self.log.close)

    def launch(self, argv):
        process = subprocess.Popen([sys.executable, "-I", "-B", *argv], env=self.env,
                                   stdout=self.log, stderr=self.log, stdin=subprocess.DEVNULL)
        self.addCleanup(self.cleanup_process, process)
        return process

    def cleanup_process(self, process):
        if process.poll() is None:
            (self.root / "worker.stop").touch()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)

    def observe(self, process):
        deadline = monotonic() + 30
        while process.poll() is None and monotonic() < deadline:
            with closing(sqlite3.connect(self.database, timeout=1)) as db:
                info = jobs.resource_policy.worker_status(db)
                if info and info["observation_fresh"]:
                    try:
                        maintenance._original_attestations(db, info["generation"])
                    except ValueError:
                        pass
                    else:
                        return info["generation"]
            sleep(0.05)
        self.fail((self.home / "fixture-workers.log").read_text(encoding="utf-8", errors="replace"))

    def gates(self):
        with closing(sqlite3.connect(self.database)) as db:
            return maintenance._gates(db)

    def create_job(self, db, state):
        db.execute("INSERT INTO jobs VALUES(?,?,?,?,?,?,?)", (str(uuid4()), "fixture", "[]", state, None, 1, None))

    def copy_capability(self, source):
        if jobs.WINDOWS:
            return None
        runtime = SimpleNamespace(__file__=str(source))
        return {"version": 1, "helpers_sha256": jobs.copy_controller.helper_digest(runtime)}

    def stage_upgrade(self, *, failing_candidate=False):
        source = self.home / "source"
        package = source / "agent"
        package.mkdir(parents=True)
        original_directory = self.original.parent
        files = {}
        for name in sorted(linux_install.REQUIRED):
            data = (original_directory / name).read_bytes()
            if name in jobs.HELPERS:
                with storage._open(self.root / name, private=True, create=True, write=True) as stream:
                    stream.write(data)
            if name == "jobs.py" and failing_candidate:
                data = b"if __name__ == '__main__':\n    raise SystemExit(4)\n" + data
            elif name in {"jobs.py", "node_ssh.py"}:
                data += b"\n# Candidate fixture\n"
            files["agent/" + name] = {"sha256": sha256(data).hexdigest(), "bytes": len(data)}
            (package / name).write_bytes(data)
        manifest = json.dumps({"source_commit": "a" * 40, "files": files}).encode()
        (source / "_release-manifest.json").write_bytes(manifest)
        if not jobs.WINDOWS:
            (self.root / "node_ssh.py").chmod(0o664)
        catalog = self.receipts / "nodes.json"
        node = str(uuid4())
        family = "windows" if jobs.WINDOWS else "linux"
        with storage._open(catalog, private=True, create=True, write=True) as stream:
            stream.write(json.dumps({"local": node, "nodes": [{"id": node, "label": "Owner", "family": family}]}).encode())
        self.original = self.root / "jobs.py"
        process = self.launch([str(self.original), "worker"])
        generation = self.observe(process)
        with patch.multiple(jobs, ROOT=self.root, DATABASE=self.database):
            receipt = core_upgrade.prepare(source, sha256(manifest).hexdigest(), catalog, self.home / "staged")
        return process, generation, receipt

    def test_defers_for_existing_work_or_held_custody_and_reopens_for_original_worker(self):
        process = self.launch([str(self.original), "worker"])
        generation = self.observe(process)
        with closing(sqlite3.connect(self.database)) as db, db:
            self.create_job(db, "pending")
        with maintenance.AdmissionFence(self.root, self.receipts, str(uuid4())) as fence:
            with self.assertRaisesRegex(ValueError, "Active or queued"):
                fence.acquire(generation)
        self.assertEqual(self.gates(), {})
        self.assertIsNone(process.poll())
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("UPDATE jobs SET state='completed'")
        locks = storage._directory(self.root / "large-file-locks", create=True, private=True)
        key = locks / (str(uuid4()) + ".lock")
        with storage._open(key, create=True, write=True, private=True):
            pass
        with jobs.process_lock(key), maintenance.AdmissionFence(self.root, self.receipts, str(uuid4())) as fence:
            with self.assertRaises(OSError):
                fence.acquire(generation)
        self.assertEqual(self.gates(), {})
        with maintenance.AdmissionFence(self.root, self.receipts, str(uuid4())) as fence:
            record = fence.acquire(generation)
            self.assertEqual(self.gates(), record["gates"])
            with closing(sqlite3.connect(self.database)) as db, db:
                writes = ["UPDATE policy SET mode='ask'", "DELETE FROM jobs"]
                for sql in writes:
                    with self.assertRaisesRegex(sqlite3.IntegrityError, "VINCULA_MAINTENANCE"):
                        db.execute(sql)
                with self.assertRaisesRegex(sqlite3.IntegrityError, "VINCULA_MAINTENANCE"):
                    self.create_job(db, "queued")
            self.assertTrue(fence.release(generation)["admission_reopened"])
        self.assertIsNone(process.poll())
        self.assertEqual(self.gates(), {})

    def test_terminal_migration_rolls_back_if_admission_does_not_commit(self):
        process, generation, staged = self.stage_upgrade()
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("DROP TABLE terminal_controls")
            db.execute("DROP TABLE terminal_worker")
            self.create_job(db, "completed")
        rehearsal = core_upgrade._rehearse(self.database, self.receipts)
        manifest = linux_install.release_manifest(Path(staged["staged_release"]), staged["artifact_sha256"])
        migration = core_upgrade.additive_migration(rehearsal, manifest)
        record = maintenance.publish_record

        def fail_before_commit(path, value):
            record(path, value)
            if path.name == "admission-intent.json":
                raise OSError("Interrupted before admission commit")

        with maintenance.AdmissionFence(self.root, self.receipts, str(uuid4())) as fence:
            with patch.object(maintenance, "publish_record", side_effect=fail_before_commit):
                with self.assertRaisesRegex(OSError, "before admission commit"):
                    fence.acquire(generation, migration=migration)
        self.assertEqual(self.gates(), {})
        self.assertIsNone(process.poll())
        with closing(sqlite3.connect(self.database)) as db:
            db.execute("BEGIN IMMEDIATE")
            self.assertFalse(jobs.direct_execution.has_terminal_schema(db))
            self.assertEqual(db.execute("SELECT state FROM jobs").fetchall(), [("completed",)])
            self.assertEqual(jobs.resource_policy.state_id(db), self.state_id)

    def test_failed_candidate_restores_original_helpers_before_reopening(self):
        original, generation, staged = self.stage_upgrade(failing_candidate=True)
        with maintenance.AdmissionFence(self.root, self.receipts, str(uuid4())) as fence:
            fence.acquire(generation)
            change = publication.HelperPublication(fence, staged["staged_release"], staged)
            (self.root / "worker.stop").touch()
            self.assertEqual(original.wait(timeout=15), 0)
            with self.assertRaisesRegex(ValueError, "selected worker"):
                fence.release(generation)
            self.assertEqual(change.publish()["published"], ["node_ssh.py", "jobs.py"])
            failed = self.launch([str(self.original), "worker"])
            self.assertEqual(failed.wait(timeout=15), 4)
            self.assertTrue(self.gates())
            expected_candidate = self.original.read_bytes()
            edited = b"# unrelated edit\n" + expected_candidate
            self.original.write_bytes(edited)
            with self.assertRaisesRegex(ValueError, "unrecognized"):
                change.restore()
            self.assertEqual(self.original.read_bytes(), edited)
            self.original.write_bytes(expected_candidate)
            self.assertEqual(change.restore()["restored"], ["jobs.py", "node_ssh.py"])
            self.assertEqual(core_upgrade._installed_helpers(self.root), staged["installed_helpers"])
            restored = self.launch([str(self.original), "worker"])
            selected = self.observe(restored)
            self.assertNotEqual(selected, generation)
            receipt = fence.release(selected, expected_capability=self.copy_capability(self.original))
            self.assertEqual(receipt["state_id"], self.state_id)
            self.assertEqual(receipt["generation"], selected)
        self.assertEqual(self.gates(), {})
        with closing(sqlite3.connect(self.database)) as db, db:
            self.assertEqual(db.execute("SELECT mode FROM policy").fetchone(), ("full",))
            self.create_job(db, "pending")

    def test_candidate_worker_reports_its_own_generation_and_runs_after_reopening(self):
        original, generation, staged = self.stage_upgrade()
        with maintenance.AdmissionFence(self.root, self.receipts, str(uuid4())) as fence:
            fence.acquire(generation)
            change = publication.HelperPublication(fence, staged["staged_release"], staged)
            with self.assertRaises(OSError):
                change.publish()
            (self.root / "worker.stop").touch()
            self.assertEqual(original.wait(timeout=15), 0)
            self.assertEqual(change.publish()["published"], ["node_ssh.py", "jobs.py"])
            capability = self.copy_capability(self.original)
            successor = self.launch([str(self.original), "worker"])
            selected = self.observe(successor)
            self.assertNotEqual(selected, generation)
            if not jobs.WINDOWS:
                mismatched = {"version": 1, "helpers_sha256": "0" * 64}
                with self.assertRaisesRegex(ValueError, "attestation"):
                    fence.release(selected, expected_capability=mismatched)
                self.assertTrue(self.gates())
            self.assertTrue(fence.release(selected, expected_capability=capability)["admission_reopened"])
        job_id = str(uuid4())
        argv = json.dumps([sys.executable, "-c", "raise SystemExit(7)"])
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("INSERT INTO jobs VALUES(?,?,?,?,?,?,?)", (job_id, "fixture", argv, "queued", None, 1, None))
        deadline = monotonic() + 15
        while successor.poll() is None and monotonic() < deadline:
            with closing(sqlite3.connect(self.database)) as db:
                state, code = db.execute("SELECT state,exit_code FROM jobs WHERE id=?", (job_id,)).fetchone()
            if state == "completed":
                self.assertEqual(code, 7)
                return
            sleep(0.05)
        self.fail((self.home / "fixture-workers.log").read_text(encoding="utf-8", errors="replace"))

    @unittest.skipUnless(sys.platform == "win32", "Requires NTFS helper inheritance")
    def test_windows_helper_stage_preserves_inherited_dacl_descriptor(self):
        import win32security as security

        original = self.root / "inheritance-example.py"
        original.write_bytes(b"fixture")
        current = security.GetNamedSecurityInfo(str(original), security.SE_FILE_OBJECT,
                                               security.DACL_SECURITY_INFORMATION)
        security.SetNamedSecurityInfo(str(original), security.SE_FILE_OBJECT, security.DACL_SECURITY_INFORMATION,
                                     None, None, current.GetSecurityDescriptorDacl(), None)
        protection = publication._snapshot(original)[0]["protection"]
        descriptor = security.ConvertStringSecurityDescriptorToSecurityDescriptor(protection["sddl"], 1)
        control, _ = descriptor.GetSecurityDescriptorControl()
        self.assertEqual(control & 0x1400, 0x0400)  # Auto-inherited, unprotected DACL.
        stage, identity = publication._empty_stage(self.root, protection)
        try:
            self.assertEqual(publication._snapshot(stage)[0]["protection"], protection)
        finally:
            storage._unlink_owned(stage, identity)

    def test_partial_publication_restores_the_first_helper_and_preserves_its_permissions(self):
        original, generation, staged = self.stage_upgrade()
        with maintenance.AdmissionFence(self.root, self.receipts, str(uuid4())) as fence:
            fence.acquire(generation)
            change = publication.HelperPublication(fence, staged["staged_release"], staged)
            (self.root / "worker.stop").touch()
            self.assertEqual(original.wait(timeout=15), 0)
            protection = publication._snapshot(self.root / "node_ssh.py")[0]["protection"]
            original_replace = publication._replace

            def replace(source, target):
                if target.name == "jobs.py":
                    raise OSError("Injected error replacing the second helper")
                original_replace(source, target)

            with patch.object(publication, "_replace", side_effect=replace):
                with self.assertRaisesRegex(OSError, "second helper"):
                    change.publish()
            self.assertTrue(self.gates())
            self.assertEqual(publication._snapshot(self.root / "node_ssh.py")[0]["protection"], protection)
            self.assertEqual(core_upgrade._installed_helpers(self.root), staged["installed_helpers"])
            restored = self.launch([str(self.original), "worker"])
            receipt = fence.release(self.observe(restored), expected_capability=self.copy_capability(self.original))
            self.assertTrue(receipt["admission_reopened"])

    def test_interrupted_publication_and_restoration_resume_from_disk(self):
        original, generation, staged = self.stage_upgrade()
        operation = str(uuid4())
        replace = publication._replace
        protection = publication._snapshot(self.root / "node_ssh.py")[0]["protection"]

        def replaced_then_exit(source, target):
            replace(source, target)
            raise SystemExit(73)

        with maintenance.AdmissionFence(self.root, self.receipts, operation) as fence:
            fence.lock_operation()
            fence.acquire(generation)
            (self.root / "worker.stop").touch()
            self.assertEqual(original.wait(timeout=15), 0)
            change = publication.HelperPublication(fence, staged["staged_release"], staged)
            with patch.object(publication, "_replace", replaced_then_exit), self.assertRaises(SystemExit):
                change.publish()

        with maintenance.AdmissionFence(self.root, self.receipts, operation) as fence:
            fence.lock_operation()
            self.assertTrue(fence.resume())
            images = publication.read_publication(fence, staged["source_commit"], staged["installed_helpers"])
            with fence.hold_for_publication(), patch.object(publication, "_replace", replaced_then_exit):
                with self.assertRaises(SystemExit):
                    publication.restore_locked(fence, staged["source_commit"], *images)

        with maintenance.AdmissionFence(self.root, self.receipts, operation) as fence:
            fence.lock_operation()
            self.assertTrue(fence.resume())
            images = publication.read_publication(fence, staged["source_commit"], staged["installed_helpers"])
            with fence.hold_for_publication():
                result = publication.restore_locked(fence, staged["source_commit"], *images)
            self.assertEqual(result["restored"], ["node_ssh.py"])
            self.assertEqual(publication._snapshot(self.root / "node_ssh.py")[0]["protection"], protection)
            self.assertEqual(core_upgrade._installed_helpers(self.root), staged["installed_helpers"])
            self.assertEqual(list(self.root.glob(".core-helper-*")), [])
            worker = self.launch([str(self.original), "worker"])
            receipt = fence.release(self.observe(worker), expected_capability=self.copy_capability(self.original))
            self.assertTrue(receipt["admission_reopened"])
