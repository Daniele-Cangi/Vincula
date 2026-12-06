# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Exercise Windows Core activation with UUID-named owner tasks."""

import argparse
import base64
from contextlib import closing
from difflib import unified_diff
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

from check_systemd_activation import AGENT, core_activation, jobs, prepare, recover_interruption, wait_worker, write
import core_task_scheduler
import transfer_storage as storage
import receiver_bootstrap
import windows_worker_install
import windows_worker_migration


def register(scheduler, folder, name, root, logon):
    owner = storage._windows_account()[1]
    background = logon == core_task_scheduler.S4U_LOGON
    definition = core_task_scheduler.worker_definition(scheduler, root, sys.executable, owner, logon,
                                                       at_startup=background)
    task = folder.RegisterTaskDefinition(name, definition, 2, owner, None, logon)  # Create only.
    if background:
        triggers = task.Definition.Triggers
        assert triggers.Count == 1 and triggers.Item(1).Type == core_task_scheduler.BOOT_TRIGGER
        assert triggers.Item(1).Enabled
    return task


def settle(scheduler, task, root, timeout):
    deadline = monotonic() + timeout
    lock = root / "worker.lock"
    while monotonic() < deadline:
        if not core_task_scheduler.task_instances(scheduler, task):
            try:
                # The fixture directory is about to be removed. This detects a
                # Python child that still holds a lock after the task engine exits.
                lock.unlink(missing_ok=True)
            except PermissionError:
                pass
            else:
                return True
        sleep(0.1)
    return False


def retire(scheduler, task, folder, name, root):
    try:
        if core_task_scheduler.task_instances(scheduler, task):
            (root / "worker.stop").touch()
        if not settle(scheduler, task, root, 6):
            task.Stop(0)
            if not settle(scheduler, task, root, 10):
                raise TimeoutError("The isolated task still holds its private worker lock.")
    finally:
        folder.DeleteTask(name, 0)


def check_native_background_job():
    program = """import ctypes, os
from ctypes import wintypes
session = wintypes.DWORD()
kernel = ctypes.WinDLL("kernel32", use_last_error=True)
assert kernel.ProcessIdToSessionId(os.getpid(), ctypes.byref(session))
print(session.value, flush=True)
"""
    key = str(uuid4())
    job = jobs.dispatch("process", operation="execute", protocol_version=1, job_id=key,
                        argv=[sys.executable, "-c", program], timeout_seconds=15)
    assert job["state"] in {"queued", "running", "completed"}, job
    deadline = monotonic() + 15
    while monotonic() < deadline:
        job = jobs.dispatch("process", operation="read", protocol_version=1, job_id=key)
        if job["state"] == "completed":
            assert job["exit_code"] == 0 and job["stdout"]["text"].strip() == "0", job
            return 0
        assert job["state"] in {"queued", "running"}, job
        sleep(0.1)
    raise TimeoutError("The session 0 Core worker did not complete the native program.")


def check(scheduler, folder, home, fail, *, interruption=None, background=False):
    if background:
        # Receiver attestation verifies the worker's parent as well. Python 3.14
        # can give TemporaryDirectory a logon-SID ACE, unlike an installed profile.
        home = storage._directory(home / "profile", private=True, create=True)
    root, source, pin, catalog, state = prepare(home, fail)
    database = root / "jobs.sqlite3"
    baseline = (root / "jobs.py").read_bytes()
    name = "Vincula Core QA " + uuid4().hex
    logon = core_task_scheduler.S4U_LOGON if background else core_task_scheduler.INTERACTIVE_LOGON
    if background:
        with closing(sqlite3.connect(database)) as db, db:
            db.execute("UPDATE policy SET mode='full'")
            jobs.direct_execution.set_enabled(db, True)
    task = register(scheduler, folder, name, root, logon)
    try:
        original_invocation = str(task.Run(None).InstanceGuid)
        generation = wait_worker(database)
        manager = core_task_scheduler.TaskSchedulerWorker(root, name)
        with patch.multiple(jobs, ROOT=root, DATABASE=database):
            if background:
                controller, binding = str(uuid4()), str(uuid4())
                public = base64.b64encode(b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + bytes(32)).decode()
                older = receiver_bootstrap.key_entry(catalog, state, public, binding, stream=False)
                current = receiver_bootstrap.key_entry(catalog, state, public, binding)
                key_file = root / jobs.node_ssh.KEYS_FILE
                jobs.node_ssh.write_managed_keys(key_file, None, {controller: older})
            preview = core_activation.plan(source, pin, catalog, manager, probe=True)
            assert preview["generation"] == generation and preview["activation_authorized"], preview
            assert preview["task_logon"] == core_task_scheduler.LOGON_TYPES[logon]
            with patch.object(core_activation.core_publication, "probe_protection",
                              return_value={"checked": [], "blocked": {"jobs.py": 1307}}):
                refused = core_activation.plan(source, pin, catalog,
                                               core_task_scheduler.TaskSchedulerWorker(root, name), probe=True)
                assert not refused["activation_authorized"], refused
                try:
                    core_activation.activate(source, pin, catalog, home / "candidates",
                                             core_task_scheduler.TaskSchedulerWorker(root, name))
                except ValueError as error:
                    assert "left running" in str(error), error
                else:
                    raise AssertionError("The protection failure allowed activation.")
            assert not (root / "worker.stop").exists()
            instances = core_task_scheduler.task_instances(scheduler, task)
            assert len(instances) == 1 and str(instances[0].InstanceGuid) == original_invocation
            if interruption is None:
                result = core_activation.activate(source, pin, catalog, home / "candidates",
                                                  core_task_scheduler.TaskSchedulerWorker(root, name))
            else:
                result = recover_interruption(home, interruption, name, root, source, pin, catalog, scope="task")
        if interruption == "fenced":
            status = "retained_previous"
        elif fail or interruption == "drained_unrecorded":
            status = "restored_previous"
        else:
            status = "activated"
        assert (result["generation"] == generation) == (status == "retained_previous")
        assert result["state_id"] == state and result["admission_reopened"]
        assert result["status"] == status, result
        expected = baseline if status != "activated" else (source / "agent/jobs.py").read_bytes()
        assert (root / "jobs.py").read_bytes() == expected
        report = {}
        if background:
            expected_key = current if status == "activated" else older
            actual_keys = jobs.node_ssh.read_managed_keys(key_file)[1]
            assert actual_keys == {controller: expected_key}, {
                "status": status, "ssh_authorizations": result.get("ssh_authorizations"),
                "preserved_original": actual_keys == {controller: older},
            }
            if status == "activated":
                assert result["ssh_authorizations"] == {"status": "checked", "updated": 1, "retained": 0}
            report["managed_key_preserved"] = True
            report["launcher_updated"] = status == "activated"
            with patch.multiple(jobs, ROOT=root, DATABASE=database):
                report["native_job_session_id"] = check_native_background_job()
        return {"requested": "fallback" if fail else "candidate", "result": result["status"],
                "admission_reopened": True, "state_preserved": True, "preflight_kept_original_running": True,
                "interrupted": interruption, "task_logon": preview["task_logon"], **report}
    finally:
        retire(scheduler, task, folder, name, root)


def check_boot_install(scheduler, folder, home):
    profile = storage._directory(home / "profile", private=True, create=True)
    root, source, pin, catalog, state_id = prepare(profile, False)
    for name in jobs.HELPERS:
        (root / name).write_bytes((source / "agent" / name).read_bytes())
    database = root / "jobs.sqlite3"
    with closing(sqlite3.connect(database)) as db, db:
        jobs.direct_execution.set_enabled(db, True)
    name = "Vincula Core QA " + uuid4().hex
    manager = core_task_scheduler.TaskSchedulerWorker(root, name)
    manager._connect()
    try:
        # Use the real installer and Scheduler with an isolated task name and database.
        with patch.multiple(jobs, ROOT=root, DATABASE=database), \
                patch.object(windows_worker_install.scheduler, "TaskSchedulerWorker", return_value=manager):
            preview = windows_worker_install.configure(source, pin, catalog, core_task_scheduler.S4U_LOGON)
            assert not preview["registered"] and preview["boot_trigger"], preview
            assert windows_worker_install.registered_task(manager) is None
            installed = windows_worker_install.configure(source, pin, catalog, core_task_scheduler.S4U_LOGON,
                                                          apply=True)
            assert installed["registered"] and installed["changed"] and installed["worker_ready"], installed
            repeated = windows_worker_install.configure(source, pin, catalog, core_task_scheduler.S4U_LOGON,
                                                         apply=True)
            assert not repeated["changed"] and repeated["generation"] == installed["generation"], repeated
            assert jobs._core_node_info(catalog)["mode"] == "ask"
            assert installed["state_id"] == repeated["state_id"] == state_id
            return {"boot_task_registered": True, "worker_ready": True, "idempotent": True,
                    "state_preserved": True, "mode": "ask"}
    finally:
        task = windows_worker_install.registered_task(manager)
        if task is not None:
            retire(scheduler, task, folder, name, root)


def check_fresh_provision(scheduler, folder, home):
    import win32api
    import windows_openssh_install

    profile = storage._directory(home / "profile", private=True, create=True)
    root = profile / "Vincula-Jobs"
    catalog = profile / "catalog" / "nodes.json"
    source = home / "release"
    agent = storage._directory(source / "agent", private=True, create=True)
    summary = windows_worker_install.local_setup._source()
    files = {}
    for name in summary["files"]:
        data = (AGENT / name).read_bytes()
        if name == "jobs.py":
            # The disposable task inherits the normal Windows account, but uses this isolated state.
            data = f"import os\nos.environ['LOCALAPPDATA'] = {str(profile)!r}\n".encode() + data
        write(agent / name, data)
        digest = sha256(data).hexdigest()
        summary["files"][name] = digest
        files["agent/" + name] = {"sha256": digest, "bytes": len(data)}
    manifest = json.dumps({"source_commit": "a" * 40, "files": files}).encode()
    write(source / "_release-manifest.json", manifest)
    pin = sha256(manifest).hexdigest()

    sshd = Path(win32api.GetSystemDirectory()) / "OpenSSH/sshd.exe"
    key = profile / "host"
    subprocess.run([str(sshd.with_name("ssh-keygen.exe")), "-q", "-t", "ed25519", "-N", "", "-f", str(key)],
                   capture_output=True, check=True, timeout=15)
    cfg = profile / "sshd_config"
    original = (f'HostKey "{key.as_posix()}"\r\nPasswordAuthentication no\r\n'
                'AuthorizedKeysFile ".ssh/personal with spaces"\r\n').encode()
    write(cfg, original)
    owner = win32api.GetUserName().lower()
    ssh = windows_openssh_install.Installer(owner, root / "core-authorized-keys", config=cfg, sshd=sshd,
                                            program_data=profile)
    name = "Vincula Core QA " + uuid4().hex
    manager = core_task_scheduler.TaskSchedulerWorker(root, name)
    manager._connect()
    flags = SimpleNamespace(isolated=1, dont_write_bytecode=True)
    try:
        # Substitute the OS-global config/task name, while keeping real local
        # setup, native task registration and Win32 OpenSSH config publication.
        with patch.multiple(jobs, ROOT=root, DATABASE=root / "jobs.sqlite3"), \
                patch.object(windows_worker_install.scheduler, "TaskSchedulerWorker", return_value=manager), \
                patch.object(windows_worker_install, "sys", SimpleNamespace(flags=flags, executable=sys.executable)), \
                patch.object(windows_worker_install.local_setup, "_source", return_value={**summary, "path": str(agent)}), \
                patch.object(windows_worker_install.windows_receiver, "account_name", return_value=owner), \
                patch.object(windows_openssh_install, "_admin_paths", return_value=ssh):
            preview = windows_worker_install.provision(source, pin, catalog, "full", core_task_scheduler.S4U_LOGON)
            assert not preview["worker_ready"] and not root.exists() and cfg.read_bytes() == original
            assert windows_worker_install.registered_task(manager) is None
            applied = windows_worker_install.provision(source, pin, catalog, "full", core_task_scheduler.S4U_LOGON,
                                                       apply=True)
            assert applied["ok"] and applied["worker_ready"] and not applied["ssh_ready"], applied
            assert applied["ssh_configuration"]["changed"] and not applied["ssh_configuration"]["reload_performed"]
            original_keys = (".ssh/personal with spaces", (root / "core-authorized-keys").as_posix())
            assert ssh.effective(cfg, ssh.contexts[0])[0] == original_keys
            assert windows_openssh_install._snapshot(Path(applied["ssh_configuration"]["backup"])).raw == original
            repeated = windows_worker_install.provision(source, pin, catalog, "full", core_task_scheduler.S4U_LOGON,
                                                        apply=True)
            assert repeated["ok"] and not repeated["ssh_configuration"]["changed"], repeated
            assert applied["worker"]["generation"] == repeated["worker"]["generation"]
            assert applied["setup"]["state_id"] == repeated["setup"]["state_id"]
            return {"fresh_receiver": True, "worker_ready": True, "openssh_linked": True,
                    "idempotent": True, "native_job_session_id": check_native_background_job()}
    finally:
        task = windows_worker_install.registered_task(manager)
        if task is not None:
            retire(scheduler, task, folder, name, root)


def check_boot_migration(scheduler, folder, home, *, initially_stopped=False, interruption=None):
    profile = storage._directory(home / "profile", private=True, create=True)
    root, source, pin, catalog, state_id = prepare(profile, False)
    document = json.loads(catalog.read_bytes())
    document["nodes"].append({"id": str(uuid4()), "label": "Legacy Linux peer",
                              "family": "linux", "legacy_route": "ubuntu"})
    catalog_before = json.dumps(document).encode()
    catalog.write_bytes(catalog_before)
    database = root / "jobs.sqlite3"
    name = "Vincula Core QA " + uuid4().hex
    task = register(scheduler, folder, name, root, core_task_scheduler.INTERACTIVE_LOGON)
    real_manager = core_task_scheduler.TaskSchedulerWorker

    def selected_manager(path, unit=name):
        assert path == root and unit == name
        return real_manager(path, unit)

    try:
        original_invocation = str(task.Run(None).InstanceGuid)
        old_generation = wait_worker(database)
        if initially_stopped:
            with real_manager(root, name) as original:
                original.drain()
            with closing(sqlite3.connect(database)) as db, db:
                # Model the persisted observations of an unclean exit on a
                # task whose process and lock are already gone.
                db.execute("DELETE FROM resource_worker_stops WHERE generation=?", (old_generation,))
                db.execute("UPDATE resource_worker SET heartbeat=0 WHERE generation=?", (old_generation,))
        logon = core_task_scheduler.S4U_LOGON
        with patch.multiple(jobs, ROOT=root, DATABASE=database), \
                patch.object(windows_worker_migration.scheduler, "TaskSchedulerWorker", side_effect=selected_manager):
            preview = windows_worker_migration.migrate(source, pin, catalog, logon)
            assert preview["from"] == "interactive" and preview["to"] == "s4u", preview
            assert preview["worker_running"] is not initially_stopped
            if initially_stopped:
                assert task.State == core_task_scheduler.READY and not core_task_scheduler.task_instances(scheduler, task)
            else:
                assert str(task.GetInstances(0).Item(1).InstanceGuid) == original_invocation
            if interruption is not None:
                update = windows_worker_migration._replace_definition

                def stop_during_update(*args, **kwargs):
                    if interruption == "after":
                        update(*args, **kwargs)
                    raise SystemExit(73)

                with patch.object(windows_worker_migration, "_replace_definition", side_effect=stop_during_update):
                    try:
                        windows_worker_migration.migrate(source, pin, catalog, logon, apply=True)
                    except SystemExit as error:
                        assert error.code == 73
                    else:
                        raise AssertionError("The scheduled task migration was not interrupted.")
                directory, = (profile / "Vincula-Candidates" / "task-migrations").iterdir()
                result = windows_worker_migration.recover(directory.name)
                expected = "restored_inactive" if interruption == "before" else (
                    "activated" if initially_stopped else "restored_previous")
                assert result["status"] == expected, result
                assert windows_worker_migration.recover(directory.name) == result
            else:
                result = windows_worker_migration.migrate(source, pin, catalog, logon, apply=True)
                assert result["status"] == "activated", result
            selected = folder.GetTask(name)
            definition = selected.Definition
            mode = logon if result["activated"] else core_task_scheduler.INTERACTIVE_LOGON
            assert definition.Principal.LogonType == mode
            if result["activated"]:
                assert definition.Triggers.Count == 1
                assert definition.Triggers.Item(1).Type == core_task_scheduler.BOOT_TRIGGER
            if interruption == "before":
                assert result["generation"] == old_generation and result["manager_invocation"] is None
                assert selected.State == core_task_scheduler.READY and not core_task_scheduler.task_instances(scheduler, selected)
            else:
                assert result["generation"] != old_generation and result["manager_invocation"] != original_invocation
            assert result["state_id"] == state_id
            with jobs.transaction(read_only=True) as db:
                assert result["admission_reopened"] and jobs.mode(db) == "ask"
            assert catalog.read_bytes() == catalog_before
            return {"result": result["status"], "state_preserved": True,
                    "initially_stopped": initially_stopped, "interrupted_task_update": interruption}
    except Exception:
        for receipt in profile.glob("Vincula-Candidates/task-migrations/*/task-migration.json"):
            record = json.loads(receipt.read_text(encoding="utf-8"))
            before = re.split(r"(?<=>)(?=<)", windows_worker_migration._xml(record["boot"]["xml"], record["sddl"]))
            after = re.split(r"(?<=>)(?=<)", windows_worker_migration._xml(folder.GetTask(name).Xml, record["sddl"]))
            print("\n".join(unified_diff(before, after, "expected boot task", "registered task")), file=sys.stderr)
        raise
    finally:
        retire(scheduler, folder.GetTask(name), folder, name, root)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--background", action="store_true", help="Use disposable S4U tasks in Windows session 0.")
    modes.add_argument("--migration", action="store_true", help="Migrate disposable interactive tasks to boot tasks.")
    args = parser.parse_args()
    if not jobs.WINDOWS:
        raise SystemExit("Run under the Windows worker account.")
    import win32com.client

    scheduler = win32com.client.Dispatch("Schedule.Service")
    scheduler.Connect()
    folder = scheduler.GetFolder("\\")
    owner = storage._windows_account()[1]
    denied = f"O:{owner}G:{owner}D:P(D;;0x20;;;{owner})(A;;FA;;;{owner})"
    assert not core_task_scheduler._can_run(denied)
    reports = []
    if args.migration:
        for initially_stopped, interruption in ((False, None), (False, "after"),
                                                (True, None), (True, "after"), (True, "before")):
            with TemporaryDirectory(prefix="vincula-task-qa-") as directory:
                reports.append(check_boot_migration(scheduler, folder, Path(directory).resolve(),
                                                    initially_stopped=initially_stopped, interruption=interruption))
        print(json.dumps(reports, sort_keys=True))
        return
    cases = [(False, None), (True, None)]
    if not args.background:
        cases.extend([(False, "fenced"), (False, "drained_unrecorded"), (False, "ready"), (True, "ready")])
    for fail, interruption in cases:
        with TemporaryDirectory(prefix="vincula-task-qa-") as directory:
            reports.append(check(scheduler, folder, Path(directory).resolve(), fail, interruption=interruption,
                                 background=args.background))
    if args.background:
        with TemporaryDirectory(prefix="vincula-task-qa-") as directory:
            reports.append(check_boot_install(scheduler, folder, Path(directory).resolve()))
        with TemporaryDirectory(prefix="vincula-task-qa-") as directory:
            reports.append(check_fresh_provision(scheduler, folder, Path(directory).resolve()))
    print(json.dumps(reports, sort_keys=True))


if __name__ == "__main__":
    main()
