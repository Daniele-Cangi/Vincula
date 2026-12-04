# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Exercise Windows Core activation with UUID-named interactive tasks."""

import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from unittest.mock import patch
from uuid import uuid4

from check_systemd_activation import core_activation, jobs, prepare, recover_interruption, wait_worker
import core_task_scheduler
import transfer_storage as storage


def register(scheduler, folder, name, root):
    definition = scheduler.NewTask(0)
    owner = storage._windows_account()[1]
    definition.Principal.UserId = owner
    definition.Principal.LogonType = 3  # Interactive token.
    definition.Principal.RunLevel = 0  # Least privilege.
    settings = definition.Settings
    settings.ExecutionTimeLimit = "PT0S"
    settings.MultipleInstances = 2  # Ignore another start.
    settings.DisallowStartIfOnBatteries = False
    settings.StopIfGoingOnBatteries = False
    action = definition.Actions.Create(0)
    action.Path = sys.executable
    action.Arguments = subprocess.list2cmdline(["-I", "-B", str(root / "jobs.py"), "worker"])
    return folder.RegisterTaskDefinition(name, definition, 2, owner, None, 3)  # Create only.


def settle(task, root, timeout):
    deadline = monotonic() + timeout
    lock = root / "worker.lock"
    while monotonic() < deadline:
        if not task.GetInstances(0).Count:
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


def retire(task, folder, name, root):
    try:
        if task.GetInstances(0).Count:
            (root / "worker.stop").touch()
        if not settle(task, root, 6):
            task.Stop(0)
            if not settle(task, root, 10):
                raise TimeoutError("The isolated task still holds its private worker lock.")
    finally:
        folder.DeleteTask(name, 0)


def check(scheduler, folder, home, fail, *, interruption=None):
    root, source, pin, catalog, state = prepare(home, fail)
    database = root / "jobs.sqlite3"
    baseline = (root / "jobs.py").read_bytes()
    name = "Vincula Core QA " + uuid4().hex
    task = register(scheduler, folder, name, root)
    try:
        original_invocation = str(task.Run(None).InstanceGuid)
        generation = wait_worker(database)
        manager = core_task_scheduler.TaskSchedulerWorker(root, name)
        with patch.multiple(jobs, ROOT=root, DATABASE=database):
            preview = core_activation.plan(source, pin, catalog, manager, probe=True)
            assert preview["generation"] == generation and preview["activation_authorized"], preview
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
            assert str(task.GetInstances(0).Item(1).InstanceGuid) == original_invocation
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
        return {"requested": "fallback" if fail else "candidate", "result": result["status"],
                "admission_reopened": True, "state_preserved": True, "preflight_kept_original_running": True,
                "interrupted": interruption}
    finally:
        retire(task, folder, name, root)


def main():
    if not jobs.WINDOWS:
        raise SystemExit("Run under the Windows worker account with an interactive session.")
    import win32com.client

    scheduler = win32com.client.Dispatch("Schedule.Service")
    scheduler.Connect()
    folder = scheduler.GetFolder("\\")
    owner = storage._windows_account()[1]
    denied = f"O:{owner}G:{owner}D:P(D;;0x20;;;{owner})(A;;FA;;;{owner})"
    assert not core_task_scheduler._can_run(denied)
    reports = []
    for fail, interruption in ((False, None), (True, None), (False, "fenced"),
                               (False, "drained_unrecorded"), (False, "ready"), (True, "ready")):
        with TemporaryDirectory(prefix="vincula-task-qa-") as directory:
            reports.append(check(scheduler, folder, Path(directory).resolve(), fail, interruption=interruption))
    print(json.dumps(reports, sort_keys=True))


if __name__ == "__main__":
    main()
