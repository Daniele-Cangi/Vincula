# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Register the boot worker for a prepared Windows Core node."""

import argparse
import getpass
import json
from pathlib import Path
import sys
from time import monotonic, sleep
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parent))
import core_task_scheduler as scheduler
import jobs
import local_setup
import nodes
import receiver_bootstrap
import transfer_storage as storage
import windows_receiver

TASK_NOT_FOUND = 0x80070002


def registered_task(manager):
    import pywintypes

    try:
        return manager.folder.GetTask(manager.unit)
    except pywintypes.com_error as error:
        if scheduler.com_hresult(error) != TASK_NOT_FOUND:
            raise
        return None


def verify_registration(manager, owner, logon, interpreter):
    security, _ = storage._windows_account()
    task = manager._task()
    definition = task.Definition
    principal = definition.Principal
    user = principal.UserId
    sid = (security.ConvertStringSidToSid(user) if user.upper().startswith("S-1-")
           else security.LookupAccountName(None, user)[0])
    triggers = definition.Triggers
    argv = manager._command(task)
    scheduler.require(
        security.ConvertSidToStringSid(sid) == owner
        and principal.LogonType == logon
        and triggers.Count == 1
        and triggers.Item(1).Type == scheduler.BOOT_TRIGGER
        and triggers.Item(1).Enabled
        and scheduler._norm(argv[0]) == scheduler._norm(str(interpreter)),
        "An existing worker task has a different owner, logon, startup trigger or executable.",
    )
    return task


def ready_worker(manager, catalog, state_id, invocation=None):
    until = monotonic() + 40
    while monotonic() < until:
        info = jobs._core_node_info(catalog)
        scheduler.require(info["state_id"] == state_id, "The original Windows Core state changed.")
        worker = info["worker"]
        if worker and worker["fresh"] and manager._task().State == scheduler.RUNNING:
            snapshot = manager._worker()
            if not snapshot or not snapshot["observation_fresh"]:
                sleep(0.15)
                continue
            with manager:
                verified = manager.verify_current()
                scheduler.require(invocation is None or verified["invocation"] == invocation,
                                  "A different task invocation was started.")
            return verified
        sleep(0.15)
    raise TimeoutError("The boot task is registered. Worker startup is still unconfirmed.")


def password_for(logon):
    if logon != scheduler.PASSWORD_LOGON:
        return None
    scheduler.require(sys.stdin.isatty(), "Enter the one-time Windows credential in a terminal as the worker owner.")
    password = getpass.getpass("Windows password for Task Scheduler: ")
    scheduler.require(bool(password), "Windows needs the owner's password to register this logon.")
    return password


def configure(source, pin, catalog, logon, *, apply=False):
    receiver_bootstrap.owner_only()
    interpreter = Path(sys.executable).absolute()
    info = windows_receiver.observe_installation(catalog, source, pin)
    scheduler.require(info["native_execution_enabled"], "Prepare and authorize this Core node before enabling its task.")
    owner = storage._windows_account()[1]
    manager = scheduler.TaskSchedulerWorker(jobs.ROOT)
    manager._connect()

    def current_task():
        if registered_task(manager) is None:
            return None
        return verify_registration(manager, owner, logon, interpreter)

    task = current_task()
    state = {"task": manager.unit, "task_logon": scheduler.LOGON_TYPES[logon], "boot_trigger": True,
             "state_id": info["state_id"], "registered": task is not None, "changed": False}
    if not apply:
        return state
    password = password_for(logon) if task is None else None
    invocation = None
    with jobs.process_lock(jobs.ROOT / "worker-install.lock"):
        task = current_task()
        if task is None:
            with jobs.exclusive_worker():
                confirmed = windows_receiver.observe_installation(catalog, source, pin)
                scheduler.require(confirmed["state_id"] == info["state_id"] and confirmed["native_execution_enabled"],
                                  "The installed Windows Core state changed.")
                definition = scheduler.worker_definition(manager.scheduler, jobs.ROOT, interpreter, owner, logon,
                                                         at_startup=True)
                manager.folder.RegisterTaskDefinition(manager.unit, definition, 2, owner, password, logon)
                task = verify_registration(manager, owner, logon, interpreter)
                state["changed"] = True
        if task.State == scheduler.READY:
            # Confirm the existing worker slot is free. Release the lock
            # before starting: the scheduled process acquires the same lock.
            with jobs.exclusive_worker():
                pass
            invocation = str(UUID(task.Run(None).InstanceGuid))
        result = ready_worker(manager, catalog, info["state_id"], invocation)
    return {**state, **result, "registered": True, "worker_ready": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--catalog", type=Path)
    parser.add_argument("--logon", choices=("password", "s4u"), default="password")
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    if not jobs.WINDOWS:
        parser.error("Use this installer on Windows.")
    import pywintypes

    try:
        catalog = local_setup._target(args.catalog or nodes.registry_path(desktop=True))
        logon = scheduler.PASSWORD_LOGON if args.logon == "password" else scheduler.S4U_LOGON
        result = configure(Path(__file__).resolve().parents[1], args.manifest_sha256, catalog, logon, apply=args.apply)
    except (OSError, ValueError, pywintypes.error, pywintypes.com_error) as error:
        print(json.dumps({"ok": False, "error": str(error)}), file=sys.stderr)
        return 1
    print(json.dumps({"ok": True, **result}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
