# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Move an installed Windows Core worker task to a boot trigger."""

import argparse
from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import sys
from uuid import UUID, uuid4
from xml.etree import ElementTree

sys.path.insert(0, str(Path(__file__).resolve().parent))
import core_activation_recovery as recovery
import core_maintenance as maintenance
import core_task_scheduler as scheduler
import core_upgrade
import jobs
import local_setup
import nodes
import professional
import receiver_bootstrap
import transfer_storage as storage
from core_maintenance import read_record
from linux_install import publish_record, require
from windows_worker_install import password_for

UPDATE_WITHOUT_TRIGGER_OR_ACL_CHANGES = 0x4 | 0x10 | 0x20
SNAPSHOT = "task-migration.json"
TASK_XML = "{http://schemas.microsoft.com/windows/2004/02/mit/task}"
DEFAULT_ELEMENTS = {
    TASK_XML + "Settings": {
        "AllowHardTerminate": "true", "StartWhenAvailable": "false", "RunOnlyIfNetworkAvailable": "false",
        "AllowStartOnDemand": "true", "Enabled": "true", "Hidden": "false", "RunOnlyIfIdle": "false",
        "WakeToRun": "false", "Priority": "7",
    },
    TASK_XML + "BootTrigger": {"Enabled": "true"},
    TASK_XML + "Principal": {"RunLevel": "LeastPrivilege"},
}


def path_for(operation):
    require(str(UUID(operation)) == operation, "Use a canonical Windows task migration UUID.")
    return jobs.ROOT.parent / "Vincula-Candidates" / "task-migrations" / operation


def _xml(value, sddl=None):
    root = ElementTree.fromstring(value)
    registration = root.find(TASK_XML + "RegistrationInfo")
    if registration is not None:
        acl = registration.find(TASK_XML + "SecurityDescriptor")
        if acl is not None and acl.text == sddl:
            registration.remove(acl)  # The native descriptor is verified separately.
    for element in list(root.iter()):
        container = len(element) or element.tag == TASK_XML + "BootTrigger"
        for name, default in DEFAULT_ELEMENTS.get(element.tag, {}).items():
            field = element.find(TASK_XML + name)
            if field is not None and not len(field) and not field.attrib and field.text == default:
                element.remove(field)
        if element.tag in {TASK_XML + "Task", TASK_XML + "Settings"}:
            element[:] = sorted(element, key=lambda child: child.tag)
        if container and element.text and not element.text.strip():
            element.text = None
        if element.tail and not element.tail.strip():
            element.tail = None
    return ElementTree.canonicalize(ElementTree.tostring(root))


def _definition(manager, record):
    task = manager.folder.GetTask(manager.unit)
    require(task.GetSecurityDescriptor(7) == record["sddl"], "The scheduled worker permissions changed.")
    principal = task.Definition.Principal
    require(principal.RunLevel == 0, "The scheduled worker privilege level changed.")
    observed = _xml(task.Xml, record["sddl"])
    for key in ("original", "boot"):
        if observed == _xml(record[key]["xml"], record["sddl"]):
            require(principal.LogonType == record[key]["logon"], "The worker logon changed.")
            return task, key
    raise ValueError("The scheduled worker definition differs from both recorded definitions.")


def _inactive_generation(manager, *, retired=False):
    manager._bind_task()
    worker = manager._worker()
    require(manager.idle_for_recovery() and not manager._lock_held()
            and worker and not worker["fresh"] and (not retired or worker["stopped"]),
            "The scheduled worker is still active or its state is unconfirmed.")
    return worker["generation"]


@contextmanager
def migration_source(manager):
    if not manager.idle_for_recovery():
        with manager:
            yield
        return
    try:
        manager.generation = _inactive_generation(manager)
        manager.original = {"invocation": None}
        yield
    finally:
        manager.handles.close()


def task_record(manager, source, pin, catalog, logon):
    artifact = professional.verify_runtime_artifact(source, pin)
    binding = core_upgrade._binding(catalog)
    # This operation changes a local task. The bound desktop catalog can
    # contain legacy peer routes that an SSH service catalog would reject.
    with jobs.transaction(read_only=True) as db:
        state_id, mode = jobs.resource_policy.state_id(db), jobs.mode(db)
        worker = jobs.resource_policy.worker_status(db)
        require(worker and worker["generation"] == manager.generation, "The original Windows worker generation changed.")
    task = manager._task()
    require(manager.logon_type == "interactive", "Select the existing interactive Windows Core worker.")
    security, owner = storage._windows_account()
    require(owner == manager.owner, "The original Windows worker account changed.")
    definition = task.Definition
    principal = definition.Principal
    user = principal.UserId
    sid = (security.ConvertStringSidToSid(user) if user.upper().startswith("S-1-")
           else security.LookupAccountName(None, user)[0])
    require(security.ConvertSidToStringSid(sid) == owner, "The task principal differs from the original owner.")
    original = {"xml": task.Xml, "logon": principal.LogonType}
    require(logon in {scheduler.PASSWORD_LOGON, scheduler.S4U_LOGON}, "Select a background owner logon.")
    principal.LogonType = logon
    definition.Triggers.Clear()
    definition.Triggers.Create(scheduler.BOOT_TRIGGER).Enabled = True
    payload = professional._manifest_bytes(source)
    require(sha256(payload).hexdigest() == pin, "The approved Core manifest changed.")
    manifest = json.loads(payload)
    return {"unit": manager.unit, "catalog": str(catalog), "owner": owner, "state_id": state_id,
            "binding": binding, "source_commit": manifest["source_commit"], "artifact_sha256": artifact["artifact_sha256"],
            "sddl": task.GetSecurityDescriptor(7), "argv": manager.argv, "mode": mode,
            "original_generation": manager.generation, "original_invocation": manager.original["invocation"],
            "helpers": core_upgrade._installed_helpers(manager.root),
            "original": original, "boot": {"xml": definition.XmlText, "logon": logon}}


def _verify_runtime(manager, record):
    require(core_upgrade._binding(Path(record["catalog"])) == record["binding"]
            and core_upgrade._installed_helpers(manager.root) == record["helpers"],
            "The original database binding, catalog or helper files changed.")


def _replace_definition(manager, fence, record, target, password=None):
    with fence.hold_for_publication():
        task, current = _definition(manager, record)
        require(task.State == scheduler.READY and not scheduler.task_instances(manager.scheduler, task),
                "A scheduled worker instance is still active.")
        if current == target:
            return
        definition = record[target]
        manager.folder.RegisterTask(manager.unit, definition["xml"], UPDATE_WITHOUT_TRIGGER_OR_ACL_CHANGES,
                                    record["owner"], password, definition["logon"], record["sddl"])
        require(_definition(manager, record)[1] == target, "Task Scheduler did not retain the selected definition.")


def _restart(manager, fence, record, target):
    _verify_runtime(manager, record)
    try:
        # Attach to the current native definition while retaining the original
        # invocation and generation as the required predecessor identities.
        manager._bind_task()
        require(manager.argv == record["argv"] and _definition(manager, record)[1] == target,
                "The selected task registration changed before startup.")
        publish_record(fence.directory / (target + "-start-requested.json"), {"unit": manager.unit})
        manager.original = {"invocation": record["original_invocation"], "argv": record["argv"]}
        manager.generation = record["original_generation"]
        running = manager.start()
        manager.verify_selected(running)
    finally:
        manager.handles.close()
    status = "activated" if target == "boot" else "restored_previous"
    return recovery.complete(fence, record, running, status, None)


def _inactive_original(manager, record, *, retired=True):
    try:
        generation = _inactive_generation(manager, retired=retired)
        require(generation == record["original_generation"] and manager.argv == record["argv"]
                and _definition(manager, record)[1] == "original",
                "The stopped predecessor differs from the original Windows worker.")
        return {"invocation": None, "generation": generation}
    finally:
        manager.handles.close()


def _reconcile(manager, fence, record):
    _verify_runtime(manager, record)
    task, current = _definition(manager, record)
    if task.State == scheduler.RUNNING:
        with manager:
            current_worker = manager.verify_current()
            require(manager.argv == record["argv"] and _definition(manager, record)[1] == current,
                    "The active worker registration changed.")
            original = current_worker["generation"] == record["original_generation"]
            require(original == (current_worker["invocation"] == record["original_invocation"]),
                    "The task instance and worker generation disagree.")
            if original:
                require(current == "original" and not os.path.lexists(manager.root / "worker.stop"),
                        "The original task may still be retiring.")
                status = "retained_previous"
            else:
                request = read_record(fence.directory, current + "-start-requested.json", optional=True)
                require(request == {"unit": manager.unit}, "This worker start was not recorded by the migration.")
                status = "activated" if current == "boot" else "restored_previous"
        return recovery.complete(fence, record, current_worker, status, None)
    require(task.State == scheduler.READY, "The scheduled worker start or retirement is still unconfirmed.")
    inactive = record["original_invocation"] is None
    if inactive and current == "boot" and read_record(fence.directory, "boot-start-requested.json", optional=True) is None:
        return _restart(manager, fence, record, "boot")
    _replace_definition(manager, fence, record, "original")
    if inactive:
        original = _inactive_original(manager, record)
        return recovery.complete(fence, record, original, "restored_inactive", None, stopped_windows=True)
    return _restart(manager, fence, record, "original")


def _recover_open(manager, fence, record):
    directory = fence.directory
    if read_record(directory, "admission-reopened.json", optional=True) is not None:
        return recovery._finish_receipt(fence, record)
    completion = read_record(directory, "activation-completion-intent.json", optional=True)
    _verify_runtime(manager, record)
    if record["original_invocation"] is None and (completion is None or completion["status"] == "restored_inactive"):
        current = _inactive_original(manager, record, retired=completion is not None)
        if completion is None:
            return {"operation_id": fence.operation_id, "status": "not_started"}
        require(current == read_record(directory, "worker-selected.json")
                and current["generation"] == completion["generation"],
                "The stopped Windows worker changed since admission reopened.")
        publish_record(directory / "admission-reopened.json",
                       {"state_id": record["state_id"], "generation": current["generation"], "admission_reopened": True})
        return recovery._finish_receipt(fence, record)
    with manager:
        current = manager.verify_current()
        selected = _definition(manager, record)[1]
        if completion is None:
            require(selected == "original" and current == {
                "invocation": record["original_invocation"], "generation": record["original_generation"],
            } and not os.path.lexists(manager.root / "worker.stop"),
                "The task migration has no original worker or completion proof.")
            return {"operation_id": fence.operation_id, "status": "not_started"}
        expected = "boot" if completion["status"] == "activated" else "original"
        require(selected == expected and current == read_record(directory, "worker-selected.json")
                and current["generation"] == completion["generation"],
                "The Windows worker has changed since admission reopened.")
    publish_record(directory / "admission-reopened.json",
                   {"state_id": record["state_id"], "generation": current["generation"], "admission_reopened": True})
    return recovery._finish_receipt(fence, record)


def recover(operation):
    receiver_bootstrap.owner_only()
    manager = scheduler.TaskSchedulerWorker(jobs.ROOT)
    manager._connect()
    with jobs.process_lock(jobs.ROOT / "worker-install.lock"), \
            maintenance.AdmissionFence(manager.root, path_for(operation), operation) as fence:
        fence.lock_operation()
        record = read_record(fence.directory, SNAPSHOT)
        require(record["operation_id"] == operation and record["unit"] == manager.unit
                and storage._windows_account()[1] == record["owner"],
                "The task migration receipt names a different operation, worker or account.")
        if read_record(fence.directory, "admission-intent.json", optional=True) is None:
            _verify_runtime(manager, record)
            require(_definition(manager, record)[1] == "original", "The original task definition changed.")
            return {"operation_id": operation, "status": "not_started"}
        active = fence.resume()
        require(record["original_generation"] == fence.record["original_generation"]
                and record["state_id"] == fence.record["state_id"]
                and (record["original_invocation"] is None) == fence.record.get("stopped_windows", False),
                "The Windows task migration does not match the admission fence.")
        if not active:
            return _recover_open(manager, fence, record)
        return _reconcile(manager, fence, record)


def migrate(source, pin, catalog, logon, *, apply=False):
    import pywintypes

    receiver_bootstrap.owner_only()
    manager = scheduler.TaskSchedulerWorker(jobs.ROOT)
    with migration_source(manager):
        preview = task_record(manager, source, pin, catalog, logon)
    inactive = preview["original_invocation"] is None
    if not apply:
        return {"task": manager.unit, "from": "interactive", "to": scheduler.LOGON_TYPES[logon],
                "state_id": preview["state_id"], "mode": preview["mode"], "activated": False,
                "worker_running": not inactive}
    # Obtain the one-time Windows credential before fencing the worker.
    password = password_for(logon)
    operation = str(uuid4())
    directory = storage._directory(path_for(operation), private=True, create=True)
    with jobs.process_lock(jobs.ROOT / "worker-install.lock"), migration_source(manager), \
            maintenance.AdmissionFence(manager.root, directory, operation) as fence:
        fence.lock_operation()
        record = task_record(manager, source, pin, catalog, logon)
        require(record == preview, "The original Windows task or Core state changed after the precheck.")
        require(manager.authorize(), "The caller needs permission to start the original worker task.")
        record["operation_id"] = operation
        publish_record(directory / SNAPSHOT, record)
        print(json.dumps({"task_migration": operation}), file=sys.stderr, flush=True)
        fence.acquire(manager.generation, stopped_windows=inactive)
        if not inactive:
            manager.drain()
        replacement = scheduler.TaskSchedulerWorker(manager.root, manager.unit)
        replacement._connect()
        try:
            _replace_definition(replacement, fence, record, "boot", password)
            return _restart(replacement, fence, record, "boot")
        except (OSError, ValueError, pywintypes.error, pywintypes.com_error) as error:
            print(json.dumps({"migration_issue": str(error)}), file=sys.stderr, flush=True)
            return _reconcile(scheduler_for(manager.root, manager.unit), fence, record)


def scheduler_for(root, unit):
    manager = scheduler.TaskSchedulerWorker(root, unit)
    manager._connect()
    return manager


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest-sha256")
    parser.add_argument("--catalog", type=Path)
    parser.add_argument("--logon", choices=("password", "s4u"))
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--apply", action="store_true")
    action.add_argument("--recover", metavar="MIGRATION_UUID")
    args = parser.parse_args()
    if not jobs.WINDOWS:
        parser.error("Use this command on Windows.")
    if args.recover and any((args.manifest_sha256, args.catalog, args.logon)):
        parser.error("Recovery uses the original Windows worker and its recorded paths.")
    if not args.recover and not args.manifest_sha256:
        parser.error("Supply the Core manifest SHA-256.")
    import pywintypes

    try:
        if args.recover:
            result = recover(args.recover)
        else:
            catalog = local_setup._target(args.catalog or nodes.registry_path(desktop=True))
            logon = scheduler.S4U_LOGON if args.logon == "s4u" else scheduler.PASSWORD_LOGON
            result = migrate(Path(__file__).resolve().parents[1], args.manifest_sha256, catalog, logon, apply=args.apply)
    except (OSError, ValueError, pywintypes.error, pywintypes.com_error) as error:
        print(json.dumps({"ok": False, "error": str(error)}), file=sys.stderr)
        return 1
    print(json.dumps({"ok": True, **result}))
    return 1 if result.get("status") in {"restored_previous", "restored_inactive"} else 0


if __name__ == "__main__":
    raise SystemExit(main())
