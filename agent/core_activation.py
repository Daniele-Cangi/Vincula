# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Apply a rehearsed Core release through the existing native worker manager."""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parent))
import core_activation_recovery
import core_maintenance
import core_publication
import core_release_selector
import core_systemd
import core_task_scheduler
import core_upgrade
import jobs
from linux_install import publish_record, release_manifest, require
import nodes
import transfer_storage as storage


UNITS = {"user": "vincula-agent-worker.service", "system": "vincula-core-worker.service",
         "task": core_task_scheduler.WORKER_TASK}


def plan(source, pin, catalog, manager, *, probe=False, render_selector=False):
    manifest = release_manifest(source, pin)
    observed = core_upgrade._binding(catalog)
    with manager:
        can_start = manager.authorize()
        protection = core_publication.probe_protection(manager.root, manifest) if probe else None
        installed = manager.uses_installed_helpers()
        selector_ready = getattr(manager, "baseline", None) is not None
        authorized = can_start and (installed or selector_ready) and (protection is None or not protection["blocked"])
        preview = {"selector_unit_preview": manager.selector_unit_preview(source, manifest)} if render_selector else {}
        if manager.scope == "task":
            preview["task_logon"] = manager.logon_type
        return {**observed, "source_commit": manifest["source_commit"], "artifact_sha256": pin,
                "unit": manager.unit, "scope": manager.scope, "generation": manager.generation,
                "entrypoint": manager.original["argv"][-2],
                "release_selector_ready": selector_ready,
                "uses_installed_helpers": installed, "manager_start_authorized": can_start,
                "activation_authorized": authorized, "activated": False, "helper_protection": protection, **preview}


def _refresh_ingress(result, catalog, source, pin):
    """Update owner-managed launchers after Core is available again."""
    if not jobs.WINDOWS or result["status"] not in ("activated", "already_current"):
        return result
    import pywintypes
    from receiver_bootstrap import refresh_windows_keys

    try:
        refreshed = refresh_windows_keys(catalog, source, pin, state_id=result.get("state_id"))
    except (OSError, ValueError, sqlite3.Error, pywintypes.error, pywintypes.com_error) as error:
        return {**result, "ssh_authorizations": {"status": "pending", "error": str(error)}}
    return {**result, "ssh_authorizations": {"status": "checked", **refreshed}}


def activate(source, pin, catalog, directory, manager):
    result = _activate(source, pin, catalog, directory, manager)
    return _refresh_ingress(result, catalog, source, pin)


def _activate(source, pin, catalog, directory, manager):
    require(manager.authorize(), "Starting the selected Core worker requires local authorization.")
    staged = core_upgrade.prepare(source, pin, catalog, directory)
    release = Path(staged["staged_release"])
    manifest = release_manifest(release, pin)
    additions = staged["rehearsal"]["added_schema"]
    migration = core_upgrade.additive_migration(staged["rehearsal"], manifest)
    operation = str(uuid4())
    with manager, ExitStack() as custody:
        manager.require_installed_helpers()
        baseline = getattr(manager, "baseline", None)
        candidate = {"directory": str(release), "manifest_sha256": pin}
        prior = manager.release_choice if baseline is not None else None
        if not staged["changed_helpers"] and not additions and (baseline is None or prior == candidate):
            return {"activated": False, "status": "already_current", "source_commit": staged["source_commit"]}
        if baseline is not None:
            core_release_selector.entrypoint(manager.root, baseline, candidate)
        directory = storage._directory(directory / ("activation-" + operation), private=True, create=True)
        fence = custody.enter_context(core_maintenance.AdmissionFence(manager.root, directory, operation))
        fence.lock_operation()
        require(staged["rehearsal"]["worker_generation"] == manager.generation,
                "The Core worker changed after the rehearsal.")
        protection = core_publication.probe_protection(manager.root, manifest)
        publish_record(directory / "helper-protection.json", protection)
        require(not protection["blocked"],
                "The worker was left running because its helper protection could not be preserved. See helper-protection.json.")
        require(manager.authorize(), "The caller can no longer start the selected Core worker.")
        intent = {
            "version": 1, "operation_id": operation, "unit": manager.unit, "scope": manager.scope,
            "definition_sha256": manager.definition, "original_invocation": manager.original["invocation"],
            "original_generation": manager.generation, "original_argv": manager.original["argv"],
            "installed_helpers": staged["installed_helpers"],
            "added_schema": additions,
            "release_selector": {"previous": prior, "candidate": candidate} if baseline is not None else None,
            "source_commit": staged["source_commit"], "artifact_sha256": pin}
        if jobs.WINDOWS:
            intent["catalog"] = str(catalog.resolve())
        publish_record(directory / "activation-intent.json", intent)
        fence.acquire(manager.generation, migration=migration)
        change = core_publication.HelperPublication(fence, release, staged)
        publish_record(directory / "worker-drain-requested.json", {"invocation": manager.original["invocation"]})
        manager.drain()
        publish_record(directory / "worker-drained.json", {"generation": manager.generation})
        try:
            change.publish()
        except (OSError, ValueError):
            restored = True
        else:
            restored = False
        if not restored:
            if baseline is not None:
                with fence.hold_for_publication():
                    core_release_selector.switch(manager.root, prior, candidate)
            publish_record(directory / "candidate-start-requested.json", {"unit": manager.unit})
            try:
                running = manager.start()
            except core_systemd.WorkerStartFailed:
                publish_record(directory / "candidate-start-failed.json", {"terminal": True})
                if baseline is not None:
                    with fence.hold_for_publication():
                        core_release_selector.switch(manager.root, candidate, prior)
                change.restore()
                restored = True
        if restored:
            expected = staged["installed_helpers"]
            core_activation_recovery.verify_files(fence, intent, expected, candidate=False)
            publish_record(directory / "predecessor-start-requested.json", {"unit": manager.unit})
            running = manager.start()
        else:
            expected = {name: change.manifest["files"]["agent/" + name]["sha256"] for name in jobs.HELPERS}
        core_activation_recovery.verify_files(fence, intent, expected, candidate=not restored)
        manager.verify_selected(running)
        capability = (core_activation_recovery._original_capability(fence, intent) if restored
                      else core_activation_recovery.capability(expected))
        status = "restored_previous" if restored else "activated"
        return core_activation_recovery.complete(fence, intent, running, status, capability)


def recover(directory, operation, manager):
    result = core_activation_recovery.recover(directory, operation, manager)
    if jobs.WINDOWS and result["status"] == "activated":
        intent = core_maintenance.read_record(directory / ("activation-" + operation), "activation-intent.json")
        if "catalog" in intent:
            pin = intent["artifact_sha256"]
            return _refresh_ingress(result, Path(intent["catalog"]), directory / ("release-" + pin), pin)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scope", choices=tuple(UNITS), required=True)
    parser.add_argument("--release-dir", type=Path)
    parser.add_argument("--manifest-sha256")
    parser.add_argument("--catalog", type=Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--apply", action="store_true")
    mode.add_argument("--recover", metavar="ACTIVATION_UUID")
    parser.add_argument("--probe-protection", action="store_true")
    parser.add_argument("--render-selector", action="store_true")
    parser.add_argument("--system-sudo", action="store_true",
                        help="Use the operator's locally validated sudo session to start the Core system worker.")
    args = parser.parse_args(argv)
    if args.system_sudo and args.scope != "system":
        parser.error("--system-sudo requires --scope system.")
    if args.render_selector and (args.apply or args.scope == "task"):
        parser.error("--render-selector is a systemd planning option.")
    if args.recover:
        if args.release_dir or args.manifest_sha256 or args.catalog or args.probe_protection or args.render_selector:
            parser.error("--recover uses the original activation records. Use --scope, the UUID and optionally --system-sudo.")
    elif not (args.release_dir and args.manifest_sha256):
        parser.error("--release-dir and --manifest-sha256 are required to plan or apply a release.")
    errors = (OSError, ValueError, KeyError, TypeError, ImportError, sqlite3.Error, subprocess.SubprocessError)
    if jobs.WINDOWS:
        try:
            import pywintypes
        except ImportError as error:
            print(json.dumps({"ok": False, "error": str(error)}), file=sys.stderr)
            return 1
        errors += (pywintypes.error, pywintypes.com_error)
    try:
        if args.scope == "task":
            require(jobs.WINDOWS, "Task Scheduler activation requires Windows.")
            manager = core_task_scheduler.TaskSchedulerWorker(jobs.ROOT, UNITS[args.scope])
        else:
            require(sys.platform.startswith("linux") and os.getuid() == os.geteuid() and os.getuid() != 0,
                    "Run as the existing Linux worker owner.")
            manager = core_systemd.SystemdWorker(jobs.ROOT, args.scope, UNITS[args.scope], use_sudo=args.system_sudo)
        directory = jobs.ROOT.parent / "Vincula-Candidates/core-upgrades"
        if args.recover:
            result = recover(directory, args.recover, manager)
        else:
            source = args.release_dir.resolve(strict=True)
            catalog = args.catalog or nodes.registry_path(desktop=True)
            if args.apply:
                result = activate(source, args.manifest_sha256, catalog, directory, manager)
            else:
                result = plan(source, args.manifest_sha256, catalog, manager, probe=args.probe_protection,
                              render_selector=args.render_selector)
    except errors as error:
        print(json.dumps({"ok": False, "error": str(error)}, ensure_ascii=True), file=sys.stderr)
        return 1
    print(json.dumps({"ok": True, **result}, ensure_ascii=True))
    return 1 if args.apply and result.get("status") == "restored_previous" else 0


if __name__ == "__main__":
    raise SystemExit(main())
