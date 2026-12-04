# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Apply a rehearsed Core release through the existing native worker manager."""

import argparse
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parent))
import core_maintenance
import core_publication
import core_service
import core_systemd
import core_task_scheduler
import core_upgrade
import jobs
from linux_install import publish_record, release_manifest, require
import nodes
import transfer_storage as storage


UNITS = {"user": "vincula-agent-worker.service", "system": "vincula-core-worker.service",
         "task": core_task_scheduler.WORKER_TASK}


def _capability(pins):
    return core_service.release_io_capability({"files": {"agent/" + name: {"sha256": digest}
                                                         for name, digest in pins.items()}})


def plan(source, pin, catalog, manager, *, probe=False):
    manifest = release_manifest(source, pin)
    observed = core_upgrade._binding(catalog)
    with manager:
        can_start = manager.authorize()
        protection = core_publication.probe_protection(manager.root, manifest) if probe else None
        installed = manager.uses_installed_helpers()
        authorized = can_start and installed and (protection is None or not protection["blocked"])
        return {**observed, "source_commit": manifest["source_commit"], "artifact_sha256": pin,
                "unit": manager.unit, "scope": manager.scope, "generation": manager.generation,
                "entrypoint": manager.original["argv"][-2],
                "uses_installed_helpers": installed, "manager_start_authorized": can_start,
                "activation_authorized": authorized, "activated": False, "helper_protection": protection}


def activate(source, pin, catalog, directory, manager):
    require(manager.authorize(), "Starting the selected Core worker requires local authorization.")
    staged = core_upgrade.prepare(source, pin, catalog, directory)
    require(not staged["rehearsal"]["added_schema"], "This activation requires an unchanged schema.")
    if not staged["changed_helpers"]:
        return {"activated": False, "status": "already_current", "source_commit": staged["source_commit"]}
    release = Path(staged["staged_release"])
    operation = str(uuid4())
    directory = storage._directory(directory / ("activation-" + operation), private=True, create=True)
    with manager, core_maintenance.AdmissionFence(manager.root, directory, operation) as fence:
        manager.require_installed_helpers()
        require(staged["rehearsal"]["worker_generation"] == manager.generation,
                "The Core worker changed after the rehearsal.")
        protection = core_publication.probe_protection(manager.root, release_manifest(release, pin))
        publish_record(directory / "helper-protection.json", protection)
        require(not protection["blocked"],
                "The worker was left running because its helper protection could not be preserved. See helper-protection.json.")
        require(manager.authorize(), "The caller can no longer start the selected Core worker.")
        publish_record(directory / "activation-intent.json", {
            "operation_id": operation, "unit": manager.unit, "scope": manager.scope,
            "definition_sha256": manager.definition, "original_invocation": manager.original["invocation"],
            "original_generation": manager.generation,
            "source_commit": staged["source_commit"], "artifact_sha256": pin})
        fence.acquire(manager.generation)
        change = core_publication.HelperPublication(fence, release, staged)
        publish_record(directory / "worker-drain-requested.json", {"invocation": manager.original["invocation"]})
        manager.drain()
        publish_record(directory / "worker-drained.json", {"generation": manager.generation})
        try:
            change.publish()
        except (OSError, ValueError):
            require(core_upgrade._installed_helpers(manager.root) == staged["installed_helpers"],
                    "The helper publication remains uncertain. Review the activation receipts.")
            restored = True
        else:
            restored = False
        if not restored:
            publish_record(directory / "candidate-start-requested.json", {"unit": manager.unit})
            try:
                running = manager.start()
            except core_systemd.WorkerStartFailed:
                publish_record(directory / "candidate-start-failed.json", {"terminal": True})
                change.restore()
                restored = True
        if restored:
            publish_record(directory / "predecessor-start-requested.json", {"unit": manager.unit})
            running = manager.start()
            expected = staged["installed_helpers"]
        else:
            expected = {name: change.manifest["files"]["agent/" + name]["sha256"] for name in jobs.HELPERS}
        require(core_upgrade._installed_helpers(manager.root) == expected, "The selected helper set changed before reopening.")
        manager.verify_selected(running)
        publish_record(directory / "worker-selected.json", running)
        ready = fence.release(running["generation"], expected_capability=_capability(expected))
        result = {**ready, "activated": not restored, "status": "restored_previous" if restored else "activated",
                  "source_commit": staged["source_commit"], "manager_invocation": running["invocation"]}
        publish_record(directory / "activation-result.json", result)
        return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scope", choices=tuple(UNITS), required=True)
    parser.add_argument("--release-dir", type=Path, required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--catalog", type=Path)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--probe-protection", action="store_true")
    args = parser.parse_args(argv)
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
            manager = core_task_scheduler.TaskSchedulerWorker(jobs.ROOT)
        else:
            require(sys.platform.startswith("linux") and os.getuid() == os.geteuid() and os.getuid() != 0,
                    "Run as the existing Linux worker owner.")
            manager = core_systemd.SystemdWorker(jobs.ROOT, args.scope, UNITS[args.scope])
        source = args.release_dir.resolve(strict=True)
        catalog = args.catalog or nodes.registry_path(desktop=True)
        directory = jobs.ROOT.parent / "Vincula-Candidates/core-upgrades"
        if args.apply:
            result = activate(source, args.manifest_sha256, catalog, directory, manager)
        else:
            result = plan(source, args.manifest_sha256, catalog, manager, probe=args.probe_protection)
    except errors as error:
        print(json.dumps({"ok": False, "error": str(error)}, ensure_ascii=True), file=sys.stderr)
        return 1
    print(json.dumps({"ok": True, **result}, ensure_ascii=True))
    return 1 if result.get("status") == "restored_previous" else 0


if __name__ == "__main__":
    raise SystemExit(main())
