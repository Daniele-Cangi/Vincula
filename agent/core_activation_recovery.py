# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Recover a fenced Core activation from the original owner-side records."""

import os
from pathlib import Path
from uuid import UUID

import core_maintenance
from core_maintenance import read_record
import core_publication
import core_release_selector
import core_service
import core_upgrade
import jobs
from linux_install import publish_record, release_manifest, require


def capability(pins):
    return core_service.release_io_capability({"files": {"agent/" + name: {"sha256": digest}
                                                         for name, digest in pins.items()}})


def _original_capability(fence, intent):
    if jobs.WINDOWS:
        return None
    row = next(row for row in fence.record["attestations"]["copy_io_workers"]["rows"]
               if row[0] == intent["original_generation"])
    return core_service.validate_io_capability(row[-2])


def complete(fence, intent, running, status, expected_capability, *, stopped_windows=False):
    directory = fence.directory
    publish_record(directory / "worker-selected.json", running)
    result = {"operation_id": fence.operation_id, "state_id": fence.record["state_id"],
              "generation": running["generation"], "admission_reopened": True,
              "activated": status == "activated", "status": status, "source_commit": intent["source_commit"],
              "manager_invocation": running["invocation"]}
    if intent.get("added_schema"):
        result["added_schema"] = intent["added_schema"]
    publish_record(directory / "activation-completion-intent.json", result)
    options = {"stopped_windows": True} if stopped_windows else {}
    fence.release(running["generation"], expected_capability=expected_capability, **options)
    publish_record(directory / "activation-result.json", result)
    return result


def _finish_receipt(fence, intent):
    directory = fence.directory
    opened = read_record(directory, "admission-reopened.json", optional=True)
    require(opened is not None, "Admission is already open and this operation has no completed reopening record.")
    result = read_record(directory, "activation-completion-intent.json")
    selected = read_record(directory, "worker-selected.json")
    require(result["operation_id"] == fence.operation_id and result["source_commit"] == intent["source_commit"]
            and result["state_id"] == fence.record["state_id"]
            and result.get("added_schema", []) == intent.get("added_schema", [])
            and result["manager_invocation"] == selected["invocation"]
            and result["generation"] == selected["generation"]
            and opened == {name: result[name] for name in ("state_id", "generation", "admission_reopened")}
            and result["admission_reopened"] is True, "The original completion records differ.")
    publish_record(directory / "activation-result.json", result)
    return result


def verify_files(fence, intent, pins, *, candidate):
    require(core_upgrade._installed_helpers(fence.root) == pins,
            "The installed helpers do not match the recorded release.")
    journal = core_publication.read_publication(fence, intent["source_commit"], intent["installed_helpers"])
    require(journal is not None or not candidate, "The original helper publication record is unavailable.")
    if journal is None:
        return
    before, stages = journal
    if candidate:
        published = read_record(fence.directory, "helpers-published.json")
        require(published["source_commit"] == intent["source_commit"]
                and set(published["published"]) == set(stages), "The candidate publication is incomplete.")
    else:
        restored = read_record(fence.directory, "helpers-restored.json")
        require(restored["source_commit"] == intent["source_commit"] and set(restored["restored"]) <= set(stages),
                "The helper restoration could not be confirmed.")
    for name in pins:
        installed, _ = core_publication._snapshot(fence.root / name)
        if candidate:
            proof = stages.get(name, (None, before[name]))[1]
            require(installed == proof, f"The published helper {name} has changed.")
        else:
            if name in restored["restored"]:
                stage = core_publication._restoration_stage(fence, name, before[name])
                require(stage is not None or restored.get("version") is None,
                        f"The original restoration stage for {name} is unavailable.")
                # Older completed restorations recorded the bytes and protection census without stage identities.
                proof = stage[1] if stage is not None else {**before[name], "identity": installed["identity"]}
            else:
                proof = before[name]
            require(installed == proof, f"The restored helper {name} has changed.")


def _verify_entrypoint(manager, intent, *, candidate):
    selector = intent["release_selector"]
    argv = intent["original_argv"]
    if selector is not None:
        require(manager.baseline is not None, "The systemd release selector has changed.")
        value = selector["candidate" if candidate else "previous"]
        require(manager.release_choice == value, "The selected systemd release differs from the original activation.")
        if candidate:
            argv = [*argv[:-2], str(Path(value["directory"]) / "agent/jobs.py"), argv[-1]]
    require(manager.original["argv"] == argv, "The running worker command differs from the recorded release.")


def _recover_live(manager, fence, intent):
    directory = fence.directory
    running = manager.verify_current()
    original = running["generation"] == intent["original_generation"]
    require(original == (running["invocation"] == intent["original_invocation"]),
            "The native invocation and database generation disagree.")
    previous = {"unit": manager.unit}
    if original:
        require(not os.path.lexists(fence.root / "worker.stop")
                and read_record(directory, "worker-drained.json", optional=True) is None,
                "The original worker may still be retiring. Recheck the native worker.")
        status = "retained_previous"
    elif read_record(directory, "predecessor-start-requested.json", optional=True) == previous:
        status = "restored_previous"
    else:
        require(read_record(directory, "candidate-start-requested.json", optional=True) == previous
                and read_record(directory, "candidate-start-failed.json", optional=True) is None,
                "The current worker was not selected by this activation.")
        status = "activated"
    candidate = status == "activated"
    pins = intent["installed_helpers"]
    if candidate:
        pin = intent["artifact_sha256"]
        manifest = release_manifest(directory.parent / ("release-" + pin), pin)
        require(manifest["source_commit"] == intent["source_commit"], "The approved release has changed.")
        pins = {name: manifest["files"]["agent/" + name]["sha256"] for name in jobs.HELPERS}
    verify_files(fence, intent, pins, candidate=candidate)
    _verify_entrypoint(manager, intent, candidate=candidate)
    require(manager.verify_current() == running, "The recovered worker changed before reopening.")
    expected = capability(pins) if candidate else _original_capability(fence, intent)
    return complete(fence, intent, running, status, expected)


def _restart_retired(manager, fence, intent):
    directory = fence.directory
    require(read_record(directory, "worker-drain-requested.json") == {"invocation": intent["original_invocation"]},
            "The original retirement request could not be confirmed.")
    drained = {"generation": intent["original_generation"]}
    receipt = read_record(directory, "worker-drained.json", optional=True)
    require(receipt is None or receipt == drained, "The original retirement record differs.")
    request = read_record(directory, "candidate-start-requested.json", optional=True)
    failure = read_record(directory, "candidate-start-failed.json", optional=True)
    failed = request == {"unit": manager.unit} and failure == {"terminal": True}
    require(not os.path.lexists(directory / "predecessor-start-requested.json")
            and (failed or request is None and failure is None),
        "The previous start request remains unconfirmed. Retain the original admission fence.")
    require(manager.authorize(), "Restarting the retired worker requires its native start permission.")
    manager.bind_retired(intent, candidate_failed=failed)
    publish_record(directory / "worker-drained.json", drained)
    journal = core_publication.read_publication(fence, intent["source_commit"], intent["installed_helpers"])
    selector = intent["release_selector"]
    with fence.hold_for_publication():
        if selector is not None:
            current, _ = core_release_selector.selection(fence.root)
            previous = selector["previous"]
            require(current == previous or journal is not None and current == selector["candidate"],
                    "The interrupted systemd release reference is unrecognized.")
            path = core_release_selector.entrypoint(fence.root, manager.baseline, previous)
            require(str(path) == intent["original_argv"][-2], "The original release reference has changed.")
        if journal is not None and read_record(directory, "helpers-restored.json", optional=True) is None:
            core_publication.restore_locked(fence, intent["source_commit"], *journal)
        verify_files(fence, intent, intent["installed_helpers"], candidate=False)
        if selector is not None and current != previous:
            core_release_selector.switch(fence.root, current, previous)
    publish_record(directory / "predecessor-start-requested.json", {"unit": manager.unit})
    running = manager.start()
    manager.verify_selected(running)
    return complete(fence, intent, running, "restored_previous", _original_capability(fence, intent))


def recover(directory, operation, manager):
    require(str(UUID(operation)) == operation, "Use a canonical activation UUID.")
    directory = directory / ("activation-" + operation)
    with core_maintenance.AdmissionFence(manager.root, directory, operation) as fence:
        fence.lock_operation()
        intent = read_record(directory, "activation-intent.json")
        require(intent.get("version") == 1 and intent["operation_id"] == operation
                and intent["unit"] == manager.unit and intent["scope"] == manager.scope,
                "The activation record does not match the selected worker manager.")
        active = fence.resume()
        require(intent["original_generation"] == fence.record["original_generation"]
                and intent.get("added_schema", []) == fence.record.get("added_schema", [])
                and set(intent["installed_helpers"]) == set(jobs.HELPERS),
                "The activation does not match the original admission fence.")
        if not active:
            return _finish_receipt(fence, intent)
        if manager.idle_for_recovery():
            try:
                return _restart_retired(manager, fence, intent)
            finally:
                manager.handles.close()
        with manager:
            require(manager.definition == intent["definition_sha256"], "The selected native worker definition has changed.")
            return _recover_live(manager, fence, intent)
