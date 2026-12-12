# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Exercise Core activation and fallback with isolated transient user units."""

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
from unittest.mock import patch
from uuid import uuid4

AGENT = Path(__file__).resolve().parents[1] / "agent"
sys.path.insert(0, str(AGENT))
import core_activation
import core_activation_recovery
import core_maintenance
import core_publication
import core_release_selector
import core_service
import core_systemd
import jobs
import linux_install
import resource_policy
import transfer_storage as storage


def command(program, *arguments, check=True):
    return subprocess.run([program, "--user", *arguments], stdin=subprocess.DEVNULL,
                          capture_output=True, timeout=20, check=check)


def write(path, raw):
    with storage._open(path, private=True, create=True, write=True) as stream:
        stream.write(raw)


def prepare(home, fail, *, migrate=False):
    root = storage._directory(home / ("Vincula-Jobs" if jobs.WINDOWS else ".local/share/vincula-jobs"),
                              create=True, private=True)
    source = home / "release"
    package = source / "agent"
    package.mkdir(parents=True)
    files = {}
    for name in sorted(linux_install.REQUIRED | core_service.SELECTOR_FILES):
        baseline = (AGENT / name).read_bytes()
        if jobs.WINDOWS and name == "jobs.py":
            baseline = f"import os\nos.environ['LOCALAPPDATA'] = {str(home)!r}\n".encode() + baseline
        candidate = baseline
        if name in jobs.HELPERS:
            if migrate and name == "jobs.py":
                announced = b"            direct_execution.terminal_worker_started(db, generation)\n"
                assert baseline.count(announced) == 1
                baseline = baseline.replace(announced, b"")
            write(root / name, baseline)
        if name == "jobs.py":
            if fail:
                # Let the native manager observe the failing invocation before exit.
                candidate = b"if __name__ == '__main__':\n    import time\n    time.sleep(2)\n    raise SystemExit(4)\n" + candidate
            else:
                candidate += b"\n# Candidate activation fixture\n"
        elif name == "node_ssh.py":
            candidate += b"\n# Candidate activation fixture\n"
        (package / name).write_bytes(candidate)
        files["agent/" + name] = {"sha256": sha256(candidate).hexdigest(), "bytes": len(candidate)}
    manifest = json.dumps({"source_commit": "a" * 40, "files": files}).encode()
    (source / "_release-manifest.json").write_bytes(manifest)
    state_id, node_id = str(uuid4()), str(uuid4())
    database = root / "jobs.sqlite3"
    write(database, b"")
    jobs.initialize_schema(database, state_id=state_id)
    if migrate:
        with closing(sqlite3.connect(database)) as db, db:
            db.execute("DROP TABLE terminal_controls")
            db.execute("DROP TABLE terminal_worker")
            db.execute("DROP TABLE copy_io_abandoned_reservations")
            db.execute("INSERT INTO jobs(id,program,argv,state,exit_code,created,finished) VALUES(?,?,?,?,?,?,?)",
                       (node_id, "existing-job", "[]", "completed", 23, 1, 2))
            db.execute("UPDATE direct_execution_policy SET enabled=1")
            db.execute("UPDATE policy SET mode=?", ("ask" if fail else "full",))
    catalog = storage._directory(home / "catalog", create=True, private=True) / "nodes.json"
    family = "windows" if jobs.WINDOWS else "linux"
    write(catalog, json.dumps({"local": node_id, "nodes": [{"id": node_id, "family": family,
                                                           "label": "Fixture"}]}).encode())
    return root, source, sha256(manifest).hexdigest(), catalog, state_id


def wait_worker(database):
    deadline = monotonic() + 20
    while monotonic() < deadline:
        with closing(sqlite3.connect(database, timeout=3)) as db:
            worker = resource_policy.worker_status(db)
            if worker and worker["observation_fresh"]:
                try:
                    core_maintenance._original_attestations(db, worker["generation"])
                except ValueError:
                    pass
                else:
                    return worker["generation"]
        sleep(0.1)
    raise TimeoutError("The isolated worker did not report readiness.")


def versioned_baseline(home, root, *, previously_selected):
    baseline = storage._directory(home / "old release 100%" / "agent", create=True, private=True)
    entries = {}
    for name in sorted(linux_install.REQUIRED | core_service.SELECTOR_FILES):
        data = ((root if name in jobs.HELPERS else AGENT) / name).read_bytes()
        write(baseline / name, data)
        entries["agent/" + name] = {"sha256": sha256(data).hexdigest(), "bytes": len(data)}
    manifest = json.dumps({"source_commit": "b" * 40, "files": entries}).encode()
    write(baseline.parent / "_release-manifest.json", manifest)
    previous = {"directory": str(baseline.parent), "manifest_sha256": sha256(manifest).hexdigest()}
    if previously_selected:
        core_release_selector.switch(root, None, previous)
    return baseline / "jobs.py", previous if previously_selected else None


def check_legacy_preview(home):
    root, source, pin, catalog, state = prepare(home, False)
    baseline, _ = versioned_baseline(home, root, previously_selected=False)
    unit = f"vincula-preview-qa-{uuid4().hex}.service"
    units = Path(os.environ["XDG_RUNTIME_DIR"]) / "systemd/user"
    units.mkdir(parents=True, exist_ok=True)
    path = units / unit
    drop_in = units / (unit + ".d")
    override = drop_in / "10-core-selector.conf"
    startup = " ".join(core_service.word(arg, True) for arg in (sys.executable, "-I", "-B", str(baseline), "worker"))
    definition = f"[Service]\nType=exec\nEnvironment={core_service.word('HOME=' + str(home))}\nExecStart={startup}\n"
    write(path, definition.encode("utf-8"))
    try:
        command("/usr/bin/systemctl", "daemon-reload")
        command("/usr/bin/systemctl", "start", unit)
        generation = wait_worker(root / "jobs.sqlite3")
        with patch.multiple(jobs, ROOT=root, DATABASE=root / "jobs.sqlite3"):
            result = core_activation.plan(source, pin, catalog, core_systemd.SystemdWorker(root, "user", unit),
                                          render_selector=True)
            assert result["generation"] == generation and not result["activation_authorized"], result
            assert str(baseline).replace("%", "%%") in result["selector_unit_preview"]
            drop_in.mkdir()
            write(override, result["selector_unit_preview"].encode("utf-8"))
            command("/usr/bin/systemctl", "daemon-reload")
            with core_systemd.SystemdWorker(root, "user", unit) as current:
                receipt = current.verify_current()
                assert current.baseline == baseline and receipt["generation"] == generation, receipt
            assert not (root / "worker.stop").exists()
            activated = core_activation.activate(source, pin, catalog, home / "candidates",
                                                  core_systemd.SystemdWorker(root, "user", unit))
        assert activated["status"] == "activated" and activated["admission_reopened"]
        assert activated["generation"] != generation and activated["state_id"] == state
        return {"requested": "prepare_selector", "native_unit_valid": True, "worker_survived_reload": True,
                "result": activated["status"], "state_preserved": True}
    finally:
        command("/usr/bin/systemctl", "--no-ask-password", "stop", unit, check=False)
        override.unlink(missing_ok=True)
        if drop_in.exists():
            drop_in.rmdir()
        path.unlink()
        command("/usr/bin/systemctl", "daemon-reload")


def child(unit, arguments, home, scope):
    env = {**os.environ, "HOME": str(home), "LOCALAPPDATA": str(home)}
    return subprocess.run([sys.executable, "-B", str(Path(__file__).resolve()), "--child", scope, unit, *arguments],
                          env=env, capture_output=True, timeout=90)


def interrupt(arguments):
    scope, unit, phase, *args = arguments
    core_activation.UNITS[scope] = unit
    if phase == "recover":
        return core_activation.main(["--scope", scope, "--recover", *args])
    if phase == "interrupt_rollback":
        replace = core_publication._replace

        def replaced_then_exit(source, target):
            replace(source, target)
            os._exit(73)

        with patch.object(core_publication, "_replace", replaced_then_exit):
            return core_activation.main(["--scope", scope, "--recover", *args])
    if phase in {"publication", "partial_restore", "selector_switch", "failed_restore"}:
        module = core_release_selector if phase == "selector_switch" else core_publication
        method = "switch" if module is core_release_selector else "_replace"
        action = getattr(module, method)
        limit = {"partial_restore": 2, "failed_restore": 3}.get(phase, 1)
        writes = 0

        def update_then_exit(*parameters):
            nonlocal writes
            action(*parameters)
            writes += 1
            if writes == limit:
                os._exit(73)

        source, pin, catalog = args
        with patch.object(module, method, update_then_exit):
            return core_activation.main(["--scope", scope, "--release-dir", source, "--manifest-sha256", pin,
                                         "--catalog", catalog, "--apply"])
    before_write = phase in {"drained_unrecorded", "ready", "reopened"}
    module, record = {
        "fenced": (core_maintenance, "admission-closed.json"),
        "drained": (core_activation, "worker-drained.json"),
        "drained_unrecorded": (core_activation, "worker-drained.json"),
        "ready": (core_activation_recovery, "worker-selected.json"),
        "reopened": (core_activation_recovery, "activation-result.json"),
    }[phase]
    original = module.publish_record

    def write_or_exit(path, data):
        if path.name == record and before_write:
            os._exit(73)
        original(path, data)
        if path.name == record:
            os._exit(73)

    source, pin, catalog = args
    with patch.object(module, "publish_record", write_or_exit):
        return core_activation.main(["--scope", scope, "--release-dir", source, "--manifest-sha256", pin,
                                     "--catalog", catalog, "--apply"])


def recover_interruption(home, phase, unit, root, source, pin, catalog, *, scope="user"):
    interrupted = child(unit, [phase, str(source), pin, str(catalog)], home, scope)
    assert interrupted.returncode == 73, (interrupted.stdout, interrupted.stderr)
    candidates = root.parent / "Vincula-Candidates/core-upgrades"
    directory, = candidates.glob("activation-*")
    operation = directory.name.removeprefix("activation-")
    database = root / "jobs.sqlite3"
    with closing(sqlite3.connect(database)) as db:
        assert bool(core_maintenance._gates(db)) == (phase != "reopened")
    if phase == "fenced":
        with core_maintenance.AdmissionFence(root, directory, operation) as held:
            held.lock_operation()
            competing = child(unit, ["recover", operation], home, scope)
        assert competing.returncode == 1, (competing.stdout, competing.stderr)
    if scope == "user" and phase == "ready":
        entrypoint = root / "jobs.py"
        mode = entrypoint.stat().st_mode & 0o777
        try:
            entrypoint.chmod(mode | 0o040)
            changed = child(unit, ["recover", operation], home, scope)
            assert changed.returncode == 1 and b"published helper" in changed.stderr, (
                changed.stdout, changed.stderr)
            with closing(sqlite3.connect(database)) as db:
                assert core_maintenance._gates(db)
        finally:
            entrypoint.chmod(mode)
    if phase == "partial_restore":
        competing = child(unit, ["interrupt_rollback", operation], home, scope)
        assert competing.returncode == 73, (competing.stdout, competing.stderr)
        assert len(list(directory.glob("*.restore.json"))) == 1
    recovered = child(unit, ["recover", operation], home, scope)
    assert recovered.returncode == 0, (recovered.stdout, recovered.stderr)
    repeat = child(unit, ["recover", operation], home, scope)
    assert repeat.returncode == 0 and json.loads(repeat.stdout) == json.loads(recovered.stdout), (
        repeat.stdout, repeat.stderr)
    with closing(sqlite3.connect(database)) as db:
        assert not core_maintenance._gates(db)
    return json.loads(recovered.stdout)


def check(home, fail, *, versioned=False, previously_selected=False, interruption=None, migrate=False):
    root, source, pin, catalog, state = prepare(home, fail, migrate=migrate)
    original = {name: (root / name).read_bytes() for name in ("jobs.py", "node_ssh.py")}
    nonce = uuid4().hex
    unit, anchor = f"vincula-worker-qa-{nonce}.service", f"vincula-anchor-qa-{nonce}.service"
    command_line = [sys.executable, "-I", "-B", str(root / "jobs.py"), "worker"]
    restart = ["--property=Restart=no"]
    previous = None
    if versioned:
        baseline, previous = versioned_baseline(home, root, previously_selected=previously_selected)
        settings = core_service.Settings("receiver", baseline.parents[1], "0" * 64, "ask", "enable",
                                         Path(sys.executable))
        owner = SimpleNamespace(pw_name=settings.owner, pw_dir=str(home), pw_uid=os.getuid())
        installer = core_service.Installer(settings, account=owner)
        command_line = installer.worker_unit_argv(selector=True)
        restart = ["--property=Restart=on-failure", "--property=RestartSec=200ms",
                   "--property=StartLimitBurst=3", "--property=StartLimitIntervalSec=15s"]
    try:
        command("/usr/bin/systemd-run", "--unit=" + unit, "--property=Type=exec", *restart,
                "--setenv=HOME=" + str(home), *command_line)
        # An active dependent retains the transient definition across a clean
        # exit. Cleanup targets only the two UUID-named fixtures.
        command("/usr/bin/systemd-run", "--unit=" + anchor, "--property=Wants=" + unit,
                "--property=After=" + unit, "/usr/bin/sleep", "150")
        generation = wait_worker(root / "jobs.sqlite3")
        manager = core_systemd.SystemdWorker(root, "user", unit)
        with patch.multiple(jobs, ROOT=root, DATABASE=root / "jobs.sqlite3"):
            preview = core_activation.plan(source, pin, catalog, core_systemd.SystemdWorker(root, "user", unit))
            assert preview["activation_authorized"] and preview["release_selector_ready"] == versioned, preview
            if interruption is None:
                result = core_activation.activate(source, pin, catalog, home / "candidates", manager)
            else:
                result = recover_interruption(home, interruption, unit, root, source, pin, catalog)
        if interruption == "fenced":
            wanted = "retained_previous"
        elif fail or interruption in {"drained", "drained_unrecorded", "publication", "partial_restore", "selector_switch"}:
            wanted = "restored_previous"
        else:
            wanted = "activated"
        restored = wanted != "activated"
        assert (result["generation"] == generation) == (wanted == "retained_previous")
        assert result["state_id"] == state and result["admission_reopened"]
        assert result["status"] == wanted, result
        for name, old in original.items():
            assert (root / name).read_bytes() == (old if restored else (source / "agent" / name).read_bytes())
        assert not list(root.glob(".core-helper-*"))
        if migrate:
            assert result["added_schema"] == [
                ["index", "terminal_control_queue"], ["table", "copy_io_abandoned_reservations"],
                ["table", "terminal_controls"], ["table", "terminal_worker"]]
            with closing(sqlite3.connect(root / "jobs.sqlite3")) as db:
                assert db.execute("SELECT program,state,exit_code FROM jobs").fetchall() == [("existing-job", "completed", 23)]
                assert db.execute("SELECT mode FROM policy").fetchone()[0] == ("ask" if fail else "full")
                assert db.execute("SELECT enabled FROM direct_execution_policy").fetchone()[0] == 1
                assert db.execute("SELECT COUNT(*) FROM terminal_controls").fetchone()[0] == 0
                assert db.execute("SELECT COUNT(*) FROM copy_io_abandoned_reservations").fetchone()[0] == 0
                assert db.execute("SELECT generation FROM terminal_worker").fetchall() == (
                    [] if restored else [(result["generation"],)])
        if versioned:
            selected, _ = core_release_selector.selection(root)
            candidate_root = home / "candidates" if interruption is None else root.parent / "Vincula-Candidates/core-upgrades"
            assert selected == (previous if restored else {
                "directory": str(candidate_root / ("release-" + pin)), "manifest_sha256": pin})
            selected_job = core_release_selector.entrypoint(root, baseline, selected)
            with core_systemd.SystemdWorker(root, "user", unit) as current:
                assert str(selected_job) == current.original["argv"][-2]
        return {"requested": "fallback" if fail else "candidate", "result": result["status"],
                "admission_reopened": True, "state_preserved": True, "versioned": versioned,
                "previously_selected": previously_selected, "interrupted": interruption, "migrated": migrate}
    finally:
        command("/usr/bin/systemctl", "--no-ask-password", "stop", anchor, unit, check=False)
        command("/usr/bin/systemctl", "--no-ask-password", "reset-failed", anchor, unit, check=False)


def main():
    if sys.platform != "linux" or not hasattr(os, "pidfd_open"):
        raise SystemExit("Run on Linux with a systemd user manager and pidfd support.")
    reports = []
    cases = [(False, False, False), (True, False, False), (False, True, False),
             (True, True, False), (True, True, True)]
    for fail, versioned, previously_selected in cases:
        with TemporaryDirectory(prefix="vincula-systemd-qa-") as directory:
            reports.append(check(Path(directory).resolve(), fail, versioned=versioned,
                                 previously_selected=previously_selected))
    with TemporaryDirectory(prefix="vincula-systemd-preview-") as directory:
        reports.append(check_legacy_preview(Path(directory).resolve()))
    for phase in ("fenced", "drained", "drained_unrecorded", "publication", "partial_restore",
                  "selector_switch", "failed_restore", "ready", "reopened"):
        with TemporaryDirectory(prefix="vincula-systemd-recovery-") as directory:
            reports.append(check(Path(directory).resolve(), phase == "failed_restore", versioned=True,
                                 previously_selected=phase == "selector_switch", interruption=phase))
    for fail, interruption in ((False, None), (True, None), (False, "fenced")):
        with TemporaryDirectory(prefix="vincula-systemd-migration-") as directory:
            reports.append(check(Path(directory).resolve(), fail, versioned=True, interruption=interruption, migrate=True))
    print(json.dumps(reports, sort_keys=True))


if __name__ == "__main__":
    if sys.argv[1:2] == ["--child"]:
        raise SystemExit(interrupt(sys.argv[2:]))
    main()
