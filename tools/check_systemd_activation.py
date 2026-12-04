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
from unittest.mock import patch
from uuid import uuid4

AGENT = Path(__file__).resolve().parents[1] / "agent"
sys.path.insert(0, str(AGENT))
import core_activation
import core_maintenance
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


def prepare(home, fail):
    root = storage._directory(home / ("Vincula-Jobs" if jobs.WINDOWS else ".local/share/vincula-jobs"),
                              create=True, private=True)
    source = home / "release"
    package = source / "agent"
    package.mkdir(parents=True)
    files = {}
    for name in sorted(linux_install.REQUIRED):
        baseline = (AGENT / name).read_bytes()
        if jobs.WINDOWS and name == "jobs.py":
            baseline = f"import os\nos.environ['LOCALAPPDATA'] = {str(home)!r}\n".encode() + baseline
        if name in jobs.HELPERS:
            write(root / name, baseline)
        candidate = baseline
        if name == "jobs.py":
            if fail:
                # Let the native manager observe the failing invocation before exit.
                candidate = b"if __name__ == '__main__':\n    import time\n    time.sleep(2)\n    raise SystemExit(4)\n" + baseline
            else:
                candidate += b"\n# Candidate activation fixture\n"
        (package / name).write_bytes(candidate)
        files["agent/" + name] = {"sha256": sha256(candidate).hexdigest(), "bytes": len(candidate)}
    manifest = json.dumps({"source_commit": "a" * 40, "files": files}).encode()
    (source / "_release-manifest.json").write_bytes(manifest)
    state_id, node_id = str(uuid4()), str(uuid4())
    database = root / "jobs.sqlite3"
    write(database, b"")
    jobs.initialize_schema(database, state_id=state_id)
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


def check(home, fail):
    root, source, pin, catalog, state = prepare(home, fail)
    nonce = uuid4().hex
    unit, anchor = f"vincula-worker-qa-{nonce}.service", f"vincula-anchor-qa-{nonce}.service"
    try:
        command("/usr/bin/systemd-run", "--unit=" + unit, "--property=Type=exec", "--property=Restart=no",
                "--setenv=HOME=" + str(home), sys.executable, "-I", "-B", str(root / "jobs.py"), "worker")
        # An active dependent retains the transient definition across a clean
        # exit. Cleanup targets only the two UUID-named fixtures.
        command("/usr/bin/systemd-run", "--unit=" + anchor, "--property=Wants=" + unit,
                "--property=After=" + unit, "/usr/bin/sleep", "150")
        generation = wait_worker(root / "jobs.sqlite3")
        manager = core_systemd.SystemdWorker(root, "user", unit)
        with patch.multiple(jobs, ROOT=root, DATABASE=root / "jobs.sqlite3"):
            result = core_activation.activate(source, pin, catalog, home / "candidates", manager)
        assert result["generation"] != generation and result["state_id"] == state and result["admission_reopened"]
        assert result["status"] == ("restored_previous" if fail else "activated"), result
        expected = (AGENT / "jobs.py") if fail else source / "agent/jobs.py"
        assert (root / "jobs.py").read_bytes() == expected.read_bytes()
        return {"requested": "fallback" if fail else "candidate", "result": result["status"],
                "admission_reopened": True, "state_preserved": True}
    finally:
        command("/usr/bin/systemctl", "--no-ask-password", "stop", anchor, unit, check=False)
        command("/usr/bin/systemctl", "--no-ask-password", "reset-failed", anchor, unit, check=False)


def main():
    if sys.platform != "linux" or not hasattr(os, "pidfd_open"):
        raise SystemExit("Run on Linux with a systemd user manager and pidfd support.")
    reports = []
    for fail in (False, True):
        with TemporaryDirectory(prefix="vincula-systemd-qa-") as directory:
            reports.append(check(Path(directory).resolve(), fail))
    print(json.dumps(reports, sort_keys=True))


if __name__ == "__main__":
    main()
