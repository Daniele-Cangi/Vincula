# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Operate one owner-selected systemd worker using its original pidfd and unit."""

from contextlib import ExitStack, closing
from hashlib import sha256
import os
from pathlib import Path
import re
import select
import sqlite3
import subprocess
from time import monotonic, sleep

import core_service
from linux_install import require
import resource_policy
import transfer_storage as storage


PROPERTIES = ("LoadState", "ActiveState", "SubState", "MainPID", "InvocationID", "ControlGroup", "ControlPID",
              "NeedDaemonReload", "Result", "ExecMainStatus", "Type", "Restart", "RemainAfterExit", "Job")


class WorkerStartFailed(ValueError):
    """systemd confirmed a new invocation ended and no start remains queued."""


def _exited(pidfd):
    poll = select.poll()
    poll.register(pidfd, select.POLLIN)
    return bool(poll.poll(0))


class SystemdWorker:
    def __init__(self, root, scope, unit):
        require(scope in {"user", "system"} and re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,80}\.service", unit),
                "Select a specific systemd worker service.")
        self.root, self.scope, self.unit = root, scope, unit
        self.handles = ExitStack()

    def _systemctl(self, *args, check=True):
        command = ["/usr/bin/systemctl", "--" + self.scope, "--no-pager", "--no-ask-password", *args]
        return subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, timeout=15, check=check)

    def _show(self):
        raw = self._systemctl("show", "-p", ",".join(PROPERTIES), self.unit).stdout.decode("utf-8")
        status = dict(line.split("=", 1) for line in raw.splitlines() if "=" in line)
        require(status.get("LoadState") == "loaded" and status.get("NeedDaemonReload") == "no",
                "The installed systemd unit is unavailable or has pending changes.")
        require(status.get("Type") in {"simple", "exec"} and status.get("Restart") in {"no", "on-failure"}
                and status.get("RemainAfterExit") == "no", "The worker unit cannot confirm a clean retirement.")
        return status

    def _definition(self):
        return sha256(self._systemctl("cat", self.unit).stdout).hexdigest()

    def _check_definition(self):
        require(self._definition() == self.definition, "The worker's systemd unit definition changed.")

    def authorize(self):
        if self.scope == "user":
            return True
        pid = os.getpid()
        fields = Path(f"/proc/{pid}/stat").read_text().rpartition(") ")[2].split()
        subject = f"{pid},{fields[19]},{os.getuid()}"
        try:
            result = subprocess.run(["/usr/bin/pkcheck", "--action-id", "org.freedesktop.systemd1.manage-units",
                                     "--process", subject, "--detail", "unit", self.unit, "--detail", "verb", "start"],
                                    stdin=subprocess.DEVNULL, capture_output=True, timeout=8)
        except (OSError, subprocess.SubprocessError):
            return False
        return result.returncode == 0

    def _worker(self):
        database = self.root / "jobs.sqlite3"
        with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True, timeout=3)) as db:
            return resource_policy.worker_status(db)

    def _lock_owners(self):
        return core_service.worker_lock_owners(self.root / "worker.lock", os.getuid())

    def _capture(self, status):
        pid = int(status["MainPID"])
        invocation = status["InvocationID"]
        require(pid > 1 and re.fullmatch(r"[0-9a-f]{32}", invocation)
                and int(invocation, 16) != 0, "The live worker invocation is unavailable.")
        fd = os.pidfd_open(pid)
        self.handles.callback(os.close, fd)
        proc = Path("/proc") / str(pid)
        argv = (proc / "cmdline").read_bytes().rstrip(b"\0").split(b"\0")
        require(proc.stat().st_uid == os.getuid() and len(argv) >= 3 and argv[-1] == b"worker",
                "The systemd invocation belongs to a different worker owner.")
        entrypoint = Path(os.fsdecode(argv[-2]))
        require(entrypoint.name == "jobs.py" and entrypoint.is_absolute() and entrypoint.resolve(strict=True) == entrypoint,
                "The service worker entrypoint must be a canonical jobs.py path.")
        require(len(argv) >= 3 and all(arg in {b"-I", b"-B", b"-s"} for arg in argv[1:-2])
                and Path(os.fsdecode(argv[0])).is_absolute()
                and Path(os.fsdecode(argv[0])).resolve(strict=True) == (proc / "exe").resolve(strict=True),
                "The service must launch the worker directly from its selected Python interpreter.")
        groups = [line.split(":", 2)[-1] for line in (proc / "cgroup").read_text().splitlines()]
        require(status["ControlGroup"] in groups and not _exited(fd),
                "The process does not belong to the selected systemd unit.")
        return {"pid": pid, "invocation": invocation, "argv": [os.fsdecode(arg) for arg in argv], "fd": fd}

    def _verify_running(self, process, generation):
        self._check_definition()
        status = self._show()
        require(status["ActiveState"] == "active" and status["SubState"] == "running"
                and status["MainPID"] == str(process["pid"]) and status["InvocationID"] == process["invocation"]
                and not status.get("Job") and not _exited(process["fd"])
                and self._lock_owners() == [process["pid"]], "The selected systemd worker or its custody changed.")
        worker = self._worker()
        require(worker and worker["generation"] == generation and worker["fresh"] and worker["observation_fresh"],
                "The selected systemd worker is not ready.")

    def __enter__(self):
        try:
            self.definition = self._definition()
            self.original = self._capture(self._show())
            worker = self._worker()
            require(worker is not None, "A live Core worker is required.")
            self.generation = worker["generation"]
            self._verify_running(self.original, self.generation)
            return self
        except BaseException:
            self.handles.close()
            raise

    def __exit__(self, *_failure):
        self.handles.close()

    def uses_installed_helpers(self):
        return Path(self.original["argv"][-2]) == self.root / "jobs.py"

    def require_installed_helpers(self):
        require(self.uses_installed_helpers(),
                "The systemd unit uses a separate release entrypoint. Switch that entrypoint as part of activation.")

    def drain(self, timeout=30):
        self.require_installed_helpers()
        self._verify_running(self.original, self.generation)
        with storage._open(self.root / "worker.stop", create=True, private=True, write=True) as marker:
            os.fsync(marker.fileno())
        storage._sync_directory(self.root)
        deadline = monotonic() + timeout
        while monotonic() < deadline:
            if _exited(self.original["fd"]):
                self._check_definition()
                status = self._show()
                require(status["MainPID"] in {"0", str(self.original["pid"])},
                        "A different systemd worker appeared during retirement.")
                worker = self._worker()
                if (self._idle_unit(status) and status["Result"] == "success" and not self._lock_owners()
                        and worker and worker["stopped"] and worker["generation"] == self.generation):
                    return
            sleep(0.1)
        raise TimeoutError("The original worker's clean retirement is unconfirmed.")

    def _idle_unit(self, status):
        return (status["ActiveState"] in {"inactive", "failed"} and status["MainPID"] == "0"
                and status.get("ControlPID") == "0" and not status.get("Job"))

    def start(self, timeout=40):
        self.require_installed_helpers()
        self._check_definition()
        before = self._show()
        require(self._idle_unit(before) and not self._lock_owners(),
                "A systemd invocation or worker lock is still active.")
        if before["ActiveState"] == "failed":
            self._systemctl("reset-failed", self.unit)
        self._systemctl("start", "--no-block", self.unit)
        deadline = monotonic() + timeout
        while monotonic() < deadline:
            status = self._show()
            invocation = status.get("InvocationID", "")
            new = bool(re.fullmatch(r"[0-9a-f]{32}", invocation) and int(invocation, 16)
                       and invocation not in {before["InvocationID"], self.original["invocation"]})
            holders = self._lock_owners()
            worker = self._worker()
            if (new and status["ActiveState"] == "active" and holders == [int(status["MainPID"])]
                    and worker and worker["generation"] != self.generation
                    and worker["fresh"] and worker["observation_fresh"]):
                selected = self._capture(status)
                require(selected["argv"] == self.original["argv"], "The successor interpreter or entrypoint changed.")
                self._verify_running(selected, worker["generation"])
                self.selected = selected
                return {"pid": selected["pid"], "invocation": invocation, "generation": worker["generation"]}
            if new and self._idle_unit(status) and not holders and status["Result"] != "success":
                self._check_definition()
                raise WorkerStartFailed("systemd reports a terminal candidate start failure.")
            sleep(0.15)
        raise TimeoutError("The requested systemd start remains unconfirmed.")

    def verify_selected(self, receipt):
        require({name: self.selected[name] for name in ("pid", "invocation")} ==
                {name: receipt[name] for name in ("pid", "invocation")}, "The original start receipt changed.")
        self._verify_running(self.selected, receipt["generation"])
