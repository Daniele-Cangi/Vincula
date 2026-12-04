# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Operate one owner-selected systemd worker using its original pidfd and unit."""

from contextlib import ExitStack, closing
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import select
import sqlite3
import subprocess
from time import monotonic, sleep

import core_service
import core_release_selector
from linux_install import require
import resource_policy
import transfer_storage as storage


PROPERTIES = ("LoadState", "ActiveState", "SubState", "MainPID", "InvocationID", "ControlGroup", "ControlPID",
              "NeedDaemonReload", "Result", "ExecMainStatus", "Type", "Restart", "RemainAfterExit", "Job")
SELECTOR_FILES = frozenset({
    "core_release_selector.py", "linux_install.py", "core_service.py", "openssh_install.py", "professional.py",
    "local_process.py", "node_enrollment.py", "node_setup.py", "node_probe.py",
})


class WorkerStartFailed(ValueError):
    """systemd confirmed a new invocation ended and no start remains queued."""


def _exited(pidfd):
    poll = select.poll()
    poll.register(pidfd, select.POLLIN)
    return bool(poll.poll(0))


class SystemdWorker:
    def __init__(self, root, scope, unit, *, use_sudo=False):
        require(scope in {"user", "system"} and re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,80}\.service", unit),
                "Select a specific systemd worker service.")
        require(not use_sudo or scope == "system", "sudo applies only to the Core system service.")
        self.root, self.scope, self.unit = root, scope, unit
        self.use_sudo = use_sudo
        self.handles = ExitStack()

    def _command(self, args):
        return ["/usr/bin/systemctl", "--" + self.scope, "--no-pager", "--no-ask-password", *args]

    def _start_commands(self):
        return ("start", "--no-block", self.unit), ("reset-failed", self.unit)

    def _systemctl(self, *args, check=True):
        command = self._command(args)
        if self.use_sudo and args in self._start_commands():
            command = ["/usr/bin/sudo", "-n", "--", *command]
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

    def _launch_command(self):
        prefix = ["/usr/bin/busctl", "--" + self.scope, "--json=short"]
        service = "org.freedesktop.systemd1"
        manager = "/org/freedesktop/systemd1"

        def property_data(*arguments):
            output = subprocess.run([*prefix, *arguments], stdin=subprocess.DEVNULL,
                                    capture_output=True, timeout=10, check=True).stdout
            return json.loads(output)["data"]

        unit, = property_data("call", service, manager, service + ".Manager", "GetUnit", "s", self.unit)
        commands = property_data("get-property", service, unit, service + ".Service", "ExecStart")
        require(len(commands) == 1 and not commands[0][2], "The Core worker needs one direct systemd startup command.")
        return commands[0][1]

    def _baseline(self, command):
        if len(command) != 6 or Path(command[3]).name != "core_release_selector.py":
            return None
        interpreter, isolated, no_cache, script, option, baseline = command
        require([interpreter, isolated, no_cache, option] == [self.original["argv"][0], "-I", "-B", "--baseline-job"],
                "The installed systemd release selector has an unexpected command.")
        expected = Path(core_release_selector.__file__).read_bytes()
        launcher = Path(script)
        require(launcher.is_absolute() and launcher.resolve(strict=True) == launcher,
                "The installed Core release selector must use a canonical path.")
        with storage._open(launcher) as stream:
            require(stream.read(len(expected) + 1) == expected, "The installed Core release selector differs.")
        return Path(baseline)

    def _expected_argv(self):
        if self.baseline is None:
            return self.original["argv"]
        selected, _ = core_release_selector.selection(self.root)
        job = core_release_selector.entrypoint(self.root, self.baseline, selected)
        return [self.original["argv"][0], "-I", "-B", str(job), "worker"]

    def _check_definition(self):
        require(self._definition() == self.definition, "The worker's systemd unit definition changed.")

    def authorize(self):
        if self.scope == "user":
            return True
        if self.use_sudo:
            sudo = ["/usr/bin/sudo", "-n"]
            probes = [[*sudo, "-v"], *([*sudo, "-l", "--", *self._command(args)]
                                      for args in self._start_commands())]
            try:
                return all(subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True,
                                          timeout=8).returncode == 0 for command in probes)
            except (OSError, subprocess.SubprocessError):
                return False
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
            command = self._launch_command()
            self.baseline = self._baseline(command)
            require(self.original["argv"] == self._expected_argv()
                    and (self.baseline is not None or command == self.original["argv"]),
                    "The running worker does not match the loaded systemd entrypoint.")
            self.release_choice = core_release_selector.selection(self.root)[0] if self.baseline is not None else None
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

    def selector_unit_preview(self, source, manifest):
        require(self.baseline is None and not self.uses_installed_helpers()
                and self.original["argv"][1:-2] == ["-I", "-B"],
                "The preview requires the direct versioned Core worker invoked with -I -B.")
        missing = {f"agent/{name}" for name in SELECTOR_FILES}.difference(manifest["files"])
        require(not missing, "The pinned release lacks systemd selector files: " + ", ".join(sorted(missing)))
        name = "agent/core_release_selector.py"
        launcher = source / name
        expected = Path(core_release_selector.__file__).read_bytes()
        with storage._open(launcher) as stream:
            require(stream.read(len(expected) + 1) == expected, "The previewed Core release selector differs.")
        command = [*self.original["argv"][:-2], str(launcher), "--baseline-job", self.original["argv"][-2]]
        return "[Service]\nExecStart=\nExecStart=" + " ".join(core_service.word(arg, True) for arg in command) + "\n"

    def require_installed_helpers(self):
        require(self.uses_installed_helpers() or self.baseline is not None,
                "Configure the systemd release selector for this direct versioned entrypoint before activation.")

    def drain(self, timeout=30):
        self.require_installed_helpers()
        self._verify_running(self.original, self.generation)
        if self.baseline is not None:
            require(core_release_selector.selection(self.root)[0] == self.release_choice,
                    "The running worker's Core release reference changed before retirement.")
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

    def idle_for_recovery(self):
        return self._idle_unit(self._show())

    def bind_retired(self, intent, *, candidate_failed=False):
        self.definition = intent["definition_sha256"]
        self._check_definition()
        self.original = {"argv": intent["original_argv"], "invocation": intent["original_invocation"]}
        self.generation = intent["original_generation"]
        command = self._launch_command()
        self.baseline = self._baseline(command)
        worker = self._worker()
        status = self._show()
        require(self._idle_unit(status) and (status["Result"] != "success") == candidate_failed
                and not self._lock_owners()
                and worker and worker["stopped"] and worker["generation"] == self.generation
                and (self.baseline is not None) == (intent["release_selector"] is not None)
                and (self.baseline is not None or command == self.original["argv"]),
                "The retired systemd worker could not be bound to the original activation.")

    def start(self, timeout=40):
        self.require_installed_helpers()
        expected = self._expected_argv()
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
                require(selected["argv"] == expected, "The successor interpreter or entrypoint changed.")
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
        require(self.selected["argv"] == self._expected_argv(), "The selected systemd release reference changed.")
        self._verify_running(self.selected, receipt["generation"])

    def verify_current(self):
        require(self.original["argv"] == self._expected_argv(), "The current systemd release reference changed.")
        self._verify_running(self.original, self.generation)
        return {"pid": self.original["pid"], "invocation": self.original["invocation"], "generation": self.generation}
