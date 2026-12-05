# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Operate one existing Windows worker task using its original instance and processes."""

from contextlib import ExitStack, closing
import ctypes
from ctypes import wintypes
from datetime import datetime, timedelta, timezone
import errno
from hashlib import sha256
import ntpath
import os
from pathlib import Path
import sqlite3
import subprocess
from time import monotonic, sleep
from uuid import UUID

from core_systemd import WorkerStartFailed
from linux_install import require
import resource_policy
import transfer_storage as storage


WORKER_TASK = "Vincula Agent Worker"
READY, RUNNING = 3, 4
PASSWORD_LOGON, S4U_LOGON, INTERACTIVE_LOGON = 1, 2, 3
LOGON_TYPES = {PASSWORD_LOGON: "password", S4U_LOGON: "s4u", INTERACTIVE_LOGON: "interactive"}
ENUM_HIDDEN = 1
TASK_NOT_RUNNING = 0x8004130B
BOOT_TRIGGER = 8
WAIT_OBJECT_0, WAIT_TIMEOUT = 0, 258


def _free(pointer):
    release = ctypes.WinDLL("kernel32", use_last_error=True).LocalFree
    release.argtypes = [wintypes.HLOCAL]
    release.restype = wintypes.HLOCAL
    release(ctypes.cast(pointer, wintypes.HLOCAL))


def _arguments(text):
    parser = ctypes.WinDLL("shell32", use_last_error=True).CommandLineToArgvW
    parser.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_int)]
    parser.restype = ctypes.POINTER(wintypes.LPWSTR)
    count = ctypes.c_int()
    vector = parser(text, ctypes.byref(count))
    if not vector:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return [vector[index] for index in range(count.value)]
    finally:
        _free(vector)


def _norm(path):
    return ntpath.normcase(ntpath.normpath(path))


def com_hresult(error):
    embedded = error.excepinfo[5] if error.excepinfo else 0
    return (embedded or error.hresult) & 0xFFFFFFFF


def worker_definition(scheduler, root, interpreter, owner, logon, *, at_startup):
    require(logon in LOGON_TYPES and (not at_startup or logon != INTERACTIVE_LOGON),
            "A Windows startup worker needs a background owner logon.")
    definition = scheduler.NewTask(0)
    definition.Principal.UserId = owner
    definition.Principal.LogonType = logon
    definition.Principal.RunLevel = 0  # Least privilege.
    settings = definition.Settings
    settings.Enabled = True
    settings.AllowDemandStart = True
    settings.ExecutionTimeLimit = "PT0S"
    settings.MultipleInstances = 2  # Ignore another start.
    settings.Hidden = logon != INTERACTIVE_LOGON
    settings.DisallowStartIfOnBatteries = False
    settings.StopIfGoingOnBatteries = False
    if at_startup:
        definition.Triggers.Create(BOOT_TRIGGER).Enabled = True
    action = definition.Actions.Create(0)
    action.Path = str(interpreter)
    action.Arguments = subprocess.list2cmdline(["-I", "-B", str(root / "jobs.py"), "worker"])
    return definition


def task_instances(scheduler, task):
    if not task.Definition.Settings.Hidden:
        running = task.GetInstances(0)
        return [running.Item(index) for index in range(1, running.Count + 1)]
    # GetInstances omits hidden tasks on Windows. Enumerate with the
    # explicit flag and retain only this task's full scheduler path.
    import pywintypes

    running = scheduler.GetRunningTasks(ENUM_HIDDEN)
    owner_path = _norm(task.Path)
    matches = []
    for index in range(1, running.Count + 1):
        instance = running.Item(index)
        try:
            path = _norm(instance.Path)
        except pywintypes.com_error as error:
            if com_hresult(error) != TASK_NOT_RUNNING:
                raise
            continue
        if path == owner_path:
            matches.append(instance)
    return matches


def _can_run(sddl):
    import ntsecuritycon as access
    import win32api
    import win32security as security

    dword, boolean = wintypes.DWORD, wintypes.BOOL
    mapping = (dword * 4)(access.FILE_GENERIC_READ, access.FILE_GENERIC_WRITE,
                          access.FILE_GENERIC_EXECUTE, access.FILE_ALL_ACCESS)
    api = ctypes.WinDLL("advapi32", use_last_error=True)
    parse = api.ConvertStringSecurityDescriptorToSecurityDescriptorW
    parse.argtypes = [wintypes.LPCWSTR, dword, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(dword)]
    parse.restype = boolean
    check = api.AccessCheck
    check.argtypes = [ctypes.c_void_p, wintypes.HANDLE, dword, ctypes.POINTER(dword), ctypes.c_void_p,
                      ctypes.POINTER(dword), ctypes.POINTER(dword), ctypes.POINTER(boolean)]
    check.restype = boolean
    # AccessCheck requires an impersonation token and the file access mapping
    # already expanded. The token is queried without impersonating the caller.
    with ExitStack() as handles:
        descriptor = ctypes.c_void_p()
        if not parse(sddl, 1, ctypes.byref(descriptor), None):
            raise ctypes.WinError(ctypes.get_last_error())
        handles.callback(_free, descriptor)
        primary = security.OpenProcessToken(win32api.GetCurrentProcess(), access.TOKEN_QUERY | access.TOKEN_DUPLICATE)
        handles.callback(primary.Close)
        token = security.DuplicateTokenEx(primary, security.SecurityIdentification, access.TOKEN_QUERY,
                                          security.TokenImpersonation, None)
        handles.callback(token.Close)
        privileges = ctypes.create_string_buffer(1024)
        length, granted, allowed = dword(len(privileges)), dword(), boolean()
        if not check(descriptor, int(token), access.FILE_EXECUTE, mapping, privileges, ctypes.byref(length),
                     ctypes.byref(granted), ctypes.byref(allowed)):
            raise ctypes.WinError(ctypes.get_last_error())
        return bool(allowed.value and granted.value & access.FILE_EXECUTE)


def _same_arguments(actual, expected):
    return (len(actual) == len(expected) and _norm(actual[0]) == _norm(expected[0])
            and _norm(actual[-2]) == _norm(expected[-2]) and actual[1:-2] == expected[1:-2]
            and actual[-1] == expected[-1])


def _kernel():
    api = ctypes.WinDLL("kernel32", use_last_error=True)
    filetime = ctypes.POINTER(wintypes.FILETIME)
    api.GetProcessTimes.argtypes = [wintypes.HANDLE, filetime, filetime, filetime, filetime]
    api.GetProcessTimes.restype = wintypes.BOOL
    api.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR,
                                              ctypes.POINTER(wintypes.DWORD)]
    api.QueryFullProcessImageNameW.restype = wintypes.BOOL
    api.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    api.WaitForSingleObject.restype = wintypes.DWORD
    return api


def _terminated(api, handle):
    status = api.WaitForSingleObject(int(handle), 0)
    require(status in (WAIT_OBJECT_0, WAIT_TIMEOUT), "Windows could not wait on the captured worker.")
    return status == WAIT_OBJECT_0


def _bind_handle(stack, api, row, owner, *, background):
    import win32api
    import win32security

    pid, _parent, stamp, executable = row
    handle = win32api.OpenProcess(0x1000 | 0x100000, False, pid)  # Query limited information and synchronize.
    stack.callback(handle.Close)
    stamps = [wintypes.FILETIME() for _ in range(4)]
    require(api.GetProcessTimes(int(handle), *(ctypes.byref(stamp) for stamp in stamps)),
            "Windows could not confirm the worker creation time.")
    created = (stamps[0].dwHighDateTime << 32) | stamps[0].dwLowDateTime
    native = datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=created // 10)
    require(len(stamp) == 25 and stamp[21] in "+-" and stamp[22:].isdecimal(),
            "WMI did not report a complete worker creation time.")
    offset = int(stamp[21:])
    sampled = datetime.strptime(stamp[:21], "%Y%m%d%H%M%S.%f").replace(tzinfo=timezone(timedelta(minutes=offset)))
    require(abs(native - sampled) <= timedelta(microseconds=1), "The captured worker creation time changed.")
    buffer = ctypes.create_unicode_buffer(32768)
    size = wintypes.DWORD(len(buffer))
    require(api.QueryFullProcessImageNameW(int(handle), 0, buffer, ctypes.byref(size))
            and _norm(buffer.value) == _norm(executable), "The captured worker executable changed.")
    token = win32security.OpenProcessToken(handle, win32security.TOKEN_QUERY)
    try:
        sid = win32security.GetTokenInformation(token, win32security.TokenUser)[0]
        require(win32security.ConvertSidToStringSid(sid) == owner, "The task worker belongs to a different account.")
        if background:
            session = win32security.GetTokenInformation(token, win32security.TokenSessionId)
            require(session == 0, "The background worker was not started in Windows session 0.")
    finally:
        token.Close()
    require(not _terminated(api, handle), "A worker process exited during capture.")
    return handle


class TaskSchedulerWorker:
    scope = "task"

    def __init__(self, root, unit=WORKER_TASK):
        require(unit and not any(char in unit for char in "\\/") and unit.isprintable(), "Select a specific worker task.")
        self.root, self.unit = root, unit
        self.handles = ExitStack()

    def _connect(self):
        import win32com.client

        self.scheduler = win32com.client.Dispatch("Schedule.Service")
        self.scheduler.Connect()
        self.folder = self.scheduler.GetFolder("\\")

    def _task(self):
        task = self.folder.GetTask(self.unit)
        settings, principal = task.Definition.Settings, task.Definition.Principal
        require(task.Enabled and settings.AllowDemandStart and settings.RestartCount == 0
                and settings.MultipleInstances == 2 and settings.ExecutionTimeLimit == "PT0S"
                and principal.LogonType in LOGON_TYPES and principal.RunLevel == 0,
                "The task needs a supported owner logon, demand start and least privilege, without a timeout or automatic restart.")
        if hasattr(self, "definition"):
            require(sha256(task.Xml.encode("utf-8")).hexdigest() == self.definition, "The selected task definition changed.")
        return task

    def authorize(self):
        import pywintypes

        try:
            if not hasattr(self, "folder"):
                self._connect()
            return _can_run(self._task().GetSecurityDescriptor(7))  # Owner, group and DACL.
        except (OSError, ValueError, pywintypes.error, pywintypes.com_error):
            return False

    def _command(self, task):
        require(task.Definition.Actions.Count == 1, "The worker task needs one executable action.")
        action = task.Definition.Actions.Item(1)
        require(action.Type == 0 and Path(action.Path).is_absolute(), "The task does not launch a Python worker directly.")
        args = _arguments('"' + action.Path + '" ' + action.Arguments)
        require(len(args) >= 4 and args[-1] == "worker" and _norm(args[-2]) == _norm(str(self.root / "jobs.py"))
                and "-I" in args[1:-2] and all(arg in {"-I", "-B", "-s"} for arg in args[1:-2]),
                "The task does not launch the installed Core worker.")
        return args

    def _rows(self, engine):
        query = self.wmi.ExecQuery("SELECT ProcessId,ParentProcessId,CreationDate,ExecutablePath,CommandLine "
                                   "FROM Win32_Process WHERE Name='python.exe' OR Name='python3.exe'")
        rows = sorted((int(row.ProcessId), int(row.ParentProcessId), str(row.CreationDate), str(row.ExecutablePath))
                      for row in query if row.CommandLine and _same_arguments(_arguments(row.CommandLine), self.argv))
        pids = {row[0] for row in rows}
        roots = [row for row in rows if row[1] not in pids]
        require(len(rows) == self.process_count and len(roots) == 1 and engine in roots[0][:2],
                "The worker process tree does not match the selected task engine.")
        return rows

    def _lock_held(self):
        import msvcrt

        with storage._open(self.root / "worker.lock", private=True, write=True) as stream:
            info = os.fstat(stream.fileno())
            require((info.st_dev, info.st_ino) == self.lock, "The Windows worker lock was replaced.")
            try:
                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError as error:
                if error.errno in (errno.EACCES, errno.EAGAIN):
                    return True
                raise
            stream.seek(0)
            msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
        return False

    def _worker(self):
        database = self.root / "jobs.sqlite3"
        with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True, timeout=3)) as db:
            return resource_policy.worker_status(db)

    def _capture(self, invocation=None):
        task = self._task()
        instances = task_instances(self.scheduler, task)
        require(task.State == RUNNING and len(instances) == 1, "Expected exactly one running task instance.")
        instance = instances[0]
        guid, engine = str(UUID(instance.InstanceGuid)), int(instance.EnginePID)
        require(invocation is None or guid == invocation, "The task manager started a different instance.")
        rows = self._rows(engine)
        with ExitStack() as capture:
            handles = [_bind_handle(capture, self.api, row, self.owner, background=self.logon_type != "interactive")
                       for row in rows]
            process = {"invocation": guid, "engine": engine, "rows": rows, "handles": handles, "argv": self.argv}
            self._verify_processes(process)
            self.handles.enter_context(capture.pop_all())
            return process

    def _verify_processes(self, process):
        task = self._task()
        instances = task_instances(self.scheduler, task)
        require(task.State == RUNNING and len(instances) == 1, "The captured task instance is no longer running.")
        instance = instances[0]
        require(str(UUID(instance.InstanceGuid)) == process["invocation"] and int(instance.EnginePID) == process["engine"]
                and not any(_terminated(self.api, handle) for handle in process["handles"])
                and self._rows(process["engine"]) == process["rows"] and self._lock_held(),
                "The captured task instance, process tree or worker lock changed.")

    def _bind_task(self):
        import win32com.client

        if not hasattr(self, "folder"):
            self._connect()
        task = self._task()
        self.definition = sha256(task.Xml.encode("utf-8")).hexdigest()
        self.logon_type = LOGON_TYPES[task.Definition.Principal.LogonType]
        self.argv = self._command(task)
        self.api = _kernel()
        self.owner = storage._windows_account()[1]
        self.wmi = win32com.client.GetObject("winmgmts:")
        self.process_count = 2 if (Path(self.argv[0]).parent.parent / "pyvenv.cfg").is_file() else 1
        with storage._open(self.root / "worker.lock", private=True) as lock:
            info = os.fstat(lock.fileno())
            self.lock = (info.st_dev, info.st_ino)

    def __enter__(self):
        try:
            self._bind_task()
            self.original = self._capture()
            worker = self._worker()
            require(worker and worker["fresh"] and worker["observation_fresh"], "The original Windows worker is not ready.")
            self.generation = worker["generation"]
            return self
        except BaseException:
            self.handles.close()
            raise

    def __exit__(self, *_failure):
        self.handles.close()

    def uses_installed_helpers(self):
        return _norm(self.argv[-2]) == _norm(str(self.root / "jobs.py"))

    def require_installed_helpers(self):
        require(self.uses_installed_helpers(), "The task must launch the installed Core helper.")

    def idle_for_recovery(self):
        if not hasattr(self, "folder"):
            self._connect()
        task = self._task()
        return task.State == READY and not task_instances(self.scheduler, task)

    def bind_retired(self, intent, *, candidate_failed=False):
        self.definition = intent["definition_sha256"]
        self._bind_task()
        self.original = {"argv": intent["original_argv"], "invocation": intent["original_invocation"]}
        self.generation = intent["original_generation"]
        task = self._task()
        worker = self._worker()
        require(task.State == READY and not task_instances(self.scheduler, task)
                and (task.LastTaskResult != 0) == candidate_failed
                and not self._lock_held() and self.argv == self.original["argv"]
                and worker and worker["stopped"] and worker["generation"] == self.generation,
                "The retired Windows worker could not be bound to the original activation.")

    def drain(self, timeout=30):
        self._verify_processes(self.original)
        require(self.authorize(), "The caller cannot start the selected Windows task.")
        with storage._open(self.root / "worker.stop", create=True, private=True, write=True) as marker:
            os.fsync(marker.fileno())
        storage._sync_directory(self.root)
        deadline = monotonic() + timeout
        while monotonic() < deadline:
            task = self._task()
            instances = task_instances(self.scheduler, task)
            require(not instances or (len(instances) == 1 and
                    str(UUID(instances[0].InstanceGuid)) == self.original["invocation"]),
                    "Another task instance appeared during retirement.")
            if (task.State == READY and not instances and task.LastTaskResult == 0
                    and all(_terminated(self.api, handle) for handle in self.original["handles"]) and not self._lock_held()):
                worker = self._worker()
                if worker and worker["generation"] == self.generation and worker["stopped"]:
                    return
            sleep(0.1)
        raise TimeoutError("The original Windows worker's clean retirement is unconfirmed.")

    def start(self, timeout=40):
        task = self._task()
        require(task.State == READY and not task_instances(self.scheduler, task) and not self._lock_held(),
                "A Windows task instance or worker lock is still active.")
        require(_can_run(task.GetSecurityDescriptor(7)), "The caller cannot start the selected Windows task.")
        request = task.Run(None)
        guid = str(UUID(request.InstanceGuid))
        require(guid != self.original["invocation"], "Task Scheduler reused the original invocation.")
        appeared = False
        deadline = monotonic() + timeout
        while monotonic() < deadline:
            task = self._task()
            instances = task_instances(self.scheduler, task)
            require(not instances or (len(instances) == 1
                    and str(UUID(instances[0].InstanceGuid)) == guid),
                    "An unexpected Windows task instance appeared during startup.")
            if instances:
                appeared = True
                worker = self._worker()
                if worker and worker["generation"] != self.generation and worker["fresh"] and worker["observation_fresh"]:
                    self.selected = self._capture(guid)
                    return {"invocation": guid, "generation": worker["generation"]}
            if (appeared and task.State == READY and not instances and task.LastTaskResult != 0
                    and not self._lock_held()):
                raise WorkerStartFailed("Task Scheduler reports a terminal candidate start failure.")
            sleep(0.15)
        raise TimeoutError("The requested Windows task start remains unconfirmed.")

    def verify_selected(self, receipt):
        require(receipt["invocation"] == self.selected["invocation"], "The original Task Scheduler receipt changed.")
        self._verify_generation(self.selected, receipt["generation"])

    def _verify_generation(self, process, generation):
        until = monotonic() + 10
        while True:
            self._verify_processes(process)
            worker = self._worker()
            require(worker and worker["generation"] == generation and not worker["stopped"],
                    "The selected task worker changed or stopped.")
            if worker["fresh"] and worker["observation_fresh"]:
                return
            require(monotonic() < until, "The selected task worker did not publish a fresh observation.")
            sleep(0.15)

    def verify_current(self):
        self._verify_generation(self.original, self.generation)
        return {"invocation": self.original["invocation"], "generation": self.generation}
