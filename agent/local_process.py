# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later

"""Bounded frontend CLI capture with an owned, short-lived process-tree guardian.

No worker, database, profiles or task scheduler are involved. Linux cleanup uses
the same subreaper/WNOWAIT algorithm as jobs.py; Windows uses its gated launcher
and kill-on-close JobObject pattern. Only the dedicated guardian owns descendants.
"""

import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
import ctypes
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory, TemporaryFile
from threading import Event, Lock, Thread
import time
from uuid import uuid4

CLEANUP_SECONDS = 3.0
BATCH_LIMIT = 4
_uncertain = Event()
_uncertain_owner = None
_scope_lock = Lock()


class CleanupUnconfirmed(RuntimeError):
    """Do not launch another provider until this frontend is restarted/reconciled."""


class LocalCaptureError(OSError):
    """The local operation failed after its process-tree cleanup was confirmed."""

    def __init__(self, kind, exit_code, diagnostic=None):
        super().__init__('Local CLI ' + kind + '; cleanup confirmed.')
        self.kind, self.exit_code = kind, exit_code
        self.diagnostic = diagnostic


def _error_diagnostic(error, phase):
    """Keep typed OS evidence internally, excluding messages, paths and argv."""
    return {'phase': phase, 'exception_module': type(error).__module__[:128],
            'exception_type': type(error).__name__[:128],
            'errno': error.errno if type(getattr(error, 'errno', None)) is int else None,
            'winerror': error.winerror if type(getattr(error, 'winerror', None)) is int else None}


def _valid_diagnostic(value):
    if value is None:
        return True
    if not isinstance(value, dict) or set(value) != {'phase', 'exception_module', 'exception_type', 'errno', 'winerror'}:
        return False
    text = (value['exception_module'], value['exception_type'])
    return (value['phase'] in ('containment', 'launch', 'capture', 'output')
            and all(isinstance(item, str) and 1 <= len(item) <= 128 and item.isprintable() for item in text)
            and all(value[key] is None or type(value[key]) is int for key in ('errno', 'winerror')))


def _windows_parent():
    import win32api
    import win32con
    current = win32api.GetCurrentProcess()
    return win32api.DuplicateHandle(current, current, current, win32con.SYNCHRONIZE, True, 0)


def _read_receipt(process, result, maximum):
    result.seek(0)
    receipt = json.loads(result.read(maximum * 2 + 4096))
    if (process.returncode or not isinstance(receipt, dict)
            or set(receipt) != {'cleaned', 'code', 'timed_out', 'overflow', 'output', 'capture_error', 'error_diagnostic'}
            or receipt['cleaned'] is not True
            or receipt['code'] is not None and type(receipt['code']) is not int
            or receipt['capture_error'] not in (None, 'launch_error', 'capture_error')
            or receipt['code'] is None and receipt['capture_error'] is None
            or not _valid_diagnostic(receipt['error_diagnostic'])
            or type(receipt['timed_out']) is not bool or type(receipt['overflow']) is not bool
            or not isinstance(receipt['output'], str)):
        raise ValueError('Missing clean guardian receipt.')
    return receipt, base64.b64decode(receipt['output'], validate=True)


def _reconcile():
    global _uncertain_owner
    if not _uncertain.is_set():
        return
    try:
        process, result, maximum = _uncertain_owner
        if process.poll() is None:
            raise ValueError('Original guardian has not exited.')
        _read_receipt(process, result, maximum)
    except Exception as error:
        raise CleanupUnconfirmed('Previous local CLI cleanup is unconfirmed.') from error
    result.close()
    _uncertain_owner = None
    _uncertain.clear()


def capture(command, *, timeout, max_output):
    """Capture one CLI; timeout covers execution, plus at most 3 s tree cleanup.

    The parent allows 2 additional seconds for guardian startup/reporting. A
    missing cleanup receipt fences further launches, retaining the original
    guardian/report. The next call may reconcile that same receipt, never rerun
    the old command or adopt saved numeric PIDs.
    """
    with _scope_lock:
        return _capture(command, timeout=timeout, max_output=max_output)


def capture_many(commands, *, timeout, max_output):
    """Run a batch of independent queries under the same process-tree guardian."""
    if not 1 <= len(commands) <= BATCH_LIMIT:
        raise ValueError("Invalid local CLI batch size.")
    with TemporaryDirectory(prefix="vincula-cli-batch-") as directory:
        path = Path(directory) / "queries.json"
        path.write_text(json.dumps({"commands": commands, "timeout": timeout, "maximum": max_output}),
                        encoding="utf-8")
        raw = capture([sys.executable, "-I", "-B", str(Path(__file__).resolve()), "--batch", str(path)],
                      timeout=timeout + 2, max_output=len(commands) * (max_output * 2 + 16))
    result = json.loads(raw)
    if not isinstance(result, list) or len(result) != len(commands):
        raise ValueError("Invalid local CLI batch receipt.")
    return [None if value is None else base64.b64decode(value, validate=True) for value in result]


def _capture(command, *, timeout, max_output):
    global _uncertain_owner
    _reconcile()
    specification = json.dumps({'argv': command, 'timeout': timeout, 'maximum': max_output}).encode()
    if len(specification) > 65536:
        raise ValueError('Local CLI specification exceeds its bound.')
    parent, options = None, {}
    parent_identity = os.getpid()
    if sys.platform == 'win32':
        parent = _windows_parent()
        parent_identity = int(parent)
        startup = subprocess.STARTUPINFO()
        startup.lpAttributeList = {'handle_list': [parent_identity]}
        options = {'startupinfo': startup, 'creationflags': subprocess.CREATE_NO_WINDOW}
    process, source, result = None, None, None
    try:
        source = TemporaryFile()
        result = TemporaryFile()
        source.write(specification)
        source.seek(0)
        process = subprocess.Popen(
            [sys.executable, '-I', '-B', str(Path(__file__).resolve()), '--guardian', str(parent_identity)],
            stdin=source, stdout=result, stderr=subprocess.DEVNULL, close_fds=True, **options)
        if parent is not None:
            parent.Close()
            parent = None
        try:
            process.wait(timeout=timeout + CLEANUP_SECONDS + 2)
            receipt, output = _read_receipt(process, result, max_output)
        except Exception as error:
            _uncertain_owner = (process, result, max_output)
            _uncertain.set()
            raise CleanupUnconfirmed('Local CLI guardian did not confirm tree cleanup.') from error
    finally:
        if source is not None:
            source.close()
        if result is not None and (_uncertain_owner is None or _uncertain_owner[1] is not result):
            result.close()
        if parent is not None:
            parent.Close()
    if receipt['timed_out']:
        raise subprocess.TimeoutExpired(command, timeout)
    if receipt['capture_error'] is not None:
        raise LocalCaptureError(receipt['capture_error'], receipt['code'], receipt['error_diagnostic'])
    if receipt['overflow'] or len(output) > max_output:
        raise ValueError('Local CLI output exceeds its bound.')
    if receipt['code']:
        raise subprocess.CalledProcessError(receipt['code'], command)
    return output


def _linux_prepare(parent, stopped):
    signal.signal(signal.SIGTERM, lambda *_: stopped.set())
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(1, signal.SIGTERM, 0, 0, 0) or libc.prctl(36, 1, 0, 0, 0):
        raise OSError(ctypes.get_errno(), 'Could not own local CLI descendants.')
    if os.getppid() != parent:
        raise OSError('Local CLI parent exited before containment.')


def _linux_exited(process):
    return os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None


def _linux_cleanup(process, deadline):
    # Reserve the original leader until its group has received the signal.
    with suppress(ProcessLookupError):
        os.killpg(process.pid, signal.SIGKILL)
    process.wait(timeout=max(.001, deadline - time.monotonic()))
    while True:
        # Only this isolated, single-reaper guardian's CURRENT kernel children.
        children = Path(f'/proc/self/task/{os.getpid()}/children').read_text().split()
        for child in children:
            with suppress(ProcessLookupError):
                os.kill(int(child), signal.SIGKILL)
        try:
            child, _ = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return
        if time.monotonic() >= deadline:
            raise TimeoutError('Local CLI descendants did not drain.')
        if child == 0:
            time.sleep(.01)


def _windows_job():
    import win32job
    group = win32job.CreateJobObject(None, 'Vincula-LocalCLI-' + uuid4().hex)
    try:
        limits = win32job.QueryInformationJobObject(group, win32job.JobObjectExtendedLimitInformation)
        limits['BasicLimitInformation']['LimitFlags'] |= win32job.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        win32job.SetInformationJobObject(group, win32job.JobObjectExtendedLimitInformation, limits)
        return group
    except BaseException:
        group.Close()
        raise


def _windows_cleanup(group, process, deadline):
    import win32job
    win32job.TerminateJobObject(group, 1)
    if process is not None:
        process.wait(timeout=max(.001, deadline - time.monotonic()))
    while win32job.QueryInformationJobObject(group, win32job.JobObjectBasicAccountingInformation)['ActiveProcesses']:
        if time.monotonic() >= deadline:
            raise TimeoutError('Local CLI JobObject is not empty.')
        time.sleep(.01)


def _start_provider(argv, group):
    options = {'stdin': subprocess.DEVNULL, 'stdout': subprocess.PIPE,
               'stderr': subprocess.DEVNULL, 'close_fds': True}
    if group is None:
        return subprocess.Popen(argv, start_new_session=True, **options)
    import win32job
    options['stdin'] = subprocess.PIPE
    process = subprocess.Popen([sys.executable, '-I', '-B', __file__, '--launch'],
                               creationflags=subprocess.CREATE_NO_WINDOW, **options)
    try:
        # The launcher cannot execute argv until assignment of its ORIGINAL handle.
        win32job.AssignProcessToJobObject(group, int(process._handle))
        process.stdin.write(json.dumps(argv).encode())
        process.stdin.close()
        return process
    except BaseException:
        process.kill()
        process.wait(timeout=1)
        process.stdin.close()
        process.stdout.close()
        raise


def _parent_exited(parent):
    if sys.platform != 'win32':
        return False
    import win32event
    return win32event.WaitForSingleObject(parent, 0) == win32event.WAIT_OBJECT_0


def _observe(process, stopped, overflow, deadline, parent):
    while True:
        exited = process.poll() is not None if sys.platform == 'win32' else _linux_exited(process)
        if exited:
            return False
        if _parent_exited(parent):
            stopped.set()
        if stopped.is_set() or overflow.is_set():
            return False
        if time.monotonic() >= deadline:
            return True
        time.sleep(.01)


def _read_output(process, maximum, output, overflow, errors):
    try:
        with process.stdout as stream:
            output.extend(stream.read(maximum + 1))
            if len(output) > maximum:
                overflow.set()
    except Exception as error:
        errors.append(error)


def _batch(path):
    request = json.loads(path.read_text(encoding="utf-8"))
    commands = request["commands"]
    if not 1 <= len(commands) <= BATCH_LIMIT:
        raise ValueError("Invalid local CLI batch size.")

    def run(command):
        # All children inherit the batch's existing guardian containment.
        options = {"creationflags": subprocess.CREATE_NO_WINDOW} if sys.platform == "win32" else {}
        try:
            process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                       stderr=subprocess.DEVNULL, close_fds=True, **options)
        except OSError:
            return None
        output, overflow, errors = bytearray(), Event(), []
        reader = Thread(target=_read_output, args=(process, request["maximum"], output, overflow, errors), daemon=True)
        reader.start()
        try:
            code = process.wait(timeout=request["timeout"])
        except subprocess.TimeoutExpired:
            process.kill()
            return None
        reader.join(timeout=0.5)
        if code or reader.is_alive() or overflow.is_set() or errors:
            return None
        return base64.b64encode(output).decode("ascii")

    with ThreadPoolExecutor(max_workers=BATCH_LIMIT) as pool:
        return list(pool.map(run, commands))


def _finish_capture(group, process, reader, reader_started):
    deadline = time.monotonic() + CLEANUP_SECONDS
    try:
        if group is not None:
            _windows_cleanup(group, process, deadline)
        elif process is not None:
            _linux_cleanup(process, deadline)
    finally:
        if group is not None:
            group.Close()
        if reader_started:
            reader.join(timeout=max(.001, deadline - time.monotonic()))
        elif process is not None:
            process.stdout.close()
    if reader_started and reader.is_alive():
        raise OSError('Local CLI output reader did not close cleanly.')
    if process is not None and not process.stdout.closed:
        raise OSError('Local CLI output pipe did not close cleanly.')


def _guardian(parent):
    stopped, overflow = Event(), Event()
    if sys.platform != 'win32':
        _linux_prepare(parent, stopped)
    specification = json.load(sys.stdin)
    group, process, reader = None, None, None
    reader_started, timed_out, capture_error = False, False, None
    diagnostic, phase = None, 'containment'
    output = bytearray()
    errors = []
    try:
        if _parent_exited(parent):
            stopped.set()
        if stopped.is_set():
            raise OSError('Local CLI parent exited before launch.')
        group = _windows_job() if sys.platform == 'win32' else None
        phase = 'launch'
        process = _start_provider(specification['argv'], group)
        phase = 'capture'
        reader = Thread(target=_read_output, name='local-cli-output',
                        args=(process, specification['maximum'], output, overflow, errors))
        reader.start()
        reader_started = True
        timed_out = _observe(process, stopped, overflow,
                             time.monotonic() + specification['timeout'], parent)
    except Exception as error:
        capture_error = 'launch_error' if process is None else 'capture_error'
        diagnostic = _error_diagnostic(error, phase)
    finally:
        _finish_capture(group, process, reader, reader_started)
    if errors:
        capture_error = 'capture_error'
        diagnostic = _error_diagnostic(errors[0], 'output')
    return {'cleaned': True, 'code': process.returncode if process is not None else None,
            'timed_out': timed_out, 'capture_error': capture_error, 'error_diagnostic': diagnostic,
            'overflow': overflow.is_set(), 'output': base64.b64encode(output).decode('ascii')}


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "--batch":
        print(json.dumps(_batch(Path(sys.argv[2])), separators=(",", ":")), flush=True)
        return 0
    if len(sys.argv) == 2 and sys.argv[1] == '--launch' and sys.platform == 'win32':
        # Runs inside its already assigned JobObject; stdout is the provider pipe.
        program = subprocess.Popen(json.load(sys.stdin), stdin=subprocess.DEVNULL, close_fds=True,
                                   creationflags=subprocess.CREATE_NO_WINDOW)
        return program.wait()
    if len(sys.argv) == 3 and sys.argv[1] == '--guardian':
        value = _guardian(int(sys.argv[2]))
        print(json.dumps(value, separators=(',', ':')), flush=True)
        return 0
    raise ValueError('Internal local CLI guardian entry point required.')


if __name__ == '__main__':
    raise SystemExit(main())
