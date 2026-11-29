# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later
"""Private finite PIPE exchange candidate; not integrated/qualified for SSH.

Bounds retained logical input/output, not RSS, kernel buffers or remote work.
Owns one original process, not a process tree. Unconfirmed requires the caller
to retain/reconcile its attempt; never treat it as permission to drop custody.
"""
from dataclasses import dataclass, field
from contextlib import AbstractContextManager
import math
import subprocess
from threading import Lock, Thread
import time


MAX_FRAME = 4 * 1024 * 1024 + 16 * 1024 + 9
MAX_STDERR = 16 * 1024
CHUNK = 64 * 1024


@dataclass
class Slot:
    name: str
    stream: object
    thread: object = None
    start_attempted: bool = False
    start_returned: bool = False
    observed: int = 0
    error: object = None
    overflow: bool = False


@dataclass
class Attempt:
    argv: tuple
    payload: bytes
    limits: dict
    process: object = None
    slots: list = field(default_factory=list)
    buffers: dict = field(default_factory=lambda: {"stdout": bytearray(), "stderr": bytearray()})
    issue: object = None
    lock: AbstractContextManager = field(default_factory=Lock)
    returncode: object = None
    reaped: bool = False
    wait_error: object = None
    cleanup_errors: list = field(default_factory=list)

    @property
    def stdout(self):
        return self.buffers["stdout"]

    @property
    def stderr(self):
        return self.buffers["stderr"]


class Failure(RuntimeError):
    def __init__(self, reason, attempt):
        super().__init__(reason)
        self.attempt, self.returncode = attempt, attempt.returncode


class Unconfirmed(Failure):
    """Keep original process, threads, input, buffers and pipe references."""


class OutputOverflow(Failure):
    pass


class DeadlineExpired(subprocess.TimeoutExpired):
    def __init__(self, attempt, timeout):
        super().__init__(attempt.argv, timeout)
        self.attempt, self.returncode = attempt, attempt.returncode

    def __str__(self):
        return "Original exchange exceeded its execution deadline"


class ProcessFailed(subprocess.CalledProcessError):
    def __init__(self, attempt):
        super().__init__(attempt.returncode, attempt.argv)
        self.attempt = attempt

    def __str__(self):
        return "Original exchange process exited nonzero"


def _budget(value):
    try:
        valid = type(value) in (int, float) and value > 0 and math.isfinite(value)
    except OverflowError:
        valid = False
    if not valid:
        raise ValueError("A finite positive timeout is required")
    return float(value)


def _signal(attempt, kind, slot, error=None):
    with attempt.lock:
        slot.overflow |= kind == "overflow"
        if slot.error is None and error is not None:
            slot.error = error
        if attempt.issue is None:
            attempt.issue = (kind, slot.name)


def _io(attempt, slot):
    try:
        if slot.name == "stdin":
            data = memoryview(attempt.payload)
            while slot.observed < len(data):
                part = data[slot.observed:slot.observed + CHUNK]
                written = slot.stream.write(part)
                if type(written) is not int or not 0 < written <= len(part):
                    raise OSError("Input made no valid progress")
                slot.observed += written
        else:
            buffer, limit = attempt.buffers[slot.name], attempt.limits[slot.name]
            while True:
                remaining = limit - len(buffer)
                # Read at most one byte beyond capacity; never retain overflow.
                part = slot.stream.read(min(CHUNK, remaining + 1))
                if type(part) is not bytes:
                    raise OSError("Output read did not return bytes")
                if not part:
                    break
                slot.observed += len(part)
                buffer.extend(part[:remaining])
                if len(part) > remaining:
                    _signal(attempt, "overflow", slot)
                    break
    except BaseException as error:
        _signal(attempt, "io_error", slot, error)
    finally:
        try:
            slot.stream.close()  # Each started actor closes only its own pipe.
        except BaseException as error:
            _signal(attempt, "io_error", slot, error)


def _wait(attempt, timeout):
    code = attempt.process.wait(timeout=timeout)
    if type(code) is not int:
        raise ValueError("Original child exit status is unknown")
    attempt.returncode, attempt.reaped = code, True


def _terminate(attempt, deadline):
    if attempt.reaped:
        return
    try:
        attempt.process.kill()
    except ProcessLookupError:
        pass
    except BaseException as error:
        attempt.cleanup_errors.append(error)
    try:
        _wait(attempt, max(0.0, deadline - time.monotonic()))
    except BaseException as error:
        attempt.cleanup_errors.append(error)
        # Still try to join every original thread before returning custody.


def _join_all(attempt, deadline):
    uncertain = not attempt.reaped
    for slot in attempt.slots:
        try:
            if not slot.start_attempted:
                slot.stream.close()  # No actor ever attempted ownership.
            elif slot.thread.ident is None and not slot.thread.is_alive():
                # A failed/interrupted start cannot certify no future thread.
                uncertain = True
                continue
            else:
                slot.thread.join(max(0.0, deadline - time.monotonic()))
                uncertain |= slot.thread.is_alive()
            uncertain |= not slot.stream.closed
        except BaseException as error:
            attempt.cleanup_errors.append(error)
            uncertain = True
    # Interruption can occur while slots are still being registered, before
    # any actor can own an unregistered channel. Recover only original pipes.
    for name in ("stdout", "stderr", "stdin"):
        try:
            stream = getattr(attempt.process, name)
            if not any(slot.stream is stream for slot in attempt.slots):
                stream.close()
            uncertain |= not stream.closed
        except BaseException as error:
            attempt.cleanup_errors.append(error)
            uncertain = True
    if uncertain:
        raise Unconfirmed("Original exchange process/thread/pipe cleanup is unconfirmed", attempt) from None


def _freeze(attempt):
    # Threads are joined. This bounded conversion is not an RSS guarantee.
    for name in attempt.buffers:
        attempt.buffers[name] = bytes(attempt.buffers[name])


def run(argv, payload, *, timeout, cleanup_timeout=5.0, stdout_limit=MAX_FRAME,
        stderr_limit=MAX_STDERR, env=None, cwd=None, factory=None, thread_factory=None):
    """Exchange finite data using at most three owned non-daemon actors.

    Elapsed Popen/start time counts toward the deadline, but synchronous OS
    process/thread creation is not preemptible here: no hard wall-time bound.
    The deadline is enforced when Python regains control. Cleanup has a
    separate explicit budget.
    No retry, PID adoption, shell, disk spool, or descendant cleanup claim.
    The constructor must own failures before handing back its original Popen;
    a factory creating a child and raising without returning it is unsupported.
    Pure Python cannot promise signal-atomic constructor return/assignment.
    """
    if (not isinstance(argv, (tuple, list)) or not argv
            or any(not isinstance(v, str) or not v or "\0" in v for v in argv)):
        raise ValueError("A nonempty argv sequence is required")
    if type(payload) is not bytes or len(payload) > MAX_FRAME:
        raise ValueError("Input must be immutable bytes within the frame limit")
    for value, maximum in ((stdout_limit, MAX_FRAME), (stderr_limit, MAX_STDERR)):
        if type(value) is not int or not 0 <= value <= maximum:
            raise ValueError("Invalid output limit")
    timeout, cleanup_timeout = _budget(timeout), _budget(cleanup_timeout)
    if any(value is not None and not callable(value) for value in (factory, thread_factory)):
        raise ValueError("Invalid local factory")
    factory = subprocess.Popen if factory is None else factory
    thread_factory = Thread if thread_factory is None else thread_factory
    attempt = Attempt(tuple(argv), payload, {"stdout": stdout_limit, "stderr": stderr_limit})
    deadline = time.monotonic() + timeout
    try:
        attempt.process = factory(list(argv), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  bufsize=0, shell=False, close_fds=True, env=env, cwd=cwd)
        for name in ("stdout", "stderr", "stdin"):
            attempt.slots.append(Slot(name, getattr(attempt.process, name)))
        for slot in attempt.slots:
            slot.thread = thread_factory(target=_io, args=(attempt, slot), name="owned-exchange-" + slot.name,
                                         daemon=False)
        for slot in attempt.slots:
            slot.start_attempted = True
            slot.thread.start()
            slot.start_returned = True
        reason = None
        while not attempt.reaped:
            with attempt.lock:
                reason = attempt.issue
            if reason is not None:
                break
            left = deadline - time.monotonic()
            if left <= 0:
                # Scheduling can delay observation after the child finished.
                # Its already-observable terminal status wins over timeout.
                try:
                    _wait(attempt, 0)
                except subprocess.TimeoutExpired as error:
                    attempt.wait_error = error
                    reason = ("timeout", None)
                break
            try:
                _wait(attempt, min(left, .05))
            except subprocess.TimeoutExpired as error:
                attempt.wait_error = error
        cleanup_deadline = time.monotonic() + cleanup_timeout
        if reason is not None:
            _terminate(attempt, cleanup_deadline)
        _join_all(attempt, cleanup_deadline)
        _freeze(attempt)
        if reason is not None and reason[0] == "timeout":
            raise DeadlineExpired(attempt, timeout) from None
        with attempt.lock:
            issue = attempt.issue
        if any(slot.overflow for slot in attempt.slots):
            raise OutputOverflow("Original exchange output limit exceeded", attempt)
        if attempt.returncode != 0:
            raise ProcessFailed(attempt)
        if issue is not None:
            raise Failure("Original exchange I/O failed", attempt)
        if attempt.slots[2].observed != len(payload):
            raise Failure("Original input delivery did not complete", attempt)
        return attempt
    except BaseException as original:
        if attempt.process is None:
            raise  # Constructor has not handed back an original child.
        if isinstance(original, (Failure, DeadlineExpired, ProcessFailed)) and original.attempt is attempt:
            raise  # Expected failure/uncertainty already carries strong custody.
        try:
            cleanup_deadline = time.monotonic() + cleanup_timeout
            _terminate(attempt, cleanup_deadline)
            _join_all(attempt, cleanup_deadline)
        except Unconfirmed:
            raise
        except BaseException as error:
            attempt.cleanup_errors.append(error)
            raise Unconfirmed("Original exchange interrupted during cleanup", attempt) from None
        original.attempt = attempt  # Preserve original terminal proof on interruption too.
        raise
